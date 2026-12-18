package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"time"
)

func (w *worker) remoteProbe(ctx context.Context, p gpp.TestParams, discover bool) gpp.TestResult {
	start := time.Now()
	timeout := int64(30000)
	if p.TimeoutMs > 0 {
		timeout = min(timeout, p.TimeoutMs)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	result := gpp.TestResult{}
	failure := func(err error) gpp.TestResult {
		result.OK = false
		result.LatencyMs = time.Since(start).Milliseconds()
		var confirmation *hostConfirmation
		if errors.As(err, &confirmation) {
			result.NeedsConfirmation = &confirmation.data
		}
		result.Error = &gpp.TestError{Code: "SQL_TEST_FAILED", Message: publicError(err)}
		return result
	}
	var cfg options
	if json.Unmarshal(p.Connection.Config, &cfg) != nil {
		return failure(errConfig)
	}
	selected := cfg.Connection.Databases
	if len(selected) == 0 {
		selected = []string{cfg.Connection.Database}
	}
	if discover {
		base := cfg.Advanced.DiscoveryDatabase
		if base == "" || p.Connection.Type == "mysql" {
			base = "postgres"
		}
		cfg.Connection.Database = base
		cfg.Connection.Databases = nil
		p.Connection.Config = encode(cfg)
		selected = []string{base}
	}
	for _, database := range selected {
		q, err := newQuery(p.Connection, database)
		if err != nil {
			return failure(err)
		}
		if discover && q.kind == "mysql" {
			q.database = ""
		}
		started := time.Now()
		err = w.probeDatabase(ctx, p, q, discover, &result)
		if err != nil {
			return failure(err)
		}
		result.Checks = append(result.Checks, gpp.TestCheck{Name: "Connect and read database", Detail: database, OK: true, Ms: time.Since(started).Milliseconds()})
	}
	result.OK = true
	result.LatencyMs = time.Since(start).Milliseconds()
	return result
}

func (w *worker) probeDatabase(ctx context.Context, p gpp.TestParams, q query, discover bool, result *gpp.TestResult) error {
	db, err := w.open(ctx, gpp.ExecuteParams{Connection: p.Connection, CallToken: p.CallToken, Egress: p.Egress}, q)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	identify := "SELECT version(), current_user"
	list := "SELECT datname FROM pg_catalog.pg_database WHERE datallowconn AND NOT datistemplate AND has_database_privilege(oid,'CONNECT') ORDER BY datname LIMIT 1001"
	if q.kind == "mysql" {
		identify = "SELECT VERSION(), CURRENT_USER()"
		list = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys') ORDER BY SCHEMA_NAME LIMIT 1001"
	}
	if err := tx.QueryRowContext(ctx, identify).Scan(&result.ServerVersion, &result.Identity); err != nil {
		return err
	}
	if discover {
		names := []string{}
		err := scan(ctx, tx, list, func(rows *sql.Rows) error {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			names = append(names, name)
			return nil
		})
		if err != nil {
			return err
		}
		result.Details = encode(object{"databases": names[:min(1000, len(names))], "discoveryComplete": len(names) <= 1000})
		return nil
	}
	metadata := object{"serverVersion": result.ServerVersion}
	var readable, writable int
	if q.kind == "postgres" {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE has_table_privilege(c.oid,'SELECT')), count(*) FILTER (WHERE has_table_privilege(c.oid,'INSERT,UPDATE,DELETE')) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND `+pgVisible).Scan(&readable, &writable); err != nil {
			return err
		}
		var builtins []string
		err := scan(ctx, tx, `SELECT DISTINCT proname FROM pg_catalog.pg_proc WHERE pronamespace='pg_catalog'::regnamespace ORDER BY proname LIMIT 10000`, func(rows *sql.Rows) error {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			builtins = append(builtins, name)
			return nil
		})
		if err != nil {
			return err
		}
		metadata["builtinFunctions"] = builtins
	} else {
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema=?", q.database).Scan(&readable); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE table_schema=? AND PRIVILEGE_TYPE IN ('INSERT','UPDATE','DELETE')", q.database).Scan(&writable); err != nil {
			return err
		}
	}
	permissions := &gpp.TestPermissions{Level: "READ_ONLY", Read: fmt.Sprintf("%d accessible tables and views", readable)}
	if writable > 0 {
		permissions.Level = "READ_WRITE"
		permissions.Write = "Changes require approval."
	}
	result.Permissions = permissions
	result.MetadataUpdate = encode(metadata)
	return nil
}

func (w *worker) remoteSuggest(ctx context.Context, p gpp.SuggestParams) gpp.Suggestions {
	fields := map[string]gpp.SuggestedField{}
	out := gpp.Suggestions{Fields: fields}
	if p.Scope != gpp.SuggestScopeService {
		return out
	}
	res := w.remoteProbe(ctx, gpp.TestParams{Connection: p.Connection, CallToken: p.CallToken, TimeoutMs: p.TimeoutMs, Egress: p.Egress}, true)
	if !res.OK {
		out.Notes = []string{res.Error.Message}
		return out
	}
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	if json.Unmarshal(res.Details, &details) != nil {
		return out
	}
	options := gpp.SuggestedField{Source: "server", Complete: details.DiscoveryComplete}
	for _, name := range details.Databases {
		options.Options = append(options.Options, gpp.SuggestedOption{Value: name})
	}
	if len(options.Options) == 1 {
		options.Value = options.Options[0].Value
	}
	fields["/connection/databases"] = options
	return out
}
