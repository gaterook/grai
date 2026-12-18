package main

import (
	"context"

	"encoding/json"
	"errors"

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
		if p.Connection.Type == "sqlserver" {
			base = "master"
		}
		if p.Connection.Type == "oracle" {
			return failure(errConfig)
		}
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
	return q.probe(ctx, db, discover, result)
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
