package main

import (
	"bytes"
	"encoding/json"
	"errors"

	"slices"

	"strings"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
)

var (
	errKeyRetrieval = errors.New(gpp.SQLProbeMessage("MYSQL_KEY_RETRIEVAL"))
	errConfig       = errors.New("Invalid SQL connection settings or database selection.")
	errStatement    = errors.New("The SQL statement is not permitted for this tool.")
	errObject       = errors.New("Choose an accessible object in the selected database.")
)

type tableName struct{ schema, name string }
type options struct {
	SSHTunnel  tunnelOptions
	Connection struct {
		File, Host, Database, SSLMode, CACertificate string
		Port                                         int
		Databases                                    []string
	}
	Credentials struct{ User string }
	Advanced    struct {
		StatementTimeoutMs, ConnectTimeoutMs, PoolSize int
		BusyTimeoutMs                                  *int
		ForeignKeys                                    *bool
		DefaultSchema, DiscoveryDatabase               string
		SchemaAllowlist, AllowedFunctions              []string
		AllowPublicKeyRetrieval                        *bool
	}
}

type arguments struct {
	Connection, Database, SQL, Pattern, Schema, Table string
	IndexHealth, Analyze, Rehearse                    bool
	Object, Kind, QueryHandle, Note                   string
	Kinds                                             []string
	Limit                                             *int
}

type query struct {
	cockroach                                    bool
	env                                          gpp.Env
	kind, tool, database, schema, table, pattern string
	cfg                                          options
	limit                                        int
	statement                                    string
	values                                       []any
	tables                                       map[tableName]bool
	aliases                                      map[string]tableName
	args                                         arguments
	policy                                       policy
	statements                                   []statement
	mutation, human                              bool
	origin                                       []gpp.Column
	owner                                        owner
	serverInfo                                   struct{ BuiltinFunctions []string }
	budget                                       *shared.ReadBudget // bytes this call reads from the server
	probing                                      bool               // a connection test, which reads less than a tool call
	passwordMissing                              bool               // distinguish a rejected passwordless probe from other login refusals
}

func newQuery(c gpp.ConnectionConfig, database string) (query, error) {
	q := query{kind: c.Type, env: c.Env}
	if len(c.Metadata) > 0 {
		_ = json.Unmarshal(c.Metadata, &q.serverInfo)
	}
	dec := json.NewDecoder(bytes.NewReader(c.Config))
	dec.DisallowUnknownFields()
	if dec.Decode(&q.cfg) != nil {
		return q, errConfig
	}
	target := q.cfg.Connection
	adv := q.cfg.Advanced
	if adv.StatementTimeoutMs < 0 || adv.ConnectTimeoutMs < 0 || adv.StatementTimeoutMs > 600000 || adv.ConnectTimeoutMs > 600000 {
		return q, errConfig
	}
	switch c.Type {
	case "sqlite":
		if target.File == "" || database != "" || target.Host != "" || target.Database != "" || target.Databases != nil || adv.DefaultSchema != "" {
			return q, errConfig
		}
		q.schema = "main"
	case "postgres", "mysql", "sqlserver", "oracle":
		if target.Host == "" || target.File != "" || target.Port < 0 || target.Port > 65535 {
			return q, errConfig
		}
		q.database = target.Database
		if target.Databases != nil {
			if len(target.Databases) == 0 || len(target.Databases) > 1 && database == "" {
				return q, errConfig
			}
			q.database = target.Databases[0]
			if database != "" && slices.Contains(target.Databases, database) {
				q.database = database
			}
		}
		if q.database == "" || len(q.database) > 128 || strings.IndexByte(q.database, 0) >= 0 || database != "" && database != q.database {
			return q, errConfig
		}
		if c.Type == "postgres" || c.Type == "sqlserver" || c.Type == "oracle" {
			q.schema = adv.DefaultSchema
			if q.schema == "" {
				q.schema = "public"
				if c.Type == "sqlserver" {
					q.schema = "dbo"
				} else if c.Type == "oracle" {
					q.schema = strings.ToUpper(q.cfg.Credentials.User)
				}
			}
		} else {
			q.schema = q.database
		}
		if q.schema == "" || len(q.schema) > 128 || strings.IndexByte(q.schema, 0) >= 0 || reservedSchema(q.schema) {
			return q, errConfig
		}
		switch target.SSLMode {
		case "", "auto", "verify-full", "verify-ca", "require", "disable":
		default:
			return q, errConfig
		}
	default:
		return q, errConfig
	}
	return q, nil
}

func plan(c gpp.ConnectionConfig, tool string, raw, section json.RawMessage) (query, error) {
	var a arguments
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || dec.Decode(&a) != nil || a.Connection != "" && a.Connection != c.Name {
		return query{}, errStatement
	}
	q, err := newQuery(c, a.Database)
	if err != nil {
		return q, err
	}
	return q.preparePlan(tool, a, section)
}
func reservedSchema(name string) bool {
	s := strings.ToLower(name)
	return strings.HasPrefix(s, "pg_") || s == "information_schema" || s == "mysql" || s == "performance_schema" || s == "sys"
}

func (q query) quote(s string) string {
	delim := "\""
	if q.kind == "mysql" {
		delim = "\x60"
	}
	return delim + strings.ReplaceAll(s, delim, delim+delim) + delim
}
