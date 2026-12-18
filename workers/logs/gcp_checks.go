package logs

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func googleDriver() worker.Driver {
	d := cloud("gcp-logging", gcpSettings)
	d.Suggest = suggestGoogle
	d.Test = testGoogle
	d.DiscoverProjects = discoverGoogleProjects
	d.Health = func(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.HealthResult {
		start := time.Now()
		cfg, e := gcpSettings(x.Connection)
		if e == nil {
			_, e = cfg.cloud.(*gcpLogs).token(ctx, s, loggingRead)
		}
		return health(start, e)
	}
	d.Describe = func(ctx context.Context, s worker.Session, x gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
		cfg, e := gcpSettings(x.Connection)
		if e != nil {
			return gpp.DescribeConnectionResult{}, e
		}
		c := cfg.cloud.(*gcpLogs)
		out := obj{"backend": "gcp-logging", "title": "GCP Cloud Logging", "language": "Logging query language", "resourceNames": cfg.sources, "quotaPerMinute": c.quota, "example": "severity>=ERROR", "examples": []string{"severity>=ERROR", `resource.type="k8s_container" AND resource.labels.namespace_name="app"`, `jsonPayload.message:"timeout"`}, "tailWaitsUpToSeconds": min(8, max(0, x.Limits.ToolTimeoutMs/1000-2)), "discovery": "gcp_logging_fields lists resource types, logs and fields. gcp_logging_field_values counts values in a bounded sample."}
		if c.scope != "" {
			out["scopeFilter"] = c.scope
		}
		return gpp.DescribeConnectionResult{Value: raw(out)}, nil
	}
	return d
}

func testGoogle(ctx context.Context, s worker.Session, x gpp.TestParams) gpp.TestResult {
	var out gpp.TestResult
	cfg, e := gcpSettings(x.Connection)
	if e != nil {
		return testFailure(out, "config", e)
	}
	c := cfg.cloud.(*gcpLogs)
	start := time.Now()
	_, e = c.token(ctx, s, loggingRead)
	addCheck(&out, start, "token", c.credentials.Identity, e)
	if e != nil {
		return testFailure(out, "logs.authentication", e)
	}
	start = time.Now()
	r, e := c.list(ctx, s, plan{config: cfg}, pageWindow{from: start.Add(-time.Hour).UnixNano(), to: start.UnixNano()}, 1, "")
	detail := "no entries in the last hour"
	if entries := array(r["entries"]); len(entries) > 0 {
		detail = "newest entry " + field(object(entries[0]), "timestamp")
	} else if e == nil {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Field: "/scopeFilter", Code: "logs.empty", Text: "No logs in the last hour. Check projects and the scope filter."})
	}
	addCheck(&out, start, "read", detail, e)
	if e != nil {
		return testFailure(out, "logs.refused", e)
	}
	out.LatencyMs = time.Since(start).Milliseconds()
	perms := &gpp.TestPermissions{Level: "UNKNOWN", Read: "Reads " + strings.Join(cfg.sources, ", "), Write: "Unknown"}
	for _, name := range cfg.sources {
		if !strings.HasPrefix(name, "projects/") || strings.Contains(name, "/locations/") {
			continue
		}
		start = time.Now()
		r, e := c.request(ctx, s, "/v3/"+name+":testIamPermissions", obj{"permissions": []string{"logging.logEntries.list", "logging.privateLogEntries.list", "logging.logEntries.create", "logging.logs.delete", "logging.buckets.update", "logging.sinks.update"}}, platformRead)
		have := texts(r["permissions"])
		addCheck(&out, start, "permissions on "+name, fmt.Sprintf("%d granted", len(have)), e)
		if e != nil {
			continue
		}
		if perms.Level == "UNKNOWN" {
			perms.Level = "READ"
			perms.Write = "None"
		}
		var writes []string
		for _, permission := range have {
			if permission == "logging.privateLogEntries.list" {
				out.Hints = append(out.Hints, gpp.TestHint{Severity: "INFO", Code: "logs.private-logs", Text: "Can read Data Access audit logs in " + name + "."})
			}
			if !strings.HasSuffix(permission, ".list") {
				writes = append(writes, permission)
			}
		}
		if len(writes) > 0 {
			perms.Level = "WRITE"
			perms.Write = "Can write or delete logs"
			perms.Admin = append(perms.Admin, writes...)
			severity := "INFO"
			if x.Connection.Env == gpp.EnvProd {
				severity = "WARNING"
			}
			out.Hints = append(out.Hints, gpp.TestHint{Severity: severity, Code: "logs.can-write", Field: "/credentials", Text: "Can write or delete logs in " + name + ". Use roles/logging.viewer for production."})
		}
	}
	if c.credentials.Source == "serviceAccountKey" && c.credentials.Impersonate == "" && x.Connection.Env == gpp.EnvProd {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "logs.long-lived-key", Field: "/credentials/impersonate", Text: "Use impersonation for short-lived production credentials."})
	}
	out.Permissions = perms
	out.Identity = c.credentials.Identity
	out.OK = true
	out.ServerVersion = "Cloud Logging API v2"
	out.MetadataUpdate = raw(obj{"serverVersion": "Cloud Logging"})
	return out
}
