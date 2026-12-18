package ssh

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func shellTest(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	var confirm gpp.TestConfirmation
	start := time.Now()
	cfg, e := settings(p.Connection)
	if e != nil {
		return fail(e, confirm)
	}
	x, e := cfg.open(ctx, s, &confirm)
	if e != nil {
		return fail(e, confirm)
	}
	defer x.close()
	banner := sanitized(string(x.ServerVersion()))
	who := cfg.Connection.Username
	meta := obj{"serverVersion": banner, "banner": banner, "user": who, "sudo": "unknown"}
	// No interactive shell or user-supplied arguments on a connection test.
	if ch, err := x.NewSession(); err == nil {
		defer ch.Close()
		out := capture{limit: 4096}
		ch.Stdout = &out
		command := "uname -s; id -un; printf '%s\\n' \"$SHELL\""
		if cfg.Advanced.ProbeSudo {
			command += "; if sudo -n -l >/dev/null 2>&1; then echo yes; else echo no; fi"
		}
		if ch.Run(command) == nil {
			fields := strings.Split(strings.TrimSpace(sanitized(out.String())), "\n")
			if len(fields) >= 3 {
				meta["os"] = fields[0]
				meta["user"] = fields[1]
				meta["shell"] = fields[2]
			}
			if len(fields) > 3 {
				meta["sudo"] = fields[3]
			}
		}
	}
	return gpp.TestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Identity: who, ServerVersion: banner, MetadataUpdate: raw(meta), Details: raw(meta)}
}
func shellHealth(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	cfg, e := settings(p.Connection)
	if e != nil {
		return healthOf(fail(e, gpp.TestConfirmation{}))
	}
	start := time.Now()
	x, e := cfg.open(ctx, s, nil)
	if e != nil {
		return healthOf(fail(e, gpp.TestConfirmation{}))
	}
	x.close()
	return gpp.HealthResult{State: "HEALTHY", LatencyMs: time.Since(start).Milliseconds()}
}

// Parse literal values only. Never evaluate Match exec, Include or ProxyCommand.
func localSuggest(_ context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope != gpp.SuggestScopeLocal || !filepath.IsAbs(s.UserHome) {
		return gpp.Suggestions{}
	}
	dir := filepath.Join(s.UserHome, ".ssh")
	fields := map[string]gpp.SuggestedField{}
	add := func(k, v string) {
		if !printable(v) || strings.ContainsAny(v, "*?%!$"+string(rune(96))) {
			return
		}
		f := fields[k]
		if len(f.Options) >= 256 || slices.ContainsFunc(f.Options, func(x gpp.SuggestedOption) bool { return x.Value == v }) {
			return
		}
		f.Source = "OpenSSH"
		f.Options = append(f.Options, gpp.SuggestedOption{Value: v})
		fields[k] = f
	}
	if f, e := os.Open(filepath.Join(dir, "config")); e == nil {
		defer f.Close()
		scan := bufio.NewScanner(io.LimitReader(f, 1<<20))
		for scan.Scan() {
			parts := strings.Fields(strings.Replace(scan.Text(), "=", " ", 1))
			if len(parts) < 2 {
				continue
			}
			k := map[string]string{"host": "/connection/host", "hostname": "/connection/host", "user": "/connection/username", "port": "/connection/port", "identityfile": "/credentials/privateKeyPath"}[strings.ToLower(parts[0])]
			if k != "" {
				add(k, strings.Trim(parts[1], "\""))
			}
		}
	}
	if entries, e := os.ReadDir(dir); e == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.Type().IsRegular() && strings.HasPrefix(name, "id_") && !strings.Contains(name, ".") {
				add("/credentials/privateKeyPath", "~/.ssh/"+name)
			}
		}
	}
	return gpp.Suggestions{Fields: fields}
}
func (d *shell) describe(_ context.Context, _ worker.Session, p gpp.DescribeConnectionParams) (gpp.DescribeConnectionResult, error) {
	c, e := settings(p.Connection)
	if e != nil {
		return gpp.DescribeConnectionResult{}, e
	}
	d.mu.RLock()
	names := slices.Sorted(maps.Keys(d.books[p.Connection.ID]))
	d.mu.RUnlock()
	var meta obj
	json.Unmarshal(p.Connection.Metadata, &meta)
	v := obj{"target": c.Connection.Username + "@" + c.Connection.Address(), "runbooks": names, "runbooksOnly": c.RunbooksOnly}
	for _, k := range []string{"serverVersion", "os", "user", "shell", "sudo"} {
		if meta[k] != nil {
			v[k] = meta[k]
		}
	}
	return gpp.DescribeConnectionResult{Value: raw(v)}, nil
}
