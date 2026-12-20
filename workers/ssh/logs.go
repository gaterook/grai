package ssh

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const logList = "ssh_logs_list"
const logRead = "ssh_logs_read"
const logSearch = "ssh_logs_search"

type logSettings struct {
	Root                                                                          string
	AllowedFiles                                                                  []string
	Format, Timezone, TimestampField, LevelField, TimestampPattern, TimestampUnit string
	location                                                                      *time.Location
}

func (v *logSettings) init() error {
	if len(v.Root) > 1 {
		v.Root = strings.TrimRight(v.Root, "/")
	}
	if v.Root != "" && !absolute(v.Root) || len(v.AllowedFiles) > 500 {
		return configError
	}
	var unique []string
	for _, item := range v.AllowedFiles {
		if !relative(item) {
			return configError
		}
		if !slices.Contains(unique, item) {
			unique = append(unique, item)
		}
	}
	v.AllowedFiles = unique
	if v.Format == "" {
		v.Format = "auto"
	}
	if v.Timezone == "" {
		v.Timezone = "UTC"
	}
	if !slices.Contains([]string{"auto", "text", "jsonl"}, v.Format) || !slices.Contains([]string{"", "seconds", "milliseconds"}, v.TimestampUnit) {
		return configError
	}
	zone, e := time.LoadLocation(v.Timezone)
	if e != nil {
		return configError
	}
	v.location = zone
	return nil
}

type logDriver struct {
	limits
	key [32]byte
}

func Drivers() map[string]worker.Driver {
	d := new(logDriver)
	rand.Read(d.key[:])
	return map[string]worker.Driver{"ssh": newShell(), "ssh-logs": {Masked: true, Tools: []string{logList, logRead, logSearch}, Classify: d.classify, Preview: logPreview, Test: logTest, Health: logHealth, Suggest: logSuggest, BrowseFiles: browse, Execute: d.execute}}
}

type logQuery struct {
	File, Query, MatchMode, Cursor, From, To string
	Files, Levels                            []string
	Tail, CaseSensitive                      bool
	Offset, StartLine, EndLine, ScanBytes    int64
	MaxLines                                 int
	filter                                   *regexp.Regexp
	from, to                                 time.Time
}

func logTime(s string, anchor time.Time) (time.Time, error) {
	if s == "now" {
		return anchor, nil
	}
	if strings.HasPrefix(s, "-") {
		if strings.HasSuffix(s, "d") {
			var days int
			if _, e := fmt.Sscanf(s, "-%dd", &days); e == nil && days > 0 && days < 36501 && fmt.Sprintf("-%dd", days) == s {
				return anchor.AddDate(0, 0, -days), nil
			}
		}
		if d, e := time.ParseDuration(s); e == nil {
			return anchor.Add(d), nil
		}
	}
	t, e := time.Parse(time.RFC3339Nano, s)
	if e != nil {
		return t, invalid
	}
	return t, nil
}
func parseLogs(settings logSettings, call gpp.ToolCall, lim gpp.Limits, anchor time.Time) (logQuery, error) {
	q := logQuery{MaxLines: 200, ScanBytes: 64 << 20, MatchMode: "literal", CaseSensitive: true}
	if settings.Root == "" || len(settings.AllowedFiles) == 0 {
		return q, logDenied
	}
	if decode(call.Arguments, &q) != nil || len(q.Query) > 1024 || q.MatchMode != "regex" && q.MatchMode != "literal" {
		return q, invalid
	}
	if q.Query != "" {
		expr := q.Query
		if q.MatchMode == "literal" {
			expr = regexp.QuoteMeta(expr)
		}
		if !q.CaseSensitive {
			expr = "(?i)" + expr
		}
		re, e := regexp.Compile(expr)
		if e != nil {
			return q, invalid
		}
		q.filter = re
	}
	if call.Tool == logList {
		return q, nil
	}
	if call.Tool != logRead && call.Tool != logSearch || q.MaxLines < 1 || q.MaxLines > 1000 || q.ScanBytes < 1<<20 || q.ScanBytes > 64<<20 || q.Offset < 0 || q.Offset > 9007199254740991 || q.StartLine < 0 || q.EndLine < 0 {
		return q, invalid
	}
	if lim.MaxLines > 0 {
		q.MaxLines = min(q.MaxLines, lim.MaxLines)
	}
	if q.File != "" {
		if q.Files != nil {
			return q, invalid
		}
		q.Files = []string{q.File}
	} else if call.Tool == logRead {
		return q, invalid
	} else if q.Files == nil {
		q.Files = settings.AllowedFiles
	}
	if len(q.Files) == 0 || len(q.Files) > 500 {
		return q, invalid
	}
	ordered := []string{}
	for _, file := range settings.AllowedFiles {
		if slices.Contains(q.Files, file) {
			ordered = append(ordered, file)
		}
	}
	if len(ordered) != len(q.Files) {
		return q, logDenied
	}
	q.Files = ordered
	if q.Offset != 0 && (q.Cursor != "" || q.Tail || len(q.Files) > 1) {
		return q, invalid
	}
	if q.StartLine != 0 || q.EndLine != 0 {
		if q.Tail || q.Offset != 0 || len(q.Files) > 1 {
			return q, invalid
		}
		if q.StartLine == 0 {
			q.StartLine = 1
		}
		if q.EndLine != 0 && q.EndLine < q.StartLine {
			return q, invalid
		}
	}
	if len(q.Levels) > 12 {
		return q, invalid
	}
	for i, l := range q.Levels {
		q.Levels[i] = level(l)
		if q.Levels[i] == "" {
			return q, invalid
		}
	}
	if q.From != "" || q.To != "" {
		var e error
		q.to = anchor
		if q.To != "" {
			q.to, e = logTime(q.To, anchor)
			if e != nil {
				return q, e
			}
		}
		if q.From != "" {
			q.from, e = logTime(q.From, anchor)
			if e != nil {
				return q, e
			}
		} else if lim.MaxRangeMs > 0 {
			q.from = q.to.Add(-time.Duration(lim.MaxRangeMs) * time.Millisecond)
		}
		if !q.from.Before(q.to) || lim.MaxRangeMs > 0 && q.to.Sub(q.from) > time.Duration(lim.MaxRangeMs)*time.Millisecond {
			return q, invalid
		}
	}
	return q, nil
}
func (d *logDriver) classify(p gpp.ClassifyParams) gpp.Classification {
	c, e := settings(p.Connection)
	var lim gpp.Limits
	if p.Policy.Limits != nil {
		lim = *p.Policy.Limits
	}
	if e == nil {
		_, e = parseLogs(c.Logs, p.Call, lim, time.Now())
	}
	rule := "log-selection"
	if e == nil {
		_, e = d.check(p, c)
		rule = "credential-method"
	}
	if e != nil {
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: e.Error()}
	}
	return gpp.Classification{Kind: gpp.ClassificationRead}
}
func logPreview(p gpp.DescribeActionParams) gpp.ActionPreview {
	return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(p.Call.Arguments), Target: p.Connection.Name, Summary: "Read selected remote log files", Payload: p.Call.Arguments}
}
func directory(ctx context.Context, x *session, root string) (obj, error) {
	fs, e := x.sftp()
	if e != nil {
		return nil, e
	}
	if _, e := checkPath(fs, root, true); e != nil {
		return nil, e
	}
	files, cut, e := x.list(ctx, root)
	if e != nil {
		return nil, unreadable
	}
	entries := []obj{}
	for _, f := range files {
		if len(entries) >= 1000 {
			cut = true
			break
		}
		if !relative(f.Name()) || strings.Contains(f.Name(), "/") || !f.Mode().IsRegular() && !f.IsDir() {
			continue
		}
		kind := "file"
		if f.IsDir() {
			kind = "directory"
		}
		entries = append(entries, obj{"name": f.Name(), "type": kind, "path": path.Join(root, f.Name()), "size": f.Size()})
	}
	slices.SortFunc(entries, func(a, b obj) int {
		if a["type"] != b["type"] {
			return strings.Compare(text(a["type"]), text(b["type"]))
		}
		return strings.Compare(text(a["name"]), text(b["name"]))
	})
	out := obj{"path": root, "entries": entries, "parent": nil, "truncated": cut}
	if root != "/" {
		out["parent"] = path.Dir(root)
	}
	return out, nil
}
func inspect(ctx context.Context, s worker.Session, conn gpp.ConnectionConfig, folder string, verify bool) gpp.TestResult {
	var trust gpp.TestConfirmation
	start := time.Now()
	c, e := settings(conn)
	if e != nil {
		return fail(e, trust)
	}
	x, e := c.open(ctx, s, &trust)
	if e != nil {
		return fail(e, trust)
	}
	defer x.close()
	fs, e := x.sftp()
	if e != nil {
		return fail(e, trust)
	}
	details := obj{}
	if folder != "" {
		details, e = directory(ctx, x, folder)
	} else if root := c.Logs.Root; root != "" {
		_, e = checkPath(fs, root, true)
		if e == nil && verify {
			for _, name := range c.Logs.AllowedFiles {
				if _, e = checkPath(fs, path.Join(root, name), false); e != nil {
					break
				}
			}
		}
		details = obj{"root": root, "selectedFiles": len(c.Logs.AllowedFiles)}
	}
	if e != nil {
		return fail(e, trust)
	}
	banner := string(x.ServerVersion())
	return gpp.TestResult{OK: true, ServerVersion: banner, LatencyMs: time.Since(start).Milliseconds(), Identity: c.Connection.Username, MetadataUpdate: raw(obj{"serverVersion": banner}), Details: raw(details)}
}
func logTest(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.TestResult {
	return inspect(ctx, s, p.Connection, "", true)
}
func logHealth(ctx context.Context, s worker.Session, p gpp.TestParams) gpp.HealthResult {
	return healthOf(inspect(ctx, s, p.Connection, "", false))
}
func browse(ctx context.Context, s worker.Session, p gpp.BrowseFilesParams) gpp.TestResult {
	folder := p.Path
	if folder == "" {
		folder = "/"
	}
	if !absolute(folder) {
		return fail(invalid, gpp.TestConfirmation{})
	}
	return inspect(ctx, s, p.Connection, folder, false)
}
func logSuggest(ctx context.Context, s worker.Session, p gpp.SuggestParams) gpp.Suggestions {
	if p.Scope == gpp.SuggestScopeLocal {
		return localSuggest(ctx, s, p)
	}
	if p.Scope != gpp.SuggestScopeService {
		return gpp.Suggestions{}
	}
	c, e := settings(p.Connection)
	if e != nil {
		return gpp.Suggestions{}
	}
	root := c.Logs.Root
	if root == "" {
		root = "/var/log"
	}
	v := inspect(ctx, s, p.Connection, root, false)
	if !v.OK {
		return gpp.Suggestions{}
	}
	var list struct {
		Entries   []struct{ Name, Type string }
		Truncated bool
	}
	if json.Unmarshal(v.Details, &list) != nil {
		return gpp.Suggestions{}
	}
	f := gpp.SuggestedField{Source: "the server", Complete: !list.Truncated}
	for _, item := range list.Entries {
		if item.Type == "file" {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: item.Name})
		}
	}
	return gpp.Suggestions{Fields: map[string]gpp.SuggestedField{"/logs/allowedFiles": f, "/logs/root": {Value: root, Source: "the server"}}}
}
func (d *logDriver) execute(ctx context.Context, s worker.Session, p gpp.ExecuteParams) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	c, e := settings(p.Connection)
	if e != nil {
		return empty, e
	}
	cursor, e := resume(ctx, s, p)
	if e != nil {
		return empty, e
	}
	q, e := parseLogs(c.Logs, gpp.ToolCall{Tool: p.Tool, Arguments: p.Arguments}, p.Limits, cursor.Anchor)
	if e != nil {
		return empty, e
	}
	done, e := d.enter(p.Connection.ID)
	if e != nil {
		return empty, e
	}
	defer done()
	x, e := c.open(ctx, s, nil)
	if e != nil {
		return empty, e
	}
	defer x.close()
	fs, e := x.sftp()
	if e != nil {
		return empty, e
	}
	if p.Tool == logList {
		files := []obj{}
		cut := false
		for _, item := range c.Logs.AllowedFiles {
			if q.filter != nil && !q.filter.MatchString(item) {
				continue
			}
			if p.Limits.MaxRows > 0 && len(files) >= p.Limits.MaxRows {
				cut = true
				break
			}
			info, e := checkPath(fs, path.Join(c.Logs.Root, item), false)
			if e != nil {
				return empty, e
			}
			files = append(files, obj{"file": item, "size": info.Size()})
		}
		out := result(obj{"root": c.Logs.Root, "files": files, "truncated": cut})
		if cut {
			out.Truncated = true
			out.TruncatedReason = "row_limit"
		}
		return out, nil
	}
	return d.scan(ctx, s, fs, p, c.Logs, q, cursor)
}
