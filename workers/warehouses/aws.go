package warehouses

import (
	"context"
	"crypto/md5" // AWS idempotency keys match JVM name-based UUIDs, not security tokens.
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/google/uuid"
)

type awsWarehouse struct {
	awsauth.RPC
	region, partition string
}

func warehouseSettings(cfg gpp.ConnectionConfig, service, target string) (awsWarehouse, obj, error) {
	var m obj
	if decode(cfg.Config, &m) != nil || get(m, "caCertificate") != "" || get(object(m["advanced"]), "caCertificate") != "" || get(object(m["sshTunnel"]), "host") != "" {
		return awsWarehouse{}, nil, invalid
	}
	region := get(m, "region")
	spec, e := awsauth.Parse(raw(m["credentials"]), "/credentials", region)
	if e != nil {
		return awsWarehouse{}, nil, e
	}
	client := awsauth.Client{Spec: spec, Label: cfg.Name, NoPolicy: get(object(m["credentials"]), "sessionPolicy") == "none"}
	return awsWarehouse{RPC: awsauth.RPC{Client: client, Service: service, Target: target}, region: region, partition: awsauth.Partition(region)}, m, nil
}
func (c *awsWarehouse) generated() bool { return c.Spec.RoleARN != "" && !c.NoPolicy }
func (c *awsWarehouse) rpc(r *request, op, policy string, body obj, write bool) (obj, error) {
	return c.Call(r.ctx, r.session, op, policy, body, write)
}
func (c *awsWarehouse) setup(r *request, scope gpp.SuggestScope) (gpp.Suggestions, bool) {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	profiles, region, process := awsauth.Profiles(r.ctx, r.session.UserHome, c.Spec.Profile)
	if scope == gpp.SuggestScopeService {
		if c.Spec.Source == "profile" && process {
			out.Notes = []string{"This AWS profile runs a credential process. Run Test connection to check it."}
			return out, false
		}
		return out, true
	}
	if len(profiles) > 0 {
		out.Fields["/credentials/profile"] = options(profiles, "~/.aws")
	}
	if region != "" {
		f := options([]string{region}, "~/.aws/config")
		f.Value = region
		out.Fields["/region"] = f
	}
	return out, false
}
func (c *awsWarehouse) arn(service, path string) string {
	return "arn:" + c.partition + ":" + service + ":" + c.region + ":*:" + path
}
func (c *awsWarehouse) probe(r *request, policy string, out *gpp.TestResult) (string, error) {
	start := time.Now()
	arn, account, e := c.Identity(r.ctx, r.session, policy)
	addAWSCheck(out, start, "identity", arn, e)
	if e != nil {
		return "", e
	}
	out.Identity = arn
	if c.Spec.RoleARN == "" && c.Spec.Source == "accessKey" && r.cfg.Env == gpp.EnvProd {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: r.cfg.Type + ".long-lived-key", Field: "/credentials/roleArn", Text: "Use an assumed role for short-lived production credentials."})
	}
	return account, nil
}
func addAWSCheck(out *gpp.TestResult, start time.Time, name, detail string, e error) {
	if e != nil {
		detail = message(e)
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: name, Detail: detail, OK: e == nil, Ms: time.Since(start).Milliseconds()})
}

func approvalToken(prefix, id string) string {
	digest := md5.Sum([]byte(prefix + id))
	digest[6] = digest[6]&0xf | 0x30
	digest[8] = digest[8]&0x3f | 0x80
	return uuid.UUID(digest).String()
}
func awsStrings(v any) []string {
	var texts []string
	for _, x := range array(v) {
		if s := strings.TrimSpace(str(x)); s != "" && !slices.Contains(texts, s) {
			texts = append(texts, s)
		}
	}
	return texts
}
func awsNumber(v any) any {
	if n, ok := v.(json.Number); ok {
		if i, e := n.Int64(); e == nil && i >= 0 {
			return i
		}
	}
	return nil
}
func awsTimeLeft(ctx context.Context) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return time.Until(d)
	}
	return 30 * time.Second
}

type awsPosition struct {
	Hash, ID, Token string
	Offset          int
	DML             bool
}

func (r *request) awsPosition(prefix string) (awsPosition, error) {
	var p awsPosition
	cursor := get(r.args, "cursor")
	if cursor == "" {
		return p, nil
	}
	token, ok := strings.CutPrefix(cursor, prefix)
	if !ok || r.session.Open == nil {
		return p, invalidCursor
	}
	b, e := r.session.Open(r.ctx, r.cfg.Type+"."+strings.ReplaceAll(r.op, "_", "-"), token)
	if e != nil || decode(b, &p) != nil || p.Hash != r.hash() || p.Offset < 0 || p.Offset > 1000000 || p.ID == "" && p.Token == "" {
		return p, invalidCursor
	}
	return p, nil
}
func (r *request) awsSeal(prefix string, p awsPosition) (string, error) {
	if r.session.Seal == nil {
		return "", invalidCursor
	}
	p.Hash = r.hash()
	token, e := r.session.Seal(r.ctx, r.cfg.Type+"."+strings.ReplaceAll(r.op, "_", "-"), raw(p), 86400)
	if e != nil || token == "" {
		return "", invalidCursor
	}
	return prefix + token, nil
}
func (r *request) awsRows(prefix string, pos awsPosition, facts obj, firstHeader bool, fetch func(awsPosition, int) ([]gpp.Column, []any, string, error), convert func(any, []gpp.Column) ([]any, error)) (gpp.ToolResult, error) {
	table := &gpp.Table{Rows: []any{}, Columns: []gpp.Column{}}
	limit := r.limit(100, 1000000)
	budget := max(4096, int(r.limits.MaxResponseBytes*3/4)-2048)
	truncatedBy := ""
	for page := 0; page < 20; page++ {
		want := limit - len(table.Rows) + pos.Offset
		if firstHeader && pos.Token == "" && pos.Offset == 0 {
			want++
		}
		columns, rows, next, e := fetch(pos, want)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if page == 0 {
			table.Columns = columns
		}
		if pos.Offset > len(rows) {
			return gpp.ToolResult{}, invalidCursor
		}
		for pos.Offset < len(rows) && len(table.Rows) < limit {
			cells, e := convert(rows[pos.Offset], columns)
			if e != nil {
				return gpp.ToolResult{}, e
			}
			budget -= len(raw(cells))
			if budget < 0 && len(table.Rows) > 0 {
				truncatedBy = "size_limit"
				break
			}
			table.Rows = append(table.Rows, cells)
			pos.Offset++
		}
		if pos.Offset < len(rows) {
			break
		}
		if next == "" {
			pos.ID = ""
			break
		}
		if next == pos.Token {
			return gpp.ToolResult{}, malformed
		}
		pos.Token = next
		pos.Offset = 0
		if len(table.Rows) >= limit || awsTimeLeft(r.ctx) < 1500*time.Millisecond {
			break
		}
	}
	if pos.ID != "" {
		cursor, e := r.awsSeal(prefix, pos)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		table.NextCursor = cursor
	}
	res := result(facts, fmt.Sprintf("%d rows.", len(table.Rows)))
	res.Table = table
	return truncated(res, truncatedBy), nil
}
func (r *request) observeAWS(id string, snapshot obj) {
	if r.jobs == nil {
		return
	}
	for _, j := range r.owned("", 100) {
		if j.id == id {
			r.observed(j.handle, time.Now().UTC(), snapshot)
			return
		}
	}
}
func (r *request) cancelAWS(cancel func(*request, string) error, id string) {
	requestCopy := *r
	ctx, stop := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
	defer stop()
	requestCopy.ctx = ctx
	_ = cancel(&requestCopy, id)
}
func awsWaitError(change bool) error {
	if change {
		return awsauth.Unknown
	}
	return worker.PublicError("The query did not finish in time. Check job status before retrying.")
}
