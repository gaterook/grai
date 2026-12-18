package amazon

import (
	"cmp"
	"crypto/md5" // Compatibility with the JVM's name-based idempotency UUIDs.
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
	"github.com/google/uuid"
)

type checker struct {
	model  *model
	callID string
	arns   []string
	nodes  int
}

var queueURL = regexp.MustCompile(`^https://(?:sqs\.([a-z0-9-]+)\.|([a-z0-9-]+)\.queue\.|queue\.)amazonaws\.com(\.cn)?/([0-9]{12})/([A-Za-z0-9_-]{1,80}(?:\.fifo)?)/?$`)

func idempotency(call string) string {
	id := md5.Sum([]byte("gaterook-aws-call:" + call))
	id[6] = id[6]&0xf | 0x30
	id[8] = id[8]&0x3f | 0x80
	return uuid.UUID(id).String()
}
func parseTime(v any) (time.Time, error) {
	s := fmt.Sprint(v)
	if t, e := time.Parse(time.RFC3339Nano, s); e == nil {
		return t.UTC(), nil
	}
	if t, e := time.Parse(time.RFC1123, s); e == nil {
		return t.UTC(), nil
	}
	if n, e := strconv.ParseFloat(s, 64); e == nil && n >= -62135596800 && n < 253402300800 {
		secs, frac := math.Modf(n)
		return time.Unix(int64(secs), int64(math.Round(frac*1e9))).UTC(), nil
	}
	return time.Time{}, invalid
}
func instant(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func (c *checker) check(s shape, v any, depth int) (any, error) {
	c.nodes++
	if depth > 32 || c.nodes > 20000 || s.Sensitive != 0 || s.Streaming != 0 {
		return nil, denied
	}
	switch s.T {
	case "structure", "union":
		m := object(v)
		if m == nil {
			return nil, invalid
		}
		out := obj{}
		for key, cell := range m {
			name := key
			if _, ok := s.M[name]; !ok {
				name = ""
				for k := range s.M {
					if strings.EqualFold(k, key) {
						if name != "" {
							return nil, invalid
						}
						name = k
					}
				}
				if name == "" {
					return nil, invalid
				}
			}
			if cell == nil {
				continue
			}
			if _, ok := out[name]; ok {
				return nil, invalid
			}
			child, e := c.check(c.model.shape(s.M[name].S), cell, depth+1)
			if e != nil {
				return nil, e
			}
			out[name] = child
		}
		if s.T == "union" && len(out) != 1 {
			return nil, invalid
		}
		if depth == 0 {
			for k, m := range s.M {
				if m.Token != 0 && out[k] == nil {
					out[k] = idempotency(c.callID)
				}
				if m.Req != 0 && out[k] == nil {
					return nil, worker.PublicError("Missing required AWS API parameter " + k + ".")
				}
			}
		}
		return out, nil
	case "list":
		a := array(v)
		if a == nil || c.model.shape(s.Member.S).Sensitive != 0 {
			return nil, invalid
		}
		out := make([]any, len(a))
		for i, x := range a {
			if x == nil {
				return nil, invalid
			}
			item, e := c.check(c.model.shape(s.Member.S), x, depth+1)
			if e != nil {
				return nil, e
			}
			out[i] = item
		}
		return out, nil
	case "map":
		m := object(v)
		if m == nil || c.model.shape(s.Key.S).Sensitive != 0 || c.model.shape(s.Value.S).Sensitive != 0 {
			return nil, invalid
		}
		out := obj{}
		for k, x := range m {
			if !clean(k) {
				return nil, invalid
			}
			if x == nil {
				continue
			}
			item, e := c.check(c.model.shape(s.Value.S), x, depth+1)
			if e != nil {
				return nil, e
			}
			out[k] = item
		}
		return out, nil
	case "string":
		text, ok := v.(string)
		if !ok || !clean(text) {
			return nil, invalid
		}
		if strings.HasPrefix(text, "arn:") {
			c.arns = append(c.arns, text)
		}
		if match := queueURL.FindStringSubmatch(text); match != nil {
			region := cmp.Or(match[1], match[2], "us-east-1")
			part := awsauth.Partition(region)
			if match[3] != "" {
				part = "aws-cn"
			}
			c.arns = append(c.arns, "arn:"+part+":sqs:"+region+":"+match[4]+":"+match[5])
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return nil, invalid
		}
	case "integer", "long", "byte", "short", "bigInteger":
		n, ok := v.(json.Number)
		if !ok {
			return nil, invalid
		}
		if i, e := n.Int64(); e == nil {
			return i, nil
		}
		f, e := n.Float64()
		if e != nil || f != math.Trunc(f) || math.Abs(f) > 9007199254740991 {
			return nil, invalid
		}
		return int64(f), nil
	case "double", "float", "bigDecimal":
		if _, ok := v.(json.Number); !ok {
			return nil, invalid
		}
	case "timestamp":
		if val, ok := v.(string); ok {
			t, e := time.Parse(time.RFC3339Nano, strings.TrimSpace(val))
			if e != nil {
				return nil, invalid
			}
			return instant(t), nil
		}
		t, e := parseTime(v)
		if e != nil {
			return nil, e
		}
		return instant(t), nil
	case "blob":
		if _, ok := v.(string); !ok {
			return nil, invalid
		}
		if strings.ContainsAny(str(v), "\r\n") {
			return nil, invalid
		}
		if _, e := base64.StdEncoding.DecodeString(str(v)); e != nil {
			return nil, invalid
		}
	case "document":
	default:
		return nil, invalid
	}
	return v, nil
}
func (r *request) api() (action, error) {
	m, e := service(get(r.args, "service"))
	if e != nil {
		return action{}, e
	}
	op, e := m.operation(get(r.args, "operation"))
	if e != nil {
		return action{}, e
	}
	read, e := m.access(op)
	if e != nil || read != (r.tool == "aws_api_read") || !r.service(m.IAM) {
		return action{}, denied
	}
	if _, e = m.endpoint(op, r.region); e != nil {
		return action{}, e
	}
	input := object(r.args["parameters"])
	if input == nil {
		if r.args["parameters"] != nil {
			return action{}, invalid
		}
		input = obj{}
	}
	if len(raw(input)) > 256<<10 {
		return action{}, invalid
	}
	params := obj{}
	c := checker{model: m, callID: r.callID}
	if op.I != "" {
		checked, e := c.check(m.shape(op.I), input, 0)
		if e != nil {
			return action{}, e
		}
		params = object(checked)
	} else if len(input) != 0 {
		return action{}, invalid
	}
	if m.Name == "cloudcontrol" && (op.Name == "CreateResource" || op.Name == "DeleteResource") {
		switch get(params, "TypeName") {
		case "AWS::S3::Bucket", "AWS::S3Express::DirectoryBucket", "AWS::S3Outposts::Bucket":
			return action{}, denied
		case "AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable":
			if op.Name == "DeleteResource" {
				return action{}, denied
			}
		}
	}
	for _, arn := range c.arns {
		if a := accountOf(arn); a != "" && r.account != "" && a != r.account {
			return action{}, denied
		}
		if !within(r.resources, arn) {
			return action{}, denied
		}
	}
	var resources []string
	for _, mask := range r.resources {
		if strings.HasPrefix(mask, "arn:") {
			resources = append(resources, strings.NewReplacer("$", "${$}", "?", "${?}").Replace(mask))
		}
	}
	if len(r.resources) > 0 && (!r.generated() || len(resources) == 0) {
		return action{}, denied
	}
	policy := m.policy(op, resources)
	if r.generated() && len(policy) > 2048 {
		return action{}, denied
	}
	payload := obj{"tool": r.tool, "service": m.Name, "operation": op.Name, "region": r.region, "parameters": params}
	if token := get(r.args, "cursor"); token != "" {
		if !read || op.Page.InputToken == "" || params[op.Page.InputToken] != nil {
			return action{}, badCursor
		}
		payload["cursor"] = token
	}
	if _, e = m.wire(op, params, r.region); e != nil {
		return action{}, e
	}
	a := action{preview: r.preview(payload, m.SDKID+" "+op.Name)}
	if !read {
		a.facts = obj{"service": m.Name, "operation": op.Name, "iamAction": m.iamAction(op), "region": r.region}
		a.preview.Impact = []gpp.ActionField{{Label: "IAM action", Value: m.iamAction(op)}, {Label: "Retries", Value: "None. A lost response leaves the outcome unknown."}}
		if m.Name == "sqs" && op.Name == "ReceiveMessage" {
			a.preview.Warnings = append(a.preview.Warnings, "Receiving messages temporarily hides them and increments receive counts. This may move them to a dead-letter queue.")
		}
	}
	a.run = func() (gpp.ToolResult, error) {
		pos, e := r.position("aws.call")
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if pos.Token != "" {
			params[op.Page.InputToken] = pos.Token
		}
		response, e := r.exchange(m, op, params, policy, !read, m.Name)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		data, e := m.response(op, response)
		if e != nil {
			if !read {
				return gpp.ToolResult{}, awsauth.Unknown
			}
			return gpp.ToolResult{}, e
		}
		access := "read"
		if !read {
			access = "change"
		}
		out := obj{"provider": "aws", "operation": op.Name, "service": m.Name, "region": r.region, "access": access, "truncated": false, "result": data}
		put(out, "account", r.account)
		put(out, "requestId", response.id)
		var next *cursor
		if page := op.Page; page.OutputToken != "" {
			container, key := field(data, page.OutputToken)
			token := get(container, key)
			delete(container, key)
			if token != "" && page.InputToken != "" {
				next = &cursor{Token: token}
			}
		}
		parent, k := field(data, op.Page.Items)
		items := array(parent[k])
		if pos.Skip > len(items) {
			return gpp.ToolResult{}, badCursor
		}
		if pos.Skip > 0 {
			items = items[pos.Skip:]
			parent[k] = items
		}
		out["masked"] = m.redact(op, data)
		for len(items) > 1 && len(raw(out)) > r.budget() {
			count := max(1, len(items)*3/4)
			items = items[:count]
			parent[k] = items
			next = &cursor{Token: pos.Token, Skip: pos.Skip + count}
			out["truncated"] = true
		}
		if next != nil && read {
			if e = r.seal(out, "aws.call", *next); e != nil {
				return gpp.ToolResult{}, e
			}
		}
		res := result(out, m.SDKID+" "+op.Name+" completed.")
		if out["truncated"] == true {
			res.Truncated = true
			res.TruncatedReason = "size_limit"
		}
		return res, nil
	}
	return a, nil
}
func field(m obj, path string) (obj, string) {
	parts := strings.Split(path, ".")
	for _, s := range parts[:len(parts)-1] {
		m = object(m[s])
	}
	return m, parts[len(parts)-1]
}
