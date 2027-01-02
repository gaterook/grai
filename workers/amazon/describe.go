package amazon

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

var (
	awsType   = regexp.MustCompile(`^AWS::([A-Za-z0-9]+)::([A-Za-z0-9]+)$`)
	propName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,127}$`)
	filterKey = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,127}$`)
)

func (r *request) arn(typ, id string, props obj) string {
	short := typ[strings.LastIndex(typ, ":")+1:]
	for _, key := range []string{"Arn", short + "Arn"} {
		if x := get(props, key); strings.HasPrefix(x, "arn:") {
			return x
		}
	}
	if strings.HasPrefix(id, "arn:") {
		s, _, _ := strings.Cut(id, "|")
		return s
	}
	tmpl := arnTemplates[typ]
	if id == "" || strings.Contains(id, "|") || r.account == "" && strings.Contains(tmpl, "{a}") {
		return ""
	}
	return strings.NewReplacer("{p}", awsauth.Partition(r.region), "{r}", r.region, "{a}", r.account, "{id}", id).Replace(tmpl)
}
func at(m obj, path string) any {
	p, k := field(m, path)
	v := p[k]
	if object(v) != nil || array(v) != nil {
		return nil
	}
	return v
}
func status(typ string, p obj) any {
	first := map[string]string{"AWS::EC2::Instance": "State.Name", "AWS::RDS::DBInstance": "DBInstanceStatus"}[typ]
	for _, k := range []string{first, "Status", "State", "State.Name"} {
		if x := at(p, k); k != "" && x != nil && x != "" {
			return fmt.Sprint(x)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(p)) {
		if strings.HasSuffix(k, "Status") && get(p, k) != "" {
			return p[k]
		}
	}
	return nil
}
func resource(typ, id, arn string, props obj, only []string, complete bool) obj {
	tags := obj{}
	for _, x := range array(props["Tags"]) {
		p := object(x)
		if k, ok := p["Key"].(string); ok {
			tags[k] = str(p["Value"])
		}
	}
	for k, v := range object(props["Tags"]) {
		tags[k] = fmt.Sprint(v)
	}
	delete(props, "Tags")
	view := obj{"identifier": id, "status": status(typ, props), "arn": nil, "tags": tags, "properties": props, "complete": complete}
	put(view, "arn", arn)
	if !complete && len(only) != 0 {
		shown := obj{}
		for _, k := range only {
			if v, ok := props[k]; ok {
				shown[k] = v
			}
		}
		view["properties"] = shown
	}
	return view
}
func (r *request) matches(view, props, where obj) (bool, error) {
	if len(where) == 0 {
		return true, nil
	}
	if r.s.Mask == nil {
		return false, denied
	}
	// Masked under the names of the answer, which the policy's field patterns may use.
	b, e := r.s.Mask(r.ctx, raw(obj{"resources": obj{"tags": view["tags"], "status": view["status"], "properties": props}}))
	var m obj
	if e != nil || decode(b, &m) != nil {
		return false, denied
	}
	view = object(m["resources"])
	props = object(view["properties"])
	for k, v := range where {
		x := at(props, k)
		if tag, ok := strings.CutPrefix(k, "tags."); ok {
			x = object(view["tags"])[tag]
		} else if k == "status" {
			x = view["status"]
		}
		if x == nil || len(fmt.Sprint(x)) > 4096 || !glob(strings.ToLower(fmt.Sprint(v)), strings.ToLower(fmt.Sprint(x))) {
			return false, nil
		}
	}
	return true, nil
}
func (r *request) describe() (action, error) {
	typ := str(r.args["type"])
	parts := awsType.FindStringSubmatch(typ)
	if parts == nil {
		return action{}, invalid
	}
	ns := strings.ToLower(parts[1])
	if ns == "secretsmanager" || strings.EqualFold(typ, "AWS::SSM::Parameter") || !r.service(cmp.Or(typeNames[ns], ns)) {
		return action{}, denied
	}
	id := get(r.args, "identifier")
	parent, where, only := object(r.args["parent"]), object(r.args["where"]), texts(r.args["properties"])
	if r.args["identifier"] != nil && (id == "" || len(id) > 2048 || !clean(id) || len(parent) != 0 || r.args["cursor"] != nil) {
		return action{}, invalid
	}
	if id != "" {
		if arn := r.arn(typ, id, nil); arn != "" && !within(r.resources, arn) {
			return action{}, denied
		}
	}
	if len(parent) > 6 || len(where) > 5 || len(only) > 30 {
		return action{}, invalid
	}
	for k, v := range parent {
		_, ok := v.(string)
		if len(k) > 64 || !propName.MatchString(k) || !ok || len(str(v)) > 2048 || !clean(str(v)) {
			return action{}, invalid
		}
	}
	for k, v := range where {
		if !filterKey.MatchString(k) || array(v) != nil || object(v) != nil || len(fmt.Sprint(v)) > 256 {
			return action{}, invalid
		}
		where[k] = fmt.Sprint(v)
	}
	for _, v := range array(r.args["properties"]) {
		if !propName.MatchString(str(v)) {
			return action{}, invalid
		}
	}
	d := 25
	if r.cfg.Env == gpp.EnvProd {
		d = 10
	}
	asked := integer(r.args["limit"], d)
	if asked < 1 || asked > 100 {
		return action{}, invalid
	}
	limit := r.limit(d)
	payload := obj{"tool": r.tool, "type": typ, "region": r.region, "limit": limit}
	if len(only) > 0 {
		payload["properties"] = only
	}
	if len(parent) > 0 {
		payload["parent"] = parent
	}
	if len(where) > 0 {
		payload["where"] = where
	}
	put(payload, "identifier", id)
	put(payload, "cursor", get(r.args, "cursor"))
	a := action{preview: r.preview(payload, "Describe "+typ)}
	a.run = func() (gpp.ToolResult, error) {
		pos, e := r.position("aws.describe")
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if pos.Size == 0 {
			pos.Size = max(limit, 10)
		}
		notes := []string{}
		if limit < asked {
			notes = append(notes, fmt.Sprintf("The policy lowered the limit to %d.", limit))
		}
		out := obj{"provider": "aws", "region": r.region, "type": typ, "mode": "list", "count": 0, "hiddenByPolicy": 0, "resource": nil, "resources": nil, "truncated": false, "nextCursor": nil, "masked": 0}
		put(out, "account", r.account)
		op := "ListResources"
		if id != "" {
			op = "GetResource"
			out["mode"] = "get"
		} else {
			out["note"] = "ListResources may return only some properties; pass identifier for the full state."
		}
		found := []any{}
		var next *cursor
		hiddenCount, masked := 0, 0
	pages:
		for page := 1; ; page++ {
			params := obj{"TypeName": typ}
			if id != "" {
				params["Identifier"] = id
			} else {
				params["MaxResults"] = pos.Size
				put(params, "NextToken", pos.Token)
				if len(parent) > 0 {
					params["ResourceModel"] = string(raw(parent))
				}
			}
			data, e := r.invoke("cloudcontrol", op, params, r.readPolicy(), "CloudControl")
			if e != nil {
				return gpp.ToolResult{}, e
			}
			following := get(data, "NextToken")
			if following == pos.Token {
				following = ""
			}
			items := array(data["ResourceDescriptions"])
			if id != "" {
				items = []any{data["ResourceDescription"]}
			}
			for i := pos.Skip; i < len(items); i++ {
				if r.ctx.Err() != nil {
					return gpp.ToolResult{}, r.ctx.Err()
				}
				item := object(items[i])
				identifier := cmp.Or(get(item, "Identifier"), id)
				props := obj{}
				if text := get(item, "Properties"); text != "" && decode([]byte(text), &props) != nil {
					return gpp.ToolResult{}, malformed
				}
				if item == nil || identifier == "" || props == nil {
					return gpp.ToolResult{}, malformed
				}
				arn := r.arn(typ, identifier, props)
				if !within(r.resources, arn) {
					if id != "" {
						return gpp.ToolResult{}, denied
					}
					hiddenCount++
					continue
				}
				n := redactResource(typ, props)
				view := resource(typ, identifier, arn, props, only, id != "")
				if id == "" {
					ok, e := r.matches(view, props, where)
					if e != nil {
						return gpp.ToolResult{}, e
					}
					if !ok {
						continue
					}
				}
				if len(raw(found))+len(raw(view)) > r.budget()-1024 {
					out["truncatedReason"] = "size_limit"
					out["truncated"] = true
					if len(found) > 0 {
						next = &cursor{Token: pos.Token, Skip: i, Size: pos.Size}
						break pages
					}
					view["complete"] = false
					shown := object(view["properties"])
					for _, k := range slices.Sorted(maps.Keys(shown)) {
						if len(raw(view)) <= r.budget()-1024 {
							break
						}
						delete(shown, k)
					}
					notes = append(notes, "Some properties exceeded the response limit.")
				}
				masked += n
				found = append(found, view)
				if id != "" {
					out["resource"] = view
					break pages
				}
				if len(found) >= limit {
					if i+1 < len(items) {
						next = &cursor{Token: pos.Token, Skip: i + 1, Size: pos.Size}
					} else if following != "" {
						next = &cursor{Token: following, Size: pos.Size}
					}
					break pages
				}
			}
			if following == "" {
				break
			}
			pos = cursor{Token: following, Size: pos.Size}
			if page >= 5 || r.remaining() < 2*time.Second {
				next = &pos
				notes = append(notes, "Continue with the cursor to scan more pages.")
				break
			}
		}
		if id == "" {
			out["resources"] = found
		}
		if next != nil {
			if e = r.seal(out, "aws.describe", *next); e != nil {
				return gpp.ToolResult{}, e
			}
			out["truncated"] = true
		}
		out["count"] = len(found)
		out["masked"] = masked
		out["hiddenByPolicy"] = hiddenCount
		out["notes"] = notes
		return result(out, fmt.Sprintf("%d %s in %s (Cloud Control).", len(found), typ, r.region)), nil
	}
	return a, nil
}
