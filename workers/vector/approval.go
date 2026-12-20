package vector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func (c *call) size() int { return len(c.ids) + len(c.records) }
func (c *call) summary() string {
	where := c.target
	if c.ns != "" {
		where += " (" + c.namespace + " " + c.ns + ")"
	}
	switch c.op {
	case "metadata":
		return "Updates metadata of record " + string(raw(c.args["id"])) + " in " + where
	case "delete":
		return "Deletes " + count(c.size(), "record") + " from " + where
	case "deleteWhere":
		return "Deletes the records of " + where + " that match a filter"
	case "create":
		d := ""
		if c.args["dimension"] != nil {
			d = fmt.Sprintf("dimension %v, ", c.args["dimension"])
		}
		return "Creates " + c.noun + " " + where + " (" + d + str(c.args["metric"]) + ")"
	case "drop":
		return "Deletes " + c.noun + " " + where + " with every record"
	default:
		return "Upserts " + count(c.size(), "record") + " into " + where
	}
}
func (c *call) payload() object {
	p := object{"op": c.op, "target": c.target, "ids": c.ids, "records": c.records, "resolved": c.resolved}
	if c.ns != "" {
		p["namespace"] = c.ns
	}
	switch c.op {
	case "metadata":
		p["connectionId"] = c.conn.ID
		p["connectionVersion"] = c.conn.Version
	case "deleteWhere":
		p["spec"] = object{"filter": c.filter.Mongo()}
	case "create":
		spec := object{}
		for _, k := range []string{"dimension", "metric", "cloud", "region"} {
			put(spec, k, c.args[k])
		}
		p["spec"] = spec
	}
	return p
}

func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
func (s store) preview(p gpp.DescribeActionParams) gpp.ActionPreview {
	c, err := s.start(context.Background(), worker.Session{}, p.Connection)
	if err == nil {
		if err = c.parse(p.Call.Tool, p.Call.Arguments, 100); err == nil {
			var preview gpp.ActionPreview
			preview, _, err = c.buildPreview(false)
			if err == nil {
				return preview
			}
		}
	}
	return gpp.ActionPreview{Kind: "TEXT", Language: "text", Text: err.Error(), Summary: p.Call.Tool + " on " + p.Connection.Name + ": not runnable", Target: p.Connection.Name, Payload: raw(object{"arguments": p.Call.Arguments})}
}
func (s store) prepare(ctx context.Context, session worker.Session, p gpp.PrepareParams) (gpp.PreparedAction, error) {
	c, err := s.start(ctx, session, p.Connection)
	if err == nil {
		err = c.parse(p.Call.Tool, p.Call.Arguments, 100)
	}
	if err == nil {
		var preview gpp.ActionPreview
		var noChange string
		preview, noChange, err = c.buildPreview(true)
		if err == nil {
			if noChange != "" {
				return gpp.PreparedAction{Outcome: gpp.PreparedNoChange, Message: noChange}, nil
			}
			return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &preview}, nil
		}
	}
	return gpp.PreparedAction{Outcome: gpp.PreparedReject, Message: err.Error()}, nil
}
func field(k, v string) gpp.ActionField { return gpp.ActionField{Label: k, Value: v} }
func (c *call) buildPreview(live bool) (gpp.ActionPreview, string, error) {
	summary := c.tool + " on " + c.conn.Name
	target := c.conn.Name + " · " + c.base
	if c.op == "" {
		return gpp.ActionPreview{Kind: "JSON", Language: "json", Text: string(raw(c.args)), Summary: shorten(summary, 120), Target: target, Payload: raw(object{"arguments": c.args}), AuditFacets: map[string]string{"tool": c.tool}, Impact: []gpp.ActionField{field("Reads", "Records, no change")}}, "", nil
	}
	a := gpp.ActionPreview{Kind: "HTTP", Language: "http", Summary: shorten(summary+": "+c.summary(), 120), Target: target + " · " + c.target, AuditFacets: map[string]string{"collection": c.target, "op": c.op}}
	a.Fields = append(a.Fields, field("Collection", c.target))
	if c.ns != "" {
		a.Fields = append(a.Fields, field(strings.ToUpper(c.namespace[:1])+c.namespace[1:], c.ns))
	}
	if live && (c.tool == create || c.tool == drop) {
		exists, err := c.exists(c)
		if err != nil {
			if c.tool == drop {
				return a, "", err
			}
			a.Warnings = append(a.Warnings, "Could not check whether the collection exists. "+err.Error())
		} else if c.tool == create && exists {
			return a, "", errors.New("The collection already exists.")
		}
		if c.tool == drop && !exists {
			return a, "", errors.New("The collection does not exist.")
		}
	}
	if c.resolve != nil {
		resolved, err := c.resolve(c, live)
		if err != nil {
			return a, "", err
		}
		c.resolved = resolved
	}
	r, err := c.mutation(c)
	if err != nil {
		return a, "", err
	}
	h, err := c.auth(c, true)
	if err != nil {
		return a, "", err
	}
	var request strings.Builder
	fmt.Fprintf(&request, "%s %s\n", r.method, r.url)
	if r.body != nil {
		request.WriteString("Content-Type: " + r.media() + "\n")
	}
	for _, k := range slices.Sorted(maps.Keys(h)) {
		fmt.Fprintf(&request, "%s: %s\n", k, h.Get(k))
	}
	if r.body != nil {
		request.WriteString("\n")
		request.Write(r.data())
	}
	a.Text = request.String()
	a.Payload = raw(c.payload())
	undo := "None: the store keeps no copy"
	switch c.op {
	case "create":
		d := "Fixed by the first records"
		if c.args["dimension"] != nil {
			d = fmt.Sprint(c.args["dimension"])
		}
		a.Fields = append(a.Fields, field("Dimension", d), field("Metric", str(c.args["metric"])))
		if c.args["cloud"] != nil {
			a.Fields = append(a.Fields, field("Cloud", str(c.args["cloud"])), field("Region", str(c.args["region"])))
		}
		a.Impact = append(a.Impact, field("Creates", "An empty "+c.noun+" "+c.target))
		undo = drop + " deletes it again"
	case "drop":
		info := object{}
		if live {
			info, err = c.describe(c)
			if err != nil {
				a.Warnings = append(a.Warnings, "Could not read the collection. "+err.Error())
			}
		}
		records := "Not counted"
		if info["records"] != nil {
			records = fmt.Sprint(info["records"])
		}
		a.Fields = append(a.Fields, field("Records", records))
		for _, k := range []string{"dimension", "metric"} {
			if info[k] != nil {
				a.Fields = append(a.Fields, field(strings.ToUpper(k[:1])+k[1:], fmt.Sprint(info[k])))
			}
		}
		a.Impact = append(a.Impact, field("Deletes", "The "+c.noun+" "+c.target+" with every record it holds"))
		a.Warnings = append(a.Warnings, "Every record of "+c.target+" is deleted with it. This cannot be undone.")
	case "deleteWhere":
		if c.name == "Weaviate" {
			a.Warnings = append(a.Warnings, "Weaviate deletes at most 10,000 matching objects per request. More may remain.")
		}
		matched := "Not counted"
		if live {
			matched, err = c.matching(c)
			if err != nil {
				var invalid refused
				if errors.As(err, &invalid) || errors.Is(err, httpFailure{400}) || errors.Is(err, httpFailure{422}) {
					return a, "", err
				}
				matched = "Not counted. " + err.Error()
			}
			if matched == "0" {
				return a, "No record of " + c.target + " matches the filter now.", nil
			}
		}
		a.Fields = append(a.Fields, field("Filter", string(raw(c.filter.Mongo()))), field("Matching now", matched))
		a.Impact = append(a.Impact, field("Deletes", "Every record of "+c.target+" that matches the filter at execution time"))
	default:
		a.AuditFacets["records"] = strconv.Itoa(c.size())
		kind, impact, values, maxShown := "Records", "Writes", c.records, 10
		if c.op == "delete" {
			kind, impact, values, maxShown = "Ids", "Deletes", c.ids, 20
		}
		var shown []string
		for _, v := range values[:min(maxShown, len(values))] {
			shown = append(shown, shorten(string(raw(v)), 500))
		}
		a.Fields = append(a.Fields, field(kind, strconv.Itoa(c.size())), field("Preview", strings.Join(shown, "\n")))
		a.Impact = append(a.Impact, field(impact, count(c.size(), "record")+" in "+c.target))
		if c.op == "metadata" {
			a.Impact = append(a.Impact, field("Existing record", "Merge only the named metadata fields"))
		}
		if c.op == "upsert" {
			a.Impact = append(a.Impact, field("Existing records", "A record with the same id is replaced whole"))
		}
		if live {
			existing, err := c.existing()
			switch {
			case err != nil && c.op == "metadata":
				return a, "", errors.New("Cannot verify the record to update. " + err.Error())
			case err != nil:
				a.Warnings = append(a.Warnings, "Could not check existing records. "+err.Error())
			case c.op == "metadata" && len(existing) == 0:
				return a, "The record does not exist in " + c.target + ".", nil
			case c.op == "upsert" && len(existing) > 0:
				a.Warnings = append(a.Warnings, count(len(existing), "record")+" will be replaced. "+shorten(string(raw(existing)), 300))
			case c.op == "delete" && len(existing) < min(c.size(), 100):
				a.Warnings = append(a.Warnings, fmt.Sprintf("%d of the first %d ids do not exist.", min(c.size(), 100)-len(existing), min(c.size(), 100)))
			}
		}
	}
	if len(a.Text) > 3000 {
		a.Warnings = append(a.Warnings, "The request is longer than 3,000 characters. Review it here.")
	}
	a.Impact = append(a.Impact, field("Undo", undo), field("Retried", "No: an answer lost after sending is reported as unknown"))
	return a, "", nil
}
func (c *call) existing() ([]any, error) {
	lookup := *c
	lookup.tool = get
	lookup.args = object{}
	lookup.limit = min(c.size(), 100)
	lookup.ids = c.ids
	if len(c.records) > 0 {
		for _, r := range c.records {
			lookup.ids = append(lookup.ids, obj(r)["id"])
		}
	}
	lookup.ids = lookup.ids[:lookup.limit]
	records, _, err := lookup.read(&lookup)
	if err != nil {
		return nil, err
	}
	var found []any
	for _, id := range lookup.ids {
		if slices.ContainsFunc(records, func(r object) bool { return c.sameID(r["id"], id) }) {
			found = append(found, id)
		}
	}
	return found, nil
}

// Rebuild and validate arguments from the approved payload alone. Mutable
// service identifiers are used exactly as previewed. Metadata updates also
// require a human approval and a fresh resolution of the collection.
func (c *call) apply(p gpp.ExecuteParams) (object, string, error) {
	denied := errors.New("Missing or invalid approval for this change.")
	if !p.Approved || p.Tool == metadata && strings.TrimSpace(p.ApprovalID) == "" {
		return nil, "", denied
	}
	v, err := decode(p.ApprovedPayload)
	if err != nil {
		return nil, "", denied
	}
	payload := obj(v)
	args := object{"collection": payload["target"]}
	put(args, "namespace", payload["namespace"])
	switch p.Tool {
	case metadata:
		if len(arr(payload["records"])) != 1 {
			return nil, "", denied
		}
		record := obj(at(payload["records"], 0))
		args["id"] = record["id"]
		args["metadata"] = record["metadata"]
	case upsert:
		args["records"] = payload["records"]
	case remove:
		if payload["op"] == "deleteWhere" {
			args["filter"] = obj(payload["spec"])["filter"]
		} else {
			args["ids"] = payload["ids"]
		}
	case create:
		for _, k := range []string{"dimension", "metric", "cloud", "region"} {
			put(args, k, obj(payload["spec"])[k])
		}
	}
	if err := c.parse(p.Tool, raw(args), 100); err != nil {
		return nil, "", denied
	}
	c.resolved = obj(payload["resolved"])
	if c.resolved == nil || string(raw(c.payload())) != string(raw(payload)) {
		return nil, "", denied
	}
	if p.Tool == metadata && c.resolve != nil {
		fresh, err := c.resolve(c, true)
		if err != nil {
			return nil, "", err
		}
		if string(raw(fresh)) != string(raw(c.resolved)) {
			return nil, "", errors.New("The collection changed after approval. Prepare the update again.")
		}
	}
	r, err := c.mutation(c)
	if err != nil {
		return nil, "", err
	}
	response, err := c.send(r, true)
	if err != nil {
		return nil, "", err
	}
	out, err := c.changed(c, response)
	if err != nil {
		return nil, "", err
	}
	maps.Copy(out, c.result())
	note := "."
	if reason := str(out["note"]); reason != "" {
		note = ": " + reason
	}
	var message string
	switch c.op {
	case "create":
		message = "Created " + c.noun + " " + c.target + note
		if out["created"] == false {
			message = "Nothing was created" + note
		}
	case "drop":
		message = "Deleted " + c.noun + " " + c.target + " with its records" + note
		if out["deleted"] == false {
			message = "Nothing was deleted" + note
		}
	case "metadata":
		message = "Submitted the metadata update for record " + string(raw(c.args["id"])) + " in " + c.target + "."
	case "deleteWhere":
		// A filter delete has no upper bound, but a count below 0 describes no
		// deletion, so the summary leaves such a number out, as it does when
		// the store reports no count.
		message = "Deleted the records of " + c.target + " that matched the filter"
		if n, ok := whole(out["deleted"]); ok && n >= 0 {
			message += " (" + count(n, "record") + ")"
		}
		message += "."
	case "delete":
		// A store that reports how many records it deleted, as Weaviate does,
		// may have deleted fewer than the ids sent: quote its count. A delete
		// by ids removes at most one record for each id, so a count below 0 or
		// above the number of ids sent does not describe this change, and the
		// summary keeps the number of ids sent, as it does when the store
		// reports no count.
		n := c.size()
		if v, ok := whole(out["deleted"]); ok && v >= 0 && v <= n {
			n = v
		}
		message = "Deleted " + count(n, "record") + " from " + c.target + "."
	case "upsert":
		message = "Upserted " + count(c.size(), "record") + " into " + c.target + "."
	}
	return out, message, nil
}
