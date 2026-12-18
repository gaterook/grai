package azure

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

func cosmosNumber(v any) float64 {
	f, e := strconv.ParseFloat(fmt.Sprint(v), 64)
	if e != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > math.MaxInt64 {
		return 0
	}
	return f
}
func cosmosCharge(r response) float64 { return cosmosNumber(r.headers.Get("x-ms-request-charge")) }
func cosmosRound(v float64) float64   { return math.Round(v*100) / 100 }
func cosmosPaths(v any) []string {
	out := []string{}
	for _, path := range list(v) {
		out = append(out, str(path))
	}
	return out
}
func (c *cosmos) timeLeft() bool {
	t, ok := c.ctx.Deadline()
	return c.ctx.Err() == nil && (!ok || time.Until(t) >= time.Second)
}
func (a *cosmosCall) budget() int { return max(4096, int(a.limits.MaxResponseBytes*3/4)-10240) }
func (a *cosmosCall) shown(v any, depth int) any {
	switch x := v.(type) {
	case string:
		if maxChars := a.limits.MaxCellChars; maxChars > 0 && len(x) > maxChars {
			chars := utf16.Encode([]rune(x))
			if len(chars) > maxChars {
				end := maxChars
				if chars[end-1] >= 0xd800 && chars[end-1] <= 0xdbff {
					end--
				}
				return fmt.Sprintf("%s…‹%d characters›", string(utf16.Decode(chars[:end])), len(chars))
			}
		}
	case obj:
		if depth >= 64 {
			return "‹nested deeper than 64 levels›"
		}
		for k, child := range x {
			x[k] = a.shown(child, depth+1)
		}
	case []any:
		if depth >= 64 {
			return "‹nested deeper than 64 levels›"
		}
		for i, child := range x {
			x[i] = a.shown(child, depth+1)
		}
	}
	return v
}
func (a *cosmosCall) fit(v any) any {
	size := len(raw(v))
	limit := a.budget() / 2
	if size <= limit {
		return v
	}
	m := object(v)
	if m == nil {
		return fmt.Sprintf("‹a value of %d bytes, larger than the response size›", size)
	}
	out := obj{}
	used := 64
	for _, k := range slices.Sorted(maps.Keys(m)) {
		used += len(raw(k)) + len(raw(m[k])) + 2
		if used > limit {
			break
		}
		out[k] = m[k]
	}
	out["‹omittedProperties›"] = len(m) - len(out)
	return out
}

func (a *cosmosCall) cursorHash() string {
	m := maps.Clone(a.args)
	delete(m, "limit")
	delete(m, "cursor")
	h := sha256.Sum256(raw([]any{a.cfg.ID, a.cfg.Version, a.tool, a.base, a.consistency, m}))
	return fmt.Sprintf("%x", h)
}
func cosmosToken(s string) bool {
	return s != "" && len(s) <= 12000 && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r > 126 }) < 0
}
func (a *cosmosCall) open() (string, error) {
	cursor, ok := a.args["cursor"]
	if !ok {
		return "", nil
	}
	rest, ok := strings.CutPrefix(str(cursor), "cdb1.")
	if !ok || len(rest)+5 > 16384 || a.w.Open == nil {
		return "", errCursor
	}
	b, e := a.w.Open(a.ctx, "cosmosdb", rest)
	m := object(decode(b))
	token := str(m["token"])
	if e != nil || str(m["hash"]) != a.cursorHash() || !cosmosToken(token) {
		return "", errCursor
	}
	return token, nil
}
func (a *cosmosCall) seal(out obj, token string) error {
	if token == "" {
		return nil
	}
	if !cosmosToken(token) || a.w.Seal == nil {
		return errCursor
	}
	s, e := a.w.Seal(a.ctx, "cosmosdb", raw(obj{"hash": a.cursorHash(), "token": token}), 86400)
	if e != nil || len(s)+5 > 16384 || s == "" {
		return errCursor
	}
	out["nextCursor"] = "cdb1." + s
	return nil
}
func (a *cosmosCall) read() (gpp.ToolResult, error) {
	if a.tool == cDescribe {
		return a.describeContainer()
	}
	if a.tool == cItem {
		return a.pointRead()
	}
	token, e := a.open()
	if e != nil {
		return gpp.ToolResult{}, e
	}
	if a.tool == cFeed {
		return a.feed(token)
	}
	return a.pagesOfItems(token)
}
func (a *cosmosCall) feed(token string) (gpp.ToolResult, error) {
	q := a.req
	input, output, header, next := "PartitionKeyRanges", "ranges", "x-ms-continuation", "x-ms-continuation"
	if q.kind == "docs" {
		input, output, header, next = "Documents", "changes", "If-None-Match", "etag"
	}
	limit := max(1, min(100, a.limits.MaxRows, number(a.args["limit"], 25)))
	q.headers["x-ms-max-item-count"] = strconv.Itoa(limit)
	if token != "" {
		q.headers[header] = token
	}
	r, e := a.send(q, 304)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	entries := []any{}
	budget := a.budget()
	for _, v := range list(object(decode(r.body))[input]) {
		if output == "ranges" {
			v = object(v)["id"]
		} else {
			v = a.shown(v, 0)
		}
		budget -= len(raw(v))
		if len(entries) >= limit || budget < 0 {
			return gpp.ToolResult{}, worker.PublicError("The change feed page exceeds the response limit. Request fewer items.")
		}
		entries = append(entries, v)
	}
	out := obj{output: entries, "requestCharge": cosmosCharge(r)}
	t := r.headers.Get(next)
	if t == "" && output == "changes" && r.status == 304 {
		t = token
	}
	if e := a.seal(out, t); e != nil {
		return gpp.ToolResult{}, e
	}
	return cosmosResult(out, fmt.Sprintf("%d %s.", len(entries), output), "")
}
func (a *cosmosCall) pointRead() (gpp.ToolResult, error) {
	r, e := a.send(a.req, 404)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	m := object(decode(r.body))
	out := obj{"database": a.db, "container": a.coll, "id": a.args["id"], "partitionKey": a.pk, "found": r.ok(), "requestCharge": cosmosRound(cosmosCharge(r))}
	if r.status == 404 {
		text := strings.ToLower(field(m, "message"))
		if r.headers.Get("x-ms-substatus") == "1003" || strings.Contains(text, "collection") || strings.Contains(text, "database") || strings.Contains(text, "owner resource") {
			return gpp.ToolResult{}, cosmosStatus(404, false)
		}
		return cosmosResult(out, "Item not found in this partition.", "")
	}
	if m == nil {
		return gpp.ToolResult{}, cosmosBadResponse
	}
	if tag := choose(r.headers.Get("etag"), str(m["_etag"])); tag != "" {
		out["etag"] = tag
	}
	shown := a.shown(m, 0)
	cut := ""
	if len(raw(shown)) > a.budget()/2 {
		cut = "size_limit"
		shown = a.fit(shown)
	}
	out["item"] = shown
	return cosmosResult(out, fmt.Sprintf("%s in %s/%s\n%s", a.args["id"], a.db, a.coll, raw(shown)), cut)
}
func (a *cosmosCall) lookUpDatabases(limit int) (gpp.ToolResult, error) {
	found := []string{}
	count := 0
	for _, id := range a.dbs {
		if strings.Contains(id, "*") || !a.allowed(id, "") {
			continue
		}
		if count == 10 || len(found) >= limit || !a.timeLeft() {
			break
		}
		count++
		r, e := a.send(cosmosGet("/dbs/"+encode(id), "dbs", "dbs/"+id), 403, 404)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if r.ok() {
			found = append(found, id)
		}
	}
	if count == 0 {
		return gpp.ToolResult{}, cosmosStatus(403, false)
	}
	out := obj{"databases": found, "note": "Account listing was denied. These configured databases were readable individually."}
	return cosmosResult(out, fmt.Sprintf("%d readable databases.", len(found)), "")
}
func (a *cosmosCall) row(v any) (any, bool) {
	if a.tool == cQuery {
		return a.shown(v, 0), true
	}
	coll := object(v)
	id := str(coll["id"])
	if !cosmosName(id, false) {
		return nil, false
	}
	if a.tool == cDBs {
		return id, a.allowed(id, "")
	}
	if !a.allowed(a.db, id) {
		return nil, false
	}
	o := obj{"id": id, "partitionKeyPaths": cosmosPaths(at(coll, "partitionKey", "paths"))}
	if kind := str(at(coll, "partitionKey", "kind")); kind != "" {
		o["partitionKeyKind"] = kind
	}
	return o, true
}
func (a *cosmosCall) pagesOfItems(token string) (gpp.ToolResult, error) {
	limit := max(1, min(1000, number(a.args["limit"], 100)))
	input, output := "Databases", "databases"
	out := obj{}
	switch a.tool {
	case cContainers:
		input, output = "DocumentCollections", "containers"
		out["database"] = a.db
	case cQuery:
		input, output = "Documents", "items"
		limit = max(1, min(a.limits.MaxRows, number(a.args["limit"], 25)))
		out = obj{"database": a.db, "container": a.coll, "crossPartition": a.pk == nil}
	}
	rows := []any{}
	var charge float64
	var cut, next string
	budget := a.budget()
	for page := 0; page < a.pages; page++ {
		q := a.req
		q.headers["x-ms-max-item-count"] = strconv.Itoa(min(1000, limit-len(rows)))
		if token != "" {
			q.headers["x-ms-continuation"] = token
		}
		r, e := a.send(q, 403)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if r.status == 403 {
			if a.tool == cDBs && page == 0 && token == "" && cosmosRoleDenied(r) {
				return a.lookUpDatabases(limit)
			}
			return gpp.ToolResult{}, cosmosStatus(403, false)
		}
		charge += cosmosCharge(r)
		before := len(rows)
		next = r.headers.Get("x-ms-continuation")
		if next != "" && a.aggregate {
			return gpp.ToolResult{}, worker.PublicError("This query needs a combined result. Narrow the query or select one partition so it fits a single page.")
		}
		entries := list(object(decode(r.body))[input])
		if entries == nil {
			return gpp.ToolResult{}, cosmosBadResponse
		}
		for i, v := range entries {
			row, ok := a.row(v)
			if !ok {
				continue
			}
			budget -= 2*len(raw(row)) + 2
			if len(rows) == limit || budget < 0 {
				cut = "row_limit"
				if budget < 0 {
					cut = "size_limit"
				}
				// A continuation points beyond the whole page. Re-read this page
				// next time instead of dropping the rows that did not fit.
				if before > 0 && !a.singlePage {
					rows = rows[:before]
					next = token
				} else if len(rows) == 0 {
					rows = append(rows, a.fit(row))
					if i+1 < len(entries) {
						next = ""
					}
				} else {
					next = ""
				}
				break
			}
			rows = append(rows, row)
		}
		if cut != "" || next == "" || a.singlePage || len(rows) == limit || !a.timeLeft() || !cosmosToken(next) {
			break
		}
		token = next
	}
	if a.singlePage && next != "" {
		cut = "partial"
		out["note"] = "The Cosmos DB gateway cannot continue this query. Narrow the query or request a larger page."
	} else if e := a.seal(out, next); e != nil {
		cut = "partial"
		out["note"] = "Cosmos DB's continuation cannot be sealed. Narrow the query."
	} else if cut != "" {
		out["note"] = "The result reached the endpoint limit. Try a smaller page or project fewer properties."
	}
	out[output] = rows
	out["requestCharge"] = cosmosRound(charge)
	if a.tool == cQuery {
		out["count"] = len(rows)
	}
	summary := fmt.Sprintf("%d %s · %.2f RU\n%s", len(rows), output, charge, raw(rows))
	if _, ok := out["nextCursor"]; ok {
		summary += "\nPass nextCursor to continue."
	}
	return cosmosResult(out, summary, cut)
}
func cosmosIndexing(index obj) obj {
	out := subset(index, "indexingMode", "automatic")
	for _, field := range []string{"includedPaths", "excludedPaths", "spatialIndexes", "fullTextIndexes", "vectorIndexes", "compositeIndexes"} {
		values := list(index[field])
		texts := []string{}
		for i, v := range values {
			m := object(v)
			path := str(m["path"])
			if field == "compositeIndexes" {
				if i == 10 {
					out["compositeIndexCount"] = len(values)
					break
				}
				parts := []string{}
				for _, part := range list(v) {
					p := object(part)
					parts = append(parts, str(p["path"])+" "+choose(str(p["order"]), "ascending"))
				}
				path = strings.Join(parts, ", ")
			} else if field == "vectorIndexes" {
				path += " (" + choose(str(m["type"]), "?") + ")"
			} else if i == 20 {
				texts = append(texts, fmt.Sprintf("… %d more", len(values)-20))
				break
			}
			texts = append(texts, path)
		}
		if len(texts) > 0 || oneOf(field, "includedPaths", "excludedPaths", "compositeIndexes") {
			out[field] = texts
		}
	}
	return out
}
func (a *cosmosCall) throughput(rid string) obj {
	unavailable := obj{"readable": false, "note": "Provisioned throughput is unavailable with this account, permission or deadline."}
	for i := 0; i < 2; i++ {
		if !a.timeLeft() || rid == "" {
			return unavailable
		}
		if i == 1 {
			r, e := a.send(cosmosGet("/dbs/"+encode(a.db), "dbs", "dbs/"+a.db))
			if e != nil {
				return unavailable
			}
			rid = str(object(decode(r.body))["_rid"])
			if rid == "" {
				return unavailable
			}
		}
		q := cosmosGet("/offers", "offers", "")
		q.verb = "POST"
		q.headers["Content-Type"] = "application/query+json"
		q.headers["x-ms-documentdb-isquery"] = "True"
		q.body = raw(obj{"query": "SELECT * FROM root WHERE root.offerResourceId = @rid", "parameters": []obj{{"name": "@rid", "value": rid}}})
		r, e := a.send(q)
		if e != nil {
			return unavailable
		}
		offers := list(object(decode(r.body))["Offers"])
		if len(offers) == 0 {
			continue
		}
		out := obj{"readable": true}
		if i == 1 {
			out["sharedWithDatabase"] = true
		}
		content := object(object(offers[0])["content"])
		if v := at(content, "offerAutopilotSettings", "maxThroughput"); v != nil {
			out["autoscaleMaxRUs"] = v
		} else if content["offerThroughput"] != nil {
			out["manualRUs"] = content["offerThroughput"]
		}
		return out
	}
	return obj{"readable": true, "note": "No provisioned throughput reported."}
}
func (a *cosmosCall) describeContainer() (gpp.ToolResult, error) {
	r, e := a.send(a.req)
	if e != nil {
		return gpp.ToolResult{}, e
	}
	m := object(decode(r.body))
	if m == nil {
		return gpp.ToolResult{}, cosmosBadResponse
	}
	pk := subset(object(m["partitionKey"]), "kind", "version")
	pk["paths"] = cosmosPaths(at(m, "partitionKey", "paths"))
	out := obj{"database": a.db, "container": a.coll, "partitionKey": pk, "defaultTtl": "off", "indexing": cosmosIndexing(object(m["indexingPolicy"])), "requestCharge": cosmosRound(cosmosCharge(r))}
	if ttl := m["defaultTtl"]; ttl != nil {
		out["defaultTtl"] = fmt.Sprint(ttl) + " s"
		if number(ttl, 0) == -1 {
			out["defaultTtl"] = "on, no default"
		}
	}
	if v := m["analyticalStorageTtl"]; v != nil {
		out["analyticalStorageTtl"] = v
	}
	if v := at(m, "conflictResolutionPolicy", "mode"); v != nil {
		out["conflictResolution"] = v
	}
	for k, p := range map[string]string{"vectorEmbeddings": "vectorEmbeddingPolicy", "fullTextPaths": "fullTextPolicy"} {
		if n := len(list(at(m, p, k))); n > 0 {
			out[k] = n
		}
	}
	unique := [][]string{}
	for _, v := range list(at(m, "uniqueKeyPolicy", "uniqueKeys")) {
		unique = append(unique, cosmosPaths(object(v)["paths"]))
	}
	out["uniqueKeys"] = unique
	out["throughput"] = a.throughput(str(m["_rid"]))
	return cosmosResult(out, fmt.Sprintf("%s/%s · partition key %s · TTL %s", a.db, a.coll, raw(pk), out["defaultTtl"]), "")
}
