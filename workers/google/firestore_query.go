package google

import (
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"
)

var fsOperators = map[string]string{
	"==": "EQUAL", "!=": "NOT_EQUAL", "<": "LESS_THAN", "<=": "LESS_THAN_OR_EQUAL", ">": "GREATER_THAN", ">=": "GREATER_THAN_OR_EQUAL",
	"array-contains": "ARRAY_CONTAINS", "array-contains-any": "ARRAY_CONTAINS_ANY", "in": "IN", "not-in": "NOT_IN",
}

func (s *firestore) operand(field string, value any) (obj, error) {
	if field != "__name__" {
		return s.typed(value, 1, false)
	}
	path, ok := value.(string)
	if !ok {
		if len(object(value)) != 1 {
			return nil, invalid
		}
		path = text(value, "referenceValue")
	} else if !strings.Contains(path, "/") && s.collection != "" {
		path = s.collection + "/" + path
	}
	ref, e := s.reference(path)
	if e != nil {
		return nil, e
	}
	return obj{"referenceValue": ref}, nil
}
func (s *firestore) filter(f obj) (obj, string, error) {
	field, _, e := fsField(str(f["field"]))
	op := str(f["op"])
	value, has := f["value"]
	if e != nil || fsOperators[op] == "" || !has {
		return nil, "", invalid
	}
	var typed obj
	switch op {
	case "in", "not-in", "array-contains-any":
		list := array(value)
		if list == nil && len(object(value)) == 1 {
			list = array(at(value, "arrayValue", "values"))
		}
		if len(list) < 1 || len(list) > 30 {
			return nil, "", invalid
		}
		var values []obj
		for _, x := range list {
			v, e := s.operand(field, x)
			if e != nil {
				return nil, "", e
			}
			values = append(values, v)
		}
		typed = obj{"arrayValue": obj{"values": values}}
	default:
		typed, e = s.operand(field, value)
		if e != nil {
			return nil, "", e
		}
	}
	inequality := ""
	switch op {
	case "!=", "<", "<=", ">", ">=", "not-in":
		inequality = field
	}
	name := obj{"fieldPath": field}
	if _, null := typed["nullValue"]; null || typed["doubleValue"] == "NaN" {
		if op != "==" && op != "!=" {
			return nil, "", invalid
		}
		unary := "IS_"
		if op == "!=" {
			unary += "NOT_"
		}
		if null {
			unary += "NULL"
		} else {
			unary += "NAN"
		}
		return obj{"unaryFilter": obj{"field": name, "op": unary}}, inequality, nil
	}
	return obj{"fieldFilter": obj{"field": name, "op": fsOperators[op], "value": typed}}, inequality, nil
}
func (s *firestore) plan(r *request) error {
	if (r.args["collection"] == nil) == (r.args["collectionGroup"] == nil) {
		return invalid
	}
	var id string
	if r.args["collection"] != nil {
		path, e := fsPath(str(r.args["collection"]), false, false)
		if e != nil {
			return e
		}
		if !s.allowed(path, false) {
			return denied
		}
		id = fsLast(path)
		s.collection = path
		s.parent = fsParent(path)
	} else {
		id = str(r.args["collectionGroup"])
		if !fsID(id) {
			return invalid
		}
		if !s.allowed(id, true) {
			return denied
		}
		s.group = id
	}
	s.query = obj{"from": []obj{{"collectionId": id, "allDescendants": s.group != ""}}}
	where := array(r.args["where"])
	if len(where) > 10 || r.args["where"] != nil && where == nil {
		return invalid
	}
	var filters []obj
	var inequalities []string
	for _, item := range where {
		f, field, e := s.filter(object(item))
		if e != nil {
			return e
		}
		filters = append(filters, f)
		if field != "" {
			inequalities = append(inequalities, field)
		}
	}
	if len(filters) == 1 {
		s.query["where"] = filters[0]
	} else if len(filters) > 1 {
		s.query["where"] = obj{"compositeFilter": obj{"op": "AND", "filters": filters}}
	}
	if r.op == "count" {
		return s.aggregationPlan(r)
	}
	given := array(r.args["orderBy"])
	if len(given) > 5 || r.args["orderBy"] != nil && given == nil {
		return invalid
	}
	var order []obj
	ordered := map[string]bool{}
	direction := "ASCENDING"
	add := func(path string, parts []string) {
		ordered[path] = true
		s.order = append(s.order, parts)
		order = append(order, obj{"field": obj{"fieldPath": path}, "direction": direction})
	}
	for _, o := range given {
		path, parts, e := fsField(text(o, "field"))
		if e != nil || ordered[path] {
			return invalid
		}
		switch at(o, "direction") {
		case nil, "asc":
			direction = "ASCENDING"
		case "desc":
			direction = "DESCENDING"
		default:
			return invalid
		}
		add(path, parts)
	}
	sort.Strings(inequalities)
	for _, path := range append(inequalities, "__name__") {
		if !ordered[path] {
			_, parts, _ := fsField(path)
			add(path, parts)
		}
	}
	s.query["orderBy"] = order
	return nil
}
func (s *firestore) position(doc obj) (obj, error) {
	var values []obj
	for _, parts := range s.order {
		if len(parts) == 1 && parts[0] == "__name__" {
			values = append(values, obj{"referenceValue": doc["name"]})
			continue
		}
		v := object(at(doc, "fields", parts[0]))
		for _, part := range parts[1:] {
			v = object(at(v, "mapValue", "fields", part))
		}
		if len(v) != 1 {
			return nil, malformed
		}
		values = append(values, v)
	}
	return obj{"values": values}, nil
}
func (s *firestore) search(r *request) (obj, error) {
	out := obj{}
	if s.group == "" {
		out["collection"] = s.collection
	} else {
		out["collectionGroup"] = s.group
	}
	if r.op == "count" {
		return s.aggregate(r, out)
	}
	limit := r.limit(25, 1000)
	pos, e := r.open()
	if e != nil {
		return nil, e
	}
	if pos != nil {
		if len(array(pos["values"])) != len(s.order) {
			return nil, badCursor
		}
		s.query["startAt"] = obj{"before": false, "values": pos["values"]}
	}
	s.query["limit"] = limit + 1
	resp, e := r.do("POST", s.base+s.docs+fsURL(s.parent)+":runQuery", obj{"structuredQuery": s.query})
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, failed
	}
	// Stop reading as soon as the response budget is exhausted.
	d := json.NewDecoder(io.LimitReader(resp.Body, 32<<20))
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil, malformed
	}
	docs := []obj{}
	var last obj
	budget := r.budget() - 512
	for d.More() {
		// Price each row before it is built: the stream holds up to 32 MiB.
		var item json.RawMessage
		if d.Decode(&item) != nil {
			return nil, malformed
		}
		var row obj
		if e := decode(item, &row); e != nil {
			return nil, e
		}
		if row == nil || row["error"] != nil {
			return nil, malformed
		}
		if row["readTime"] != nil {
			out["readTime"] = row["readTime"]
		}
		if row["document"] == nil {
			continue
		}
		doc := object(row["document"])
		shown, e := s.document(doc, r.limits.MaxCellChars)
		if e != nil {
			return nil, e
		}
		collection := fsParent(str(shown["path"]))
		if s.group != "" && fsLast(collection) != s.group || s.group == "" && collection != s.collection {
			return nil, denied
		}
		if last == nil {
			s.fit(shown, budget)
		}
		budget -= len(raw(shown)) + 1
		if len(docs) >= limit || budget < 0 {
			if budget < 0 {
				s.cut = true
			}
			if last == nil {
				return nil, malformed
			}
			p, e := s.position(last)
			if e != nil {
				return nil, e
			}
			out["nextCursor"], e = r.seal(p)
			if e != nil {
				return nil, e
			}
			break
		}
		docs = append(docs, shown)
		last = doc
	}
	if out["nextCursor"] == nil {
		if tok, err := d.Token(); err != nil || tok != json.Delim(']') {
			return nil, malformed
		}
	}
	out["documents"] = docs
	out["count"] = len(docs)
	return out, nil
}

type fsAggregation struct {
	op, alias, field string
	names            []string
	upTo             int64
}

func (s *firestore) aggregationPlan(r *request) error {
	if r.args["orderBy"] != nil || r.args["cursor"] != nil || r.args["limit"] != nil {
		return invalid
	}
	agg := array(r.args["aggregations"])
	if r.args["aggregations"] == nil {
		agg = []any{obj{"op": "count"}}
	}
	if len(agg) == 0 || len(agg) > 5 {
		return invalid
	}
	taken := map[string]bool{}
	for _, a := range agg {
		if at(a, "alias") == nil {
			continue
		}
		alias := text(a, "alias")
		if !fsSimple.MatchString(alias) || len(alias) > 64 || fsReserved.MatchString(alias) || taken[alias] {
			return invalid
		}
		taken[alias] = true
	}
	for _, a := range agg {
		spec := fsAggregation{op: text(a, "op"), alias: text(a, "alias")}
		switch spec.op {
		case "count":
			if at(a, "field") != nil {
				return invalid
			}
			spec.upTo = 100000
			if v := at(a, "upTo"); v != nil {
				spec.upTo = num(v, 0)
				if _, ok := v.(json.Number); !ok || spec.upTo < 1 || spec.upTo > 100000 {
					return invalid
				}
			}
		case "sum", "avg":
			field, names, e := fsField(text(a, "field"))
			if e != nil || field == "__name__" || at(a, "upTo") != nil {
				return invalid
			}
			spec.field = field
			spec.names = names
		default:
			return invalid
		}
		if spec.alias == "" {
			spec.alias = spec.op
			for i := 2; taken[spec.alias]; i++ {
				spec.alias = spec.op + "_" + strconv.Itoa(i)
			}
			taken[spec.alias] = true
		}
		s.aggregates = append(s.aggregates, spec)
	}
	return nil
}

// A sum over one matching document can reveal the input value. Apply the
// endpoint's document mask to its original path before returning the alias.
func fsMasked(r *request, names []string, value any) (any, error) {
	if r.s.Mask == nil {
		return nil, denied
	}
	doc := value
	path := append([]string{"documents", "fields"}, names...)
	for i := len(path) - 1; i >= 0; i-- {
		doc = obj{path[i]: doc}
	}
	data, e := r.s.Mask(r.ctx, raw(doc))
	if e != nil {
		return nil, e
	}
	var v any
	if decode(data, &v) != nil {
		return nil, malformed
	}
	for _, name := range path {
		var ok bool
		v, ok = object(v)[name]
		if !ok {
			return "‹masked›", nil
		}
	}
	return v, nil
}
func (s *firestore) aggregate(r *request, out obj) (obj, error) {
	var aggs []obj
	for _, a := range s.aggregates {
		def := obj{"field": obj{"fieldPath": a.field}}
		if a.op == "count" {
			def = obj{"upTo": strconv.FormatInt(a.upTo, 10)}
		}
		aggs = append(aggs, obj{"alias": a.alias, a.op: def})
	}
	body := obj{"structuredAggregationQuery": obj{"structuredQuery": s.query, "aggregations": aggs}}
	rows, e := s.stream(r, s.parent, "runAggregationQuery", body)
	if e != nil {
		return nil, e
	}
	var fields obj
	for _, row := range rows {
		if row["readTime"] != nil {
			out["readTime"] = row["readTime"]
		}
		if row["result"] != nil {
			if fields != nil {
				return nil, malformed
			}
			fields = object(at(row, "result", "aggregateFields"))
			if fields == nil {
				return nil, malformed
			}
		}
	}
	var results []obj
	for _, a := range s.aggregates {
		v := object(fields[a.alias])
		if fields == nil {
			v = obj{"integerValue": "0"}
			if a.op == "avg" {
				v = obj{"nullValue": nil}
			}
		}
		_, isNull := v["nullValue"]
		if len(v) != 1 || v["integerValue"] == nil && v["doubleValue"] == nil && !isNull {
			return nil, malformed
		}
		item := obj{"alias": a.alias, "op": a.op}
		value := s.plain(v, 1, r.limits.MaxCellChars)
		if a.op == "count" {
			n := num(v["integerValue"], -1)
			if n < 0 {
				return nil, malformed
			}
			item["upTo"] = a.upTo
			item["atLeast"] = n >= a.upTo
		} else {
			item["field"] = a.field
			value, e = fsMasked(r, a.names, value)
			if e != nil {
				return nil, e
			}
		}
		item["value"] = value
		results = append(results, item)
	}
	out["aggregations"] = results
	return out, nil
}
