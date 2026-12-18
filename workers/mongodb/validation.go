package mongodb

import (
	"bytes"
	"encoding/json"
	"go.mongodb.org/mongo-driver/v2/bson"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

func validCollection(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 255 && !strings.ContainsAny(name, "$\x00") && !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".")
}
func system(db string) bool { return db == "admin" || db == "local" || db == "config" }
func (s settings) allowed(db, col string) bool {
	if !dbPattern.MatchString(db) || len(s.Connection.Databases) > 0 && !slices.Contains(s.Connection.Databases, db) {
		return false
	}
	sys := strings.HasPrefix(col, "system.")
	if len(s.Advanced.NamespaceAllowlist) == 0 {
		return !system(db) && !sys
	}
	for _, entry := range s.Advanced.NamespaceAllowlist {
		d, c, _ := strings.Cut(entry, ".")
		if d == db && (col == "" || c == "*" && !sys || c == col) {
			return true
		}
	}
	return false
}
func d(k string, v any) bson.D               { return bson.D{{Key: k, Value: v}} }
func add(doc bson.D, k string, v any) bson.D { return append(doc, bson.E{Key: k, Value: v}) }
func get(x any, key string) any {
	doc, _ := x.(bson.D)
	for _, e := range doc {
		if e.Key == key {
			return e.Value
		}
	}
	return nil
}
func str(x any) string { s, _ := x.(string); return s }
func first(x any) any {
	a, _ := x.(bson.A)
	if len(a) > 0 {
		return a[0]
	}
	return nil
}
func number(x any) int64 {
	switch n := x.(type) {
	case int:
		return int64(n)
	case int32:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	}
	return 0
}

// The lexer handles shell literals in string arguments without evaluating
// JavaScript. Quoted contents are never searched for constructor names.
var literal = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|(?:ObjectId|ISODate|NumberLong|NumberInt|NumberDecimal|NumberDouble)\s*\(\s*(?:"[^"\\]*"|'[^'\\]*'|[-+.0-9eE]+)\s*\)|[a-zA-Z_$][a-zA-Z0-9_.$]*\s*:`)

func shellJSON(raw []byte) []byte {
	return literal.ReplaceAllFunc(raw, func(part []byte) []byte {
		t := string(part)
		if t[0] == '"' {
			return part
		}
		if t[0] == '\'' {
			s := strings.ReplaceAll(t[1:len(t)-1], `\'`, "'")
			return []byte(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`)
		}
		if strings.HasSuffix(t, ":") {
			return []byte(`"` + strings.TrimSpace(t[:len(t)-1]) + `":`)
		}
		name, arg, _ := strings.Cut(t, "(")
		key := map[string]string{"ObjectId": "$oid", "ISODate": "$date", "NumberLong": "$numberLong", "NumberInt": "$numberInt", "NumberDecimal": "$numberDecimal", "NumberDouble": "$numberDouble"}[strings.TrimSpace(name)]
		data, _ := json.Marshal(map[string]string{key: strings.Trim(strings.TrimSpace(arg[:len(arg)-1]), "'\"")})
		return data
	})
}

func present(raw json.RawMessage) bool { return len(raw) > 0 && !bytes.Equal(raw, []byte("null")) }
func decode(raw json.RawMessage, limit int) (any, string) {
	if !present(raw) {
		return bson.D{}, ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, "bad-argument"
		}
		raw = []byte(s)
		if !json.Valid(raw) {
			raw = shellJSON(raw)
		}
	}
	if utf8.RuneCount(raw) > limit || !json.Valid(raw) {
		return nil, "bad-argument"
	}
	tok := json.NewDecoder(bytes.NewReader(raw))
	tok.UseNumber()
	depth := 0
	for {
		t, e := tok.Token()
		if e != nil {
			break
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth > 64 {
			return nil, "bad-argument"
		}
	}
	var doc bson.D
	if bson.UnmarshalExtJSON(append(append([]byte(`{"v":`), raw...), '}'), false, &doc) != nil {
		return nil, "bad-argument"
	}
	value := get(doc, "v")
	switch value.(type) {
	case bson.D, bson.A:
	default:
		return nil, "bad-argument"
	}
	return value, scan(value, false)
}

func scan(value any, operators bool) string {
	switch x := value.(type) {
	case bson.D:
		seen := map[string]bool{}
		for _, e := range x {
			if seen[e.Key] || strings.ContainsRune(e.Key, 0) {
				return "bad-argument"
			}
			seen[e.Key] = true
			if operators {
				switch e.Key {
				case "$out", "$merge":
					return "write-stage"
				case "$where", "$function", "$accumulator", "$_internalJsEmit", "$_internalJsReduce":
					return "server-js"
				}
				if strings.HasPrefix(e.Key, "$_") {
					return "internal-operator"
				}
			}
			if r := scan(e.Value, operators); r != "" {
				return r
			}
		}
	case bson.A:
		for _, item := range x {
			if r := scan(item, operators); r != "" {
				return r
			}
		}
	}
	return ""
}

var stages = strings.Fields("$addFields $set $bucket $bucketAuto $count $densify $documents $facet $fill $geoNear $graphLookup $group $limit $lookup $match $project $unset $redact $replaceRoot $replaceWith $sample $setWindowFields $skip $sort $sortByCount $unionWith $unwind $rankFusion $score $scoreFusion $search $searchMeta $vectorSearch $collStats $indexStats $listSearchIndexes")
var updateStages = strings.Fields("$addFields $set $project $unset $replaceRoot $replaceWith")
var updateOperators = strings.Fields("$currentDate $inc $min $max $mul $rename $set $setOnInsert $unset $addToSet $pop $pull $push $pullAll $bit")

func (s settings) pipeline(db string, value any, depth int, update bool) string {
	pipe, ok := value.(bson.A)
	if !ok || depth > 8 || depth == 0 && (len(pipe) == 0 || len(pipe) > 50) {
		return "bad-stage"
	}
	for _, item := range pipe {
		stage, _ := item.(bson.D)
		if len(stage) != 1 {
			return "bad-stage"
		}
		name, body := stage[0].Key, stage[0].Value
		if !slices.Contains(stages, name) || update && !slices.Contains(updateStages, name) {
			return "stage-not-allowed"
		}
		switch name {
		case "$lookup", "$graphLookup", "$unionWith":
			from := get(body, "from")
			if name == "$unionWith" {
				from = get(body, "coll")
				if _, ok := body.(string); ok {
					from = body
				}
			}
			if get(body, "db") != nil || from != nil && (!validCollection(str(from)) || !s.allowed(db, str(from))) {
				return "namespace-not-allowed"
			}
			if sub := get(body, "pipeline"); sub != nil {
				if r := s.pipeline(db, sub, depth+1, false); r != "" {
					return r
				}
			}
		case "$facet", "$rankFusion", "$scoreFusion":
			if name != "$facet" {
				body = get(get(body, "input"), "pipelines")
			}
			set, ok := body.(bson.D)
			if !ok {
				return "bad-stage"
			}
			for _, sub := range set {
				if r := s.pipeline(db, sub.Value, depth+1, false); r != "" {
					return r
				}
			}
		}
	}
	return ""
}

var field = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

func validSchema(x any, depth int) bool {
	doc, ok := x.(bson.D)
	if !ok || depth > 12 {
		return false
	}
	for _, e := range doc {
		switch e.Key {
		case "bsonType":
			if !slices.Contains(strings.Fields("object array string int long double decimal bool date objectId null binData timestamp"), str(e.Value)) {
				return false
			}
		case "additionalProperties":
			if _, ok := e.Value.(bool); !ok {
				return false
			}
		case "items":
			if !validSchema(e.Value, depth+1) {
				return false
			}
		case "properties":
			props, ok := e.Value.(bson.D)
			if !ok || len(props) > 128 {
				return false
			}
			for _, p := range props {
				if !field.MatchString(p.Key) || !validSchema(p.Value, depth+1) {
					return false
				}
			}
		case "required":
			names, ok := e.Value.(bson.A)
			if !ok || len(names) > 128 {
				return false
			}
			for _, v := range names {
				if !field.MatchString(str(v)) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
func validSeries(doc bson.D) bool {
	if !field.MatchString(str(get(doc, "timeField"))) {
		return false
	}
	for _, e := range doc {
		switch e.Key {
		case "timeField":
		case "metaField":
			if !field.MatchString(str(e.Value)) || e.Value == get(doc, "timeField") {
				return false
			}
		case "granularity":
			switch str(e.Value) {
			case "seconds", "minutes", "hours":
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}
