// Package store validates the shared metadata filters and numeric vectors
// accepted by search and vector workers.
package store

import (
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type object = map[string]any
type rows = []object

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

func obj(v any) object { m, _ := v.(object); return m }
func arr(v any) []any  { a, _ := v.([]any); return a }
func integer(v any) bool {
	if n, ok := v.(json.Number); ok {
		_, err := n.Int64()
		return err == nil
	}
	return false
}
func validText(s string, n int) bool {
	return s != "" && utf8.RuneCountInString(s) <= n && !control.MatchString(s)
}
func ParseFilter(v any, valid func(Condition) bool) (*Condition, error) {
	if v == nil || obj(v) != nil && len(obj(v)) == 0 {
		return nil, nil
	}
	total := 0
	return parse(obj(v), 1, &total, valid)
}
func ValidVector(v any) bool {
	a := arr(v)
	if len(a) < 1 || len(a) > 20000 {
		return false
	}
	for _, n := range a {
		num, ok := n.(json.Number)
		if !ok {
			return false
		}
		if _, err := num.Float64(); err != nil {
			return false
		}
	}
	return true
}

// A checked tree is shared by reads, approval payloads and deletes. Backends
// render it into their own filter language, never interpolating raw filters.
type Condition struct {
	Field, Op string
	Value     any
	Children  []*Condition
}

func (n *Condition) Mongo() object {
	if n == nil {
		return nil
	}
	if n.Field != "" {
		return object{n.Field: object{n.Op: n.Value}}
	}
	nodes := rows{}
	for _, child := range n.Children {
		nodes = append(nodes, child.Mongo())
	}
	return object{n.Op: nodes}
}
func group(op string, children []*Condition) *Condition {
	if len(children) == 1 {
		return children[0]
	}
	return &Condition{Op: op, Children: children}
}
func Scalar(v any) string {
	switch x := v.(type) {
	case string:
		if utf8.RuneCountInString(x) <= 1024 && !control.MatchString(x) {
			return "text"
		}
	case bool:
		return "bool"
	case json.Number:
		if integer(x) {
			return "number"
		}
		if strings.ContainsAny(string(x), ".eE") {
			if _, err := x.Float64(); err == nil {
				return "number"
			}
		}
	}
	return ""
}
func validCondition(op string, v any) bool {
	switch op {
	case "$exists":
		_, ok := v.(bool)
		return ok
	case "$in", "$nin":
		values := arr(v)
		if len(values) == 0 || len(values) > 100 {
			return false
		}
		kind := Scalar(values[0])
		if kind == "" {
			return false
		}
		for _, x := range values {
			if Scalar(x) != kind {
				return false
			}
		}
		return true
	case "$eq", "$ne":
		return Scalar(v) != ""
	case "$gt", "$gte", "$lt", "$lte":
		return Scalar(v) == "text" || Scalar(v) == "number"
	}
	return false
}
func parse(m object, depth int, total *int, valid func(Condition) bool) (*Condition, error) {
	if depth > 6 || len(m) == 0 {
		return nil, errors.New("A filter is a nonempty object nested at most 6 levels.")
	}
	var all []*Condition
	for _, field := range slices.Sorted(maps.Keys(m)) {
		value := m[field]
		if field == "$and" || field == "$or" {
			if len(arr(value)) == 0 {
				return nil, errors.New("Expected a list of filters.")
			}
			var children []*Condition
			for _, sub := range arr(value) {
				child, err := parse(obj(sub), depth+1, total, valid)
				if err != nil {
					return nil, err
				}
				children = append(children, child)
			}
			all = append(all, group(field, children))
			continue
		}
		if !validText(field, 255) || strings.HasPrefix(field, "$") {
			return nil, errors.New("Invalid filter field.")
		}
		ops := obj(value)
		if ops == nil {
			ops = object{"$eq": value}
		}
		if len(ops) == 0 {
			return nil, errors.New("Empty filter condition.")
		}
		for _, op := range slices.Sorted(maps.Keys(ops)) {
			*total++
			if *total > 64 {
				return nil, errors.New("A filter has at most 64 conditions.")
			}
			n := Condition{Field: field, Op: op, Value: ops[op]}
			if !validCondition(op, n.Value) || !valid(n) {
				return nil, errors.New("Unsupported filter condition.")
			}
			all = append(all, &n)
		}
	}
	return group("$and", all), nil
}
