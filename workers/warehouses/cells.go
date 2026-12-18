package warehouses

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func clip(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	n := utf8.RuneCountInString(s)
	if n <= limit {
		return s
	}
	return fmt.Sprintf("%s…‹%d characters›", string([]rune(s)[:limit]), n)
}
func integer(s string) any {
	n, e := strconv.ParseInt(s, 10, 64)
	if e != nil || n > 9007199254740991 || n < -9007199254740991 {
		return s
	}
	return n
}
func binaryPreview(data []byte) string {
	out := "\\x" + hex.EncodeToString(data[:min(len(data), 256)])
	if len(data) > 256 {
		out += fmt.Sprintf("…‹%d bytes›", len(data))
	}
	return out
}

var stamp = regexp.MustCompile("^(-?[0-9]{4,}-[0-9]{2}-[0-9]{2}) ([0-9:]{8}(?:[.][0-9]+)?)(?: (.+))?$")

func timestamp(s string) string {
	m := stamp.FindStringSubmatch(s)
	if len(m) == 0 {
		return s
	}
	iso := m[1] + "T" + m[2]
	zone := m[3]
	switch zone {
	case "":
		return iso
	case "UTC", "Z":
		return iso + "Z"
	}
	if zone[0] == '-' || zone[0] == '+' {
		return iso + zone
	}
	if loc, e := time.LoadLocation(zone); e == nil {
		if tm, e := time.ParseInLocation("2006-01-02T15:04:05", iso, loc); e == nil {
			return iso + tm.Format("Z07:00")
		}
	}
	return s
}
func trinoCell(v any, col obj, maxChars int) any {
	signature := object(col["typeSignature"])
	if signature == nil {
		signature = obj{"rawType": col["type"]}
	}
	return trinoValue(v, signature, maxChars, 0)
}
func trinoValue(v any, sig obj, maxChars, depth int) any {
	if v == nil {
		return nil
	}
	if depth > 16 {
		return "…"
	}
	kind := str(sig["rawType"])
	sub := func(i int) obj {
		a := array(sig["arguments"])
		if i >= len(a) {
			return nil
		}
		return object(object(a[i])["value"])
	}
	switch kind {
	case "tinyint", "smallint", "integer", "bigint":
		return integer(fmt.Sprint(v))
	case "boolean":
		return strings.EqualFold(fmt.Sprint(v), "true")
	case "timestamp", "timestamp with time zone":
		return timestamp(str(v))
	case "varbinary", "hyperloglog", "p4hyperloglog", "qdigest", "tdigest", "setdigest":
		if b, err := base64.StdEncoding.DecodeString(str(v)); err == nil {
			return binaryPreview(b)
		}
	case "array":
		a := array(v)
		for i, x := range a {
			a[i] = trinoValue(x, sub(0), maxChars, depth+1)
		}
		return a
	case "row":
		if a := array(v); a != nil {
			named := obj{}
			for i, x := range a {
				f := sub(i)
				n := str(f["fieldName"])
				if n == "" {
					n = str(object(f["fieldName"])["name"])
				}
				a[i] = trinoValue(x, object(f["typeSignature"]), maxChars, depth+1)
				if n != "" {
					named[n] = a[i]
				}
			}
			if len(named) == len(a) {
				return named
			}
			return a
		}
	case "map":
		o := object(v)
		for k, x := range o {
			o[k] = trinoValue(x, sub(1), maxChars, depth+1)
		}
		return o
	}
	switch x := v.(type) {
	case string:
		return clip(x, maxChars)
	case json.Number:
		if !strings.ContainsAny(x.String(), ".eE") {
			return integer(x.String())
		}
	case obj, []any:
		return clip(string(raw(v)), maxChars)
	}
	return v
}
