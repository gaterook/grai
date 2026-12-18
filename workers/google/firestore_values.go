package google

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	fsDatabase = regexp.MustCompile("^([(]default[)]|[a-z][a-z0-9-]{2,61}[a-z0-9])$")
	fsReserved = regexp.MustCompile("^__.*__$")
	fsSimple   = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
	fsIndexID  = regexp.MustCompile("^[a-zA-Z0-9_-]{1,256}$")
)

func fsID(v string) bool {
	return v != "" && len(v) <= 1500 && v != "." && v != ".." && !strings.Contains(v, "/") && !fsReserved.MatchString(v) && strings.IndexFunc(v, unicode.IsControl) < 0
}
func fsPath(v string, document, root bool) (string, error) {
	if root && (v == "" || v == "/") {
		return "", nil
	}
	v = strings.TrimPrefix(v, "/")
	parts := strings.Split(v, "/")
	if (len(parts)%2 == 0) != document || len(parts) > 200 || len(v) > 6144 {
		return "", invalid
	}
	for _, p := range parts {
		if !fsID(p) {
			return "", invalid
		}
	}
	return v, nil
}
func fsURL(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, n := range parts {
		parts[i] = url.PathEscape(n)
	}
	return "/" + strings.Join(parts, "/")
}
func fsParent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}
func fsLast(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }
func fsQuote(name string) string {
	if fsSimple.MatchString(name) {
		return name
	}
	mark := string(rune(96))
	return mark + strings.NewReplacer("\\", "\\\\", mark, "\\"+mark).Replace(name) + mark
}
func fsField(path string) (string, []string, error) {
	if len(path) == 0 || len(path) > 1500 {
		return "", nil, invalid
	}
	if path == "__name__" {
		return path, []string{path}, nil
	}
	var names, encoded []string
	for i := 0; i < len(path); {
		var part string
		if path[i] == 96 {
			i++
			var b strings.Builder
			for i < len(path) && path[i] != 96 {
				if path[i] == '\\' {
					i++
					if i == len(path) || path[i] != 96 && path[i] != '\\' {
						return "", nil, invalid
					}
				}
				b.WriteByte(path[i])
				i++
			}
			if i >= len(path) {
				return "", nil, invalid
			}
			part = b.String()
			i++
		} else {
			j := i
			for i < len(path) && path[i] != '.' {
				i++
			}
			part = path[j:i]
			if !fsSimple.MatchString(part) {
				return "", nil, invalid
			}
		}
		if part == "" || fsReserved.MatchString(part) || strings.IndexFunc(part, unicode.IsControl) >= 0 {
			return "", nil, invalid
		}
		names = append(names, part)
		encoded = append(encoded, fsQuote(part))
		if i < len(path) {
			if path[i] != '.' || i+1 == len(path) {
				return "", nil, invalid
			}
			i++
		}
	}
	return strings.Join(encoded, "."), names, nil
}
func (s *firestore) allowed(p string, group bool) bool {
	if len(s.allow) == 0 {
		return true
	}
	for _, pat := range s.allow {
		if !strings.Contains(pat, "/") {
			if fsGlob(pat, fsLast(p)) {
				return true
			}
			continue
		}
		if group {
			continue
		}
		parts := strings.Split(p, "/")
		patterns := strings.Split(strings.TrimPrefix(pat, "/"), "/")
		reachable := make([]bool, len(parts)+1)
		reachable[0] = true
		for _, pattern := range patterns {
			if pattern == "**" {
				for i := 1; i < len(reachable); i++ {
					reachable[i] = reachable[i] || reachable[i-1]
				}
				continue
			}
			for i := len(parts); i > 0; i-- {
				reachable[i] = reachable[i-1] && fsGlob(pattern, parts[i-1])
			}
			reachable[0] = false
		}
		if reachable[len(parts)] {
			return true
		}
	}
	return false
}
func fsGlob(pattern, name string) bool {
	if pattern == name {
		return true
	}
	p := regexp.QuoteMeta(pattern)
	p = strings.ReplaceAll(p, "\\*", ".*")
	p = strings.ReplaceAll(p, "\\?", ".")
	ok, _ := regexp.MatchString("^"+p+"$", name)
	return ok
}
func (s *firestore) doc(path string) (string, error) {
	p, e := fsPath(path, true, false)
	if e != nil {
		return "", e
	}
	if !s.allowed(fsParent(p), false) {
		return "", denied
	}
	return p, nil
}
func (s *firestore) reference(name string) (string, error) {
	if strings.HasPrefix(name, "projects/") {
		if !strings.HasPrefix(name, s.docs+"/") {
			return "", denied
		}
		name = strings.TrimPrefix(name, s.docs+"/")
	}
	p, e := fsPath(name, true, false)
	if e != nil {
		return "", e
	}
	return s.docs + "/" + p, nil
}
func (s *firestore) fields(data obj, depth int) (obj, error) {
	if data == nil || depth > 20 {
		return nil, invalid
	}
	fields := obj{}
	for k, v := range data {
		if k == "" || len(k) > 1500 || fsReserved.MatchString(k) || strings.IndexFunc(k, unicode.IsControl) >= 0 {
			return nil, invalid
		}
		value, e := s.typed(v, depth, false)
		if e != nil {
			return nil, e
		}
		fields[k] = value
	}
	return fields, nil
}
func (s *firestore) typed(value any, depth int, inArray bool) (obj, error) {
	if depth > 20 {
		return nil, invalid
	}
	switch v := value.(type) {
	case nil:
		return obj{"nullValue": nil}, nil
	case bool:
		return obj{"booleanValue": v}, nil
	case string:
		return obj{"stringValue": v}, nil
	case json.Number:
		if n, e := v.Int64(); e == nil {
			return obj{"integerValue": strconv.FormatInt(n, 10)}, nil
		}
		if !strings.ContainsAny(v.String(), ".eE") {
			return nil, invalid
		}
		if _, e := v.Float64(); e != nil {
			return nil, invalid
		}
		return obj{"doubleValue": v}, nil
	case []any:
		if inArray {
			return nil, invalid
		}
		values := []obj{}
		for _, x := range v {
			t, e := s.typed(x, depth+1, true)
			if e != nil {
				return nil, e
			}
			values = append(values, t)
		}
		return obj{"arrayValue": obj{"values": values}}, nil
	case obj:
		if len(v) == 1 {
			for kind, x := range v {
				switch kind {
				case "nullValue":
					if x != nil && x != "NULL_VALUE" {
						return nil, invalid
					}
					return obj{kind: nil}, nil
				case "booleanValue":
					if _, ok := x.(bool); !ok {
						return nil, invalid
					}
					return v, nil
				case "stringValue":
					if _, ok := x.(string); !ok {
						return nil, invalid
					}
					return v, nil
				case "integerValue":
					n, e := strconv.ParseInt(fmt.Sprint(x), 10, 64)
					if e != nil {
						return nil, invalid
					}
					return obj{kind: strconv.FormatInt(n, 10)}, nil
				case "doubleValue":
					if _, ok := x.(json.Number); !ok && x != "NaN" && x != "Infinity" && x != "-Infinity" {
						return nil, invalid
					}
					return v, nil
				case "timestampValue":
					if _, e := time.Parse(time.RFC3339Nano, str(x)); e != nil {
						return nil, invalid
					}
					return v, nil
				case "bytesValue":
					if _, ok := x.(string); !ok {
						return nil, invalid
					}
					if _, e := base64.StdEncoding.DecodeString(str(x)); e != nil {
						return nil, invalid
					}
					return v, nil
				case "referenceValue":
					ref, e := s.reference(str(x))
					if e != nil {
						return nil, e
					}
					return obj{kind: ref}, nil
				case "geoPointValue":
					lat, e := strconv.ParseFloat(fmt.Sprint(at(x, "latitude")), 64)
					lon, e2 := strconv.ParseFloat(fmt.Sprint(at(x, "longitude")), 64)
					if e != nil || e2 != nil || !(lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
						return nil, invalid
					}
					return obj{kind: obj{"latitude": lat, "longitude": lon}}, nil
				case "arrayValue":
					a := array(at(x, "values"))
					if a == nil {
						return nil, invalid
					}
					return s.typed(a, depth, inArray)
				case "mapValue":
					data, e := s.fields(object(at(x, "fields")), depth+1)
					if e != nil {
						return nil, e
					}
					return obj{kind: obj{"fields": data}}, nil
				}
			}
		}
		data, e := s.fields(v, depth+1)
		if e != nil {
			return nil, e
		}
		return obj{"mapValue": obj{"fields": data}}, nil
	}
	return nil, invalid
}
func (s *firestore) plain(v obj, depth, limit int) any {
	if depth > 32 || len(v) != 1 {
		return nil
	}
	for k, x := range v {
		switch k {
		case "nullValue":
			return nil
		case "integerValue":
			return integer(x)
		case "stringValue":
			return clip(str(x), limit)
		case "referenceValue":
			return strings.TrimPrefix(str(x), s.docs+"/")
		case "bytesValue":
			return bytesValue(str(x))
		case "booleanValue", "timestampValue", "doubleValue", "geoPointValue":
			return x
		case "arrayValue":
			a := []any{}
			for _, item := range array(at(x, "values")) {
				a = append(a, s.plain(object(item), depth+1, limit))
			}
			return a
		case "mapValue":
			return s.plainFields(object(at(x, "fields")), depth+1, limit)
		}
	}
	return nil
}
func (s *firestore) plainFields(fields obj, depth, limit int) obj {
	data := obj{}
	for k, v := range fields {
		data[k] = s.plain(object(v), depth, limit)
	}
	return data
}
func (s *firestore) document(doc obj, limit int) (obj, error) {
	path, ok := strings.CutPrefix(str(doc["name"]), s.docs+"/")
	if !ok {
		return nil, denied
	}
	p, e := s.doc(path)
	if e != nil || p != path {
		return nil, denied
	}
	o := obj{"path": path, "id": fsLast(path), "fields": s.plainFields(object(doc["fields"]), 0, limit)}
	for _, k := range []string{"createTime", "updateTime"} {
		if doc[k] != nil {
			o[k] = doc[k]
		}
	}
	return o, nil
}
