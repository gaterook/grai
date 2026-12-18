package cassandra

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/worker"
	inf "gopkg.in/inf.v0"
)

var badValue = worker.PublicError("Bind values must match the statement markers and Cassandra column types.")

func short(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + fmt.Sprintf("…‹%d characters›", utf8.RuneCountInString(s))
}
func typeName(info gocql.TypeInfo) string {
	switch t := info.(type) {
	case gocql.CollectionType:
		if t.Key != nil {
			return "map<" + typeName(t.Key) + ", " + typeName(t.Elem) + ">"
		}
		kind := "list"
		if t.Type() == gocql.TypeSet {
			kind = "set"
		}
		return kind + "<" + typeName(t.Elem) + ">"
	case gocql.VectorType:
		return fmt.Sprintf("vector<%s, %d>", typeName(t.SubType), t.Dimensions)
	case gocql.TupleTypeInfo:
		var names []string
		for _, e := range t.Elems {
			names = append(names, typeName(e))
		}
		return "tuple<" + strings.Join(names, ", ") + ">"
	case gocql.UDTTypeInfo:
		return quote(t.Keyspace) + "." + quote(t.Name)
	}
	names := []string{"custom", "ascii", "bigint", "blob", "boolean", "counter", "decimal", "double", "float", "int", "text", "timestamp", "uuid", "text", "varint", "timeuuid", "inet", "date", "time", "smallint", "tinyint", "duration"}
	if i := int(info.Type()); i >= 0 && i < len(names) {
		return names[i]
	}
	return "unknown"
}

type encoded []byte

func (v encoded) MarshalCQL(gocql.TypeInfo) ([]byte, error) { return v, nil }
func encode(info gocql.TypeInfo, v any, depth int) (encoded, error) {
	if v == nil {
		return nil, nil
	}
	if depth > 16 {
		return nil, badValue
	}
	var buf bytes.Buffer
	part := func(typ gocql.TypeInfo, x any, optional bool) error {
		if x == nil && !optional {
			return badValue
		}
		data, err := encode(typ, x, depth+1)
		if err != nil {
			return badValue
		}
		size := len(data)
		if data == nil {
			size = -1
		}
		binary.Write(&buf, binary.BigEndian, int32(size))
		buf.Write(data)
		return nil
	}
	switch t := info.(type) {
	case gocql.CollectionType:
		items := arr(v)
		if t.Type() == gocql.TypeMap && obj(v) != nil {
			items = []any{}
			for k, item := range obj(v) {
				var key any = k
				if t.Key.Type() == gocql.TypeBoolean {
					b, err := strconv.ParseBool(k)
					if err != nil {
						return nil, badValue
					}
					key = b
				}
				items = append(items, []any{key, item})
			}
		}
		if items == nil {
			return nil, badValue
		}
		binary.Write(&buf, binary.BigEndian, int32(len(items)))
		for _, item := range items {
			if t.Key != nil {
				pair := arr(item)
				if len(pair) != 2 || part(t.Key, pair[0], false) != nil {
					return nil, badValue
				}
				item = pair[1]
			}
			if part(t.Elem, item, false) != nil {
				return nil, badValue
			}
		}
		return buf.Bytes(), nil
	case gocql.TupleTypeInfo:
		if len(arr(v)) != len(t.Elems) {
			return nil, badValue
		}
		for i, typ := range t.Elems {
			if part(typ, arr(v)[i], true) != nil {
				return nil, badValue
			}
		}
		return buf.Bytes(), nil
	case gocql.UDTTypeInfo:
		m := obj(v)
		if m == nil {
			return nil, badValue
		}
		seen := 0
		for _, f := range t.Elements {
			item, has := m[f.Name]
			if has {
				seen++
			}
			if part(f.Type, item, true) != nil {
				return nil, badValue
			}
		}
		if len(m) != seen {
			return nil, badValue
		}
		return buf.Bytes(), nil
	case gocql.VectorType:
		if len(arr(v)) != t.Dimensions {
			return nil, badValue
		}
		values := make([]any, t.Dimensions)
		for i, x := range arr(v) {
			data, err := encode(t.SubType, x, depth+1)
			if err != nil || data == nil {
				return nil, badValue
			}
			values[i] = data
		}
		return gocql.Marshal(info, values)
	}
	text := fmt.Sprint(v)
	var out any
	var err error
	switch info.Type() {
	case gocql.TypeText, gocql.TypeVarchar, gocql.TypeAscii:
		if _, ok := v.(string); !ok || !utf8.ValidString(text) || info.Type() == gocql.TypeAscii && len(text) != utf8.RuneCountInString(text) {
			return nil, badValue
		}
		out = text
	case gocql.TypeInt, gocql.TypeSmallInt, gocql.TypeTinyInt, gocql.TypeBigInt, gocql.TypeCounter:
		out, err = strconv.ParseInt(text, 10, 64)
	case gocql.TypeBoolean:
		if _, ok := v.(bool); !ok {
			return nil, badValue
		}
		out = v
	case gocql.TypeUUID, gocql.TypeTimeUUID:
		id, e := gocql.ParseUUID(text)
		if e != nil || info.Type() == gocql.TypeTimeUUID && id.Version() != 1 {
			return nil, badValue
		}
		out = id
	case gocql.TypeInet:
		ip := net.ParseIP(text)
		if ip == nil {
			return nil, badValue
		}
		out = ip
	case gocql.TypeBlob:
		if !strings.HasPrefix(text, "0x") {
			return nil, badValue
		}
		out, err = hex.DecodeString(text[2:])
	case gocql.TypeVarint:
		n, ok := new(big.Int).SetString(text, 10)
		if !ok {
			return nil, badValue
		}
		out = n
	case gocql.TypeDecimal:
		n, ok := new(inf.Dec).SetString(text)
		if !ok {
			return nil, badValue
		}
		out = n
	case gocql.TypeFloat, gocql.TypeDouble:
		if info.Type() == gocql.TypeFloat {
			f, e := strconv.ParseFloat(text, 32)
			out, err = float32(f), e
		} else {
			out, err = strconv.ParseFloat(text, 64)
		}
	case gocql.TypeDate:
		out, err = time.Parse(time.DateOnly, text)
	case gocql.TypeTime:
		var t time.Time
		t, err = time.Parse("15:04:05", text)
		if err != nil {
			t, err = time.Parse("15:04", text)
		}
		out = t.Sub(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC))
	case gocql.TypeTimestamp:
		if _, ok := v.(json.Number); ok {
			out, err = strconv.ParseInt(text, 10, 64)
		} else {
			out, err = time.Parse(time.RFC3339Nano, text)
		}
	case gocql.TypeDuration:
		out, err = duration(text)
	default:
		return nil, badValue
	}
	if err != nil {
		return nil, badValue
	}
	data, err := gocql.Marshal(info, out)
	if err != nil {
		return nil, badValue
	}
	return data, nil
}

var durationParts = regexp.MustCompile(`^([0-9]+)(mo|ms|us|ns|[ywdhms])`)
var isoDuration = regexp.MustCompile(`^P(([0-9]+)Y)?(([0-9]+)M)?(([0-9]+)W)?(([0-9]+)D)?(T(([0-9]+)H)?(([0-9]+)M)?(([0-9]+)S)?)?$`)

func duration(text string) (gocql.Duration, error) {
	negative := strings.HasPrefix(text, "-")
	text = strings.TrimPrefix(text, "-")
	if m := isoDuration.FindStringSubmatch(text); m != nil {
		text = ""
		for i, unit := range []string{"y", "mo", "w", "d", "h", "m", "s"} {
			idx := 2*i + 2
			if i >= 4 {
				idx++
			}
			if m[idx] != "" {
				text += m[idx] + unit
			}
		}
	}
	var d gocql.Duration
	if text == "" {
		return d, badValue
	}
	for text != "" {
		part := durationParts.FindStringSubmatch(text)
		if part == nil {
			return d, badValue
		}
		n, err := strconv.ParseInt(part[1], 10, 32)
		if err != nil {
			return d, badValue
		}
		switch part[2] {
		case "y", "mo":
			if part[2] == "y" {
				n *= 12
			}
			if n+int64(d.Months) > math.MaxInt32 {
				return d, badValue
			}
			d.Months += int32(n)
		case "w", "d":
			if part[2] == "w" {
				n *= 7
			}
			if n+int64(d.Days) > math.MaxInt32 {
				return d, badValue
			}
			d.Days += int32(n)
		default:
			elapsed, err := time.ParseDuration(part[0])
			if err != nil || elapsed.Nanoseconds() > math.MaxInt64-d.Nanoseconds {
				return d, badValue
			}
			d.Nanoseconds += elapsed.Nanoseconds()
		}
		text = text[len(part[0]):]
	}
	if negative {
		d.Months = -d.Months
		d.Days = -d.Days
		d.Nanoseconds = -d.Nanoseconds
	}
	return d, nil
}
func bind(columns []gocql.ColumnInfo, values any) ([]any, error) {
	positional, named := arr(values), obj(values)
	if named == nil && len(positional) != len(columns) {
		return nil, badValue
	}
	bound := make([]any, len(columns))
	used := map[string]bool{}
	for i, col := range columns {
		var value any
		if named != nil {
			v, ok := named[col.Name]
			if !ok {
				return nil, badValue
			}
			value = v
			used[col.Name] = true
		} else {
			value = positional[i]
		}
		data, err := encode(col.TypeInfo, value, 0)
		if err != nil {
			return nil, badValue
		}
		bound[i] = data
	}
	if len(used) != len(named) {
		return nil, badValue
	}
	return bound, nil
}

type cell struct {
	value any
	max   int
}

func (c *cell) UnmarshalCQL(info gocql.TypeInfo, data []byte) error {
	v, err := readValue(info, data, c.max, 0)
	c.value = v
	return err
}
func readValue(info gocql.TypeInfo, data []byte, limit, depth int) (any, error) {
	if data == nil {
		return nil, nil
	}
	if depth > 16 {
		return "…", nil
	}
	next := func(info gocql.TypeInfo) (any, error) {
		if len(data) < 4 {
			return nil, badValue
		}
		n := int(int32(binary.BigEndian.Uint32(data)))
		data = data[4:]
		if n < 0 {
			return nil, nil
		}
		if n > len(data) {
			return nil, badValue
		}
		item := data[:n]
		data = data[n:]
		return readValue(info, item, limit, depth+1)
	}
	switch t := info.(type) {
	case gocql.CollectionType:
		if len(data) < 4 {
			return nil, badValue
		}
		size := int(binary.BigEndian.Uint32(data))
		data = data[4:]
		rows := []any{}
		m := object{}
		complex := t.Key != nil && (t.Key.Type() == gocql.TypeBlob || t.Key.Type() >= gocql.TypeList || t.Key.Type() == gocql.TypeCustom)
		for i := 0; i < size; i++ {
			if i >= 10000 || limit <= 0 {
				if t.Key != nil && !complex {
					m["…"] = "‹more entries›"
				} else {
					rows = append(rows, "…‹more items›")
				}
				break
			}
			var key any
			var err error
			if t.Key != nil {
				key, err = next(t.Key)
				if err != nil {
					return nil, err
				}
			}
			v, err := next(t.Elem)
			if err != nil {
				return nil, err
			}
			if t.Key == nil {
				rows = append(rows, v)
			} else if complex {
				rows = append(rows, object{"key": key, "value": v})
			} else {
				m[fmt.Sprint(key)] = v
			}
			limit -= len(raw(v)) + len(raw(key))
		}
		if t.Key != nil && !complex {
			return m, nil
		}
		return rows, nil
	case gocql.UDTTypeInfo:
		out := object{}
		for _, field := range t.Elements {
			if len(data) == 0 {
				out[field.Name] = nil
				continue
			}
			v, err := next(field.Type)
			if err != nil {
				return nil, err
			}
			out[field.Name] = v
		}
		return out, nil
	case gocql.TupleTypeInfo:
		out := []any{}
		for _, elem := range t.Elems {
			v, err := next(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if info.Type() == gocql.TypeBlob {
		s := "0x" + hex.EncodeToString(data[:min(256, len(data))])
		if len(data) > 256 {
			s += fmt.Sprintf("…‹%d bytes›", len(data))
		}
		return s, nil
	}
	if info.Type() == gocql.TypeText || info.Type() == gocql.TypeAscii || info.Type() == gocql.TypeVarchar {
		if !utf8.Valid(data) {
			return "‹text that isn't UTF-8›", nil
		}
		s := string(data)
		if utf8.RuneCount(data) > limit {
			s = string([]rune(s)[:limit]) + fmt.Sprintf("…‹%d bytes›", len(data))
		}
		return s, nil
	}
	zero := reflect.TypeOf(info.Zero())
	if zero == nil {
		return nil, badValue
	}
	dest := reflect.New(zero)
	if err := gocql.Unmarshal(info, data, dest.Interface()); err != nil {
		return nil, err
	}
	value := dest.Elem().Interface()
	switch v := value.(type) {
	case int64:
		if v > 1<<53 || v < -(1<<53) {
			return fmt.Sprint(v), nil
		}
	case *big.Int:
		if v.IsInt64() && v.Int64() <= 1<<53 && v.Int64() >= -(1<<53) {
			return v.Int64(), nil
		}
		return short(v.String(), limit), nil
	case *inf.Dec:
		if v.Scale() > 10000 || v.Scale() < -10000 {
			return fmt.Sprintf("%se%d", v.UnscaledBig(), -int64(v.Scale())), nil
		}
		return short(v.String(), limit), nil
	case time.Time:
		if info.Type() == gocql.TypeDate {
			return v.UTC().Format(time.DateOnly), nil
		}
		return v.UTC().Format(time.RFC3339Nano), nil
	case time.Duration:
		return time.Unix(0, int64(v)).UTC().Format("15:04:05.999999999"), nil
	case net.IP:
		return v.String(), nil
	case gocql.UUID:
		return v.String(), nil
	case gocql.Duration:
		return fmt.Sprintf("%dmo%dd%dns", v.Months, v.Days, v.Nanoseconds), nil
	case float32:
		return real(float64(v)), nil
	case float64:
		return real(v), nil
	}
	return value, nil
}
func real(f float64) any {
	if math.IsNaN(f) {
		return "NaN"
	}
	if math.IsInf(f, 1) {
		return "Infinity"
	}
	if math.IsInf(f, -1) {
		return "-Infinity"
	}
	return f
}
