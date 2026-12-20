package cassandra

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/gaterook/grai/internal/worker"
	inf "gopkg.in/inf.v0"
)

var badValue = worker.PublicError("Bind values must match the statement markers and Cassandra column types.")

// badCell reports a cell whose bytes contradict the layout of its column type:
// a fixed-width value of another size, or items that run past the cell. No
// value Cassandra stores looks like that, so none of the answer is shown.
var badCell = worker.PublicError("Cassandra sent rows that do not match their column types.")

const (
	// maxNumber bounds the bytes of a varint or decimal that GRAI prints in
	// digits: 1 KiB is about 2,466 digits. Printing costs time that grows
	// faster than the size, so a larger number shows its size instead.
	maxNumber = 1024
	// maxWidth is more bytes than any cell holds. A vector element this wide
	// never matches its cell, so the vector is refused instead of its width
	// overflowing.
	maxWidth = 1 << 40
)

// short cuts s after n characters, counted as utf8 counts them, and states how
// many s holds; n of 0 or less keeps all of s. It copies only the characters it
// keeps: converting all of s to runes would take four bytes for each of them.
func short(s string, n int) string {
	if n <= 0 {
		return s
	}
	kept := 0
	for i := range s {
		if kept == n {
			return s[:i] + fmt.Sprintf("…‹%d characters›", utf8.RuneCountInString(s))
		}
		kept++
	}
	return s
}

// prefix returns the length in bytes of the first n characters of data, or
// len(data) when data holds no more than n. It walks only those characters.
func prefix(data []byte, n int) int {
	end := 0
	for ; n > 0 && end < len(data); n-- {
		_, size := utf8.DecodeRune(data[end:])
		end += size
	}
	return end
}

// maxTypeName bounds the bytes of a column type's name, as the cell limit
// bounds a value. A tuple carries up to 65,535 elements and tuples nest, and a
// UDT's keyspace and name can each be 65,535 bytes long: unbounded, the name
// of a type of 16 MiB took 836 MiB to write.
const maxTypeName = 4096

// typeName writes a column type at depth as CQL does, down to the depth that
// readValue decodes: a type nested deeper shows as …. Once the name passes
// maxTypeName bytes, the elements left in a tuple show as a count of them and
// any other type as …, so that a name takes at most that, one more type name
// and the ends of the open levels, whatever the metadata holds. The name is
// written once into one buffer: a level that copied the names of the levels
// below it would cost the size of the name for each level.
func typeName(info gocql.TypeInfo, depth int) string {
	var b strings.Builder
	writeType(&b, info, depth)
	return b.String()
}

// plainReserved are the reserved words as a plain name, in lower case, spells
// them.
var plainReserved = strings.Fields(strings.ToLower(reserved))

var scalarNames = []string{"custom", "ascii", "bigint", "blob", "boolean", "counter", "decimal", "double", "float", "int", "text", "timestamp", "uuid", "text", "varint", "timeuuid", "inet", "date", "time", "smallint", "tinyint", "duration"}

func writeType(b *strings.Builder, info gocql.TypeInfo, depth int) {
	if depth > 16 || b.Len() > maxTypeName {
		b.WriteString("…")
		return
	}
	switch t := info.(type) {
	case gocql.CollectionType:
		switch {
		case t.Key != nil:
			b.WriteString("map<")
			writeType(b, t.Key, depth+1)
			b.WriteString(", ")
		case t.Type() == gocql.TypeSet:
			b.WriteString("set<")
		default:
			b.WriteString("list<")
		}
		writeType(b, t.Elem, depth+1)
		b.WriteString(">")
	case gocql.VectorType:
		b.WriteString("vector<")
		writeType(b, t.SubType, depth+1)
		fmt.Fprintf(b, ", %d>", t.Dimensions)
	case gocql.TupleTypeInfo:
		b.WriteString("tuple<")
		for i, e := range t.Elems {
			if i > 0 {
				b.WriteString(", ")
			}
			if b.Len() > maxTypeName {
				b.WriteString("…" + more(len(t.Elems)-i, "element", "elements"))
				break
			}
			writeType(b, e, depth+1)
		}
		b.WriteString(">")
	case gocql.UDTTypeInfo:
		if writeName(b, t.Keyspace) {
			b.WriteString(".")
			writeName(b, t.Name)
		}
	default:
		if i := int(info.Type()); i >= 0 && i < len(scalarNames) {
			b.WriteString(scalarNames[i])
		} else {
			b.WriteString("unknown")
		}
	}
}

// writeName writes a keyspace or type name as quote does, but cut like a type
// once the name passes maxTypeName bytes, and reports whether it wrote the
// whole name. A UDT can stand in every leaf of a type, so a name that held all
// of them would take up to 128 KiB for each. It compares a name with the
// reserved words as a plain name spells them, which copies nothing: quote
// copies the name and the words for every leaf, 644 KiB for a type of 12 KB.
func writeName(b *strings.Builder, s string) bool {
	quoted := !plain.MatchString(s) || slices.Contains(plainReserved, s)
	if quoted {
		b.WriteByte('"')
	}
	for i := 0; i < len(s); {
		if b.Len() > maxTypeName {
			b.WriteString("…")
			return false
		}
		_, n := utf8.DecodeRuneInString(s[i:])
		if s[i] == '"' {
			b.WriteByte('"')
		}
		b.WriteString(s[i : i+n])
		i += n
	}
	if quoted {
		b.WriteByte('"')
	}
	return true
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

// cell decodes one value of a row into value, up to max characters, and spends
// what it decodes from row, which its row shares; once row is spent, it leaves
// the value undecoded.
type cell struct {
	value any
	max   int
	row   *decoding
}

func (c *cell) UnmarshalCQL(info gocql.TypeInfo, data []byte) error {
	if c.row.spent() {
		c.value = skipped{}
		return nil
	}
	var r reader
	v, err := r.read(info, data, c.max, 0)
	c.value = v
	c.row.spend(v, r.values)
	return err
}

// skipped stands for a cell that its row left undecoded, having spent what it
// may take: the row is cut before it, or refused.
type skipped struct{}

// reader decodes a value and counts the values it decodes, those nested in it
// included, whether shown or not, nulls too, and the names of UDT fields:
// each takes a slot in what holds it, and the entries of a map that repeat a
// key are decoded and replaced.
type reader struct{ values int }

func readValue(info gocql.TypeInfo, data []byte, limit, depth int) (any, error) {
	var r reader
	return r.read(info, data, limit, depth)
}
func (r *reader) read(info gocql.TypeInfo, data []byte, limit, depth int) (any, error) {
	if data == nil {
		return nil, nil
	}
	r.values++
	if depth > 16 {
		return "…", nil
	}
	next := func(info gocql.TypeInfo) (any, error) {
		if len(data) < 4 {
			return nil, badCell
		}
		n := int(int32(binary.BigEndian.Uint32(data)))
		data = data[4:]
		if n < 0 {
			r.values++
			return nil, nil
		}
		if n > len(data) {
			return nil, badCell
		}
		item := data[:n]
		data = data[n:]
		return r.read(info, item, limit, depth+1)
	}
	switch t := info.(type) {
	case gocql.VectorType:
		return r.vector(t, data, limit, depth)
	case gocql.CollectionType:
		if len(data) < 4 {
			return nil, badCell
		}
		size := int(binary.BigEndian.Uint32(data))
		data = data[4:]
		rows := []any{}
		m := object{}
		complex := t.Key != nil && (t.Key.Type() == gocql.TypeBlob || t.Key.Type() >= gocql.TypeList || t.Key.Type() == gocql.TypeCustom)
		for i := 0; i < size; i++ {
			if i >= 10000 || limit <= 0 {
				// The marker counts the items it stands for, so their
				// bytes must be there, as those of the items shown.
				fields := size - i
				if t.Key != nil {
					fields *= 2
				}
				if !holds(data, fields, false) {
					return nil, badCell
				}
				if t.Key != nil && !complex {
					m["…"] = more(size-i, "entry", "entries")
				} else {
					rows = append(rows, "…"+more(size-i, "item", "items"))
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
			limit -= spent(v, limit)
			if t.Key != nil {
				limit -= spent(key, limit)
			}
		}
		if t.Key != nil && !complex {
			return m, nil
		}
		return rows, nil
	case gocql.UDTTypeInfo:
		if len(data) == 0 {
			// Cassandra stores a value of no bytes, which is neither null
			// nor a value whose fields are all null.
			return "‹empty›", nil
		}
		// The fields share the cell limit, as the items of a collection do:
		// a UDT can have thousands of fields, each as large as the limit.
		out := object{}
		for i, field := range t.Elements {
			if limit <= 0 {
				left := len(t.Elements) - i
				if !holds(data, left, true) {
					return nil, badCell
				}
				out["…"] = more(left, "field", "fields")
				break
			}
			// A value written before fields were added to its type ends
			// early: the fields it lacks are null.
			var v any
			if len(data) > 0 {
				var err error
				if v, err = next(field.Type); err != nil {
					return nil, err
				}
			} else {
				r.values++
			}
			// The name takes the key of the field's entry, as a key does in
			// a map.
			r.values++
			out[field.Name] = v
			limit -= spent(v, limit) + spent(field.Name, limit)
		}
		return out, nil
	case gocql.TupleTypeInfo:
		out := []any{}
		for i, elem := range t.Elems {
			if limit <= 0 {
				left := len(t.Elems) - i
				if !holds(data, left, false) {
					return nil, badCell
				}
				out = append(out, "…"+more(left, "element", "elements"))
				break
			}
			v, err := next(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			limit -= spent(v, limit)
		}
		return out, nil
	}
	if info.Type() == gocql.TypeBlob {
		return blob(data), nil
	}
	if info.Type() == gocql.TypeText || info.Type() == gocql.TypeAscii || info.Type() == gocql.TypeVarchar {
		if !utf8.Valid(data) {
			return "‹text that isn't UTF-8›", nil
		}
		// Copy only the characters shown. A cell can fill most of a 256 MiB
		// frame, and converted whole to runes it would take four times that.
		if end := prefix(data, limit); end < len(data) {
			return string(data[:end]) + fmt.Sprintf("…‹%d bytes›", len(data)), nil
		}
		return string(data), nil
	}
	if len(data) == 0 {
		// Cassandra stores an empty value of the other types too, for
		// example after blobAsInt(0x). It is neither null nor zero, which is
		// what the driver would read, or refuse for a decimal.
		return "‹empty›", nil
	}
	if (info.Type() == gocql.TypeVarint || info.Type() == gocql.TypeDecimal) && len(data) > maxNumber {
		return fmt.Sprintf("‹%s of %d bytes›", typeName(info, depth), len(data)), nil
	}
	zero := reflect.TypeOf(info.Zero())
	if zero == nil {
		return nil, badCell
	}
	dest := reflect.New(zero)
	if err := gocql.Unmarshal(info, data, dest.Interface()); err != nil {
		return nil, badCell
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
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return real(float64(v)), nil
		}
		// encoding/json prints a float32 in its shortest 32-bit form, 0.1 as
		// 0.1; widened to float64 it would print 0.10000000149011612.
		return v, nil
	case float64:
		return real(v), nil
	}
	return value, nil
}

// blob shows the first 256 bytes of a value in hex.
func blob(data []byte) string {
	s := "0x" + hex.EncodeToString(data[:min(256, len(data))])
	if len(data) > 256 {
		s += fmt.Sprintf("…‹%d bytes›", len(data))
	}
	return s
}

// vector decodes a vector cell. Elements of a fixed-width type fill exactly
// dims x width bytes, and the others are dims values that each start with
// their length as an unsigned vint and together fill the cell. The layout is
// checked before any element is decoded, so an announced dimension costs
// nothing until its bytes are there, and the cell bounds the dimensions: every
// element takes at least one byte. Like a collection, the result stops after
// 10,000 items or once it passes the cell limit, with a count of the rest.
func (r *reader) vector(t gocql.VectorType, data []byte, limit, depth int) (any, error) {
	dims := t.Dimensions
	if dims < 1 {
		return nil, badCell
	}
	width := elementSize(t.SubType)
	// Division, not dims x width, which a large dimension would overflow.
	if width > 0 && (len(data)%width != 0 || len(data)/width != dims) {
		return nil, badCell
	}
	if width == 0 {
		rest := data
		for range dims {
			n, w := uvint(rest)
			if w == 0 || n > uint64(len(rest)-w) {
				return nil, badCell
			}
			rest = rest[w+int(n):]
		}
		if len(rest) != 0 {
			return nil, badCell
		}
	}
	out := []any{}
	for i := range dims {
		if i >= 10000 || limit <= 0 {
			out = append(out, "…"+more(dims-i, "item", "items"))
			break
		}
		var item []byte
		if width > 0 {
			item, data = data[:width], data[width:]
		} else {
			n, w := uvint(data)
			item, data = data[w:w+int(n)], data[w+int(n):]
		}
		v, err := r.read(t.SubType, item, limit, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		limit -= spent(v, limit)
	}
	return out, nil
}

// spent returns what v takes of the cell limit left, which counts characters
// as MaxCellChars does: the characters of the core's writing of v, which the
// model receives, or a count past limit once it is sure to pass it.
func spent(v any, limit int) int {
	m := unbounded()
	m.maxRunes = int64(limit)
	m.value(v)
	return int(m.runes)
}

// elementSize returns the size of every element of a vector of info, or 0 when
// the elements have no fixed size: each carries its length, or info is a vector
// with fewer than one dimension, which reader.vector then refuses. Like the
// driver, it treats bigint, boolean, timestamp, double, float, int, timeuuid and
// uuid, and vectors of them, as fixed width.
func elementSize(info gocql.TypeInfo) int {
	switch info.Type() {
	case gocql.TypeBoolean:
		return 1
	case gocql.TypeInt, gocql.TypeFloat:
		return 4
	case gocql.TypeBigInt, gocql.TypeTimestamp, gocql.TypeDouble:
		return 8
	case gocql.TypeUUID, gocql.TypeTimeUUID:
		return 16
	}
	if v, ok := info.(gocql.VectorType); ok {
		sub := elementSize(v.SubType)
		if sub == 0 || v.Dimensions < 1 {
			return 0
		}
		// Saturate instead of overflowing.
		if v.Dimensions > maxWidth/sub {
			return maxWidth
		}
		return sub * v.Dimensions
	}
	return 0
}

// holds reports whether data holds n more values that each start with their
// length as a 4-byte int, a negative length marking a null. With early, data
// may end before them, as a UDT value written before fields were added to its
// type does.
func holds(data []byte, n int, early bool) bool {
	// Every value takes at least its 4-byte length, so the loop ends with
	// the data whatever n announces.
	for range n {
		if early && len(data) == 0 {
			return true
		}
		if len(data) < 4 {
			return false
		}
		size := int(int32(binary.BigEndian.Uint32(data)))
		data = data[4:]
		if size > len(data) {
			return false
		}
		data = data[max(size, 0):]
	}
	return true
}

// more counts what a cut leaves out, as ‹1 more item› or ‹46 more items›.
func more(n int, one, many string) string {
	if n == 1 {
		return "‹1 more " + one + "›"
	}
	return fmt.Sprintf("‹%d more %s›", n, many)
}

// uvint reads an unsigned vint as the driver does: the leading one bits of the
// first byte count the bytes that follow. It returns the value and the bytes
// it took, or 0 bytes when data is too short.
func uvint(data []byte) (uint64, int) {
	if len(data) == 0 {
		return 0, 0
	}
	extra := bits.LeadingZeros8(^data[0])
	if len(data) <= extra {
		return 0, 0
	}
	v := uint64(data[0] & (0xff >> extra))
	for _, b := range data[1 : extra+1] {
		v = v<<8 | uint64(b)
	}
	return v, extra + 1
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
