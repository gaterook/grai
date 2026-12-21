package neo4j

// The guard reads each message as neo4j-go-driver v6.4.0's hydrator
// (internal/bolt/hydrator.go) will: the same values in the same order, with
// the type the hydrator reads at each position. The hydrator takes a list or
// map length from whatever marker it finds, reads fixed fields whatever a
// structure's size says, and goes on after an error with the bytes it did not
// consume. So the guard refuses any marker other than the one the hydrator
// expects, any structure whose size or fields differ from what the
// negotiated version reads, and anything the hydrator would reject, before
// the driver sees the message. Each value also charges the heap the hydrator
// builds for it (TestCostModel measures it), so a count alone can refuse.

import (
	"encoding/binary"

	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

const (
	msgSuccess = 0x70
	msgRecord  = 0x71
	msgIgnored = 0x7E
	msgFailure = 0x7F
	// maxKey is the longest key the hydrator looks for: contains-system-updates.
	maxKey = 32
	// The heap the driver builds for each notification and status map, beyond
	// the map itself, as TestCostModel measures it.
	notificationCost = 128
	statusCost       = 512
	// slotCost is the heap of one value in a list: an interface, and a share
	// of the size class the list rounds up to.
	slotCost = 18
)

// message mirrors hydrate: one structure, SUCCESS, IGNORED, FAILURE or RECORD.
func (c *conn) message() {
	c.factor = 2
	c.next()
	if c.m < 0xB0 || c.m > 0xBF {
		c.refuse(errBolt)
	}
	size := int(c.m & 0x0F)
	tag := c.byte()
	switch tag {
	case msgSuccess:
		c.want(size, 1)
		c.successMap()
		if !c.answered && c.major == 4 && c.minor >= 3 {
			c.utc = c.patch
		}
	case msgIgnored:
		c.want(size, 0)
	case msgFailure:
		c.want(size, 1)
		c.next()
		c.failure(1)
	case msgRecord:
		c.factor = 1
		c.want(size, 1)
		c.next()
		c.charge(32)
		c.array(1)
	default:
		c.refuse(errBolt)
	}
	c.answered = true
	c.patch = false
}

func (c *conn) want(size, fields int) {
	if size != fields {
		c.refuse(errBolt)
	}
}

// next reads the marker of the next value, as Unpacker.Next does.
func (c *conn) next() { c.m = c.byte() }

// integer mirrors Unpacker.Int for the markers that hold an int.
func (c *conn) integer() int64 {
	switch m := c.m; {
	case m < 0x80:
		return int64(m)
	case m >= 0xF0:
		return int64(int8(m))
	case m == 0xC8:
		return int64(int8(c.small(1)[0]))
	case m == 0xC9:
		return int64(int16(binary.BigEndian.Uint16(c.small(2))))
	case m == 0xCA:
		return int64(int32(binary.BigEndian.Uint32(c.small(4))))
	case m == 0xCB:
		return int64(binary.BigEndian.Uint64(c.small(8)))
	}
	c.refuse(errBolt)
	return 0
}

// float mirrors Unpacker.Float, which reads eight bytes after any marker.
func (c *conn) float() {
	if c.m != 0xC1 {
		c.refuse(errBolt)
	}
	c.skip(8)
}

// boolean mirrors Unpacker.Bool.
func (c *conn) boolean() {
	if c.m != 0xC2 && c.m != 0xC3 {
		c.refuse(errBolt)
	}
}

// size reads the big-endian length of width bytes that follows a marker.
func (c *conn) size(width int) int {
	b := c.small(width)
	switch width {
	case 1:
		return int(b[0])
	case 2:
		return int(binary.BigEndian.Uint16(b))
	}
	return int(binary.BigEndian.Uint32(b))
}

// length returns the size of a string (base 0x80, wide 0xD0), list (0x90,
// 0xD4), map (0xA0, 0xD8) or byte array (no tiny form, 0xCC) and refuses
// any other marker, which the hydrator's Len would misread.
func (c *conn) length(tiny, wide byte) int {
	switch m := c.m; {
	case tiny != 0 && m&0xF0 == tiny:
		return int(m & 0x0F)
	case m >= wide && m <= wide+2:
		return c.size(1 << (m - wide))
	}
	c.refuse(errBolt)
	return 0
}

// text mirrors Unpacker.String for a value the guard does not inspect.
func (c *conn) text() { c.blob(c.length(0x80, 0xD0)) }

// blob passes the n bytes of a string or byte array that the driver copies.
func (c *conn) blob(n int) {
	if n > maxCallRead {
		c.refuse(errTooMuch)
	}
	c.charge(32 + int64(n) + int64(n)/4)
	c.skip(n)
}

// key reads a map key: its bytes if it may be one the hydrator looks for.
func (c *conn) key() []byte {
	c.next()
	n := c.length(0x80, 0xD0)
	c.charge(8 + int64(n) + int64(n)/4)
	if n > maxKey {
		c.skip(n)
		return nil
	}
	return c.small(n)
}

// strings mirrors hydrator.strings: a list of strings.
func (c *conn) strings() {
	n := c.length(0x90, 0xD4)
	c.charge(slotCost * int64(n))
	for ; n > 0; n-- {
		c.next()
		c.text()
	}
}

// array mirrors hydrator.array and record: a list of values.
func (c *conn) array(depth int) {
	n := c.length(0x90, 0xD4)
	c.charge(32 + slotCost*int64(n))
	for ; n > 0; n-- {
		c.next()
		c.value(depth + 1)
	}
}

// amap mirrors hydrator.amap: a map of string keys to values.
func (c *conn) amap(depth int) {
	n := c.mapSize()
	for ; n > 0; n-- {
		c.key()
		c.next()
		c.value(depth + 1)
	}
}

// mapSize reads a map's size and charges the map: one group of eight
// entries, then a table that grows by doubling, at most 80 bytes an entry.
func (c *conn) mapSize() int {
	n := c.length(0xA0, 0xD8)
	switch {
	case n == 0:
		c.charge(64)
	case n <= 8:
		c.charge(352)
	default:
		c.charge(160 + 80*int64(n))
	}
	return n
}

// value mirrors hydrator.value.
func (c *conn) value(depth int) {
	if depth > jsonbudget.MaxDepth {
		c.refuse(jsonbudget.ErrTooDeep)
	}
	switch m := c.m; {
	case m < 0x80 || m >= 0xF0 || m >= 0xC8 && m <= 0xCB:
		c.integer()
		c.charge(8)
	case m == 0xC1:
		c.float()
		c.charge(8)
	case m&0xF0 == 0x80 || m >= 0xD0 && m <= 0xD2:
		c.text()
	case m&0xF0 == 0x90 || m >= 0xD4 && m <= 0xD6:
		c.array(depth)
	case m&0xF0 == 0xA0 || m >= 0xD8 && m <= 0xDA:
		c.amap(depth)
	case m&0xF0 == 0xB0:
		c.structure(int(m&0x0F), c.byte(), depth)
	case m >= 0xCC && m <= 0xCE:
		c.blob(c.length(0, 0xCC))
	case m == 0xE0:
		if !c.uuid {
			c.refuse(errBolt) // rejected before Bolt 6.1, its 16 bytes left unread
		}
		c.charge(24)
		c.skip(16)
	case m == 0xC0 || m == 0xC2 || m == 0xC3:
	default:
		c.refuse(errBolt)
	}
}

// field reads the next field of a structure with the given reader.
func (c *conn) field(read func()) {
	c.next()
	read()
}

// structure mirrors the structures hydrator.value knows, with the fields
// each reads for the negotiated version.
func (c *conn) structure(size int, tag byte, depth int) {
	props := func() { c.amap(depth + 1) }
	switch tag {
	case 'N':
		c.node(size, depth)
		return
	case 'r':
		c.relNode(size, depth)
		return
	case 'R':
		c.charge(168)
		if c.major >= 5 {
			c.want(size, 8)
			c.ints(3)
			c.fields(c.text, props, c.text, c.text, c.text)
		} else {
			c.want(size, 5)
			c.ints(3)
			c.fields(c.text, props)
		}
	case 'P':
		c.path(size, depth)
	case 'X', 'Y':
		c.want(size, 3+int(tag-'X'))
		c.charge(32 + 16*int64(tag-'X'))
		c.ints(1)
		for i := 1; i < size; i++ {
			c.field(c.float)
		}
	case 'V':
		c.want(size, 2)
		c.vector()
	case 'F', 'I', 'f', 'i':
		// F and f before UTC, I and i with it; f and i name their zone.
		if c.utc != (tag == 'I' || tag == 'i') {
			c.refuse(errBolt)
		}
		c.want(size, 3)
		c.ints(2)
		if tag == 'F' || tag == 'I' {
			c.charge(256) // a zone of its own for the offset
			c.ints(1)
		} else {
			c.charge(48)
			c.field(c.zone)
		}
	case 'T':
		c.want(size, 2)
		c.charge(256) // a zone of its own for the offset
		c.ints(2)
	case 'd':
		c.want(size, 2)
		c.charge(48)
		c.ints(2)
	case 'D', 't':
		c.want(size, 1)
		c.charge(48)
		c.ints(1)
	case 'E':
		c.want(size, 4)
		c.charge(48)
		c.ints(4)
	case '?':
		c.want(size, 4)
		c.charge(96)
		c.field(c.text)
		c.ints(2)
		c.field(props)
	default:
		c.refuse(errBolt)
	}
}

func (c *conn) fields(read ...func()) {
	for _, r := range read {
		c.field(r)
	}
}

func (c *conn) ints(n int) {
	for ; n > 0; n-- {
		c.next()
		c.integer()
	}
}

// node mirrors node (Bolt 3 and 4) and nodeWithElementId (Bolt 5 and up).
func (c *conn) node(size, depth int) {
	c.charge(96)
	c.want(size, 3+min(1, c.major/5))
	c.ints(1)
	c.fields(c.strings, func() { c.amap(depth + 1) })
	if c.major >= 5 {
		c.field(c.text)
	}
}

// relNode mirrors relationnode and relationnodeWithElementId.
func (c *conn) relNode(size, depth int) {
	c.charge(80)
	c.want(size, 3+min(1, c.major/5))
	c.ints(1)
	c.fields(c.text, func() { c.amap(depth + 1) })
	if c.major >= 5 {
		c.field(c.text)
	}
}

// path mirrors hydrator.path and buildPath: a list of nodes, a list of
// relationship nodes and an even list of indexes that buildPath uses unchecked:
// each relationship index is 1 to n or -1 to -n, each node index 0 to n-1.
func (c *conn) path(size, depth int) {
	c.want(size, 3)
	c.charge(48)
	c.next()
	nodes := c.length(0x90, 0xD4)
	c.charge(120 * int64(nodes))
	for i := 0; i < nodes; i++ {
		c.member('N', depth)
	}
	c.next()
	rels := c.length(0x90, 0xD4)
	c.charge(8 * int64(rels))
	for i := 0; i < rels; i++ {
		c.member('r', depth)
	}
	c.next()
	indexes := c.length(0x90, 0xD4)
	c.charge(64 * int64(indexes))
	if indexes%2 != 0 || indexes > 0 && nodes == 0 {
		c.refuse(errBolt)
	}
	for i := 0; i < indexes; i++ {
		c.next()
		v := c.integer()
		if i%2 == 0 && (v == 0 || v > int64(rels) || v < -int64(rels)) || i%2 == 1 && (v < 0 || v >= int64(nodes)) {
			c.refuse(errBolt)
		}
	}
}

// member reads a path's node or relationship node: path refuses any other value.
func (c *conn) member(tag byte, depth int) {
	c.next()
	if c.m < 0xB0 || c.m > 0xBF || c.byte() != tag {
		c.refuse(errBolt)
	}
	if depth+1 > jsonbudget.MaxDepth {
		c.refuse(jsonbudget.ErrTooDeep)
	}
	c.structure(int(c.m&0x0F), tag, depth+1)
}

// vector mirrors hydrator.vector: a one-byte type and values that fill whole
// elements of that type.
func (c *conn) vector() {
	c.next()
	if c.length(0, 0xCC) != 1 {
		c.refuse(errBolt)
	}
	width := 0
	switch c.byte() {
	case 0xC8:
		width = 1
	case 0xC9:
		width = 2
	case 0xC6, 0xCA:
		width = 4
	case 0xC1, 0xCB:
		width = 8
	}
	c.next()
	n := c.length(0, 0xCC)
	if width == 0 || n%width != 0 {
		c.refuse(errBolt)
	}
	// The values are copied once as bytes and once as elements.
	c.charge(32 + int64(n) + int64(n)/4)
	c.blob(n)
}

// zone reads a named time zone. The driver caches every id it loads, and
// every id that fails, for the life of the process.
func (c *conn) zone() {
	n := c.length(0x80, 0xD0)
	if n > maxZoneID || !admitZone(c.small(n)) {
		c.refuse(errZone)
	}
	c.charge(32 + int64(n))
}

// successMap mirrors hydrator.success.
func (c *conn) successMap() {
	c.next()
	n := c.mapSize()
	for ; n > 0; n-- {
		k := c.key()
		c.next()
		switch string(k) {
		case "fields":
			c.strings()
		case "t_first", "qid", "t_last":
			c.integer()
		case "bookmark", "connection_id", "server", "db":
			c.text()
		case "has_more":
			c.boolean()
		case "type":
			if t := c.length(0x80, 0xD0); t > 2 || !queryType(c.small(t)) {
				c.refuse(errBolt)
			}
		case "stats":
			c.stats()
		case "plan", "profile", "hints":
			c.amap(2)
		case "notifications":
			c.reports(notificationCost)
		case "statuses":
			c.reports(statusCost)
		case "rt":
			c.routingTable()
		case "patch_bolt":
			c.patches()
		default:
			c.value(2)
		}
	}
}

// reports mirrors hydrator.array for notifications and statuses. The driver
// parses each map among them into a structure of its own, and each status
// into a diagnostic record with defaults: extra costs that much more.
func (c *conn) reports(extra int64) {
	n := c.length(0x90, 0xD4)
	c.charge(32 + slotCost*int64(n))
	for ; n > 0; n-- {
		c.next()
		if c.m&0xF0 == 0xA0 || c.m >= 0xD8 && c.m <= 0xDA {
			c.charge(extra)
		}
		c.value(3)
	}
}

// queryType reports whether t is a query type the hydrator knows.
func queryType(t []byte) bool {
	switch string(t) {
	case "r", "w", "rw", "s":
		return true
	}
	return false
}

// stats mirrors successStats and parseStatValue: two keys hold a bool, the
// rest an int.
func (c *conn) stats() {
	n := c.mapSize()
	for ; n > 0; n-- {
		k := c.key()
		c.next()
		if string(k) == "contains-system-updates" || string(k) == "contains-updates" {
			c.boolean()
		} else {
			c.integer()
		}
		c.charge(8)
	}
}

// routingTable mirrors routingTable and routingTableRole.
func (c *conn) routingTable() {
	n := c.mapSize()
	for ; n > 0; n-- {
		k := c.key()
		c.next()
		switch string(k) {
		case "ttl":
			c.integer()
		case "db":
			c.text()
		case "servers":
			servers := c.length(0x90, 0xD4)
			for ; servers > 0; servers-- {
				c.next()
				for entries := c.mapSize(); entries > 0; entries-- {
					k := c.key()
					c.next()
					switch string(k) {
					case "role":
						c.text()
					case "addresses":
						c.strings()
					default:
						c.value(4)
					}
				}
			}
		default:
			c.value(3)
		}
	}
}

// patches reads patch_bolt, a list of strings. The driver keeps the last one
// in a SUCCESS and reads utc from the answer to HELLO on Bolt 4.3 and 4.4.
func (c *conn) patches() {
	n := c.length(0x90, 0xD4)
	c.charge(slotCost * int64(n))
	c.patch = false
	for ; n > 0; n-- {
		c.next()
		s := c.length(0x80, 0xD0)
		c.charge(24 + int64(s))
		if s == 3 {
			// Consume every name, even after the UTC patch was found.
			if string(c.small(3)) == "utc" {
				c.patch = true
			}
		} else {
			c.skip(s)
		}
	}
}

// failure mirrors hydrator.failure, whose cause is a failure again.
func (c *conn) failure(depth int) {
	if depth > jsonbudget.MaxDepth {
		c.refuse(jsonbudget.ErrTooDeep)
	}
	c.charge(1024)
	n := c.mapSize()
	for ; n > 0; n-- {
		k := c.key()
		c.next()
		switch string(k) {
		case "gql_status", "description", "neo4j_code", "code", "message":
			c.text()
		case "diagnostic_record":
			c.amap(depth + 1)
		case "cause":
			c.failure(depth + 1)
		default:
			c.value(depth + 1)
		}
	}
}
