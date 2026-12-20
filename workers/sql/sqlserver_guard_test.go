//go:build sqlserver

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

// The tests below run the real go-mssqldb driver behind the guard against a
// server that speaks just enough TDS 7.4: a PRELOGIN answer without
// encryption, a LOGINACK, transaction descriptors, an NVARCHAR for the
// worker's SELECT SCHEMA_NAME(), DONE for SET statements, and a given answer
// for every other statement.

// tdsRead reads one TDS message and returns its type and payload.
func tdsRead(c net.Conn) (byte, []byte, error) {
	var payload []byte
	for {
		h := make([]byte, 8)
		if _, err := io.ReadFull(c, h); err != nil {
			return 0, nil, err
		}
		b := make([]byte, int(binary.BigEndian.Uint16(h[2:4]))-8)
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, nil, err
		}
		payload = append(payload, b...)
		if h[1]&1 != 0 {
			return h[0], payload, nil
		}
	}
}

// tdsWrite writes payload as a reply message, in packets of 4 KiB.
func tdsWrite(c net.Conn, payload []byte) error {
	id := byte(1)
	for {
		chunk, status := payload, byte(1)
		if len(chunk) > 4088 {
			chunk, status = chunk[:4088], 0
		}
		h := []byte{4, status, 0, 0, 0, 0, id, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(len(chunk)+8))
		if _, err := c.Write(append(h, chunk...)); err != nil {
			return err
		}
		payload, id = payload[len(chunk):], id+1
		if status == 1 {
			return nil
		}
	}
}

// tdsText keeps the printable ASCII of UCS-2 text, enough to recognize a
// statement.
func tdsText(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			s.WriteByte(c)
		}
	}
	return s.String()
}

func ucs2(s string) []byte {
	b := make([]byte, 0, 2*len(s))
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

// intNAnswer is a result of one INTN column named n of the given size. When
// the size is 4, as for an INT, it holds the row 2. go-mssqldb accepts any
// size, and its ColumnTypeScanType panics on a size other than 1, 2, 4 or 8.
func intNAnswer(size byte) []byte {
	answer := []byte{0x81, 1, 0, 0, 0, 0, 0, 0x09, 0, 0x26, size, 1, 'n', 0}
	if size == 4 {
		answer = append(answer, 0xd1, 4, 2, 0, 0, 0)
		return append(answer, 0xfd, 0x10, 0, 0xc1, 0, 1, 0, 0, 0, 0, 0, 0, 0)
	}
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

// rowsThenPlan is what SQL Server answers a statement with under SET
// STATISTICS XML ON: the statement's rows, DONE with DONE_MORE, then a second
// result set of one NVARCHAR column named like the showplan, holding plan.
func rowsThenPlan(plan string) []byte {
	answer := []byte{0x81, 1, 0, 0, 0, 0, 0, 0x09, 0, 0x26, 4, 1, 'n', 0, 0xd1, 4, 2, 0, 0, 0}
	answer = append(answer, 0xfd, 0x11, 0, 0xc1, 0, 1, 0, 0, 0, 0, 0, 0, 0)
	name := "Microsoft SQL Server 2005 XML Showplan"
	answer = append(answer, 0x81, 1, 0, 0, 0, 0, 0, 0x01, 0, 0xe7, 0x40, 0x1f, 0x09, 0x04, 0xd0, 0x00, 0x34, byte(len(name)))
	answer = append(answer, ucs2(name)...)
	text := ucs2(plan)
	answer = append(answer, 0xd1, byte(len(text)), byte(len(text)>>8))
	answer = append(answer, text...)
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, 1, 0, 0, 0, 0, 0, 0, 0)
}

// tdsServer answers every statement but the driver's and the worker's own
// with answer.
func tdsServer(answer []byte) func(net.Conn) {
	done := []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	// One unnamed NVARCHAR column holding "dbo": the worker reads the schema
	// as text.
	schema := []byte{0x81, 1, 0, 0, 0, 0, 0, 0x01, 0, 0xe7, 0x40, 0x1f, 0x09, 0x04, 0xd0, 0x00, 0x34, 0}
	dbo := ucs2("dbo")
	schema = append(append(schema, 0xd1, byte(len(dbo)), byte(len(dbo)>>8)), dbo...)
	schema = append(schema, 0xfd, 0x10, 0, 0xc1, 0, 1, 0, 0, 0, 0, 0, 0, 0)
	loginAck := []byte{0xad, 12, 0, 1, 0x74, 0, 0, 4, 1, 'M', 0, 0x10, 0, 0, 0}
	return func(c net.Conn) {
		if typ, _, err := tdsRead(c); err != nil || typ != 0x12 {
			return
		}
		// ENCRYPTION = ENCRYPT_NOT_SUP.
		if tdsWrite(c, []byte{1, 0, 6, 0, 1, 0xff, 2}) != nil {
			return
		}
		if typ, _, err := tdsRead(c); err != nil || typ != 0x10 {
			return
		}
		if tdsWrite(c, append(append([]byte{}, loginAck...), done...)) != nil {
			return
		}
		for {
			typ, payload, err := tdsRead(c)
			if err != nil {
				return
			}
			text := tdsText(payload)
			var reply []byte
			switch {
			case typ == 0x06:
				// An attention, the driver's cancel: DONE with DONE_ATTN.
				reply = []byte{0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
			case typ == 0x0e:
				// A transaction request: ALL_HEADERS, then its type. A begin
				// answers with the new transaction's descriptor.
				kind := uint16(0)
				if len(payload) >= 4 {
					if n := int(binary.LittleEndian.Uint32(payload)); n+2 <= len(payload) {
						kind = binary.LittleEndian.Uint16(payload[n:])
					}
				}
				switch kind {
				case 5:
					reply = append([]byte{0xe3, 11, 0, 8, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0}, done...)
				case 7:
					reply = append([]byte{0xe3, 3, 0, 9, 0, 0}, done...)
				default:
					reply = append([]byte{0xe3, 3, 0, 10, 0, 0}, done...)
				}
			case strings.Contains(text, "SCHEMA_NAME"):
				reply = schema
			case strings.Contains(text, "SET "):
				reply = done
			default:
				reply = answer
			}
			if tdsWrite(c, reply) != nil {
				return
			}
		}
	}
}

// tdsClient is a worker client of a connection to serve, which listens on
// loopback.
func tdsClient(t *testing.T, serve func(net.Conn)) client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serve(c)
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	conn := gpp.ConnectionConfig{ID: "hostile", Name: "hostile", Type: "sqlserver", SecretFields: []string{"/credentials/password"},
		Config: js(object{"connection": object{"host": "127.0.0.1", "port": port, "database": "app", "sslMode": "disable"}, "credentials": object{"user": "reader"}})}
	grant := gpp.EgressGrant{Hosts: []string{"127.0.0.1"}, TCP: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, AllowPrivate: []string{"127.0.0.0/8"}}
	return enterpriseClient(t, conn, grant, "secret")
}

func (c client) callWithin(t *testing.T, tool string, args object) (gpp.ToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	return c.call(ctx, "q", tool, args, false)
}

func TestSQLServerColumnTypeNamesReachResults(t *testing.T) {
	// The driver's type name of a result column passes the guard.
	res, err := tdsClient(t, tdsServer(intNAnswer(4))).callWithin(t, "sql_query", object{"sql": "SELECT 2 AS n"})
	if err != nil || res.Table == nil || string(js(res.Table.Rows)) != `[[2]]` {
		t.Fatalf("%v %s", err, js(res.Table))
	}
	if len(res.Table.Columns) != 1 || res.Table.Columns[0].Type != "INT" {
		t.Fatalf("the column types are %s", js(res.Table.Columns))
	}
}

func TestSQLServerScanTypePanicReachesTheModel(t *testing.T) {
	// go-mssqldb panics in ColumnTypeScanType, which cannot return an error,
	// for an INTN column of a size it does not know. The model was told to
	// check its connection, permissions and query.
	logs := captureLog(t)
	c := tdsClient(t, tdsServer(intNAnswer(3)))
	for range 2 {
		if _, err := c.callWithin(t, "sql_query", object{"sql": "SELECT 2 AS n"}); err == nil || !strings.HasSuffix(err.Error(), ": "+errDriverFailed.Error()) {
			t.Fatalf("want the driver failure reported, got %v", err)
		}
	}
	if n := strings.Count(logs.String(), "the database driver panicked (string)"); n != 2 {
		t.Fatalf("logged %d panics, want 2", n)
	}
}

func TestSQLServerExplainAnalyzeReadsThePlanResultSet(t *testing.T) {
	// SQL Server returns the plan of an analyzed statement as a result set
	// after the statement's own.
	plan := `<ShowPlanXML><RelOp PhysicalOp="Table Scan"></RelOp></ShowPlanXML>`
	res, err := tdsClient(t, tdsServer(rowsThenPlan(plan))).callWithin(t, "sql_explain", object{"sql": "SELECT 2 AS n", "analyze": true})
	if err != nil || !strings.Contains(string(res.StructuredContent), "Table Scan") {
		t.Fatalf("%v %.300s", err, res.StructuredContent)
	}
}
