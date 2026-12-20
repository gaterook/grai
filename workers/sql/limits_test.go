//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgproto3"
)

// loopback serves every connection to a new loopback port with serve.
func loopback(t *testing.T, serve func(net.Conn)) int {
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
	return l.Addr().(*net.TCPAddr).Port
}

// hostile returns a client of the server on a loopback port.
func hostile(peer *gpp.JsonRpcPeer, kind string, port int, ssl string) client {
	return client{peer: peer, token: "test-token",
		conn: gpp.ConnectionConfig{ID: "hostile", Name: "hostile", Type: kind, SecretFields: []string{"/credentials/password"},
			Config: js(object{"connection": object{"host": "127.0.0.1", "port": port, "database": "app", "sslMode": ssl}, "credentials": object{"user": "reader"}})},
		grant: gpp.EgressGrant{Hosts: []string{"127.0.0.1"}, TCP: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, AllowPrivate: []string{"127.0.0.0/8"}},
	}
}

// hostileClient connects a worker process to the server on a loopback port.
func hostileClient(t *testing.T, kind string, port int) client {
	return hostile(rpc(t, t.TempDir(), testSecrets("secret")), kind, port, "disable")
}

// inProcess runs the worker in this process, so a test can measure what it
// allocates.
func inProcess(t *testing.T) *gpp.JsonRpcPeer {
	t.Helper()
	coreRead, workerWrite := io.Pipe()
	workerRead, coreWrite := io.Pipe()
	w := &worker{}
	w.peer = gpp.NewPeer(workerRead, workerWrite, w, gpp.PeerOptions{HostIDs: true, MaxIncoming: 16}).Start()
	core := gpp.NewPeer(coreRead, coreWrite, testSecrets("secret"), gpp.PeerOptions{}).Start()
	t.Cleanup(func() { core.Close(); w.peer.Close(); coreWrite.Close(); workerWrite.Close() })
	if _, err := core.Call(t.Context(), gpp.MethodHostHello, gpp.HelloParams{Protocol: 1, Core: gpp.HelloCore{ConnectorAPI: gpp.ConnectorAPIVersion}}); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Call(t.Context(), gpp.MethodPluginLoad, gpp.LoadParams{Generation: generation, Instance: 1, DataDir: filepath.Join(t.TempDir(), "plugin-data", "go-sql")}); err != nil {
		t.Fatal(err)
	}
	return core
}

// probe runs a connection test and returns its result and duration.
func (c client) probe(t *testing.T) (gpp.TestResult, time.Duration) {
	t.Helper()
	start := time.Now()
	raw, err := c.peer.Call(t.Context(), gpp.MethodConnectorTest, gpp.TestParams{Connection: c.conn, CallToken: c.token, Generation: generation, Egress: c.grant, TimeoutMs: 15000})
	var res gpp.TestResult
	if err != nil || json.Unmarshal(raw, &res) != nil {
		t.Fatalf("connection test: %v %.500s", err, raw)
	}
	return res, time.Since(start)
}

// refusedAsTooLarge checks that a connection test failed on a reply larger
// than the worker reads and kept nothing of it.
func refusedAsTooLarge(t *testing.T, res gpp.TestResult) {
	t.Helper()
	if res.OK || res.Error == nil || res.Error.Message != errTooLarge.Error() {
		t.Fatalf("want the reply refused as too large, got %.500s", js(res))
	}
	if len(res.ServerVersion) > maxIdentity || len(res.Identity) > maxIdentity {
		t.Fatalf("the failed test kept a version of %d bytes and a login of %d bytes", len(res.ServerVersion), len(res.Identity))
	}
}

// pgFake is a PostgreSQL server. answer gives the parameter types and columns
// of a statement and writes its rows straight to the connection. A statement
// that calls pg_sleep is never answered. cancels, if set, receives the cancel
// requests the server gets.
type pgFake struct {
	statuses []pgproto3.ParameterStatus
	answer   func(sql string) pgAnswer
	cancels  chan<- *pgproto3.CancelRequest
}

type pgAnswer struct {
	params []uint32
	fields []pgproto3.FieldDescription
	rows   func(c net.Conn, formats []int16) (int, error)
}

func standardStatuses(extra ...pgproto3.ParameterStatus) []pgproto3.ParameterStatus {
	return append([]pgproto3.ParameterStatus{{Name: "server_version", Value: "16.4"}, {Name: "client_encoding", Value: "UTF8"},
		{Name: "standard_conforming_strings", Value: "on"}, {Name: "DateStyle", Value: "ISO, MDY"}}, extra...)
}

func (f pgFake) serve(c net.Conn) {
	be := pgproto3.NewBackend(c, c)
	startup, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	if cancel, ok := startup.(*pgproto3.CancelRequest); ok {
		if f.cancels != nil {
			f.cancels <- cancel
		}
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for i := range f.statuses {
		be.Send(&f.statuses[i])
	}
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	statements := map[string]string{}
	portal := ""
	var formats []int16
	status := byte('I')
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Query:
			tag := strings.ToUpper(strings.Fields(m.String)[0])
			status = 'T'
			if tag == "ROLLBACK" || tag == "COMMIT" {
				status = 'I'
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if be.Flush() != nil {
				return
			}
		case *pgproto3.Parse:
			if strings.Contains(m.Query, "pg_sleep(") {
				io.Copy(io.Discard, c)
				return
			}
			statements[m.Name] = m.Query
			be.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			if m.ObjectType == 'S' {
				a := f.answer(statements[m.Name])
				be.Send(&pgproto3.ParameterDescription{ParameterOIDs: a.params})
				be.Send(&pgproto3.RowDescription{Fields: a.fields})
				continue
			}
			fields := slices.Clone(f.answer(statements[portal]).fields)
			for i := range fields {
				fields[i].Format = format(formats, i)
			}
			be.Send(&pgproto3.RowDescription{Fields: fields})
		case *pgproto3.Bind:
			portal, formats = m.PreparedStatement, slices.Clone(m.ResultFormatCodes)
			be.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			if be.Flush() != nil {
				return
			}
			n := 0
			if rows := f.answer(statements[portal]).rows; rows != nil {
				if n, err = rows(c, formats); err != nil {
					return
				}
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte(fmt.Sprintf("SELECT %d", n))})
		case *pgproto3.Sync:
			be.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if be.Flush() != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		}
	}
}

func format(formats []int16, i int) int16 {
	switch len(formats) {
	case 0:
		return 0
	case 1:
		return formats[0]
	}
	return formats[i]
}

func text(name string) pgproto3.FieldDescription {
	return pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1}
}

// pgRow encodes a DataRow of encoded values. A nil value is NULL.
func pgRow(values ...[]byte) []byte {
	row := binary.BigEndian.AppendUint16([]byte{'D', 0, 0, 0, 0}, uint16(len(values)))
	for _, v := range values {
		if v == nil {
			row = binary.BigEndian.AppendUint32(row, 0xffffffff)
			continue
		}
		row = binary.BigEndian.AppendUint32(row, uint32(len(v)))
		row = append(row, v...)
	}
	binary.BigEndian.PutUint32(row[1:], uint32(len(row)-1))
	return row
}

// rows writes encoded rows.
func rows(encoded ...[]byte) func(net.Conn, []int16) (int, error) {
	return func(c net.Conn, _ []int16) (int, error) {
		for i, row := range encoded {
			if _, err := c.Write(row); err != nil {
				return i, err
			}
		}
		return len(encoded), nil
	}
}

// dataFake answers every statement with the columns id (text) and data
// (bytea), whose rows it writes with write.
func dataFake(statuses []pgproto3.ParameterStatus, write func(net.Conn, []int16) (int, error)) pgFake {
	fields := []pgproto3.FieldDescription{text("id"), {Name: []byte("data"), DataTypeOID: 17, DataTypeSize: -1, TypeModifier: -1}}
	return pgFake{statuses: statuses, answer: func(string) pgAnswer { return pgAnswer{fields: fields, rows: write} }}
}

// dataRow encodes a row of dataFake's columns in the formats pgx asked for.
func dataRow(formats []int16, id string, data []byte) []byte {
	if format(formats, 1) == 0 {
		data = []byte(`\x` + hex.EncodeToString(data))
	}
	return pgRow([]byte(id), data)
}

// binaryRows writes n rows whose data holds size bytes that are not text.
func binaryRows(n, size int) func(net.Conn, []int16) (int, error) {
	return func(c net.Conn, formats []int16) (int, error) {
		data := bytes.Repeat([]byte{0xff}, size)
		for i := range n {
			if _, err := c.Write(dataRow(formats, fmt.Sprint(i+1), data)); err != nil {
				return i, err
			}
		}
		return n, nil
	}
}

func TestPostgresRefusesOversizedMessageHeader(t *testing.T) {
	// A message header that announces 256 MiB and no body: pgx used to
	// allocate the whole body and wait for it until the call timed out. An
	// authentication request this large is refused sooner, as outside the
	// protocol's limits.
	port := loopback(t, func(c net.Conn) {
		if _, err := pgproto3.NewBackend(c, c).ReceiveStartupMessage(); err != nil {
			return
		}
		c.Write([]byte{'D', 0x10, 0, 0, 4})
		c.Read(make([]byte, 1))
	})
	c := hostileClient(t, "postgres", port)
	res, took := c.probe(t)
	refusedAsTooLarge(t, res)
	if took > 3*time.Second {
		t.Fatalf("the oversized header was refused only after %s", took)
	}
	if _, err := c.call(t.Context(), "header", "sql_query", object{"sql": "SELECT 1"}, false); err == nil || !strings.Contains(err.Error(), errTooLarge.Error()) {
		t.Fatalf("want the tool call refused as too large, got %v", err)
	}
}

func TestPostgresRefusesParameterStatusFlood(t *testing.T) {
	statuses := func(n, size int) []pgproto3.ParameterStatus {
		out := standardStatuses()
		for i := len(out); i < n; i++ {
			out = append(out, pgproto3.ParameterStatus{Name: fmt.Sprintf("s%07d", i), Value: strings.Repeat("v", size)})
		}
		return out
	}
	for name, list := range map[string][]pgproto3.ParameterStatus{"count": statuses(maxParameterStatuses+1, 1), "bytes": statuses(8, 20000)} {
		t.Run(name, func(t *testing.T) {
			port := loopback(t, dataFake(list, binaryRows(1, 1)).serve)
			res, _ := hostileClient(t, "postgres", port).probe(t)
			refusedAsTooLarge(t, res)
		})
	}
	// Exactly as many short statuses as allowed still connect.
	port := loopback(t, dataFake(statuses(maxParameterStatuses, 1), binaryRows(1, 1)).serve)
	hostileClient(t, "postgres", port).check(t, "sql_query", object{"sql": "SELECT id, data FROM t"}, "[binary: 1 bytes]")
}

func TestPostgresKeepsChannelBinding(t *testing.T) {
	// The read budget wraps the connection below TLS. pgx binds SCRAM to the
	// TLS channel only when its connection is the *tls.Conn itself.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	mechanism := make(chan string, 1)
	port := loopback(t, func(c net.Conn) {
		msg, err := pgproto3.NewBackend(c, c).ReceiveStartupMessage()
		if _, ok := msg.(*pgproto3.SSLRequest); err != nil || !ok {
			return
		}
		if _, err := c.Write([]byte{'S'}); err != nil {
			return
		}
		secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{certificate}})
		be := pgproto3.NewBackend(secure, secure)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		be.Send(&pgproto3.AuthenticationSASL{AuthMechanisms: []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"}})
		if be.Flush() != nil {
			return
		}
		be.SetAuthType(pgproto3.AuthTypeSASL)
		if msg, err := be.Receive(); err == nil {
			if initial, ok := msg.(*pgproto3.SASLInitialResponse); ok {
				mechanism <- initial.AuthMechanism
			}
		}
	})
	c := hostile(rpc(t, t.TempDir(), testSecrets("secret")), "postgres", port, "require")
	if res, _ := c.probe(t); res.OK {
		t.Fatal("the fake server accepted a login")
	}
	select {
	case got := <-mechanism:
		if got != "SCRAM-SHA-256-PLUS" {
			t.Fatalf("the worker chose %s over TLS, want channel binding", got)
		}
	default:
		t.Fatal("the worker sent no SCRAM response")
	}
}

func TestPostgresQueryEndsAtOversizedRow(t *testing.T) {
	big := bytes.Repeat([]byte{0xff}, maxServerMessage+1<<20)
	port := loopback(t, dataFake(standardStatuses(), func(c net.Conn, formats []int16) (int, error) {
		if _, err := c.Write(dataRow(formats, "1", []byte{0xff})); err != nil {
			return 0, err
		}
		// A row larger than any message the worker reads.
		_, err := c.Write(dataRow(formats, "2", big))
		return 2, err
	}).serve)
	res, err := hostileClient(t, "postgres", port).call(t.Context(), "big-row", "sql_query", object{"sql": "SELECT id, data FROM t"}, false)
	if err != nil || res.IsError || res.Table == nil || len(res.Table.Rows) != 1 || res.TruncatedReason != "size_limit" {
		t.Fatalf("want the first row and size_limit, got %.500s %v", js(res), err)
	}
}

func TestReadBudgetCoversEachRow(t *testing.T) {
	// Six rows of 12 MiB: more than one budget together, each well within
	// it. Every row stays a binary placeholder, as before the budget.
	port := loopback(t, dataFake(standardStatuses(), binaryRows(6, 12<<20)).serve)
	res := hostileClient(t, "postgres", port).check(t, "sql_query", object{"sql": "SELECT id, data FROM t"}, "[binary: 12582912 bytes]")
	if len(res.Table.Rows) != 6 || res.Truncated {
		t.Fatalf("want six rows, got %d rows, truncated %q", len(res.Table.Rows), res.TruncatedReason)
	}
}

func TestQueryKeepsRowsWhenTheRestExceedsBudget(t *testing.T) {
	// A read keeps one row and leaves the rest, more than one budget
	// together, to the driver's close. Running out there must not fail it.
	port := loopback(t, dataFake(standardStatuses(), binaryRows(71, 1<<20)).serve)
	res := hostileClient(t, "postgres", port).check(t, "sql_query", object{"sql": "SELECT id, data FROM t", "limit": 1}, "[binary: 1048576 bytes]")
	if len(res.Table.Rows) != 1 || res.TruncatedReason != "row_limit" {
		t.Fatalf("want one row and row_limit, got %d rows, truncated %q", len(res.Table.Rows), res.TruncatedReason)
	}
}

func TestApprovedChangeReadsAllReturningRows(t *testing.T) {
	// The result keeps one RETURNING row. The rows after it, more than one
	// budget together, must still be read, row by row, before the commit.
	port := loopback(t, dataFake(standardStatuses(), binaryRows(71, 1<<20)).serve)
	hostileClient(t, "postgres", port).check(t, "sql_execute", object{"sql": "UPDATE t SET data = data RETURNING id, data", "limit": 1}, "returningTruncated", `"committed":true`)
}

func TestMySQLStopsReadingAtBudget(t *testing.T) {
	// A greeting split into seven parts of 16 MiB-1: the driver joins the
	// parts of a packet without a limit, so only the read budget stops it.
	var written atomic.Int64
	port := loopback(t, func(c net.Conn) {
		c.(*net.TCPConn).SetWriteBuffer(64 << 10)
		part := make([]byte, 4+1<<24-1)
		part[0], part[1], part[2] = 0xff, 0xff, 0xff
		for seq := range 7 {
			part[3] = byte(seq)
			n, err := c.Write(part)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
		c.Write([]byte{0, 0, 0, 7})
		c.Read(make([]byte, 1))
	})
	c := hostileClient(t, "mysql", port)
	res, _ := c.probe(t)
	refusedAsTooLarge(t, res)
	// The kernel buffers what the worker no longer reads, a few MiB at most.
	if n := written.Swap(0); n > maxServerRead+16<<20 {
		t.Fatalf("the server wrote %d MiB before the connection test stopped reading", n>>20)
	}
	if _, err := c.call(t.Context(), "greeting", "sql_query", object{"sql": "SELECT 1"}, false); err == nil || !strings.Contains(err.Error(), errTooLarge.Error()) {
		t.Fatalf("want the tool call refused as too large, got %v", err)
	}
	if n := written.Load(); n > maxServerRead+16<<20 {
		t.Fatalf("the server wrote %d MiB before the tool call stopped reading", n>>20)
	}
}

func lenenc(n int) []byte {
	switch {
	case n < 251:
		return []byte{byte(n)}
	case n < 1<<16:
		return []byte{0xfc, byte(n), byte(n >> 8)}
	case n < 1<<24:
		return []byte{0xfd, byte(n), byte(n >> 8), byte(n >> 16)}
	}
	return binary.LittleEndian.AppendUint64([]byte{0xfe}, uint64(n))
}

// mysqlResult is a result set: column names, and rows of text values with nil
// for NULL.
type mysqlResult struct {
	columns [][]byte
	rows    [][][]byte
}

// mysqlFake is a MySQL server that answers SELECT VERSION() with version and
// login, SELECT 1 with 1, starts transactions, never answers a statement that
// calls SLEEP, and refuses every other statement.
func mysqlFake(version, login []byte) func(net.Conn) {
	return mysqlServer(func(statement string) *mysqlResult {
		switch {
		case strings.HasPrefix(statement, "SELECT VERSION()"):
			return &mysqlResult{columns: [][]byte{[]byte("VERSION()"), []byte("CURRENT_USER()")}, rows: [][][]byte{{version, login}}}
		case statement == "SELECT 1":
			return &mysqlResult{columns: [][]byte{[]byte("1")}, rows: [][][]byte{{[]byte("1")}}}
		case strings.Contains(statement, "SLEEP("):
			return mysqlSilent
		}
		return nil
	})
}

// mysqlSilent, given by an answer function, makes mysqlServer read on without
// ever answering the statement.
var mysqlSilent = &mysqlResult{}

// mysqlServer is a MySQL server that starts and ends transactions, answers
// each statement with the result set answer gives, and refuses a statement
// it gives none for.
func mysqlServer(answer func(statement string) *mysqlResult) func(net.Conn) {
	return func(c net.Conn) {
		seq := byte(0)
		// A packet of 16 MiB-1 continues in the next one.
		packet := func(payload []byte) error {
			for {
				part := payload[:min(len(payload), 0xffffff)]
				if _, err := c.Write([]byte{byte(len(part)), byte(len(part) >> 8), byte(len(part) >> 16), seq}); err != nil {
					return err
				}
				seq++
				if _, err := c.Write(part); err != nil {
					return err
				}
				if payload = payload[len(part):]; len(part) < 0xffffff {
					return nil
				}
			}
		}
		read := func() ([]byte, error) {
			h := make([]byte, 4)
			if _, err := io.ReadFull(c, h); err != nil {
				return nil, err
			}
			seq = h[3] + 1
			b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
			_, err := io.ReadFull(c, b)
			return b, err
		}
		// No CLIENT_DEPRECATE_EOF: results end with EOF packets.
		caps := uint32(1 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000)
		greeting := append([]byte{10}, "8.0.36\x00"...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, "abcdefgh"...)
		greeting = append(greeting, 0, byte(caps), byte(caps>>8), 0xff, 2, 0, byte(caps>>16), byte(caps>>24), 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
		if packet(greeting) != nil {
			return
		}
		if _, err := read(); err != nil {
			return
		}
		ok := []byte{0, 0, 0, 2, 0, 0, 0}
		eof := []byte{0xfe, 0, 0, 2, 0}
		packet(ok)
		// A text column; its name, and no other.
		column := func(name []byte) []byte {
			b := []byte{}
			for _, s := range [][]byte{[]byte("def"), nil, nil, nil, name, nil} {
				b = append(append(b, lenenc(len(s))...), s...)
			}
			return append(b, 0x0c, 33, 0, 0xff, 0xff, 0xff, 0xff, 0xfd, 0, 0, 0, 0, 0)
		}
		for {
			cmd, err := read()
			if err != nil {
				return
			}
			statement := string(cmd[min(1, len(cmd)):])
			var result *mysqlResult
			if len(cmd) > 0 && cmd[0] == 3 {
				if strings.HasPrefix(statement, "START TRANSACTION") || statement == "ROLLBACK" {
					packet(ok)
					continue
				}
				result = answer(statement)
			}
			if result == mysqlSilent {
				io.Copy(io.Discard, c)
				return
			}
			if result == nil {
				packet(append([]byte{0xff, 0x28, 0x04, '#', '4', '2', '0', '0', '0'}, "refused"...))
				continue
			}
			packet(lenenc(len(result.columns)))
			for _, name := range result.columns {
				packet(column(name))
			}
			packet(eof)
			for _, values := range result.rows {
				row := []byte{}
				for _, value := range values {
					if value == nil {
						row = append(row, 0xfb)
					} else {
						row = append(append(row, lenenc(len(value))...), value...)
					}
				}
				if packet(row) != nil {
					return
				}
			}
			packet(eof)
		}
	}
}

// identityAnswer answers the PostgreSQL probe with version and login.
func identityAnswer(version, login []byte) func(string) pgAnswer {
	identity := pgRow(version, login)
	return func(sql string) pgAnswer {
		switch {
		case strings.HasPrefix(sql, "SELECT version()"):
			return pgAnswer{fields: []pgproto3.FieldDescription{text("version"), text("current_user")}, rows: rows(identity)}
		case strings.Contains(sql, "FILTER"):
			return pgAnswer{fields: []pgproto3.FieldDescription{text("r"), text("w")}, rows: rows(pgRow([]byte("1"), []byte("1")))}
		case strings.Contains(sql, "pg_proc"):
			return pgAnswer{fields: []pgproto3.FieldDescription{text("proname")}, rows: rows(pgRow([]byte("abs")))}
		}
		return pgAnswer{fields: []pgproto3.FieldDescription{text("x")}}
	}
}

func TestProbeRefusesOversizedIdentity(t *testing.T) {
	// The values fit the probe's read budget. A test result used to keep
	// them and encode them, escaped, into every answer that carries it.
	core := inProcess(t)
	big := bytes.Repeat([]byte{0x01}, 6<<20)
	for kind, serve := range map[string]func(net.Conn){
		"mysql":    mysqlFake(big, []byte("reader@%")),
		"postgres": pgFake{statuses: standardStatuses(), answer: identityAnswer(big[:3<<20], big[3<<20:])}.serve,
	} {
		t.Run(kind, func(t *testing.T) {
			c := hostile(core, kind, loopback(t, serve), "disable")
			var res gpp.TestResult
			grown := allocated(func() { res, _ = c.probe(t) })
			if res.OK || res.Error == nil || res.Error.Message != errLongSetting.Error() || res.ServerVersion != "" || res.Identity != "" {
				t.Fatalf("want the identity refused as too long and not kept, got %.500s", js(res))
			}
			if grown > 256<<20 {
				t.Fatalf("refusing a 6 MiB identity allocated %d MiB", grown>>20)
			}
		})
	}
	// The same server with a short identity passes the test.
	short := pgFake{statuses: standardStatuses(), answer: identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader"))}
	if res, _ := hostile(core, "postgres", loopback(t, short.serve), "disable").probe(t); !res.OK || res.ServerVersion != "PostgreSQL 16.4" || res.Identity != "reader" {
		t.Fatalf("want the test to pass, got %s", js(res))
	}
}

// mysqlSession is a MySQL server whose session check answers with version
// and mode under the column names given, and that answers SELECT 1.
func mysqlSession(names [2][]byte, version, mode []byte) func(net.Conn) {
	return mysqlServer(func(statement string) *mysqlResult {
		switch statement {
		case "SELECT VERSION(),@@SESSION.sql_mode":
			return &mysqlResult{columns: names[:], rows: [][][]byte{{version, mode}}}
		case "SELECT 1":
			return &mysqlResult{columns: [][]byte{[]byte("1")}, rows: [][][]byte{{[]byte("1")}}}
		}
		return nil
	})
}

func TestMySQLSessionCheckReadsValuesItself(t *testing.T) {
	// Every MySQL tool call, a read-only listing too, first reads the
	// server's version and SQL mode. database/sql quotes the column name of
	// a value it cannot convert into its error, and building that error for
	// a NULL under an 8 MiB name allocated about 220 MiB.
	core := inProcess(t)
	names := [2][]byte{[]byte("VERSION()"), []byte("@@SESSION.sql_mode")}
	long := bytes.Repeat([]byte{0x01}, 8<<20)
	for name, tc := range map[string]struct {
		names         [2][]byte
		version, mode []byte
		message       string
	}{
		"NULL mode under a long name":     {[2][]byte{names[0], long}, []byte("8.0.36"), nil, publicError(errAnswer)},
		"NULL version under a long name":  {[2][]byte{long, names[1]}, nil, []byte(""), publicError(errAnswer)},
		"mode longer than any":            {names, []byte("8.0.36"), bytes.Repeat([]byte("X"), maxIdentity+1), errLongSetting.Error()},
		"version longer than any":         {names, bytes.Repeat([]byte("8"), maxIdentity+1), []byte(""), errLongSetting.Error()},
		"mode the worker cannot quote in": {names, []byte("8.0.36"), []byte("ANSI_QUOTES"), errConfig.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			c := hostile(core, "mysql", loopback(t, mysqlSession(tc.names, tc.version, tc.mode)), "disable")
			var err error
			grown := allocated(func() { _, err = c.call(t.Context(), "list", "sql_list_schemas", object{}, false) })
			if err == nil || !strings.HasSuffix(err.Error(), tc.message) {
				t.Fatalf("want %q, got %v", tc.message, err)
			}
			if grown > 64<<20 {
				t.Fatalf("refusing the session's answer allocated %d MiB", grown>>20)
			}
		})
	}
	// Real sessions go on to the statement, the longest mode with room to
	// spare: with every mode MySQL or MariaDB knows set, it is under 800
	// bytes.
	for _, mode := range []string{"", "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION", strings.Repeat("X", maxIdentity)} {
		c := hostile(core, "mysql", loopback(t, mysqlSession(names, []byte("8.0.36-0ubuntu0.22.04.1"), []byte(mode))), "disable")
		res, err := c.call(t.Context(), "query", "sql_query", object{"sql": "SELECT 1"}, false)
		if err != nil || res.Table == nil || len(res.Table.Rows) != 1 {
			t.Fatalf("want the query to run in a session with mode %.40q, got %s %v", mode, js(res), err)
		}
	}
}

// probeFixture runs the PostgreSQL probe against a mocked database whose
// identity query returns version and login.
func probeFixture(t *testing.T, discover bool, version, login string, expect func(sqlmock.Sqlmock)) (gpp.TestResult, error) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectQuery(regexp.QuoteMeta("SELECT version(), current_user")).WillReturnRows(sqlmock.NewRows([]string{"version", "user"}).AddRow(version, login))
	if expect != nil {
		expect(mock)
	}
	mock.ExpectRollback()
	var res gpp.TestResult
	err = query{kind: "postgres"}.probe(t.Context(), db, discover, &res)
	return res, err
}

func TestProbeBoundsWhatItKeeps(t *testing.T) {
	limit, over := strings.Repeat("v", maxIdentity), strings.Repeat("v", maxIdentity+1)
	databases := func(rows *sqlmock.Rows) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) { mock.ExpectQuery("SELECT datname").WillReturnRows(rows) }
	}
	if res, err := probeFixture(t, true, limit, limit, databases(names("datname", 1))); err != nil || res.ServerVersion != limit || res.Identity != limit {
		t.Fatalf("want an identity of %d bytes kept, got %v", maxIdentity, err)
	}
	for _, identity := range [][2]string{{over, "reader"}, {"16.4", over}} {
		if res, err := probeFixture(t, true, identity[0], identity[1], nil); err != errLongSetting || res.ServerVersion != "" || res.Identity != "" {
			t.Fatalf("want an identity over %d bytes refused and not kept, got %v", maxIdentity, err)
		}
	}
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	name, long := strings.Repeat("d", maxName), strings.Repeat("d", maxName+1)
	for _, tc := range []struct {
		rows     *sqlmock.Rows
		complete bool
	}{
		// A server may ignore the LIMIT and send names no connection selects.
		{names("datname", maxDatabases, name, long), false},
		{names("datname", maxDatabases-1, long), false},
		{names("datname", maxDatabases-1, name), true},
	} {
		res, err := probeFixture(t, true, "16.4", "reader", databases(tc.rows))
		if err != nil || json.Unmarshal(res.Details, &details) != nil {
			t.Fatalf("discovery failed: %v", err)
		}
		if len(details.Databases) > maxDatabases || details.DiscoveryComplete != tc.complete || slices.Contains(details.Databases, long) || tc.complete && !slices.Contains(details.Databases, name) {
			t.Fatalf("kept %d names, complete %v; want at most %d without the long name, complete %v", len(details.Databases), details.DiscoveryComplete, maxDatabases, tc.complete)
		}
	}
	builtins := func(rows *sqlmock.Rows) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) {
			mock.ExpectQuery("FILTER").WillReturnRows(sqlmock.NewRows([]string{"r", "w"}).AddRow(1, 0))
			mock.ExpectQuery("pg_proc").WillReturnRows(rows)
		}
	}
	res, err := probeFixture(t, false, "16.4", "reader", builtins(names("proname", maxBuiltins, name, long)))
	var metadata struct{ BuiltinFunctions []string }
	if err != nil || json.Unmarshal(res.MetadataUpdate, &metadata) != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if len(metadata.BuiltinFunctions) != maxBuiltins || metadata.BuiltinFunctions[0] != name || slices.Contains(metadata.BuiltinFunctions, long) {
		t.Fatalf("kept %d builtins, want %d without the long name", len(metadata.BuiltinFunctions), maxBuiltins)
	}
}

// probeAnswers answers the PostgreSQL probe with a short identity and the
// encoded rows given for the counts and the builtin functions.
func probeAnswers(counts, builtins []byte) func(string) pgAnswer {
	identity := identityAnswer([]byte("PostgreSQL 16.4"), []byte("reader"))
	return func(sql string) pgAnswer {
		switch {
		case strings.Contains(sql, "FILTER"):
			return pgAnswer{fields: []pgproto3.FieldDescription{text("r"), text("w")}, rows: rows(counts)}
		case strings.Contains(sql, "pg_proc"):
			return pgAnswer{fields: []pgproto3.FieldDescription{text("proname")}, rows: rows(builtins)}
		}
		return identity(sql)
	}
}

func TestProbeReadsWithinItsOwnBudget(t *testing.T) {
	// A connection test runs before anyone approves the server. It reads no
	// more than the largest answer a real server gives it, so neither a value
	// nor a column name can be large enough to cost much memory, even where a
	// failed scan would copy it several times.
	core := inProcess(t)
	builtins := pgRow([]byte("abs"))
	counts := pgRow([]byte("1"), []byte("0"))
	many := bytes.Repeat(pgRow(bytes.Repeat([]byte("f"), 100)), 100000)
	huge := pgRow(bytes.Repeat([]byte{0x01}, 60<<20), []byte("1"))
	within := pgRow(bytes.Repeat([]byte{0x01}, 6<<20), []byte("1"))
	column := pgproto3.FieldDescription{Name: bytes.Repeat([]byte{0x01}, 6<<20), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1}
	nullVersion := func(sql string) pgAnswer {
		if strings.HasPrefix(sql, "SELECT version()") {
			return pgAnswer{fields: []pgproto3.FieldDescription{column, text("current_user")}, rows: rows(pgRow(nil, []byte("reader")))}
		}
		return probeAnswers(counts, builtins)(sql)
	}
	generic := publicError(errAnswer)
	for name, tc := range map[string]struct {
		answer  func(string) pgAnswer
		message string
		bound   uint64
	}{
		// pgx refuses the message header before it allocates the body.
		"value past the budget": {probeAnswers(huge, builtins), errTooLarge.Error(), 32 << 20},
		// Small rows that together pass the budget.
		"rows past the budget": {probeAnswers(counts, many), errTooLarge.Error(), 64 << 20},
		// The probe reads values as they came and checks them itself.
		"count that is no number":       {probeAnswers(within, builtins), generic, 64 << 20},
		"NULL under a long column name": {nullVersion, generic, 64 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			c := hostile(core, "postgres", loopback(t, pgFake{statuses: standardStatuses(), answer: tc.answer}.serve), "disable")
			var res gpp.TestResult
			grown := allocated(func() { res, _ = c.probe(t) })
			if res.OK || res.Error == nil || res.Error.Message != tc.message {
				t.Fatalf("want the test to fail with %q, got %.500s", tc.message, js(res))
			}
			if grown > tc.bound {
				t.Fatalf("the failed test allocated %d MiB", grown>>20)
			}
		})
	}
	// Counts sent as text are read as numbers.
	legit := pgFake{statuses: standardStatuses(), answer: probeAnswers(pgRow([]byte("3"), []byte("0")), builtins)}
	res, _ := hostile(core, "postgres", loopback(t, legit.serve), "disable").probe(t)
	if !res.OK || res.Permissions == nil || res.Permissions.Level != "READ_ONLY" || res.Permissions.Read != "3 accessible tables and views" {
		t.Fatalf("want the test to pass, got %s", js(res))
	}
}

func TestProbeChecksAnswersItself(t *testing.T) {
	// The probe scans values as they came. database/sql would quote a value
	// it fails to convert, and the column name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	// The longest column name the probe's queries accept.
	name := strings.Repeat("\x01", maxColumnName)
	probe := func(t *testing.T, kind string, discover bool, expect func(sqlmock.Sqlmock)) (gpp.TestResult, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		expect(mock)
		mock.ExpectRollback()
		var res gpp.TestResult
		err = query{kind: kind, database: "app"}.probe(t.Context(), db, discover, &res)
		return res, err
	}
	identity := func(version, login any) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) {
			mock.ExpectQuery("SELECT version").WillReturnRows(sqlmock.NewRows([]string{name, "user"}).AddRow(version, login))
		}
	}
	counts := func(readable, writable any) func(sqlmock.Sqlmock) {
		return func(mock sqlmock.Sqlmock) {
			identity("16.4", "reader")(mock)
			mock.ExpectQuery("FILTER").WillReturnRows(sqlmock.NewRows([]string{name, "w"}).AddRow(readable, writable))
		}
	}
	for name, expect := range map[string]func(sqlmock.Sqlmock){
		"NULL version":                identity(nil, "reader"),
		"NULL login":                  identity("16.4", nil),
		"readable count is no number": counts(long, int64(0)),
		"writable count is no number": counts(int64(0), "x"),
	} {
		t.Run(name, func(t *testing.T) {
			var res gpp.TestResult
			var err error
			grown := allocated(func() { res, err = probe(t, "postgres", false, expect) })
			if err != errAnswer || res.Permissions != nil {
				t.Fatalf("want errAnswer, got %v", err)
			}
			if grown > 1<<20 {
				t.Fatalf("refusing the answer allocated %d MiB", grown>>20)
			}
		})
	}
	// MySQL sends text as bytes. A count is read whether it comes decoded or
	// as decimal text.
	res, err := probe(t, "mysql", false, func(mock sqlmock.Sqlmock) {
		mock.ExpectQuery(regexp.QuoteMeta("SELECT VERSION(), CURRENT_USER()")).WillReturnRows(sqlmock.NewRows([]string{"v", "u"}).AddRow([]byte("8.4.0"), []byte("reader@%")))
		mock.ExpectQuery("information_schema.tables").WithArgs("app").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow([]byte("12")))
		mock.ExpectQuery("SCHEMA_PRIVILEGES").WithArgs("app").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(int64(1)))
	})
	if err != nil || res.ServerVersion != "8.4.0" || res.Identity != "reader@%" || res.Permissions == nil || res.Permissions.Level != "READ_WRITE" || res.Permissions.Read != "12 accessible tables and views" {
		t.Fatalf("want the MySQL probe to pass, got %s %v", js(res), err)
	}
	// A name that is not text is left out, as a name past the limit is.
	res, err = probe(t, "postgres", true, func(mock sqlmock.Sqlmock) {
		identity("16.4", "reader")(mock)
		mock.ExpectQuery("SELECT datname").WillReturnRows(sqlmock.NewRows([]string{"datname"}).AddRow("app").AddRow(nil))
	})
	var details struct {
		Databases         []string
		DiscoveryComplete bool
	}
	if err != nil || json.Unmarshal(res.Details, &details) != nil || !slices.Equal(details.Databases, []string{"app"}) || details.DiscoveryComplete {
		t.Fatalf("want app listed and discovery incomplete, got %s %v", res.Details, err)
	}
	res, err = probe(t, "postgres", false, func(mock sqlmock.Sqlmock) {
		counts(int64(2), int64(0))(mock)
		mock.ExpectQuery("pg_proc").WillReturnRows(sqlmock.NewRows([]string{"proname"}).AddRow(nil).AddRow("abs"))
	})
	var metadata struct{ BuiltinFunctions []string }
	if err != nil || json.Unmarshal(res.MetadataUpdate, &metadata) != nil || !slices.Equal(metadata.BuiltinFunctions, []string{"abs"}) {
		t.Fatalf("want abs kept, got %s %v", res.MetadataUpdate, err)
	}
}

// attributeFields are the columns of pgOrigins's catalog query.
var attributeFields = []pgproto3.FieldDescription{
	{Name: []byte("attrelid"), DataTypeOID: 26, DataTypeSize: 4, TypeModifier: -1},
	{Name: []byte("attnum"), DataTypeOID: 21, DataTypeSize: 2, TypeModifier: -1},
	{Name: []byte("nspname"), DataTypeOID: 19, DataTypeSize: 64, TypeModifier: -1},
	{Name: []byte("relname"), DataTypeOID: 19, DataTypeSize: 64, TypeModifier: -1},
	{Name: []byte("attname"), DataTypeOID: 19, DataTypeSize: 64, TypeModifier: -1},
}

// attribute encodes a row of the catalog query in the formats pgx asked for.
func attribute(formats []int16, table uint32, num uint16, schema, relation, column string) []byte {
	oid, n := []byte(strconv.Itoa(int(table))), []byte(strconv.Itoa(int(num)))
	if format(formats, 0) == 1 {
		oid = binary.BigEndian.AppendUint32(nil, table)
	}
	if format(formats, 1) == 1 {
		n = binary.BigEndian.AppendUint16(nil, num)
	}
	return pgRow(oid, n, []byte(schema), []byte(relation), []byte(column))
}

// originFake answers the statement with fields and one row, and the catalog
// query with attributes. asked records whether the worker sent that query.
func originFake(fields []pgproto3.FieldDescription, attributes func([]int16) [][]byte, asked *atomic.Bool) pgFake {
	values := make([][]byte, len(fields))
	for i := range values {
		values[i] = []byte("v")
	}
	return pgFake{statuses: standardStatuses(), answer: func(sql string) pgAnswer {
		if !strings.Contains(sql, "pg_attribute") {
			return pgAnswer{fields: fields, rows: rows(pgRow(values...))}
		}
		asked.Store(true)
		return pgAnswer{params: []uint32{1028}, fields: attributeFields, rows: func(c net.Conn, formats []int16) (int, error) {
			return rows(attributes(formats)...)(c, formats)
		}}
	}}
}

func column(name string, table uint32, num uint16) pgproto3.FieldDescription {
	f := text(name)
	f.TableOID, f.TableAttributeNumber = table, num
	return f
}

func TestPostgresOriginsKeepOnlyResultColumns(t *testing.T) {
	long := strings.Repeat("c", maxOriginName)
	var asked atomic.Bool
	fake := originFake([]pgproto3.FieldDescription{column("x", 100, 1), column("b", 100, 2), column("c", 100, 3)}, func(formats []int16) [][]byte {
		return [][]byte{
			// Columns of the same tables that the result does not have.
			attribute(formats, 100, 7, "public", "t", "other"),
			attribute(formats, 100, 8, "public", "t", "another"),
			attribute(formats, 200, 1, "public", "u", "id"),
			attribute(formats, 100, 1, "public", "t", "a"),
			attribute(formats, 100, 2, "public", "t", "b"),
			// A name longer than any server's is never an origin.
			attribute(formats, 100, 2, "public", "t", long+"c"),
			attribute(formats, 100, 3, "public", "t", long),
			// Read only if the worker went on after finding every column.
			attribute(formats, 100, 1, "other", "u", "y"),
		}
	}, &asked)
	res := hostileClient(t, "postgres", loopback(t, fake.serve)).check(t, "sql_query", object{"sql": "SELECT a AS x, b, c FROM t"}, `"v"`)
	got := []string{}
	for _, col := range res.Table.Columns {
		got = append(got, col.Name+"="+col.SourceSchema+"."+col.SourceTable+"."+col.SourceColumn)
	}
	if want := []string{"x=public.t.a", "b=public.t.b", "c=public.t." + long}; !slices.Equal(got, want) {
		t.Fatalf("origins %q, want %q", got, want)
	}
}

func TestPostgresOriginsRefuseWideResults(t *testing.T) {
	wide := func(n int) []pgproto3.FieldDescription {
		fields := make([]pgproto3.FieldDescription, n)
		for i := range fields {
			fields[i] = column(fmt.Sprintf("c%d", i), 100, uint16(i+1))
		}
		return fields
	}
	none := func([]int16) [][]byte { return nil }
	// run refuses a result wider than 512 columns. Its origins are not read.
	var asked atomic.Bool
	_, err := hostileClient(t, "postgres", loopback(t, originFake(wide(513), none, &asked).serve)).call(t.Context(), "wide", "sql_query", object{"sql": "SELECT * FROM t"}, false)
	if err == nil || !strings.Contains(err.Error(), errObject.Error()) || asked.Load() {
		t.Fatalf("want the wide result refused before its origins are read, got %v, catalog asked %v", err, asked.Load())
	}
	res := hostileClient(t, "postgres", loopback(t, originFake(wide(512), none, &asked).serve)).check(t, "sql_query", object{"sql": "SELECT * FROM t"}, `"v"`)
	if len(res.Table.Columns) != 512 || !asked.Load() {
		t.Fatalf("want 512 columns and their origins asked, got %d columns", len(res.Table.Columns))
	}
}

func TestPostgresOriginsCostLittleToRefuse(t *testing.T) {
	// pgOrigins reads the catalog's answer through pgx rather than
	// database/sql, whose conversion errors quote the column name, and a
	// value they cannot read as a number, at about 30 times their size.
	// Refusing such an answer through pgx costs a few times its size.
	core := inProcess(t)
	big := bytes.Repeat([]byte{0x01}, 8<<20)
	call := func(t *testing.T, fake pgFake) error {
		t.Helper()
		_, err := hostile(core, "postgres", loopback(t, fake.serve), "disable").call(t.Context(), "origin", "sql_query", object{"sql": "SELECT a AS x FROM t"}, false)
		return err
	}
	// The first PostgreSQL statement compiles the parser, which later ones
	// reuse, so it is left out of the count.
	var asked atomic.Bool
	if err := call(t, originFake([]pgproto3.FieldDescription{column("x", 100, 1)}, func(formats []int16) [][]byte {
		return [][]byte{attribute(formats, 100, 1, "public", "t", "a")}
	}, &asked)); err != nil || !asked.Load() {
		t.Fatalf("want the origins read, got %v", err)
	}
	text := pgproto3.FieldDescription{Name: []byte("attnum"), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1}
	named := text
	named.Name = big
	for name, tc := range map[string]struct {
		attnum  pgproto3.FieldDescription
		value   []byte
		message string
	}{
		"number sent as long text":        {text, big, publicError(errAnswer)},
		"number of no known type":         {pgproto3.FieldDescription{Name: []byte("attnum"), DataTypeOID: 999999, DataTypeSize: -1, TypeModifier: -1}, big, publicError(errAnswer)},
		"number longer than its type":     {attributeFields[1], big, errTypedValue.Error()},
		"number under a long column name": {named, []byte("x"), publicError(errAnswer)},
	} {
		t.Run(name, func(t *testing.T) {
			fields := slices.Clone(attributeFields)
			fields[1] = tc.attnum
			var asked atomic.Bool
			fake := pgFake{statuses: standardStatuses(), answer: func(sql string) pgAnswer {
				if !strings.Contains(sql, "pg_attribute") {
					return pgAnswer{fields: []pgproto3.FieldDescription{column("x", 100, 1)}, rows: rows(pgRow([]byte("v")))}
				}
				asked.Store(true)
				return pgAnswer{params: []uint32{1028}, fields: fields, rows: func(c net.Conn, formats []int16) (int, error) {
					oid := []byte("100")
					if format(formats, 0) == 1 {
						oid = binary.BigEndian.AppendUint32(nil, 100)
					}
					return rows(pgRow(oid, tc.value, []byte("public"), []byte("t"), []byte("a")))(c, formats)
				}}
			}}
			var err error
			grown := allocated(func() { err = call(t, fake) })
			if err == nil || !strings.HasSuffix(err.Error(), tc.message) || !asked.Load() {
				t.Fatalf("want the catalog's answer refused with %q, got %v, catalog asked %v", tc.message, err, asked.Load())
			}
			if grown > 96<<20 {
				t.Fatalf("refusing the catalog's answer allocated %d MiB", grown>>20)
			}
		})
	}
}

// passThrough hands sqlmock's values to database/sql as they are, as a driver
// hands over values of its own types.
type passThrough struct{}

func (passThrough) ConvertValue(v any) (driver.Value, error) { return v, nil }

func TestCatalogObjectsAreReadAsTheyCame(t *testing.T) {
	// A driver may hand over a value of its own type, as go-ora does for a
	// file column. database/sql would quote the column name into its error
	// for a value no []byte takes. This is the longest name scan accepts.
	long := strings.Repeat("\x01", maxColumnName)
	read := func(t *testing.T, value driver.Value) ([]object, error) {
		t.Helper()
		db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passThrough{}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT objects").WillReturnRows(mock.NewRows([]string{long}).AddRow(value))
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var budget jsonbudget.Budget
		return objects(t.Context(), tx, &budget, "SELECT objects")
	}
	for _, value := range []driver.Value{`{"name":"notes"}`, []byte(`{"name":"notes"}`)} {
		if items, err := read(t, value); err != nil || len(items) != 1 || items[0]["name"] != "notes" {
			t.Fatalf("want the object read from %T, got %v %v", value, items, err)
		}
	}
	for _, value := range []driver.Value{struct{ dir, name string }{"DATA", "notes.txt"}, nil, int64(1)} {
		var err error
		grown := allocated(func() { _, err = read(t, value) })
		if err != errAnswer {
			t.Fatalf("want %T refused as errAnswer, got %v", value, err)
		}
		if grown > 1<<20 {
			t.Fatalf("refusing %T allocated %d MiB", value, grown>>20)
		}
	}
}

// mockTx returns a transaction whose next query, matching pattern, returns
// rows.
func mockTx(t *testing.T, pattern string, rows *sqlmock.Rows) (*sql.Tx, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectBegin()
	mock.ExpectQuery(pattern).WillReturnRows(rows)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback(); db.Close() })
	return tx, mock
}

var testLimits = gpp.Limits{MaxRows: 10, MaxResponseBytes: 1 << 20, MaxCellChars: 512}

func TestRunKeepsRowsBeforeOversizedRow(t *testing.T) {
	tx, _ := mockTx(t, "SELECT id FROM t", sqlmock.NewRows([]string{"id"}).AddRow("1").AddRow("2").
		RowError(1, &pgproto3.ExceededMaxBodyLenErr{MaxExpectedBodyLen: maxServerMessage, ActualBodyLen: 1 << 30}))
	q := query{kind: "postgres", tool: "sql_query", statement: "SELECT id FROM t", limit: 10}
	res, err := q.run(t.Context(), tx, testLimits)
	if err != nil || res.Table == nil || len(res.Table.Rows) != 1 || res.TruncatedReason != "size_limit" {
		t.Fatalf("want the first row and size_limit, got %s %v", js(res), err)
	}
}

func TestRunRefusesOversizedFirstRow(t *testing.T) {
	// A result that would keep no row reports the refusal rather than an
	// empty table. The MySQL driver replaces the budget's error with its own.
	for name, tc := range map[string]struct {
		err    error
		budget *shared.ReadBudget
	}{
		"message": {&pgproto3.ExceededMaxBodyLenErr{MaxExpectedBodyLen: maxServerMessage, ActualBodyLen: 1 << 30}, nil},
		"budget":  {mysql.ErrInvalidConn, exceeded(t)},
	} {
		t.Run(name, func(t *testing.T) {
			tx, _ := mockTx(t, "SELECT id FROM t", sqlmock.NewRows([]string{"id"}).AddRow("1").RowError(0, tc.err))
			q := query{kind: "mysql", tool: "sql_query", statement: "SELECT id FROM t", limit: 10, budget: tc.budget}
			if _, err := q.run(t.Context(), tx, testLimits); err != errTooLarge {
				t.Fatalf("want errTooLarge, got %v", err)
			}
		})
	}
	// The same driver error within the budget stays what it is.
	tx, _ := mockTx(t, "SELECT id FROM t", sqlmock.NewRows([]string{"id"}).AddRow("1").RowError(0, mysql.ErrInvalidConn))
	q := query{kind: "mysql", tool: "sql_query", statement: "SELECT id FROM t", limit: 10, budget: shared.NewReadBudget(maxServerRead)}
	if _, err := q.run(t.Context(), tx, testLimits); err != mysql.ErrInvalidConn {
		t.Fatalf("want the driver's error, got %v", err)
	}
}

func TestChangeDoesNotCommitAfterOversizedReturningRow(t *testing.T) {
	tx, mock := mockTx(t, "UPDATE t", sqlmock.NewRows([]string{"id"}).AddRow("1").AddRow("2").
		RowError(1, &pgproto3.ExceededMaxBodyLenErr{MaxExpectedBodyLen: maxServerMessage, ActualBodyLen: 1 << 30}))
	mock.ExpectRollback()
	q := query{kind: "postgres", tool: "sql_execute", limit: 10, statements: []statement{{verb: "UPDATE", text: "UPDATE t SET id = id RETURNING id", returning: true}}}
	if _, err := q.change(t.Context(), tx, testLimits); err != errTooLarge {
		t.Fatalf("a change whose RETURNING rows were cut must fail, got %v", err)
	}
	tx.Rollback()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRunMeasuresTextBeforeCopying(t *testing.T) {
	for name, tc := range map[string]struct {
		size   int
		limits gpp.Limits
	}{
		// Longer than the result may be.
		"bytes": {32 << 20, testLimits},
		// Within the result's size, longer than a cell may be.
		"characters": {7 << 19, gpp.Limits{MaxRows: 10, MaxResponseBytes: gpp.MaxFrameBytes, MaxCellChars: 512}},
	} {
		t.Run(name, func(t *testing.T) {
			value := bytes.Repeat([]byte("x"), tc.size)
			tx, _ := mockTx(t, "SELECT body FROM t", sqlmock.NewRows([]string{"body"}).AddRow(value))
			q := query{kind: "mysql", tool: "sql_query", statement: "SELECT body FROM t", limit: 10}
			var res gpp.ToolResult
			var err error
			grown := allocated(func() { res, err = q.run(t.Context(), tx, tc.limits) })
			if err != nil || res.Table == nil || len(res.Table.Rows) != 0 || res.TruncatedReason != "size_limit" {
				t.Fatalf("want the value left out with size_limit, got %.500s %v", js(res), err)
			}
			// sqlmock copies the value twice and database/sql once. A
			// fourth copy would be the text that the result leaves out.
			if grown > 7*uint64(len(value))/2 {
				t.Fatalf("leaving out %d KiB of text allocated %d KiB", len(value)>>10, grown>>10)
			}
		})
	}
}

func TestRunMeasuresColumnNamesBeforeEncoding(t *testing.T) {
	// Encoding writes each control byte as six.
	name := strings.Repeat("\x01", gpp.MaxFrameBytes/4+1)
	tx, _ := mockTx(t, "SELECT", sqlmock.NewRows([]string{name}).AddRow("1"))
	q := query{kind: "postgres", tool: "sql_query", statement: "SELECT 1", limit: 10}
	var err error
	grown := allocated(func() { _, err = q.run(t.Context(), tx, testLimits) })
	if err != errObject {
		t.Fatalf("want errObject, got %v", err)
	}
	if grown > uint64(len(name)) {
		t.Fatalf("refusing a column name of %d MiB allocated %d MiB", len(name)>>20, grown>>20)
	}
}

// explain runs the PostgreSQL or MySQL plan query against a mocked plan.
func explain(t *testing.T, kind string, plan []byte, analyze bool) (gpp.ToolResult, error) {
	t.Helper()
	tx, _ := mockTx(t, "EXPLAIN", sqlmock.NewRows([]string{"plan"}).AddRow(plan))
	q := query{kind: kind, tool: "sql_explain", statement: "SELECT * FROM t", args: arguments{Analyze: analyze}}
	if kind == "postgres" {
		return q.pgExplain(t.Context(), tx)
	}
	return q.mysqlExplain(t.Context(), tx, false)
}

func TestExplainRefusesOversizedPlanBeforeDecoding(t *testing.T) {
	// Valid plans just over the result size, made of tiny nodes that cost far
	// more memory decoded than as text. The result refuses them either way.
	nodes := strings.Repeat(`{},`, 5<<20/3) + `{}`
	for kind, plan := range map[string][]byte{
		"postgres": []byte(`[{"Plan":{"Node Type":"Result","Plans":[` + nodes + `]}}]`),
		"mysql":    []byte(`{"query_block":{"select_id":1,"nested_loop":[` + nodes + `]}}`),
	} {
		t.Run(kind, func(t *testing.T) {
			var err error
			grown := allocated(func() { _, err = explain(t, kind, plan, false) })
			if err != errObject {
				t.Fatalf("want errObject, got %v", err)
			}
			if grown > 4*uint64(len(plan)) {
				t.Fatalf("refusing a plan of %d MiB allocated %d MiB", len(plan)>>20, grown>>20)
			}
		})
	}
}

func TestExplainPricesPlanBeforeDecoding(t *testing.T) {
	// Chains of single-member objects model to about 80 times their size, so
	// the dense plans fit the result's size and not the decoding budget.
	chain := strings.Repeat(`{"":`, 100) + "0" + strings.Repeat("}", 100)
	dense := strings.Repeat(chain+",", 6999) + chain
	deep := strings.Repeat("[", jsonbudget.MaxDepth) + strings.Repeat("]", jsonbudget.MaxDepth)
	for name, tc := range map[string]struct {
		kind, plan string
		want       error
	}{
		"postgres dense": {"postgres", `[{"Plan":{"Node Type":"Result","Plans":[` + dense + `]}}]`, jsonbudget.ErrTooLarge},
		"postgres deep":  {"postgres", `[{"Plan":{"Node Type":"Result","Plans":` + deep + `}}]`, jsonbudget.ErrTooDeep},
		"mysql dense":    {"mysql", `{"query_block":{"select_id":1,"nested_loop":[` + dense + `]}}`, jsonbudget.ErrTooLarge},
		"mysql deep":     {"mysql", `{"query_block":` + deep + `}`, jsonbudget.ErrTooDeep},
	} {
		t.Run(name, func(t *testing.T) {
			if len(tc.plan) > gpp.MaxFrameBytes/2 {
				t.Fatalf("the plan has %d bytes, more than the size check allows", len(tc.plan))
			}
			if _, err := explain(t, tc.kind, []byte(tc.plan), false); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestPublicErrorNamesLimits(t *testing.T) {
	for _, err := range []error{errTooLarge, jsonbudget.ErrTooLarge, jsonbudget.ErrTooDeep} {
		if got := publicError(fmt.Errorf("read: %w", err)); got != err.Error() {
			t.Errorf("publicError(%v) = %q", err, got)
		}
	}
}

func TestMySQLExplainTreeKeepsAThousandOperators(t *testing.T) {
	res, err := explain(t, "mysql", []byte(strings.Repeat("-> Table scan on t\n", 1500)), true)
	var out struct {
		Truncated bool
		Summary   struct{ Operators []object }
	}
	if err != nil || json.Unmarshal(res.StructuredContent, &out) != nil || len(out.Summary.Operators) != 1000 || !out.Truncated {
		t.Fatalf("want 1000 operators and truncated, got %d operators, truncated %v, error %v", len(out.Summary.Operators), out.Truncated, err)
	}
}

// listing is the answer of remoteList.
type listing struct {
	Schemas []struct {
		Name          string
		Tables, Views int
	}
	Tables []struct {
		Schema, Name, Kind string
		EstimatedRows      *int64
		Comment            *string
	}
	Truncated bool
}

// list runs remoteList for q against rows.
func list(t *testing.T, q query, rows *sqlmock.Rows) (listing, error) {
	t.Helper()
	tx, _ := mockTx(t, "SELECT", rows)
	res, err := q.remoteList(t.Context(), tx, "SELECT tables")
	var out listing
	if err == nil && json.Unmarshal(res.StructuredContent, &out) != nil {
		t.Fatalf("the listing is not JSON: %.500s", res.StructuredContent)
	}
	return out, err
}

func TestRemoteListBoundsWhatItKeeps(t *testing.T) {
	columns := strings.Fields("schema name kind rows comment")
	listed := func(t *testing.T, q query, rows *sqlmock.Rows) listing {
		t.Helper()
		out, err := list(t, q, rows)
		if err != nil {
			t.Fatalf("listing failed: %v", err)
		}
		return out
	}
	// Names as long as servers allow are listed and counted. MySQL allows 64
	// characters, SQL Server 128, of up to three bytes each here.
	cjk := strings.Repeat("名", 50)
	out := listed(t, query{kind: "mysql", database: "app", limit: 1000}, sqlmock.NewRows(columns).AddRow([]byte("app"), []byte(cjk), []byte("table"), []byte("7"), []byte("notes")))
	if len(out.Tables) != 1 || out.Tables[0].Name != cjk || out.Tables[0].EstimatedRows == nil || *out.Tables[0].EstimatedRows != 7 ||
		out.Tables[0].Comment == nil || *out.Tables[0].Comment != "notes" || out.Schemas[0].Tables != 1 || out.Truncated {
		t.Fatalf("want the table listed, got %+v", out)
	}
	wide := strings.Repeat("名", 128)
	out = listed(t, query{kind: "sqlserver", limit: 1000}, sqlmock.NewRows(columns).AddRow(wide, wide, "view", nil, nil))
	if len(out.Schemas) != 1 || out.Schemas[0].Name != wide || out.Schemas[0].Views != 1 || len(out.Tables) != 1 || out.Tables[0].EstimatedRows != nil || out.Truncated {
		t.Fatalf("want the schema and view listed, got %+v", out)
	}
	// Rows left out, past the limit or by policy, take no room: every schema
	// is listed with its full counts.
	rows := sqlmock.NewRows(columns)
	comment := strings.Repeat("c", 300)
	for s := range 15 {
		for i := range 1000 {
			rows.AddRow(fmt.Sprintf("s%02d", s), fmt.Sprintf("t%04d", i), "table", int64(i), comment)
		}
	}
	out = listed(t, query{kind: "postgres", limit: 100}, rows)
	if len(out.Schemas) != 15 || len(out.Tables) != 100 || !out.Truncated {
		t.Fatalf("want 15 schemas, 100 tables and truncated, got %d schemas, %d tables, truncated %v", len(out.Schemas), len(out.Tables), out.Truncated)
	}
	for _, s := range out.Schemas {
		if s.Tables != 1000 {
			t.Fatalf("want 1000 tables counted in %s, got %d", s.Name, s.Tables)
		}
	}
	big := strings.Repeat("c", 1<<20)
	rows = sqlmock.NewRows(columns)
	for i := range 3 {
		rows.AddRow("hidden", fmt.Sprintf("t%d", i), "table", int64(1), big)
		rows.AddRow("app", fmt.Sprintf("x%d", i), "table", int64(1), big)
	}
	rows.AddRow("app", "notes", "table", int64(1), nil)
	out = listed(t, query{kind: "postgres", limit: 1000, policy: policy{Allowlist: []string{"app.n*"}}}, rows)
	if len(out.Schemas) != 1 || out.Schemas[0].Name != "app" || out.Schemas[0].Tables != 1 || len(out.Tables) != 1 || out.Tables[0].Name != "notes" || out.Truncated {
		t.Fatalf("want only app.notes, got %+v", out)
	}
	// The list of tables ends at the first one whose text would pass what
	// the result may hold. Later tables are still counted, and later schemas
	// listed while their names fit.
	rows = sqlmock.NewRows(columns)
	for i := range 3 {
		rows.AddRow("app", fmt.Sprintf("t%d", i), "table", int64(1), big)
	}
	rows.AddRow("app", "t3", "table", int64(1), big+big[:1<<19])
	rows.AddRow("app", "t4", "table", int64(1), nil)
	rows.AddRow("zz", "t5", "table", int64(1), nil)
	rows.AddRow(strings.Repeat("s", 1<<20), "t6", "table", int64(1), nil)
	out = listed(t, query{kind: "postgres", limit: 1000}, rows)
	if len(out.Tables) != 3 || out.Tables[2].Name != "t2" || !out.Truncated || len(out.Schemas) != 2 || out.Schemas[0].Tables != 5 || out.Schemas[1].Name != "zz" || out.Schemas[1].Tables != 1 {
		t.Fatalf("want t0 to t2 listed, app and zz counted, got %d tables, schemas %+v, truncated %v", len(out.Tables), out.Schemas, out.Truncated)
	}
	// A schema left out marks the list truncated too.
	out = listed(t, query{kind: "postgres", limit: 1000}, sqlmock.NewRows(columns).AddRow(strings.Repeat("a", 3<<20), nil, nil, nil, nil).AddRow(strings.Repeat("b", 2<<20), nil, nil, nil, nil))
	if len(out.Schemas) != 1 || len(out.Tables) != 0 || !out.Truncated {
		t.Fatalf("want one schema listed and the list truncated, got %d schemas, truncated %v", len(out.Schemas), out.Truncated)
	}
	// A table left out with a schema whose name does not fit ends the list of
	// tables too, rather than the list skipping it and going on with the
	// tables of a later, shorter schema.
	first := strings.Repeat("c", gpp.MaxFrameBytes/2-5<<10-len("s")-len("s"+"t1"+"table"))
	wideSchema := strings.Repeat("x", 10<<10)
	out = listed(t, query{kind: "postgres", limit: 1000}, sqlmock.NewRows(columns).
		AddRow("s", "t1", "table", int64(1), first).
		AddRow(wideSchema, "t2", "table", int64(1), nil).
		AddRow("y", "t3", "table", int64(1), nil))
	if len(out.Tables) != 1 || out.Tables[0].Name != "t1" || len(out.Schemas) != 2 || out.Schemas[1].Name != "y" || out.Schemas[1].Tables != 1 || !out.Truncated {
		t.Fatalf("want t1 listed, y counted and the list truncated, got %d tables, schemas %+v, truncated %v", len(out.Tables), out.Schemas, out.Truncated)
	}
	// A schema left out with no table in its row leaves the list of tables
	// complete so far.
	out = listed(t, query{kind: "postgres", limit: 1000}, sqlmock.NewRows(columns).
		AddRow("s", "t1", "table", int64(1), first).
		AddRow(wideSchema, nil, nil, nil, nil).
		AddRow("y", "t3", "table", int64(1), nil))
	if len(out.Tables) != 2 || out.Tables[1].Name != "t3" || len(out.Schemas) != 2 || !out.Truncated {
		t.Fatalf("want t1 and t3 listed and the list truncated, got %d tables, schemas %+v, truncated %v", len(out.Tables), out.Schemas, out.Truncated)
	}
	// Text of exactly half a frame is kept, and the encoded listing is then
	// larger than the result may be. One byte more and the table is left out.
	exact := gpp.MaxFrameBytes/2 - len("app") - len("app"+"t0"+"table")
	pg := query{kind: "postgres", limit: 1000}
	if _, err := list(t, pg, sqlmock.NewRows(columns).AddRow("app", "t0", "table", int64(1), strings.Repeat("c", exact))); err != errObject {
		t.Fatalf("want the listing refused by the result's size, got %v", err)
	}
	out = listed(t, pg, sqlmock.NewRows(columns).AddRow("app", "t0", "table", int64(1), strings.Repeat("c", exact+1)))
	if len(out.Tables) != 0 || !out.Truncated || len(out.Schemas) != 1 || out.Schemas[0].Tables != 1 {
		t.Fatalf("want the table counted, not listed, got %d tables, schemas %+v", len(out.Tables), out.Schemas)
	}
}

func TestRemoteListChecksValuesItself(t *testing.T) {
	// remoteList scans values as they came. database/sql would quote a value
	// it fails to convert, and the column name, into its error.
	long := strings.Repeat("\x01", 4<<20)
	columns := []string{"schema", "name", "kind", long, "comment"}
	for name, row := range map[string][]driver.Value{
		"NULL schema":                {nil, "t", "table", int64(1), nil},
		"name that is no text":       {"app", int64(1), "table", int64(1), nil},
		"kind that is no text":       {"app", "t", int64(1), int64(1), nil},
		"estimate that is no number": {"app", "t", "table", long, nil},
		"comment that is no text":    {"app", "t", "table", int64(1), int64(1)},
	} {
		t.Run(name, func(t *testing.T) {
			rows := sqlmock.NewRows(columns).AddRow(row...)
			var err error
			grown := allocated(func() { _, err = list(t, query{kind: "postgres", limit: 10}, rows) })
			if err != errAnswer {
				t.Fatalf("want errAnswer, got %v", err)
			}
			if grown > 1<<20 {
				t.Fatalf("refusing the row allocated %d MiB", grown>>20)
			}
		})
	}
}

// fill returns how many copies of doc one decoding budget admits.
func fill(doc []byte) int {
	var budget jsonbudget.Budget
	n := 0
	for budget.Spend(doc) == nil {
		n++
	}
	return n
}

// chain nests 500 single-member objects, about 80 times its size decoded.
var chain = strings.Repeat(`{"a":`, 500) + `0` + strings.Repeat(`}`, 500)

func TestCatalogListingPricesAllKindsTogether(t *testing.T) {
	// The objects of every kind are kept until the answer is encoded, so
	// they share one decoding budget. Each kind here fits it alone.
	row := []byte(`{"schema":"public","name":"o","x":` + chain + `}`)
	n := fill(row) * 3 / 5
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	kinds := []string{"view", "function"}
	queries := map[string]string{}
	for _, kind := range kinds {
		queries[kind] = "SELECT " + kind
		rows := sqlmock.NewRows([]string{"object"})
		for range n {
			rows.AddRow(row)
		}
		mock.ExpectQuery(queries[kind]).WillReturnRows(rows)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := query{kind: "postgres", tool: "sql_list_objects", limit: 100, args: arguments{Kinds: kinds}}
	grown := allocated(func() { _, err = q.remoteObjects(t.Context(), tx, testLimits, queries) })
	if err != jsonbudget.ErrTooLarge {
		t.Fatalf("want the objects refused by the budget, got %v", err)
	}
	if grown > 384<<20 {
		t.Fatalf("refusing the objects allocated %d MiB", grown>>20)
	}
}

func TestTableDescriptionPricesAllQueriesTogether(t *testing.T) {
	// The table, its columns and its index issues are kept together, so they
	// share one decoding budget. Each fits it alone.
	row := []byte(`{"name":"c","x":` + chain + `}`)
	n := fill(row) * 2 / 5
	table := []byte(`{"schema":"public","name":"t","kind":"table","x":[` + strings.Repeat(chain+",", n-1) + chain + `]}`)
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	queries := map[string]string{}
	for _, key := range []string{"table", "columns", "primaryKey", "foreignKeys", "referencedBy", "indexes", "checks", "issues"} {
		queries[key] = "SELECT " + key
		rows := sqlmock.NewRows([]string{"object"})
		switch key {
		case "table":
			rows.AddRow(table)
		case "columns", "issues":
			for range n {
				rows.AddRow(row)
			}
		}
		mock.ExpectQuery(queries[key]).WillReturnRows(rows)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := query{kind: "postgres", tool: "sql_describe_table", schema: "public", table: "t", limit: 100, args: arguments{IndexHealth: true}}
	grown := allocated(func() { _, err = q.remoteTable(t.Context(), tx, queries) })
	if err != jsonbudget.ErrTooLarge {
		t.Fatalf("want the description refused by the budget, got %v", err)
	}
	if grown > 384<<20 {
		t.Fatalf("refusing the description allocated %d MiB", grown>>20)
	}
}

func TestCatalogRowsArePricedTogether(t *testing.T) {
	// Each row is a small object nesting one member per level, about 80 times
	// its size once decoded. Within the byte limit, the rows together model to
	// several hundred MiB, so they are refused before the decoder builds them.
	row := `{"name":"t","kind":"table","x":` + chain + `}`
	rows := sqlmock.NewRows([]string{"object"})
	for range (gpp.MaxFrameBytes - 1<<20) / len(row) {
		rows.AddRow([]byte(row))
	}
	tx, _ := mockTx(t, "SELECT", rows)
	if _, err := objects(t.Context(), tx, new(jsonbudget.Budget), "SELECT catalog"); err != jsonbudget.ErrTooLarge {
		t.Fatalf("want the rows refused by the budget, got %v", err)
	}
	// Real catalog rows are read as before.
	tx, _ = mockTx(t, "SELECT", sqlmock.NewRows([]string{"object"}).AddRow([]byte(`{"name":"notes","kind":"table","nullable":1}`)))
	if out, err := objects(t.Context(), tx, new(jsonbudget.Budget), "SELECT catalog"); err != nil || len(out) != 1 || out[0]["nullable"] != true {
		t.Fatalf("plain rows: %v, %v", out, err)
	}
}

func TestPostgresReadsRowAsLargeAsMySQLPacket(t *testing.T) {
	// 64 MiB is MySQL's default max_allowed_packet. A row that large, with
	// its message header and the connection setup, still fits one budget.
	port := loopback(t, dataFake(standardStatuses(), binaryRows(1, 64<<20)).serve)
	hostileClient(t, "postgres", port).check(t, "sql_query", object{"sql": "SELECT id, data FROM t"}, "[binary: 67108864 bytes]")
}
