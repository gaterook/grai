//go:build sqlserver

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// intNRows is a result of one INTN column of the given size, rows rows that
// hold NULL, and DONE. go-mssqldb's ColumnTypeScanType panics on a size
// other than 1, 2, 4 or 8, and the goroutine in which it reads a reply hands
// over five tokens before it waits for the driver to take one.
func intNRows(size byte, rows int) []byte {
	answer := []byte{0x81, 1, 0, 0, 0, 0, 0, 0x09, 0, 0x26, size, 1, 'n', 0}
	for range rows {
		answer = append(answer, 0xd1, 0)
	}
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, byte(rows), byte(rows>>8), 0, 0, 0, 0, 0, 0)
}

// binaryRows is a result of an INTN column of size 3 and a VARBINARY(MAX)
// column, rows rows of NULL and size bytes, and DONE: more than the driver
// has received when the guard closes the socket.
func binaryRows(rows, size int) []byte {
	answer := []byte{0x81, 2, 0}
	answer = append(answer, 0, 0, 0, 0, 0x09, 0, 0x26, 3, 1, 'a', 0)
	answer = append(answer, 0, 0, 0, 0, 0x09, 0, 0xa5, 0xff, 0xff, 1, 'b', 0)
	value := bytes.Repeat([]byte{'x'}, size)
	for range rows {
		// A NULL, then a value of unknown length in one chunk.
		answer = append(answer, 0xd1, 0, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
		answer = binary.LittleEndian.AppendUint32(answer, uint32(size))
		answer = append(answer, value...)
		answer = append(answer, 0, 0, 0, 0)
	}
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, byte(rows), byte(rows>>8), 0, 0, 0, 0, 0, 0)
}

// wideIntNAnswer is a result of n INTN columns, the first of size first and
// the others of size 4, without rows.
func wideIntNAnswer(n int, first byte) []byte {
	answer := []byte{0x81, byte(n), byte(n >> 8)}
	for i := range n {
		size := byte(4)
		if i == 0 {
			size = first
		}
		name := fmt.Sprintf("c%d", i)
		answer = append(answer, 0, 0, 0, 0, 0x09, 0, 0x26, size, byte(len(name)))
		answer = append(answer, ucs2(name)...)
	}
	return append(answer, 0xfd, 0x10, 0, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

// replyReaders counts the goroutines in which go-mssqldb reads a reply.
func replyReaders() int { return strings.Count(goroutines(), "go-mssqldb.processSingleResponse(") }

func TestSQLServerPanicLeavesNoReaderBehind(t *testing.T) {
	// go-mssqldb reads a reply in a goroutine that hands it over five tokens
	// at a time, and only its Rows.Next and Rows.Close take them. After a
	// panic in ColumnTypeScanType the guard called neither, so each call
	// left a goroutine waiting for good, and the race detector found the
	// next connection using the buffer that goroutine still read into.
	for _, tc := range []struct {
		name   string
		answer []byte
	}{
		{"rows the driver has received", intNRows(3, 40)},
		{"rows the driver has not received yet", binaryRows(64, 64<<10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			c := tdsClient(t, tdsServer(tc.answer))
			before := replyReaders()
			const calls = 20
			for range calls {
				if _, err := c.callWithin(t, "sql_query", object{"sql": "SELECT n FROM t"}); err == nil || !strings.HasSuffix(err.Error(), ": "+errDriverFailed.Error()) {
					t.Fatalf("want the driver failure reported, got %v", err)
				}
			}
			if n := strings.Count(logs.String(), "the database driver panicked (string)"); n != calls {
				t.Fatalf("logged %d panics, want %d", n, calls)
			}
			// The guard closes a broken connection in the background.
			waitFor(t, func() bool { return replyReaders() <= before })
		})
	}
}

func TestSQLServerWideResultReportsTheDriverPanic(t *testing.T) {
	// query.run refused a result of more than 512 columns before its next
	// call to the driver, which reports a panic in ColumnTypeScanType, so
	// the model was told to choose an accessible object.
	for _, tc := range []struct {
		first  byte
		want   error
		panics int
	}{{3, errDriverFailed, 1}, {4, errObject, 0}} {
		logs := captureLog(t)
		_, err := tdsClient(t, tdsServer(wideIntNAnswer(513, tc.first))).callWithin(t, "sql_query", object{"sql": "SELECT * FROM wide"})
		if err == nil || !strings.HasSuffix(err.Error(), ": "+tc.want.Error()) {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
		if n := strings.Count(logs.String(), "the database driver panicked"); n != tc.panics {
			t.Fatalf("logged %d panics, want %d", n, tc.panics)
		}
	}
}
