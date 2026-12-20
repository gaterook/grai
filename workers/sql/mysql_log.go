//go:build !sqlserver && !oracle

package main

import (
	"fmt"
	"reflect"
	"strconv"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

// maxLogEntry bounds the text of one log entry of the MySQL driver.
const maxLogEntry = 2 << 10

// logCutMark ends an entry that was cut to maxLogEntry bytes.
const logCutMark = " [cut]"

// The MySQL driver logs text that a server sent, such as the name of the
// authentication plugin its greeting asks for, and it does so during a
// connection test, which runs before anyone approves the server. Its own
// logger writes that text whole, of any length, to standard error and waits
// for the write.
func init() {
	// A driver configuration takes the logger set when it is made.
	if err := mysql.SetLogger(mysqlLog{}); err != nil {
		panic(err)
	}
}

// mysqlLog writes each entry of the MySQL driver to the worker's log as one
// line of at most maxLogEntry bytes, without making the driver wait.
type mysqlLog struct{}

func (mysqlLog) Print(v ...any) { workerLog.print("[mysql] " + logLine(v...)) }

// logLine formats v as log.Print does, as one line: control characters and
// bytes that are not UTF-8 are escaped, and the line is cut after
// maxLogEntry bytes. Of a long operand, it copies only what it keeps.
func logLine(v ...any) string {
	line := make([]byte, 0, 128)
	wasString := false
	for i, arg := range v {
		text, isString := operandText(arg)
		// log.Print, like fmt.Sprint, puts a space between two operands
		// when neither is a string.
		if i > 0 && !isString && !wasString {
			line = append(line, ' ')
		}
		wasString = isString
		var full bool
		if line, full = appendEscaped(line, text); full {
			return string(line) + logCutMark
		}
	}
	return string(line)
}

// operandText is the text log.Print writes for arg. A string, such as one
// that quotes what a server sent, is passed on as it is, not copied.
func operandText(arg any) (text string, isString bool) {
	if s, ok := arg.(string); ok {
		return s, true
	}
	return fmt.Sprint(arg), arg != nil && reflect.TypeOf(arg).Kind() == reflect.String
}

// appendEscaped appends s to line, escaping what is not printable, as long as
// line stays within maxLogEntry bytes. It reports whether s did not fit.
func appendEscaped(line []byte, s string) ([]byte, bool) {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		start := len(line)
		switch {
		case r == utf8.RuneError && size == 1:
			line = fmt.Appendf(line, `\x%02x`, s[i])
		case r == '\\':
			line = append(line, `\\`...)
		case strconv.IsPrint(r):
			line = append(line, s[i:i+size]...)
		default:
			// The rune's escape, such as \n or \u2028, without the quotes.
			quoted := strconv.AppendQuoteRuneToASCII(line, r)
			line = append(line[:start], quoted[start+1:len(quoted)-1]...)
		}
		if len(line) > maxLogEntry {
			return line[:start], true
		}
		i += size
	}
	return line, false
}
