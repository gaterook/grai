package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

var severityPattern = regexp.MustCompile("(?i)\\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|SEVERE|FATAL|CRITICAL|CRIT|ALERT|EMERGENCY|EMERG)\\b")
var datePrefix = regexp.MustCompile("^[\\[ ]*([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)")

// timeFields are the fields of a JSON record that may hold its time.
var timeFields = []string{"@timestamp", "timestamp", "time", "ts"}

func level(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	switch v {
	case "ERROR", "ERR", "SEVERE":
		return "ERROR"
	case "FATAL", "CRITICAL", "CRIT", "ALERT", "EMERGENCY", "EMERG":
		return "FATAL"
	case "WARNING", "WARN":
		return "WARN"
	case "TRACE", "DEBUG", "INFO", "NOTICE":
		return v
	}
	return ""
}
func getField(m obj, override string, names ...string) any {
	_, v := findField(m, override, names...)
	return v
}

// findField returns the first field that m has, and its name.
func findField(m obj, override string, names ...string) (string, any) {
	if override != "" {
		names = []string{override}
	}
	for _, k := range names {
		if v, ok := m[k]; ok {
			return k, v
		}
		var at any = m
		for _, part := range strings.Split(k, ".") {
			o, _ := at.(obj)
			at = o[part]
		}
		if at != nil {
			return k, at
		}
	}
	return "", nil
}
func (l logSettings) timestamp(v any) time.Time {
	if n, ok := v.(json.Number); ok {
		if i, e := n.Int64(); e == nil {
			if l.TimestampUnit == "seconds" {
				return time.Unix(i, 0)
			}
			return time.UnixMilli(i)
		}
	}
	s := text(v)
	if l.TimestampPattern != "" {
		layout := strings.NewReplacer("uuuu", "2006", "yyyy", "2006", "MMM", "Jan", "MM", "01", "dd", "02", "HH", "15", "mm", "04", "ss", "05", "SSSSSSSSS", "000000000", "SSSSSS", "000000", "SSS", "000", "XXX", "Z07:00", "XX", "Z0700", "'T'", "T").Replace(l.TimestampPattern)
		for i := min(len(s), len(layout)+5); i >= max(1, len(layout)-6); i-- {
			if t, e := time.ParseInLocation(layout, s[:i], l.location); e == nil {
				return t
			}
		}
		return time.Time{}
	}
	m := datePrefix.FindStringSubmatch(s)
	if len(m) < 2 {
		return time.Time{}
	}
	ts := strings.ReplaceAll(strings.ReplaceAll(m[1], " ", "T"), ",", ".")
	for _, format := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05"} {
		if t, e := time.ParseInLocation(format, ts, l.location); e == nil {
			return t
		}
	}
	return time.Time{}
}

// probeTime stands for the time of a record in a timeProbe.
const probeTime = "2000-01-01T00:00:00Z"

// timeProbe holds a time in each field that may hold the time of a record. The
// daemon masks it beside the lines of a batch, which takes no request of its own:
// a field that comes back with another value is one that the policy hides.
func (l logSettings) timeProbe() obj {
	names := timeFields
	if l.TimestampField != "" {
		names = []string{l.TimestampField}
	}
	probe := obj{}
	for _, name := range names {
		parts := strings.Split(name, ".")
		var v any = probeTime
		for i := len(parts) - 1; i > 0; i-- {
			v = obj{parts[i]: v}
		}
		probe[parts[0]] = v
	}
	return probe
}

// hiddenTime returns the time of a record whose masked form has none, given the
// record itself and the masked timeProbe. A time written without separators can
// pass for a card number, and a zone with the digits after it for a phone number: a
// search by time on a PROD connection would miss such records. A time is no
// personal data, but one in a field that the policy names stays hidden. So do
// digits that give a time in the future, which may be a real card number.
func (l logSettings) hiddenTime(line []byte, object bool, shown obj) time.Time {
	var value any = string(line)
	if object {
		var m obj
		if decode(line, &m) != nil {
			return time.Time{}
		}
		var name string
		if name, value = findField(m, l.TimestampField, timeFields...); getField(shown, name) != probeTime {
			return time.Time{}
		}
	}
	stamp := l.timestamp(value)
	if stamp.After(time.Now().AddDate(0, 0, 2)) {
		return time.Time{}
	}
	return stamp
}
func sanitized(s string) string {
	plain := true
	for i := 0; i < len(s) && plain; i++ {
		plain = s[i] >= ' ' && s[i] < 0x7f || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'
	}
	if plain {
		return s
	}
	return strings.Map(func(r rune) rune {
		if control(r) && r != '\t' && r != '\n' && r != '\r' {
			return -1
		}
		return r
	}, s)
}

func maskText(ctx context.Context, s worker.Session, line string) (string, error) {
	data, e := s.Mask(ctx, raw(line))
	if e != nil {
		return "", refused
	}
	var masked string
	if json.Unmarshal(data, &masked) != nil {
		return "", refused
	}
	return sanitized(masked), nil
}

// object reports whether a line is to be read as a JSON object. Any other line
// is text, one that holds too many values to decode included.
func (l logSettings) object(line []byte) bool {
	line = bytes.TrimLeft(line, " \t\r\n")
	return l.Format != "text" && len(line) > 0 && line[0] == '{' && json.Valid(line) && jsonbudget.Check(line) == nil
}

// read fills in what the lines of a batch say. It masks every line, in one call
// to the daemon, before anything looks at it: only masked values take part in
// filtering. A match, a count, or the time a search takes must not disclose a
// secret, so no line is left out of the masking because its raw text does not
// match either.
func (l logSettings) read(ctx context.Context, s worker.Session, q *logQuery, batch []record) error {
	var lines []*record
	var trees [][]byte
	for i := range batch {
		r := &batch[i]
		if !r.wanted {
			continue
		}
		line := bytes.TrimSuffix(r.data, []byte{'\r'})
		r.object = l.object(line)
		if !r.object {
			line = raw(string(line))
		}
		lines, trees = append(lines, r), append(trees, line)
	}
	if len(lines) == 0 {
		return nil
	}
	trees = append(trees, raw(l.timeProbe()))
	data, e := s.Mask(ctx, slices.Concat([]byte{'['}, bytes.Join(trees, []byte{','}), []byte{']'}))
	if e != nil {
		return refused
	}
	var masked []json.RawMessage
	var shown obj
	if json.Unmarshal(data, &masked) != nil || len(masked) != len(trees) || decode(masked[len(lines)], &shown) != nil {
		return refused
	}
	for i, r := range lines {
		if e := l.judge(q, r, masked[i], shown); e != nil {
			return e
		}
	}
	return nil
}

// readSafely is read for a goroutine of its own. The protocol keeps a panic in a
// call from ending the worker and the calls beside it, but only on the
// goroutine of the call, and it is a server that chooses what a log holds.
func (l logSettings) readSafely(ctx context.Context, s worker.Session, q *logQuery, batch []record) (e error) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("ssh-logs: reading a batch panicked (%T)\n%s", v, debug.Stack())
			e = refused
		}
	}()
	return l.read(ctx, s, q, batch)
}

// judge reads a masked line and applies the filters to it.
func (l logSettings) judge(q *logQuery, r *record, masked json.RawMessage, shown obj) error {
	if r.object {
		r.text = string(masked)
	} else if json.Unmarshal(masked, &r.text) != nil {
		return refused
	}
	r.text = sanitized(r.text)
	matches, timed := q.filter == nil || q.filter.MatchString(r.text), !q.to.IsZero()
	if !matches && !timed {
		return nil
	}
	var fields obj
	if r.object {
		if decode(masked, &fields) != nil {
			return refused
		}
		r.stamp = l.timestamp(getField(fields, l.TimestampField, timeFields...))
	} else if l.Format != "jsonl" {
		r.stamp = l.timestamp(r.text)
	}
	if r.stamp.IsZero() && (r.object || l.Format != "jsonl") {
		r.stamp = l.hiddenTime(r.data, r.object, shown)
	}
	if r.undated = timed && r.stamp.IsZero(); r.undated || timed && (r.stamp.Before(q.from) || !r.stamp.Before(q.to)) || !matches {
		return nil
	}
	if r.object {
		r.level = level(text(getField(fields, l.LevelField, "level", "severity", "log.level")))
	} else if l.Format != "jsonl" {
		r.level = level(severityPattern.FindString(r.text))
	}
	r.found = len(q.Levels) == 0 || slices.Contains(q.Levels, r.level)
	return nil
}
