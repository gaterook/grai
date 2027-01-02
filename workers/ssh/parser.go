package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/gaterook/grai/internal/worker"
	"regexp"
	"strings"
	"time"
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

// hiddenTime returns the time of a record whose masked form has none, given the
// record itself. A time written without separators can pass for a card number, and
// a zone with the digits after it for a phone number: a search by time on a PROD
// connection would miss such records. A time is no personal data, but the policy
// can name its field, so the daemon says whether that field may be shown. Digits
// that give a time in the future may be a real card number and stay hidden.
func (l logSettings) hiddenTime(ctx context.Context, s worker.Session, line string, object bool) (time.Time, error) {
	name, value := "", any(line)
	if object {
		var m obj
		if decode([]byte(line), &m) != nil {
			return time.Time{}, refused
		}
		name, value = findField(m, l.TimestampField, timeFields...)
	}
	stamp := l.timestamp(value)
	if stamp.IsZero() || stamp.After(time.Now().AddDate(0, 0, 2)) {
		return time.Time{}, nil
	}
	if !object {
		return stamp, nil
	}
	var probe any = stamp.UTC().Format(time.RFC3339Nano)
	names := strings.Split(name, ".")
	for i := len(names) - 1; i >= 0; i-- {
		probe = obj{names[i]: probe}
	}
	shown, e := s.Mask(ctx, raw(probe))
	if e != nil {
		return time.Time{}, refused
	}
	if !bytes.Equal(shown, raw(probe)) {
		return time.Time{}, nil
	}
	return stamp, nil
}
func sanitized(s string) string {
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

// Only masked values participate in filtering. A match count or search
// result must not disclose a secret through a side channel.
func (l logSettings) parse(ctx context.Context, s worker.Session, line string) (string, string, time.Time, error) {
	var stamp time.Time
	if l.Format == "jsonl" || l.Format == "auto" && strings.HasPrefix(strings.TrimSpace(line), "{") {
		var m obj
		if decode([]byte(line), &m) == nil && m != nil {
			b, e := s.Mask(ctx, json.RawMessage(line))
			m = nil
			if e != nil || decode(b, &m) != nil {
				return "", "", stamp, refused
			}
			if stamp = l.timestamp(getField(m, l.TimestampField, timeFields...)); stamp.IsZero() {
				if stamp, e = l.hiddenTime(ctx, s, line, true); e != nil {
					return "", "", stamp, e
				}
			}
			lev := level(text(getField(m, l.LevelField, "level", "severity", "log.level")))
			return sanitized(string(b)), lev, stamp, nil
		}
	}
	masked, e := maskText(ctx, s, line)
	if e != nil {
		return "", "", stamp, e
	}
	if l.Format == "jsonl" {
		return masked, "", stamp, nil
	}
	if stamp = l.timestamp(masked); stamp.IsZero() {
		stamp, e = l.hiddenTime(ctx, s, line, false)
	}
	return masked, level(severityPattern.FindString(masked)), stamp, e
}
