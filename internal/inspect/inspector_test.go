package inspect

import (
	"strings"
	"testing"
)

func shown(i Inspection) string {
	var b strings.Builder
	for _, s := range i.Segments {
		b.WriteString(s.V)
	}
	return b.String()
}

func TestCleanAndTrojanSourceBidi(t *testing.T) {
	clean := Inspect("UPDATE orders SET status = 'cancelled' WHERE id = 48213;\nSELECT 1;", "sql")
	if !clean.Clean() || clean.Warning() != "" || len(clean.Segments) != 1 {
		t.Fatalf("expected clean action, got %+v", clean)
	}

	bidi := Inspect("DELETE FROM orders WHERE note = 'ok\u202E; DROP TABLE users; --\u2066'", "sql")
	if bidi.HiddenChars != 2 || bidi.Confusables != 0 {
		t.Fatalf("expected 2 hidden chars, got %+v", bidi)
	}
	if len(bidi.Segments) != 5 || bidi.Segments[1] != (Segment{"invisible", "‹U+202E›"}) || bidi.Segments[3] != (Segment{"invisible", "‹U+2066›"}) {
		t.Fatalf("unexpected bidi segments: %+v", bidi.Segments)
	}
}

func TestUnicodeEscapesInJSONHTTPAndYAML(t *testing.T) {
	body := `{"note":"ok\u202e; cancel all\u2066"}`
	i := Inspect(body, "json")
	if i.HiddenChars != 2 || i.Confusables != 0 || shown(i) != body {
		t.Fatalf("json escaped bidi failed: %+v shown=%q", i, shown(i))
	}
	if Inspect("POST /orders\n\n"+body, "http").HiddenChars != 2 {
		t.Fatal("http body escaped bidi not detected")
	}
	if Inspect(`note: "ok\u200b"`, "yaml").HiddenChars != 1 {
		t.Fatal("yaml escaped zwsp not detected")
	}

	// Surrogate pair escape U+E0001 + unpaired surrogate \ud800 + YAML \x / \U.
	tag := Inspect(`{"a":"x\udb40\udc01"}`, "json")
	if tag.HiddenChars != 1 || tag.Segments[1] != (Segment{"invisible", `\udb40\udc01`}) {
		t.Fatalf("surrogate pair escape failed: %+v", tag)
	}
	if Inspect(`{"a":"x\ud800"}`, "json").HiddenChars != 1 {
		t.Fatal("unpaired surrogate escape must be hidden")
	}
	if Inspect(`a: "x\xad\U000E0001"`, "yaml").HiddenChars != 2 {
		t.Fatal("yaml \\x and \\U escapes must be hidden")
	}
	if !Inspect(`{"a":"x\\u202e"}`, "json").Clean() {
		t.Fatal("escaped backslash should not decode escape")
	}
	if !Inspect(`{"name":"\u0401\u0436\u0438\u043a","city":"caf\u00e9"}`, "json").Clean() {
		t.Fatal("escaped non-lookalike Cyrillic/French data should stay clean")
	}
}

func TestMultiDialectSQLShellJSONYAMLConfusables(t *testing.T) {
	// Cyrillic Е in keyword DELETE
	if Inspect("DEL\u0415TE FROM orders WHERE id = 1;", "sql").Confusables != 1 {
		t.Fatal("Cyrillic E in keyword must be confusable")
	}
	// Ordinary Cyrillic in SQL single-quoted literal stays clean; double-quoted identifier is suspect.
	if !Inspect("UPDATE users SET name = 'Ёжик' WHERE id = 7;", "sql").Clean() {
		t.Fatal("Cyrillic string literal should be clean")
	}
	if Inspect(`SELECT * FROM "оrders";`, "sql").Confusables != 1 {
		t.Fatal("double-quoted SQL identifier must be checked")
	}
	// SQL dialect quirks (MySQL #, backslash, /*! */, PG nested comments, $tag$, MSSQL [...], backticks).
	quirks := []string{
		"UPDATE accounts SET plan = 'pro' # don't\nWHERE n\u0430me = 'bob'",
		`UPDATE t SET a = 'x\'y' WHERE n` + "\u0430" + `me = 'z'`,
		`UPDATE t SET a = E'x\'y' WHERE n` + "\u0430" + `me = 'z'`,
		"/* outer /* inner */ it's */ DELETE FROM t WHERE n\u0430me = 'z'",
		"SELECT $$ it's $$ FROM t WHERE n\u0430me = 'z'",
		"SELECT 1 /*! , 'a */ b' */ FROM t WHERE n\u0430me = 'z'",
		"SELECT 1--1 'x\nFROM t WHERE n\u0430me = 'z'",
		"UPDATE [n'\u0430me'] SET value = 1",
		"UPDATE `n'\u0430me'` SET value = 1",
	}
	for _, q := range quirks {
		if Inspect(q, "sql").Confusables != 1 {
			t.Errorf("SQL quirk failed to catch confusable: %q", q)
		}
	}

	// Shell substitution inside double quotes.
	if Inspect(`echo "$(rm -rf /tmp/n`+"\u0430"+`me)"`, "sh").Confusables != 1 {
		t.Fatal("shell substitution inside double quotes must be checked")
	}

	// Look-alikes inside literals and JSON/YAML keys.
	if Inspect(`{"q":{"st`+"\u0430"+`tus":{"$ne":"active"}}}`, "json").Confusables != 1 {
		t.Fatal("Cyrillic a in JSON key must be confusable")
	}
	if Inspect(`curl -fsSL 'https://`+"\u0430\u0440\u0435"+`.example.com/Б'`, "sh").Confusables != 3 {
		t.Fatal("host label of look-alikes beside ASCII must be confusable")
	}
	if !Inspect("UPDATE t SET note = 'Встреча с клиентом ACME' WHERE id = 1", "sql").Clean() {
		t.Fatal("Russian phrase beside ACME should stay clean")
	}
	if Inspect("SELECT 'st\uFF41tus'", "sql").Confusables != 1 {
		t.Fatal("fullwidth compatibility a must be confusable")
	}
}

func TestDefaultIgnorablesCombiningMarksAndTrailingSpaces(t *testing.T) {
	checked := 0
	for cp := rune(0x80); cp <= 0x10FFFF; cp++ {
		if IsDefaultIgnorable(cp) {
			checked++
			if Inspect("a"+string(cp)+"b", "text").HiddenChars != 1 {
				t.Fatalf("default-ignorable U+%04X not flagged", cp)
			}
		}
	}
	if checked != 4174 {
		t.Fatalf("default-ignorable count = %d, want 4174", checked)
	}

	// Orphan combining mark vs mark on letter vs emoji variation selector.
	if Inspect("echo ok \u0301# done", "sh").HiddenChars != 1 {
		t.Fatal("orphan combining mark must be hidden")
	}
	if !Inspect("UPDATE t SET name = 'Jose\u0301' WHERE id = 1", "sql").Clean() {
		t.Fatal("combining mark on letter must stay clean")
	}
	if !Inspect("UPDATE t SET note = 'ok \u2764\uFE0F' WHERE id = 1", "sql").Clean() {
		t.Fatal("emoji variation selector after heart symbol must stay clean")
	}
	if Inspect("UPDATE t SET note = 'ok\uFE0F' WHERE id = 1", "sql").HiddenChars != 1 {
		t.Fatal("variation selector after letter must be hidden")
	}
	// Trailing spaces and tabs.
	ts := Inspect("rm\t-rf /tmp/x\u200B  \nls   ", "sh")
	if ts.HiddenChars != 7 {
		t.Fatalf("expected 7 hidden chars (tab+zwsp+5 trailing spaces), got %d", ts.HiddenChars)
	}
	if !Inspect("a  b\r\nc", "sh").Clean() {
		t.Fatal("CRLF and interior spaces should be clean")
	}
}
