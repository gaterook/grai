package redis

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

// A real server writes the fields of a section on lines of their own, lists
// such as db0 as name=value items, and a listener line with two bind items
// that stays text. The answer must read exactly as before the line walker.
func TestInfoOfARealServer(t *testing.T) {
	answers := map[string]string{
		"server":      "# Server\r\nredis_version:8.10.3\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\nos:Linux 6.10.14-linuxkit aarch64\r\narch_bits:64\r\nlistener0:name=tcp,bind=*,bind=-::*,port=6379\r\nconfig_file:\r\n",
		"memory":      "# Memory\r\nused_memory:1063712\r\nused_memory_human:1.01M\r\nmem_fragmentation_ratio:12.62\r\nmaxmemory_policy:noeviction\r\n",
		"replication": "# Replication\r\nrole:master\r\nconnected_slaves:1\r\nslave0:ip=10.0.0.2,port=6380,state=online,offset=1234,lag=0\r\nmaster_replid:8c1a9b6c2d7e4f3a0b5c6d7e8f9a0b1c2d3e4f5a\r\nslave_expires_tracked_keys:0\r\n",
		"keyspace":    "# Keyspace\r\ndb0:keys=9,expires=1,avg_ttl=5000,subexpiry=0\r\n",
	}
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			return respBulk(answers[args[1]])
		case "DBSIZE":
			return respInt(9)
		}
		return ""
	}}
	res, err := f.run(t, "redis_info", obj{"sections": []any{"server", "memory", "replication", "keyspace"}}, gpp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var out obj
	if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
		t.Fatal(err)
	}
	delete(out, "elapsedMs")
	got := string(raw(out))
	want := `{"database":0,"keys":9,"sections":{"keyspace":{"db0":{"avg_ttl":5000,"expires":1,"keys":9,"subexpiry":0}},` +
		`"memory":{"maxmemory_policy":"noeviction","mem_fragmentation_ratio":12.62,"used_memory":1063712,"used_memory_human":"1.01M"},` +
		`"replication":{"connected_slaves":1,"master_replid":"8c1a9b6c2d7e4f3a0b5c6d7e8f9a0b1c2d3e4f5a","role":"master","slave0":{"ip":"10.0.0.2","lag":0,"offset":1234,"port":6380,"state":"online"},"slave_expires_tracked_keys":0},` +
		`"server":{"arch_bits":64,"config_file":"","listener0":"name=tcp,bind=*,bind=-::*,port=6379","os":"Linux 6.10.14-linuxkit aarch64","redis_git_sha1":0,"redis_mode":"standalone","redis_version":"8.10.3"}}}`
	if got != want || res.Truncated {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// A section with a great many fields keeps its first maxInfoFields and says
// so, and reading it costs about the answer, not a slice of its lines and a
// map of all its fields.
func TestInfoKeepsTheFirstFieldsOfALongSection(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Server\r\n")
	for i := range 200_000 {
		fmt.Fprintf(&b, "f%d:%d\r\n", i, i)
	}
	answer := respBulk(b.String())
	infos := 0
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			infos++
			return answer
		case "DBSIZE":
			return respInt(3)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_info", obj{"sections": []any{"server", "stats"}}, limits)
	var out obj
	var err error
	n := allocated(func() { out, err = r.info(ch, r.cell(limits), responseBudget(limits)) })
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	// About 2.8 MB per answer: go-redis and the in-memory connection copy
	// each answer about three times. A map of every field cost over 60 MiB
	// per answer.
	if n > 40<<20 {
		t.Fatalf("reading two answers of %d bytes allocated %d MiB", len(answer), n>>20)
	}
	for _, name := range []string{"server", "stats"} {
		section := out["sections"].(obj)[name].(obj)
		if len(section) != maxInfoFields || section["f0"] != int64(0) || section["f1023"] != int64(1023) || section["f1024"] != nil {
			t.Fatalf("%s: %d fields", name, len(section))
		}
	}
	want := []string{
		"INFO server has more than 1024 fields; only the first 1024 are shown.",
		"INFO stats has more than 1024 fields; only the first 1024 are shown.",
	}
	if notes, _ := out["notes"].([]string); !slices.Equal(notes, want) || !flag(out["truncated"]) || infos != 2 || out["keys"] != int64(3) {
		t.Fatalf("notes %q, truncated %v, %d INFO commands, keys %v", out["notes"], out["truncated"], infos, out["keys"])
	}
}

// An answer of line breaks alone holds no field. Splitting it into lines cost
// sixteen bytes a line; the walker reads it in place, for redis_info, for the
// database list of a connection test, and for the version check of search.
func TestInfoReadsLinesInPlace(t *testing.T) {
	answer := respBulk(strings.Repeat("\n", 4<<20))
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			return answer
		case "PING":
			return "+PONG\r\n"
		case "DBSIZE":
			return respInt(0)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_info", obj{"sections": []any{"keyspace"}}, limits)
	var out obj
	var err error
	n := allocated(func() { out, err = r.info(ch, r.cell(limits), responseBudget(limits)) })
	f.close(ch)
	if err != nil || len(out["sections"].(obj)["keyspace"].(obj)) != 0 || out["notes"] != nil {
		t.Fatalf("%v: %v", err, out)
	}
	// go-redis and the in-memory connection copy the 4 MiB answer about twice;
	// splitting it into lines cost over 70 MiB.
	if n > 24<<20 {
		t.Fatalf("redis_info allocated %d MiB", n>>20)
	}

	var res gpp.TestResult
	n = allocated(func() { res = test(t.Context(), f.session(), gpp.TestParams{Connection: f.config()}) })
	f.conns.Wait()
	var details struct{ Databases []int }
	if !res.OK || json.Unmarshal(res.Details, &details) != nil || !slices.Equal(details.Databases, []int{0}) {
		t.Fatalf("test: %+v", res)
	}
	if n > 24<<20 {
		t.Fatalf("the connection test allocated %d MiB", n>>20)
	}

	n = allocated(func() { _, err = f.run(t, "redis_search_info", obj{"index": "idx"}, limits) })
	if err != denied {
		t.Fatalf("search without a version: %v", err)
	}
	if n > 24<<20 {
		t.Fatalf("the version check allocated %d MiB", n>>20)
	}
}

// A keyspace line counts only when its name is written as Redis writes it, so
// that one selected database cannot appear under many names, and a list keeps
// its first maxInfoItems items.
func TestInfoListsOnlySelectedDatabases(t *testing.T) {
	items := []string{}
	for i := range 100 {
		items = append(items, fmt.Sprintf("k%d=%d", i, i))
	}
	keyspace := "# Keyspace\r\n" +
		"db0:keys=1,expires=0\r\n" +
		"db00:keys=2\r\ndb+0:keys=3\r\ndb-0:keys=4\r\ndb 0:keys=5\r\ndb0x:keys=6\r\ndb0 :keys=7\r\n" +
		"db3:" + strings.Join(items, ",") + "\r\n" +
		"db03:keys=9\r\ndb1024:keys=10\r\ndb10000:keys=11\r\ndb7:keys=12\r\ndb0:keys=13\r\n" +
		// 2^64 wraps to 0 in an int, "db" alone has no number, and '<' less
		// '0' is 12.
		"db18446744073709551616:keys=14\r\ndb:keys=15\r\ndb<:keys=16\r\ndb12:keys=17\r\n"
	replication := "# Replication\r\nslave0:" + strings.Join(items[:maxInfoItems], ",") + "\r\n"
	f := &fakeRedis{
		connection: obj{"host": "redis.test", "tls": false, "databases": []int{0, 3, 12}},
		reply: func(args []string) string {
			switch args[0] {
			case "INFO":
				if args[1] == "replication" {
					return respBulk(replication)
				}
				return respBulk(keyspace)
			case "DBSIZE":
				return respInt(1)
			}
			return ""
		},
	}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_info", obj{"database": 0, "sections": []any{"replication"}}, limits)
	out, err := r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	// A list of exactly maxInfoItems items is whole.
	if slave := out["sections"].(obj)["replication"].(obj)["slave0"].(obj); len(slave) != maxInfoItems || out["truncated"] != nil || out["notes"] != nil {
		t.Fatalf("slave0 with %d items, truncated %v, notes %v", len(slave), out["truncated"], out["notes"])
	}

	r, ch, _ = f.open(t, "redis_info", obj{"database": 0, "sections": []any{"keyspace"}}, limits)
	out, err = r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	section := out["sections"].(obj)["keyspace"].(obj)
	db0, _ := section["db0"].(obj)
	db3, _ := section["db3"].(obj)
	db12, _ := section["db12"].(obj)
	if len(section) != 3 || len(db0) != 2 || db0["keys"] != int64(1) || len(db3) != maxInfoItems || db3["k63"] != int64(63) || db3["k64"] != nil || db12["keys"] != int64(17) {
		t.Fatalf("keyspace: %v", section)
	}
	want := []string{"INFO keyspace has name=value lists of more than 64 items; only the first 64 of each are shown."}
	if notes, _ := out["notes"].([]string); !slices.Equal(notes, want) || !flag(out["truncated"]) {
		t.Fatalf("notes %q, truncated %v", out["notes"], out["truncated"])
	}

	// Without CONFIG GET, the connection test lists the databases of the
	// keyspace lines.
	_, ch, _ = f.open(t, "redis_info", obj{"database": 0}, limits)
	dbs, complete := listing(ch, 0)
	f.close(ch)
	if !slices.Equal(dbs, []int{0, 3, 7, 12}) || complete {
		t.Fatalf("databases %v, complete %v", dbs, complete)
	}
}

// Once the fields kept pass the response budget, the answer would be refused,
// so no further section is read. The items of lists count as well: the
// replica lists of the replication section pass the budget here on their own.
func TestInfoStopsAtTheResponseBudget(t *testing.T) {
	var fields, lists strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&fields, "f%d:%s\r\n", i, strings.Repeat("v", 1000))
	}
	for i := range maxInfoLists {
		fmt.Fprintf(&lists, "slave%d:a=%s,b=%s\r\n", i, strings.Repeat("v", 4000), strings.Repeat("w", 4000))
	}
	for _, tc := range []struct {
		answer   string
		sections []any
	}{
		{respBulk(fields.String()), []any{"server", "keyspace"}},
		{respBulk(lists.String()), []any{"replication", "keyspace"}},
	} {
		infos, sizes := 0, 0
		f := &fakeRedis{reply: func(args []string) string {
			switch args[0] {
			case "INFO":
				infos++
				return tc.answer
			case "DBSIZE":
				sizes++
				return respInt(1)
			}
			return ""
		}}
		limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 256 << 10}
		_, err := f.run(t, "redis_info", obj{"sections": tc.sections}, limits)
		if err != tooLarge || infos != 1 || sizes != 0 {
			t.Fatalf("%v after %d INFO and %d DBSIZE commands", err, infos, sizes)
		}
	}
}

// keys is a count: an integer, or null when DBSIZE is refused or answers with
// anything else.
func TestInfoKeysIsACount(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		{respInt(42), "42"},
		{respBulk("42"), "null"},
		{"-NOPERM this user has no permissions to run the 'dbsize' command\r\n", "null"},
		{respArray(respBulk(strings.Repeat("k", 1<<16))), "null"},
		{respBulk(strings.Repeat("<", 1<<20)), "null"},
	} {
		f := &fakeRedis{reply: func(args []string) string {
			switch args[0] {
			case "INFO":
				return respBulk("# Server\r\nredis_version:8.10.3\r\n")
			case "DBSIZE":
				return tc.answer
			}
			return ""
		}}
		res, err := f.run(t, "redis_info", obj{"sections": []any{"server"}}, gpp.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
			t.Fatal(err)
		}
		if keys, ok := out["keys"]; !ok || string(keys) != tc.want {
			t.Fatalf("DBSIZE %.20q: keys %s (present %v), want %s", tc.answer, keys, ok, tc.want)
		}
	}
}

// Answers captured from Redis 6.2, 7.4 and 8.10, each a primary with one
// replica and keys in databases 0, 3 and 12, read as the results saved beside
// them, which the worker gave before lists were bounded: the bounds change
// nothing that a real server writes.
func TestInfoOfRealServersReadsAsSaved(t *testing.T) {
	var answers map[string]map[string]string
	var saved map[string]obj
	for name, v := range map[string]any{"testdata/info-answers.json": &answers, "testdata/info-results.json": &saved} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	all := []any{}
	for _, s := range sections {
		all = append(all, s)
	}
	if len(answers) != 3 || len(saved) != len(answers) {
		t.Fatalf("%d answers, %d results", len(answers), len(saved))
	}
	for version, answer := range answers {
		f := &fakeRedis{
			connection: obj{"host": "redis.test", "tls": false, "databases": []int{0, 3, 12}},
			reply: func(args []string) string {
				switch args[0] {
				case "INFO":
					return respBulk(answer[args[1]])
				case "DBSIZE":
					return respInt(2)
				}
				return ""
			},
		}
		res, err := f.run(t, "redis_info", obj{"database": 0, "sections": all}, gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 512 << 10})
		if err != nil {
			t.Fatal(err)
		}
		var out obj
		if err := json.Unmarshal(res.StructuredContent, &out); err != nil {
			t.Fatal(err)
		}
		delete(out, "elapsedMs")
		if got, want := string(raw(out)), string(raw(saved[version])); got != want || res.Truncated {
			t.Fatalf("Redis %s:\ngot  %s\nwant %s", version, got, want)
		}
	}
}

// A name=value list is read where real servers write one: the database lines
// of keyspace and the replica lines of replication. The same text in another
// section, or under another name, stays text, and so do replica lines past
// maxInfoLists, which a note mentions. A list name that is not UTF-8 is
// written in base64, and one longer than the cell is cut.
func TestInfoReadsListsOnlyWhereServersWriteThem(t *testing.T) {
	var replication strings.Builder
	replication.WriteString("# Replication\r\nrole:master\r\nslave_expires_tracked_keys:0\r\nslavex:a=1\r\nslave:a=1\r\nslave-1:a=1\r\n")
	for i := range maxInfoLists + 6 {
		fmt.Fprintf(&replication, "slave%d:ip=10.0.0.%d,port=6380,state=online,offset=1,lag=0\r\n", i, i)
	}
	answers := map[string]string{
		"server":      "# Server\r\ndb0:keys=1,expires=0\r\nslave0:ip=10.0.0.2,port=6380\r\nlistener0:name=tcp,port=6379\r\n",
		"replication": replication.String(),
		"keyspace":    "# Keyspace\r\ndb0:keys=1,expires=0,avg_ttl=0\r\n",
	}
	f := &fakeRedis{reply: func(args []string) string {
		switch args[0] {
		case "INFO":
			return respBulk(answers[args[1]])
		case "DBSIZE":
			return respInt(1)
		}
		return ""
	}}
	limits := gpp.Limits{MaxCellChars: 1024}
	r, ch, _ := f.open(t, "redis_info", obj{"database": 0, "sections": []any{"server", "replication", "keyspace"}}, limits)
	out, err := r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	if err != nil {
		t.Fatal(err)
	}
	data := out["sections"].(obj)
	server, repl, keyspace := data["server"].(obj), data["replication"].(obj), data["keyspace"].(obj)
	if server["db0"] != "keys=1,expires=0" || server["slave0"] != "ip=10.0.0.2,port=6380" || server["listener0"] != "name=tcp,port=6379" {
		t.Fatalf("server: %v", server)
	}
	if repl["slave_expires_tracked_keys"] != int64(0) || repl["slavex"] != "a=1" || repl["slave"] != "a=1" || repl["slave-1"] != "a=1" {
		t.Fatalf("replication: %v", repl)
	}
	for i := range maxInfoLists + 6 {
		v := repl[fmt.Sprintf("slave%d", i)]
		if list, ok := v.(obj); (i < maxInfoLists) != ok || ok && (len(list) != 5 || list["ip"] != fmt.Sprintf("10.0.0.%d", i)) {
			t.Fatalf("slave%d: %v", i, v)
		}
	}
	if db0, _ := keyspace["db0"].(obj); len(db0) != 3 || db0["keys"] != int64(1) {
		t.Fatalf("keyspace: %v", keyspace)
	}
	want := []string{"INFO replication has more name=value lists than are read as objects; the rest are shown as text."}
	if notes, _ := out["notes"].([]string); !slices.Equal(notes, want) || out["truncated"] != nil {
		t.Fatalf("notes %q, truncated %v", out["notes"], out["truncated"])
	}

	// A name that is not UTF-8 is written in base64, and one longer than the
	// cell is cut.
	long := strings.Repeat("n", 1025)
	answers["keyspace"] = "# Keyspace\r\ndb0:keys=1,\xff=2\r\n"
	r, ch, _ = f.open(t, "redis_info", obj{"database": 0, "sections": []any{"keyspace"}}, limits)
	out, err = r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	db0, _ := out["sections"].(obj)["keyspace"].(obj)["db0"].(obj)
	if err != nil || len(db0) != 2 || db0["base64:/w=="] != int64(2) || out["truncated"] != nil {
		t.Fatalf("%v: db0 %q, truncated %v", err, db0, out["truncated"])
	}
	answers["keyspace"] = "# Keyspace\r\ndb0:keys=1," + long + "=2\r\n"
	r, ch, _ = f.open(t, "redis_info", obj{"database": 0, "sections": []any{"keyspace"}}, limits)
	out, err = r.info(ch, r.cell(limits), responseBudget(limits))
	f.close(ch)
	db0, _ = out["sections"].(obj)["keyspace"].(obj)["db0"].(obj)
	if err != nil || len(db0) != 2 || db0[long[:1024]+"…‹truncated 1 bytes›"] != int64(2) || !flag(out["truncated"]) {
		t.Fatalf("%v: db0 %q, truncated %v", err, db0, out["truncated"])
	}
}

// infoLists returns an INFO answer of 1024 lines named by name, each a
// name=value list of 64 one-byte names: the most items the line and list
// bounds let a server send in one section.
func infoLists(title, name string) string {
	var list strings.Builder
	for i := range maxInfoItems {
		if i > 0 {
			list.WriteByte(',')
		}
		fmt.Fprintf(&list, "%c=1", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#"[i])
	}
	var b strings.Builder
	b.WriteString("# " + title + "\r\n")
	for i := range maxInfoFields {
		fmt.Fprintf(&b, name+":%s\r\n", i, list.String())
	}
	return b.String()
}

// infoListServer answers every INFO section with lists on each line, outside
// keyspace and replication as within them, for a connection that selects
// every database. The first database line holds one item, so that the items
// left for lists are not a multiple of maxInfoItems.
func infoListServer() *fakeRedis {
	every := respBulk(infoLists("Section", "db%04x"))
	keyspace := infoLists("Keyspace", "db%d")
	first, _, _ := strings.Cut(strings.TrimPrefix(keyspace, "# Keyspace\r\n"), "\r\n")
	keyspace = respBulk(strings.Replace(keyspace, first, "db0:keys=1", 1))
	replication := respBulk(infoLists("Replication", "slave%d"))
	all := make([]int, 1024)
	for i := range all {
		all[i] = i
	}
	return &fakeRedis{
		connection: obj{"host": "redis.test", "tls": false, "databases": all},
		reply: func(args []string) string {
			switch {
			case args[0] == "DBSIZE":
				return respInt(1)
			case args[0] != "INFO":
				return ""
			case args[1] == "keyspace":
				return keyspace
			case args[1] == "replication":
				return replication
			}
			return every
		},
	}
}

// A list item costs a map entry, many times its few bytes of JSON, so lists on
// every line of every section cost hundreds of MiB within a response budget
// of 4 MiB. Lists are read only where real servers write them, from at most
// maxInfoLists replica lines, and at most maxInfoListItems items a call, so
// such answers cost a few MiB, and the lines past the bounds stay text.
func TestInfoListsCostLittle(t *testing.T) {
	f := infoListServer()
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20}
	// The keyspace lists: the line of one item, then as many lines of
	// maxInfoItems as the items left hold whole.
	keyspace := 1 + (maxInfoListItems-1)/maxInfoItems
	for _, tc := range []struct {
		sections            []any
		lists, items, notes int
		most                uint64
	}{
		// Reading every line as a list allocated 271 MiB here.
		{[]any{"server", "clients", "memory", "persistence", "stats", "cpu"}, 0, 0, 0, 64 << 20},
		// 38 MiB each.
		{[]any{"keyspace"}, keyspace, 1 + (keyspace-1)*maxInfoItems, 1, 16 << 20},
		{[]any{"replication"}, maxInfoLists, maxInfoLists * maxInfoItems, 1, 16 << 20},
	} {
		var res gpp.ToolResult
		var err error
		n := allocated(func() { res, err = f.run(t, "redis_info", obj{"database": 0, "sections": tc.sections}, limits) })
		if err != nil {
			t.Fatal(err)
		}
		out := decoded(t, res)
		lists, items, texts := 0, 0, 0
		for _, s := range out["sections"].(obj) {
			for _, v := range s.(obj) {
				switch v := v.(type) {
				case obj:
					lists, items = lists+1, items+len(v)
				case string:
					texts++
				}
			}
		}
		notes, _ := out["notes"].([]any)
		if lists != tc.lists || items != tc.items || items > maxInfoListItems || texts != len(tc.sections)*maxInfoFields-tc.lists || len(notes) != tc.notes {
			t.Fatalf("%v: %d lists of %d items, %d texts, notes %v", tc.sections, lists, items, texts, out["notes"])
		}
		if n > tc.most {
			t.Fatalf("%v: one call allocated %d MiB", tc.sections, n>>20)
		}
	}
}

// Sixteen calls at once, as the slots of a worker allow, each reading lists
// on every line: they peaked at about 1.3 GiB, past the soft memory limit of
// 1 GiB, and now stay far below it.
func TestInfoListsCostLittleInEverySlot(t *testing.T) {
	f := infoListServer()
	limits := gpp.Limits{MaxCellChars: 8192, MaxResponseBytes: 4 << 20}
	args := raw(obj{"database": 0, "sections": []any{"server", "clients", "memory", "persistence", "stats", "replication", "cpu"}})
	sizes := make([]int, 16)
	peak := peakHeap(func() {
		var wg sync.WaitGroup
		for i := range sizes {
			wg.Go(func() {
				res, err := execute(t.Context(), f.session(), gpp.ExecuteParams{Connection: f.config(), Tool: "redis_info", Arguments: args, Limits: limits})
				if err != nil {
					t.Error(err)
				}
				sizes[i] = len(res.StructuredContent)
			})
		}
		wg.Wait()
	})
	f.conns.Wait()
	// Each result holds the lines of seven sections as text, about 1.9 MB.
	if peak > 512<<20 || slices.Min(sizes) < 1<<20 {
		t.Fatalf("16 calls peaked at %d MiB of heap; results of %d to %d bytes", peak>>20, slices.Min(sizes), slices.Max(sizes))
	}
}
