package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// planStage is one stage of the plan summary mongo_explain returns.
type planStage struct {
	Stage       string
	Shard       string
	IndexName   string
	KeyPattern  json.RawMessage
	InputStages []planStage
	Truncated   bool
}

// explained is what mongo_explain returns, in the parts these tests read.
type explained struct {
	Truncated       bool
	TruncatedReason *string
	Explain         json.RawMessage
	Summary         *struct {
		CollectionScan bool
		WinningPlan    *planStage
		Indexes        []string
		Stages         []string
	}
	Warnings []string
}

// explain runs mongo_explain on a server that answers reply. It returns the
// result decoded and as JSON, the bytes the host's limiter counts for the
// result, and the bytes the call allocated.
func explain(ctx context.Context, t *testing.T, reply []byte, limits gpp.Limits) (explained, json.RawMessage, int, uint64) {
	t.Helper()
	s := &server{t: t, raw: map[string][]byte{"explain": reply}}
	var r gpp.ToolResult
	var err error
	grown := allocated(func() {
		r, err = execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_explain", Arguments: json.RawMessage(`{"collection":"items","filter":{"x":1}}`), Limits: limits})
	})
	var out explained
	if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil {
		t.Fatalf("%v %.300s", err, r.StructuredContent)
	}
	return out, r.StructuredContent, int(limit.Size(r)), grown
}

// winningPlan returns an explain reply whose winning plan is the given stage
// document.
func winningPlan(stage ...[]byte) []byte {
	return document(element(0x03, "queryPlanner", document(element(0x03, "winningPlan", document(stage...)))), okElement)
}

// The plan summary clips the names a server sends. Stage and index names of
// megabytes of control bytes made a 384 MiB result from a 16 MiB reply: the
// summary repeated them whole, survived the size limit, and the result
// carries its JSON twice at six bytes per control byte.
func TestExplainSummaryNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 512 << 10, StatementTimeoutMs: 20000}
	for _, tt := range []struct{ stage, index string }{
		{strings.Repeat("\x01", 1<<20), strings.Repeat("\x01", 1<<20)},
		{strings.Repeat("\x01", 4<<20), strings.Repeat("\x01", 4<<20)},
		{"IXSCAN", strings.Repeat("\x01", 16<<20-200)},
	} {
		reply := winningPlan(element(0x02, "stage", bsonString(tt.stage)), element(0x02, "indexName", bsonString(tt.index)))
		out, _, size, grown := explain(ctx, t, reply, limits)
		if out.Summary == nil || out.Summary.WinningPlan == nil {
			t.Fatalf("%d: no summary", len(reply))
		}
		if p := out.Summary.WinningPlan; p.Stage != clip(tt.stage) || p.IndexName != clip(tt.index) || !slices.Equal(out.Summary.Indexes, []string{clip(tt.index)}) {
			t.Fatalf("%d: %.100q %.100q %d", len(reply), p.Stage, p.IndexName, len(out.Summary.Indexes))
		}
		// The results were 36, 144 and 384 MiB, and the calls allocated
		// 75 to 108 times the reply.
		if int64(size) > limits.MaxResponseBytes || grown > 8*uint64(len(reply)) {
			t.Fatalf("%d: result of %d bytes, %d bytes allocated", len(reply), size, grown)
		}
	}

	// Shard names and the names of aggregation stages are clipped too, and
	// an index key keeps a field path of 300 characters whole.
	long := strings.Repeat("s", 64<<10)
	shard := document(element(0x02, "shardName", bsonString(long)), element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("COLLSCAN")))))
	merge := document(element(0x02, "stage", bsonString("SHARD_MERGE")), element(0x04, "shards", document(element(0x03, "0", shard))))
	cursor := document(element(0x03, "$cursor", document(element(0x03, "queryPlanner", document(element(0x03, "winningPlan", merge))))))
	reply := document(element(0x04, "stages", document(element(0x03, "0", cursor), element(0x03, "1", document(element(0x03, long, document()))))), okElement)
	out, _, _, _ := explain(ctx, t, reply, limits)
	if s := out.Summary; s == nil || !s.CollectionScan || s.WinningPlan == nil || s.WinningPlan.Stage != "SHARD_MERGE" || len(s.WinningPlan.InputStages) != 1 ||
		s.WinningPlan.InputStages[0].Stage != "COLLSCAN" || s.WinningPlan.InputStages[0].Shard != clip(long) || !slices.Equal(s.Stages, []string{"$cursor", clip(long)}) {
		t.Fatalf("%+v", out.Summary)
	}
	path := "metadata." + strings.Repeat("p", 291)
	reply = winningPlan(element(0x02, "stage", bsonString("IXSCAN")), element(0x02, "indexName", bsonString("long_path_1")), element(0x03, "keyPattern", document(element(0x10, path, int32Value(1)))))
	if out, _, _, _ = explain(ctx, t, reply, limits); out.Summary == nil || out.Summary.WinningPlan == nil || string(out.Summary.WinningPlan.KeyPattern) != `{"`+path+`":1}` {
		t.Fatalf("%+v", out.Summary)
	}
}

// The plan summary counts against the size limit as the explain document
// does, and comes first. A real plan keeps it whole when the document is
// dropped, and a summary that alone does not fit is shortened, never left
// out: the descriptor declares it a required object.
func TestExplainSummarySizeLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	// A real reply whose parsed query lists 20,000 values.
	values := bson.A{}
	for i := range 20000 {
		values = append(values, int32(i))
	}
	ixscan := bson.D{{Key: "stage", Value: "IXSCAN"}, {Key: "keyPattern", Value: bson.D{{Key: "status", Value: int32(1)}, {Key: "created", Value: int32(-1)}}},
		{Key: "indexName", Value: "status_1_created_-1"}, {Key: "isMultiKey", Value: false}, {Key: "direction", Value: "forward"}}
	real, err := bson.Marshal(bson.D{{Key: "explainVersion", Value: "1"}, {Key: "queryPlanner", Value: bson.D{
		{Key: "namespace", Value: "store.items"}, {Key: "parsedQuery", Value: bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: values}}}}},
		{Key: "winningPlan", Value: bson.D{{Key: "stage", Value: "FETCH"}, {Key: "inputStage", Value: ixscan}}}, {Key: "rejectedPlans", Value: bson.A{}}}}, {Key: "ok", Value: 1.0}})
	if err != nil {
		t.Fatal(err)
	}
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 64 << 10, StatementTimeoutMs: 2000}
	out, content, _, _ := explain(ctx, t, real, limits)
	var summary struct{ Summary json.RawMessage }
	want := `{"collectionScan":false,"indexes":["status_1_created_-1"],"winningPlan":{"inputStages":[{"indexName":"status_1_created_-1","keyPattern":{"status":1,"created":-1},"stage":"IXSCAN"}],"stage":"FETCH"}}`
	if json.Unmarshal(content, &summary) != nil || string(summary.Summary) != want || string(out.Explain) != "null" || !out.Truncated || out.TruncatedReason == nil || *out.TruncatedReason != "size_limit" ||
		!slices.Equal(out.Warnings, []string{"The explain response exceeded the size limit. The plan summary is available."}) {
		t.Fatalf("%.600s", content)
	}

	// 128 stages named with 1,024 characters, mostly control bytes, each
	// using an index so named: the summary takes 1.7 MB of JSON, more than
	// the limit. It keeps all 32 index names and the first stages, and the
	// stage that lost inputs says so. At a smaller limit the index names are
	// cut too, ending with "…", and no stage fits.
	nodes := make([][]byte, 127)
	for i := range nodes {
		name := fmt.Sprintf("%03d", i) + strings.Repeat("\x01", 1021)
		nodes[i] = element(0x03, strconv.Itoa(i), document(element(0x02, "stage", bsonString(name)), element(0x02, "indexName", bsonString(name))))
	}
	reply := winningPlan(element(0x02, "stage", bsonString("OR")), element(0x04, "inputStages", document(nodes...)))
	shortened := []string{`The explain response exceeded the size limit. The plan summary is shortened to fit; "…" and "truncated" mark what is left out.`}
	for _, tt := range []struct {
		limit   int64
		indexes int
		stages  bool
	}{{512 << 10, 32, true}, {64 << 10, 5, false}} {
		limits.MaxResponseBytes = tt.limit
		out, content, size, grown := explain(ctx, t, reply, limits)
		if s := out.Summary; s == nil || string(out.Explain) != "null" || !out.Truncated || out.TruncatedReason == nil || *out.TruncatedReason != "size_limit" ||
			!slices.Equal(out.Warnings, shortened) || int64(size) > tt.limit || grown > 64<<20 || len(s.Indexes) < tt.indexes || len(s.Indexes) > tt.indexes+1 ||
			tt.stages != (s.WinningPlan != nil) || (tt.indexes < 32) != (s.Indexes[len(s.Indexes)-1] == "…") {
			t.Fatalf("%d bytes, %d allocated: %.600q", size, grown, content)
		}
		if p := out.Summary.WinningPlan; p != nil && (p.Stage != "OR" || !p.Truncated || len(p.InputStages) == 0 || len(p.InputStages) >= 127 || p.InputStages[0].Stage != clip(fmt.Sprintf("%03d", 0)+strings.Repeat("\x01", 1021))) {
			t.Fatalf("%.600q", content)
		}
	}

	// The explain document and the summary are kept while the result fits
	// the limit, whatever their characters, and the document is dropped as
	// soon as it would not fit. The summary is then kept whole while it
	// fits, and shortened as soon as it would not. The host's limiter counts
	// the JSON as text, where json.Marshal escapes < > & in six bytes, and
	// in canonical form, where they take one, so one more character adds 2
	// or 7 bytes: the last result kept is less than that below the limit.
	maxBytes := int64(4096)
	parsed := func(query string, name string) []byte {
		items := make([][]byte, 4)
		for i := range items {
			items[i] = element(0x03, strconv.Itoa(i), document(element(0x02, "stage", bsonString(strings.Repeat("s", 200)+strconv.Itoa(i)))))
		}
		items[3] = element(0x03, "3", document(element(0x02, "stage", bsonString(name))))
		winner := element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("OR")), element(0x04, "inputStages", document(items...))))
		return document(element(0x03, "queryPlanner", document(element(0x02, "parsedQuery", bsonString(query)), winner)), okElement)
	}
	decode := func(reply []byte) bson.D {
		var doc bson.D
		if err := bson.Unmarshal(reply, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for _, tt := range []struct {
		c    string
		step int64
	}{{"q", 2}, {"<", 7}} {
		var largest int64
		dropped := 0
		for n := 0; dropped == 0 && n < 8<<10; n++ {
			reply := parsed(strings.Repeat(tt.c, n), "x")
			out, size := explainOut(t, reply, maxBytes)
			if size > maxBytes || out["summary"] == nil {
				t.Fatalf("%q x %d: %d bytes", tt.c, n, size)
			}
			if out["truncated"] == false {
				largest = size
				continue
			}
			dropped++
			out["explain"], out["summary"], out["warnings"], out["truncated"], out["truncatedReason"] = relaxed(strip(decode(reply), 0).(bson.D), 8<<10, nil), plan(decode(reply), false), []string{}, false, nil
			if limit.Size(result(out, "")) <= maxBytes {
				t.Fatalf("%q x %d: dropped a document that fits", tt.c, n)
			}
		}
		if dropped == 0 || maxBytes-largest >= tt.step {
			t.Fatalf("%q: largest result kept %d bytes, %d dropped", tt.c, largest, dropped)
		}
	}
	for _, tt := range []struct {
		c    string
		step int64
	}{{"s", 2}, {"<", 7}} {
		var largest int64
		short := 0
		for n := 1; short == 0 && n < 8<<10; n++ {
			reply := parsed(strings.Repeat("q", 16<<10), strings.Repeat(tt.c, n))
			out, size := explainOut(t, reply, maxBytes)
			s, _ := out["summary"].(object)
			if size > maxBytes || s == nil || s["winningPlan"] == nil || s["indexes"] == nil || s["collectionScan"] == nil || out["explain"] != nil {
				t.Fatalf("%q x %d: %d bytes, %v", tt.c, n, size, out["summary"])
			}
			if out["warnings"].([]string)[0] != shortened[0] {
				largest = size
				continue
			}
			short++
			out["summary"], out["warnings"] = plan(decode(reply), false), []string{"The explain response exceeded the size limit. The plan summary is available."}
			if limit.Size(result(out, "")) <= maxBytes {
				t.Fatalf("%q x %d: shortened a summary that fits", tt.c, n)
			}
		}
		if short == 0 || maxBytes-largest >= tt.step {
			t.Fatalf("%q: largest result kept %d bytes, %d shortened", tt.c, largest, short)
		}
	}
}

// A sharded find, as mongos 7.0 to 9.0 explains it, at response limits a
// person may set: the plan summary is an object at every limit, whole when
// the result fits with it, as with 40 shards at 16 KiB, and shortened from
// its last stages otherwise. The host's own limiter then leaves the result
// as it is.
func TestExplainShardedSummary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	sharded := func(shards int) bson.D {
		list := bson.A{}
		for i := range shards {
			name := fmt.Sprintf("shard-rs-%02d", i)
			ixscan := bson.D{{Key: "stage", Value: "IXSCAN"}, {Key: "keyPattern", Value: bson.D{{Key: "status", Value: int32(1)}, {Key: "created", Value: int32(-1)}}},
				{Key: "indexName", Value: "status_1_created_-1"}, {Key: "isMultiKey", Value: false}, {Key: "direction", Value: "forward"}}
			filter := bson.D{{Key: "stage", Value: "SHARDING_FILTER"}, {Key: "inputStage", Value: bson.D{{Key: "stage", Value: "FETCH"}, {Key: "inputStage", Value: ixscan}}}}
			list = append(list, bson.D{{Key: "shardName", Value: name}, {Key: "connectionString", Value: name + "/h1:27018,h2:27018"},
				{Key: "namespace", Value: "store.items"}, {Key: "winningPlan", Value: filter}, {Key: "rejectedPlans", Value: bson.A{}}})
		}
		in := bson.A{}
		for i := range 5000 {
			in = append(in, int32(i))
		}
		return bson.D{{Key: "queryPlanner", Value: bson.D{{Key: "mongosPlannerVersion", Value: int32(1)},
			{Key: "winningPlan", Value: bson.D{{Key: "stage", Value: "SHARD_MERGE"}, {Key: "shards", Value: list}}}}},
			{Key: "command", Value: bson.D{{Key: "find", Value: "items"}, {Key: "filter", Value: bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: in}}}}}}},
			{Key: "ok", Value: 1.0}}
	}
	available := []string{"The explain response exceeded the size limit. The plan summary is available."}
	shortened := []string{`The explain response exceeded the size limit. The plan summary is shortened to fit; "…" and "truncated" mark what is left out.`}
	for _, shards := range []int{10, 20, 40} {
		doc := sharded(shards)
		reply, err := bson.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		whole := raw(plan(doc, false))
		for _, kb := range []int64{4, 8, 16, 32, 64} {
			limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: kb << 10, StatementTimeoutMs: 20000}
			s := &server{t: t, raw: map[string][]byte{"explain": reply}}
			r, err := execute(ctx, s.session(), gpp.ExecuteParams{Connection: config, Tool: "mongo_explain", Arguments: json.RawMessage(`{"collection":"items","filter":{"x":1}}`), Limits: limits})
			var out struct {
				Summary   json.RawMessage
				Explain   json.RawMessage
				ElapsedMs int64
				Warnings  []string
			}
			if err != nil || json.Unmarshal(r.StructuredContent, &out) != nil {
				t.Fatalf("%v %.300s", err, r.StructuredContent)
			}
			// Without the explain document, the summary is whole exactly
			// when the result fits with it.
			fits := object{"database": "store", "collection": "items", "operation": "find", "verbosity": "queryPlanner", "readPreference": "primary",
				"elapsedMs": out.ElapsedMs, "explain": nil, "summary": json.RawMessage(whole), "truncated": true, "truncatedReason": "size_limit", "warnings": available}
			var parts struct {
				CollectionScan *bool
				Indexes        []string
				WinningPlan    *planStage
			}
			size, kept := limit.Size(r), string(out.Explain) != "null"
			if json.Unmarshal(out.Summary, &parts) != nil || parts.CollectionScan == nil || *parts.CollectionScan || !slices.Equal(parts.Indexes, []string{"status_1_created_-1"}) ||
				size > kb<<10 || (kept || limit.Size(result(fits, "")) <= kb<<10) != (string(out.Summary) == string(whole)) || shards == 40 && kb == 16 && string(out.Summary) != string(whole) {
				t.Fatalf("%d shards, %d KiB: result of %d bytes, summary of %d of %d bytes: %.300s", shards, kb, size, len(out.Summary), len(whole), out.Summary)
			}
			// A find has no aggregation stages, and its summary no list of
			// them, shortened or not.
			var keys map[string]json.RawMessage
			_ = json.Unmarshal(out.Summary, &keys)
			_, listed := keys["stages"]
			switch {
			case listed,
				kept && len(out.Warnings) != 0,
				!kept && string(out.Summary) == string(whole) && !slices.Equal(out.Warnings, available),
				string(out.Summary) != string(whole) && (!slices.Equal(out.Warnings, shortened) || parts.WinningPlan == nil || parts.WinningPlan.Stage != "SHARD_MERGE" || !parts.WinningPlan.Truncated):
				t.Fatalf("%d shards, %d KiB: %q, %.300s", shards, kb, out.Warnings, out.Summary)
			}
			if final := limit.Limit(r, limits, 0); !bytes.Equal(final.StructuredContent, r.StructuredContent) || limit.Size(final) != size {
				t.Fatalf("%d shards, %d KiB: the host's limiter changed a result of %d bytes to %d", shards, kb, size, limit.Size(final))
			}
		}
	}
}

// The explain size check counts the document as the host's limiter counts
// the result: as text, with < > & escaped in six bytes, and in canonical
// form, where these doubles take about 300 bytes each. This one takes 2,856
// bytes as JSON, 4,356 as text and 25,096 in canonical form, and the result
// has no room for it. Its lower bound counts the text so too, and a document
// of 984 KB of "<" that could fit only unescaped is not rendered: rendering
// it allocated 7.4 MB to drop it.
func TestExplainEscapedSize(t *testing.T) {
	fields := [][]byte{element(0x02, "s", bsonString(strings.Repeat("<", 300)))}
	for i := range 80 {
		fields = append(fields, element(0x01, fmt.Sprintf("d%03d", i), doubleValue(1.2345678901234567e+300)))
	}
	plan := element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("COLLSCAN"))))
	reply := document(element(0x03, "queryPlanner", document(element(0x03, "parsedQuery", document(fields...)), plan)), okElement)
	out, size := explainOut(t, reply, 8<<10)
	if out["explain"] != nil || size > 8<<10 || !slices.Equal(out["warnings"].([]string), []string{"The explain response exceeded the size limit. The plan summary is available."}) {
		t.Fatalf("%d bytes: %v", size, out)
	}
	texts := make([][]byte, 120)
	for i := range texts {
		texts[i] = element(0x02, strconv.Itoa(i), bsonString(strings.Repeat("<", 8<<10)))
	}
	var doc bson.D
	if err := bson.Unmarshal(document(element(0x03, "queryPlanner", document(element(0x03, "parsedQuery", document(texts...)), plan)), okElement), &doc); err != nil {
		t.Fatal(err)
	}
	result := object{"database": "store", "collection": "items", "operation": "find", "verbosity": "queryPlanner", "readPreference": "primary", "elapsedMs": int64(7)}
	if spent := allocated(func() { explainResult(result, doc, false, 8<<10, 2<<20) }); spent > 1<<20 || result["explain"] != nil {
		t.Fatalf("%d bytes allocated: %v", spent, result["warnings"])
	}
	// Nor is one of control bytes whose text alone could fit: the canonical
	// form writes them in six bytes too.
	controls := make([][]byte, 32)
	for i := range controls {
		controls[i] = element(0x02, strconv.Itoa(i), bsonString(strings.Repeat("\x01", 8<<10)))
	}
	doc = nil
	if err := bson.Unmarshal(document(element(0x03, "queryPlanner", document(element(0x03, "parsedQuery", document(controls...)), plan)), okElement), &doc); err != nil {
		t.Fatal(err)
	}
	result = object{"database": "store", "collection": "items", "operation": "find", "verbosity": "queryPlanner", "readPreference": "primary", "elapsedMs": int64(7)}
	if spent := allocated(func() { explainResult(result, doc, false, 8<<10, 2<<20) }); spent > 1<<20 || result["explain"] != nil {
		t.Fatalf("%d bytes allocated: %v", spent, result["warnings"])
	}
}

// The explain document is kept when the result with it takes the limit to
// the byte, as the host's limiter counts it, and dropped with a character
// more. So is the whole summary once the document is dropped: it is
// shortened only when the result with it passes the limit.
func TestExplainExactLimit(t *testing.T) {
	reply := func(query, stage string) []byte {
		winner := element(0x03, "winningPlan", document(element(0x02, "stage", bsonString(stage))))
		return document(element(0x03, "queryPlanner", document(element(0x02, "parsedQuery", bsonString(query)), winner)), okElement)
	}
	// fill returns a text that adds d bytes to what the host counts for a
	// result: "q" takes a byte as text and one in canonical form, and "<"
	// six and one.
	fill := func(d int64) string {
		if d%2 != 0 {
			return strings.Repeat("q", int(d-7)/2) + "<"
		}
		return strings.Repeat("q", int(d/2))
	}
	_, base := explainOut(t, reply("", "COLLSCAN"), 4096)
	for _, maxBytes := range []int64{4096, 4097} {
		query := fill(maxBytes - base)
		if out, size := explainOut(t, reply(query, "COLLSCAN"), maxBytes); out["explain"] == nil || size != maxBytes {
			t.Fatalf("limit %d: a result of %d bytes, explain kept %t", maxBytes, size, out["explain"] != nil)
		}
		if out, size := explainOut(t, reply(query+"q", "COLLSCAN"), maxBytes); out["explain"] != nil || size > maxBytes {
			t.Fatalf("limit %d: a result of %d bytes, explain kept %t", maxBytes, size, out["explain"] != nil)
		}
	}
	available := []string{"The explain response exceeded the size limit. The plan summary is available."}
	long := strings.Repeat("q", 4096)
	out, base := explainOut(t, reply(long, ""), 4096)
	if !slices.Equal(out["warnings"].([]string), available) {
		t.Fatalf("%q", out["warnings"])
	}
	for _, maxBytes := range []int64{base + 1000, base + 1001} {
		stage := fill(maxBytes - base)
		if out, size := explainOut(t, reply(long, stage), maxBytes); !slices.Equal(out["warnings"].([]string), available) || size != maxBytes {
			t.Fatalf("limit %d: a result of %d bytes, %q", maxBytes, size, out["warnings"])
		}
		if out, size := explainOut(t, reply(long, stage+"q"), maxBytes); slices.Equal(out["warnings"].([]string), available) || size > maxBytes {
			t.Fatalf("limit %d: a result of %d bytes, %q", maxBytes, size, out["warnings"])
		}
	}
}

// The explain document is kept when it fits with its long texts and field
// names cut to the cell limit, with a warning: its bound counts them cut. A
// parsedQuery of 9,000 or 100,000 characters, or with a field name that
// long, leaves a result of about 1.3 KB at a 256-character cell limit,
// within 16 KiB.
func TestExplainShortenedText(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 256, MaxResponseBytes: 16 << 10, StatementTimeoutMs: 20000}
	winner := element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("COLLSCAN"))))
	for _, n := range []int{9000, 100000} {
		long := strings.Repeat("q", n)
		for _, query := range [][]byte{
			element(0x02, "parsedQuery", bsonString(long)),
			element(0x03, "parsedQuery", document(element(0x10, long, int32Value(1)))),
		} {
			out, _, size, _ := explain(ctx, t, document(element(0x03, "queryPlanner", document(query, winner)), okElement), limits)
			if !bytes.Contains(out.Explain, []byte(`"`+strings.Repeat("q", 256)+`…"`)) || bytes.Contains(out.Explain, []byte(strings.Repeat("q", 257))) ||
				!slices.Equal(out.Warnings, []string{"Long values or field names were shortened."}) || out.Truncated || int64(size) > limits.MaxResponseBytes {
				t.Fatalf("%d characters: %.100s %q, a result of %d bytes", n, out.Explain, out.Warnings, size)
			}
		}
	}
}

// The explain document is kept exactly when the host's limiter takes the
// whole result with it as it is, whatever the values in it, and a result
// never passes the limit. The limiter counts the text as written, where
// json.Marshal escapes < > & and U+2028 in six bytes, and the structured
// content in canonical form, where they take one and three and doubles are
// in plain notation, 1E+07 as 10000000 and 1.0 as 1. Counting < > & in six
// bytes twice dropped documents the host takes whole: at 16 KiB, a find on
// up to 129 URLs with three '&' each, which kept its document only up to 114,
// and on up to 255 HTML values, kept up to 191. Counting doubles as written
// kept documents the host then cut: up to 878 doubles of 1E+07 and more, of
// which the host takes 783.
func TestExplainHostLimit(t *testing.T) {
	const maxBytes = 16 << 10
	reply := func(values bson.A) []byte {
		ixscan := bson.D{{Key: "stage", Value: "IXSCAN"}, {Key: "keyPattern", Value: bson.D{{Key: "url", Value: int32(1)}}}, {Key: "indexName", Value: "url_1"}}
		b, err := bson.Marshal(bson.D{{Key: "queryPlanner", Value: bson.D{{Key: "parsedQuery", Value: bson.D{{Key: "url", Value: bson.D{{Key: "$in", Value: values}}}}},
			{Key: "winningPlan", Value: bson.D{{Key: "stage", Value: "FETCH"}, {Key: "inputStage", Value: ixscan}}}}}, {Key: "ok", Value: 1.0}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, shape := range []struct {
		name  string
		value func(i int) any
	}{
		{"URLs", func(i int) any { return fmt.Sprintf("https://shop.example/p/%05d/view", i) }},
		{"URLs with '&'", func(i int) any { return fmt.Sprintf("https://shop.example/p?id=%05d&lang=en&ref=a&x=1", i) }},
		{"HTML", func(i int) any { return fmt.Sprintf("<b>item %05d</b>", i) }},
		{"line separators", func(i int) any { return fmt.Sprintf("line %05d\u2028next", i) }},
		{"doubles 1E+07", func(i int) any { return float64(i+1) * 1e7 }},
		{"doubles 1E+20", func(i int) any { return 1e20 + float64(i)*1e5 }},
		{"whole doubles", func(i int) any { return float64(i) }},
	} {
		values := make(bson.A, 2000)
		for i := range values {
			values[i] = shape.value(i)
		}
		// kept explains a find on the first n values and reports whether
		// the document was kept, which must be whether the host takes the
		// whole result with it.
		kept := func(n int) bool {
			b := reply(values[:n])
			out, size := explainOut(t, b, maxBytes)
			kept := out["explain"] != nil
			var doc bson.D
			if err := bson.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			out["explain"], out["summary"], out["warnings"], out["truncated"], out["truncatedReason"] = relaxed(strip(doc, 0).(bson.D), 8<<10, nil), plan(doc, false), []string{}, false, nil
			whole := limit.Size(result(out, ""))
			if kept != (whole <= maxBytes) || size > maxBytes {
				t.Fatalf("%s, %d values: kept %t, a result of %d bytes, %d with the document", shape.name, n, kept, size, whole)
			}
			return kept
		}
		lo, hi := 0, len(values)
		for lo < hi {
			if mid := (lo + hi + 1) / 2; kept(mid) {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		if lo < 100 || lo == len(values) {
			t.Fatalf("%s: kept up to %d values", shape.name, lo)
		}
		for n := lo - 16; n <= lo+16; n++ {
			kept(n)
		}
	}
}

// The explain result is sized as it is returned, the elapsed time included:
// at every length near the one from which the explain document is left out,
// the result fits the limit.
func TestExplainResultFits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	limits := gpp.Limits{MaxRows: 10, MaxCellChars: 8 << 10, MaxResponseBytes: 4096, StatementTimeoutMs: 20000}
	reply := func(n int) []byte {
		planner := document(element(0x02, "parsedQuery", bsonString(strings.Repeat("q", n))), element(0x03, "winningPlan", document(element(0x02, "stage", bsonString("COLLSCAN")))))
		return document(element(0x03, "queryPlanner", planner), okElement)
	}
	kept := func(n int) bool {
		out, content, size, _ := explain(ctx, t, reply(n), limits)
		if out.Summary == nil || size > 4096 {
			t.Fatalf("%d: a result of %d bytes: %.300s", n, size, content)
		}
		return string(out.Explain) != "null"
	}
	lo, hi := 0, 4096
	for lo < hi {
		if mid := (lo + hi + 1) / 2; kept(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	for n := lo - 30; n <= lo+30; n++ {
		kept(n)
	}
}

// shortenPlan keeps as much of a summary as fits, in order: index names,
// aggregation stages, then plan stages depth first, marking what it leaves
// out. The room counts what the host's limiter counts for the summary, its
// JSON as text and in canonical form. With names this long each part kept
// makes the JSON longer, so a part is kept as soon as the room holds it.
func TestShortenPlan(t *testing.T) {
	var node func(depth, i int) object
	node = func(depth, i int) object {
		row := object{"stage": fmt.Sprintf("STAGE-%d-%02d", depth, i), "indexName": fmt.Sprintf("index-%d-%02d", depth, i)}
		if depth < 2 {
			var inputs []object
			for j := range 3 {
				inputs = append(inputs, node(depth+1, i*3+j))
			}
			row["inputStages"] = inputs
		}
		return row
	}
	indexes := []string{"index-one", "index-two", "index-three", "index-four"}
	stages := []string{"$match-01", "$group-02", "$sort-003"}
	tree := node(0, 0)
	summary := object{"collectionScan": true, "nReturned": int64(7), "indexes": indexes, "stages": stages, "winningPlan": tree}
	total := len(indexes) + len(stages) + stageCount(tree)
	// kept counts the names and stages s keeps, and checks that they come
	// first in the summary, and that "…" and "truncated" mark what it lost.
	var same func(kept, whole object) bool
	same = func(kept, whole object) bool {
		inputs, all := inputStages(kept), inputStages(whole)
		if kept["stage"] != whole["stage"] || kept["indexName"] != whole["indexName"] || len(inputs) > len(all) || (kept["truncated"] == true) != (len(inputs) < len(all)) {
			return false
		}
		for i := range inputs {
			if !same(inputs[i], all[i]) {
				return false
			}
		}
		return true
	}
	kept := func(s object) int {
		var parts []int
		for _, list := range [][2][]string{{s["indexes"].([]string), indexes}, {s["stages"].([]string), stages}} {
			names, all := list[0], list[1]
			if slices.Equal(names, all) {
				parts = append(parts, len(all))
				continue
			}
			if k := len(names) - 1; k < 0 || k >= len(all) || names[k] != "…" || !slices.Equal(names[:k], all[:k]) {
				t.Fatalf("%q of %q", names, all)
			}
			parts = append(parts, len(names)-1)
		}
		plan, _ := s["winningPlan"].(object)
		if plan != nil && !same(plan, tree) {
			t.Fatalf("%v", plan)
		}
		parts = append(parts, stageCount(plan))
		// A part is kept only when the parts before it are whole.
		if parts[1] > 0 && parts[0] < len(indexes) || parts[2] > 0 && (parts[0] < len(indexes) || parts[1] < len(stages)) {
			t.Fatalf("%v kept", parts)
		}
		return parts[0] + parts[1] + parts[2]
	}
	last := 0
	for room := range hostLen(raw(summary)) {
		s := shortenPlan(summary, room)
		n, size := kept(s), hostLen(raw(s))
		if s["collectionScan"] != true || s["nReturned"] != int64(7) || n < last || n >= total || size > room && n > 0 || n > last && size != room {
			t.Fatalf("room %d: %d of %d kept in %d bytes, %d before: %s", room, n, total, size, last, raw(s))
		}
		last = n
	}
	if last != total-1 {
		t.Fatal(last, total)
	}
}

// At every limit from the least that holds a shortened summary, the explain
// result fits, and its plan summary is an object, shortened until it fits
// whole. Each index name and stage is kept from the first limit that holds
// it: the result then takes the limit to the byte.
func TestExplainSummaryFits(t *testing.T) {
	nodes := make([][]byte, 30)
	for i := range nodes {
		name := strings.Repeat(string(rune('a'+i%26)), 5+i%17)
		nodes[i] = element(0x03, strconv.Itoa(i), document(element(0x02, "stage", bsonString("IXSCAN")), element(0x02, "indexName", bsonString(name))))
	}
	if grew := summaryFits(t, winningPlan(element(0x02, "stage", bsonString("OR")), element(0x04, "inputStages", document(nodes...)))); grew < 20 {
		t.Fatal(grew)
	}
}

// The summary is shortened as the host's limiter counts it. Index names
// with < > & take six bytes as text and one in canonical form, and a key
// pattern's double 1E+100 six as written and 101 in canonical form.
// Counting the JSON twice as text kept fewer names than fit, and more key
// patterns than fit, so that the result passed the limit.
func TestExplainSummaryHostFits(t *testing.T) {
	for _, node := range []func(i int) []byte{
		func(i int) []byte {
			return element(0x02, "indexName", bsonString(fmt.Sprintf("status&created&region&%03d", i)))
		},
		func(i int) []byte {
			return element(0x02, "indexName", bsonString(fmt.Sprintf("<idx><status><created>%03d", i)))
		},
		func(i int) []byte {
			return element(0x03, "keyPattern", document(element(0x01, fmt.Sprintf("k%03d", i), doubleValue(1e100))))
		},
	} {
		nodes := make([][]byte, 6)
		for i := range nodes {
			nodes[i] = element(0x03, strconv.Itoa(i), document(element(0x02, "stage", bsonString("IXSCAN")), node(i)))
		}
		if grew := summaryFits(t, winningPlan(element(0x02, "stage", bsonString("OR")), element(0x04, "inputStages", document(nodes...)))); grew < 5 {
			t.Fatal(grew)
		}
	}
}

// summaryFits explains reply at every limit from 1,024 bytes to the least
// that holds the whole summary. It checks that the summary is an object,
// that the result fits as the host's limiter counts it from the least limit
// that holds a shortened summary, and that each index name and stage is kept
// from the first limit that holds it, where the result takes the limit to
// the byte, so that one more would not fit. It returns at how many limits
// the summary grew.
func summaryFits(t *testing.T, reply []byte) int {
	t.Helper()
	fitted, last, grew := false, -1, 0
	for limit := int64(1024); ; limit++ {
		out, size := explainOut(t, reply, limit)
		s, _ := out["summary"].(object)
		if s == nil || s["indexes"] == nil || s["collectionScan"] == nil || out["explain"] != nil || fitted && size > limit {
			t.Fatalf("%d: a result of %d bytes: %v", limit, size, out)
		}
		if out["warnings"].([]string)[0] == "The explain response exceeded the size limit. The plan summary is available." {
			if !fitted {
				t.Fatal(limit)
			}
			return grew
		}
		names, _ := s["indexes"].([]string)
		tree, _ := s["winningPlan"].(object)
		kept := len(names) + stageCount(tree)
		if len(names) > 0 && names[len(names)-1] == "…" {
			kept--
		}
		if last >= 0 && (kept < last || kept > last && size != limit) {
			t.Fatalf("%d: %d kept in a result of %d bytes, %d before", limit, kept, size, last)
		}
		if last >= 0 && kept > last {
			grew++
		}
		fitted, last = fitted || size <= limit, kept
	}
}

// explainOut completes an explain result for reply as explainResult does in
// mongo_explain, with a fixed elapsed time, and returns it and the bytes the
// host's limiter counts for the result.
func explainOut(t *testing.T, reply []byte, maxBytes int64) (object, int64) {
	t.Helper()
	var doc bson.D
	if err := bson.Unmarshal(reply, &doc); err != nil {
		t.Fatal(err)
	}
	out := object{"database": "store", "collection": "items", "operation": "find", "verbosity": "queryPlanner", "readPreference": "primary", "elapsedMs": int64(7)}
	explainResult(out, doc, false, 8<<10, maxBytes)
	return out, limit.Size(result(out, ""))
}

// The plan summary keeps a key pattern of at most 1,024 bytes of JSON: whole,
// or with its field names cut to 256 characters when only that fits, as for
// an index on two paths of 600 characters, which a real server accepts. It
// does not render a key that cannot fit: each hostile key below rendered to
// megabytes of JSON, only to be dropped.
func TestExplainSummaryKeys(t *testing.T) {
	summary := func(keys ...[]byte) ([]json.RawMessage, uint64) {
		t.Helper()
		stages := make([][]byte, len(keys))
		for i, key := range keys {
			stages[i] = element(0x03, strconv.Itoa(i), document(element(0x02, "stage", bsonString("IXSCAN")), element(0x03, "keyPattern", key)))
		}
		var reply bson.D
		if err := bson.Unmarshal(winningPlan(element(0x02, "stage", bsonString("OR")), element(0x04, "inputStages", document(stages...))), &reply); err != nil {
			t.Fatal(err)
		}
		var s object
		grown := allocated(func() { s = plan(reply, false) })
		var kept []json.RawMessage
		for _, row := range s["winningPlan"].(object)["inputStages"].([]object) {
			if b, ok := row["keyPattern"].(json.RawMessage); ok {
				kept = append(kept, b)
			}
		}
		return kept, grown
	}
	// Exactly 1,024 bytes of JSON are kept whole. One more byte and the
	// name is cut to 256 characters, as are long names that only fit so.
	sized := func(n int) []byte {
		return document(element(0x10, strings.Repeat("p", n), int32Value(1)), element(0x02, "b", bsonString("2dsphere")))
	}
	if kept, _ := summary(sized(1003)); len(kept) != 1 || string(kept[0]) != `{"`+strings.Repeat("p", 1003)+`":1,"b":"2dsphere"}` {
		t.Fatalf("%.100s", kept)
	}
	if kept, _ := summary(sized(1004)); len(kept) != 1 || string(kept[0]) != `{"`+strings.Repeat("p", 256)+`…":1,"b":"2dsphere"}` {
		t.Fatalf("%.100s", kept)
	}
	// The bytes count as the writer writes them: a name of 300 "<", which a
	// result's text escapes to 1,800 bytes, is kept whole.
	if kept, _ := summary(document(element(0x10, strings.Repeat("<", 300), int32Value(1)))); len(kept) != 1 || string(kept[0]) != `{"`+strings.Repeat("<", 300)+`":1}` {
		t.Fatalf("%.100s", kept)
	}
	paths := func(n int, names ...string) []byte {
		fields := make([][]byte, len(names))
		for i, name := range names {
			fields[i] = element(0x10, name+"."+strings.Repeat(name, n-2), int32Value(1))
		}
		return document(fields...)
	}
	cut := func(names ...string) string {
		fields := make([]string, len(names))
		for i, name := range names {
			fields[i] = `"` + name + "." + strings.Repeat(name, 254) + `…":1`
		}
		return "{" + strings.Join(fields, ",") + "}"
	}
	if kept, _ := summary(paths(500, "a", "b"), paths(600, "a", "b"), paths(340, "a", "b", "c")); len(kept) != 3 ||
		string(kept[0]) != `{"a.`+strings.Repeat("a", 498)+`":1,"b.`+strings.Repeat("b", 498)+`":1}` || string(kept[1]) != cut("a", "b") || string(kept[2]) != cut("a", "b", "c") {
		t.Fatalf("%d: %.100s", len(kept), kept)
	}
	// Five such paths fit neither way. So does a key whose bound fits but
	// whose numbers render longer, and one whose names of control bytes
	// escape to six bytes each.
	numbers := make([][]byte, 40)
	for i := range numbers {
		numbers[i] = element(0x01, fmt.Sprintf("n%02d", i), doubleValue(1.2345678901234567e+300))
	}
	if kept, _ := summary(paths(300, "a", "b", "c", "d", "e"), document(numbers...), document(element(0x10, strings.Repeat("\x01", 200), int32Value(1)))); len(kept) != 0 {
		t.Fatalf("%.100s", kept[0])
	}
	// The bulk of each hostile key is in a different place: in names of
	// control bytes, in an array, in the scope of a JavaScript value, and in
	// JavaScript values under 100 short names, in 16 stages.
	names := make([][]byte, 2000)
	for i := range names {
		names[i] = element(0x10, fmt.Sprintf("%04d", i)+strings.Repeat("\x01", 1020), int32Value(1))
	}
	items := make([][]byte, 8000)
	for i := range items {
		items[i] = element(0x02, strconv.Itoa(i), bsonString(strings.Repeat("\x01", 256)))
	}
	scope := append(bsonString(""), document(names...)...)
	code := make([][]byte, 100)
	for i := range code {
		code[i] = element(0x0D, fmt.Sprintf("%02d", i), bsonString(strings.Repeat("\x01", 256)))
	}
	coded := document(code...)
	for _, keys := range [][][]byte{
		{document(names...)},
		{document(element(0x04, "a", document(items...)))},
		{document(element(0x0F, "a", append(binary.LittleEndian.AppendUint32(nil, uint32(4+len(scope))), scope...)))},
		slices.Repeat([][]byte{coded}, 16),
	} {
		if kept, grown := summary(keys...); len(kept) != 0 || grown > 1<<20 {
			t.Fatalf("%d kept, %d bytes allocated", len(kept), grown)
		}
	}
}
