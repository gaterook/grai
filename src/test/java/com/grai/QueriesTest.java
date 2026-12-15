package com.grai;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.grai.Model.Description;
import com.grai.Model.Site;
import com.grai.Model.Snapshot;
import com.grai.Model.Source;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class QueriesTest {
    private static final String BASKET = "src/demo/Basket.java";
    private static final String TEST = "test/demo/BasketTest.java";
    private static final String CODE = """
            package demo;
            interface Stock {
                void reserveItems();
            }
            class Warehouse implements Stock {
                public void reserveItems() {}
            }
            class Basket {
                int total;
                void checkOut(Stock stock) { stock.reserveItems(); total++; }
                void repeat(Stock stock) { checkOut(stock); checkOut(stock); }
                void configure(Stock stock) { Runnable later = stock::reserveItems; }
                void day(java.sql.Date d) {}
                void day(java.util.Date d) {}
                void cycle() { cycle(); }
                String marker = "🍏";
                void oldPath() { cycle(); }
            }
            """.replace("\n", "\r\n");
    private static final String TEST_SOURCE = """
            package demo;
            class BasketTest {
                void testStock() { new Basket().repeat(new Warehouse()); }
                void testOldPath() { new Basket().oldPath(); }
            }
            """;
    private static Snapshot original;
    private static Queries queries;

    static Source source(String path, String text) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        return new Source(path, text, HexFormat.of().formatHex(hash), path.startsWith("test/"));
    }

    static Snapshot snapshot(String id, List<Source> inputs) throws Exception {
        return new Snapshot(id, inputs.stream().collect(Collectors.toMap(Source::path, Source::sha256)),
                JavaAnalyzer.analyze(inputs, 5));
    }

    @BeforeAll static void setup() throws Exception {
        original = snapshot("v1", List.of(source(BASKET, CODE), source(TEST, TEST_SOURCE)));
        queries = new Queries(original, null, path -> Map.of(BASKET, CODE, TEST, TEST_SOURCE)
                .get(path).getBytes(StandardCharsets.UTF_8), (q, l) -> List.of());
    }

    private static JsonObject ask(String tool, String json) throws IOException {
        return queries.run(tool, JsonParser.parseString(json).getAsJsonObject());
    }
    private static JsonArray rows(String tool, String json) throws IOException {
        JsonObject answer = ask(tool, json);
        assertFalse(answer.has("error"), answer::toString);
        return answer.getAsJsonArray("results");
    }

    @Test void exactSignatureWinsAndOverloadsRequireSelection() throws Exception {
        JsonObject ambiguous = ask("get_symbol", "{'symbol':'day'}");
        assertEquals("ambiguous_symbol", ambiguous.get("error").getAsString());
        assertEquals(2, ambiguous.getAsJsonArray("candidates").size());
        JsonObject found = rows("search", "{'query':'demo.Basket#day(java.sql.Date)'}").get(0).getAsJsonObject();
        assertEquals("exact_signature", found.get("basis").getAsString());
        assertEquals("demo.Basket#day(java.sql.Date)", found.get("symbol").getAsString());
        assertEquals("demo.Basket#checkOut(demo.Stock)",
                rows("search", "{'query':'check_out'}").get(0).getAsJsonObject().get("symbol").getAsString());
        assertFalse(rows("search", "{'query':'repeat','kinds':['call']}").isEmpty());
        assertTrue(rows("search", "{'query':'Basket','path_prefix':'src/d'}").isEmpty());
    }

    @Test void ftsOrderingHonorsFiltersAndDoesNotDisplaceAnExactName() throws Exception {
        List<String> hits = original.analysis().symbols().stream().map(Model.Symbol::id).toList();
        Queries ranked = new Queries(original, null, null, (s, n) -> hits);
        JsonObject input = JsonParser.parseString("{'query':'cycle','kinds':['method'],'include_tests':false}")
                .getAsJsonObject();
        JsonArray result = ranked.run("search", input).getAsJsonArray("results");
        assertTrue(result.get(0).getAsJsonObject().get("symbol").getAsString().endsWith("#cycle()"));
        result.forEach(r -> {
            assertEquals("method", r.getAsJsonObject().get("kind").getAsString());
            assertFalse(r.getAsJsonObject().get("test").getAsBoolean());
        });
    }

    @Test void callsKeepPositionsAndExcludeReferencesFromExecutionPaths() throws Exception {
        JsonArray calls = rows("get_calls", "{'symbol':'repeat','direction':'out'}");
        assertEquals(2, calls.size());
        assertNotEquals(calls.get(0).getAsJsonObject().get("span"), calls.get(1).getAsJsonObject().get("span"));
        assertEquals("REFERENCE", rows("get_calls", "{'symbol':'configure','direction':'out'}")
                .get(0).getAsJsonObject().get("operation").getAsString());
        assertTrue(rows("find_path", "{'from':'configure','to':'demo.Stock#reserveItems()'}").isEmpty());
        assertEquals(2, rows("find_path", "{'from':'repeat','to':'demo.Stock#reserveItems()'}").size());
        assertTrue(rows("find_path", "{'from':'cycle','to':'repeat'}").isEmpty());
    }

    private static JsonArray enrichedRows(Queries q, String tool, String args) throws IOException {
        JsonObject result = q.run(tool, JsonParser.parseString(args).getAsJsonObject());
        assertFalse(result.has("error"), result::toString);
        return result.getAsJsonArray("results");
    }

    @Test void optionalDescriptionsKeepSourceAndStaticFactsSeparate() throws Exception {
        Gson json = new Gson();
        var encoded = json.toJsonTree(original).getAsJsonObject();
        encoded.remove("descriptions");
        assertTrue(json.fromJson(encoded, Snapshot.class).descriptions().isEmpty());
        var owner = new QueryGraph(original).resolve("checkOut").get(0);
        Site call = original.analysis().sites().stream()
                .filter(s -> owner.id().equals(s.owner()) && s.op().equals("CALL")).findFirst().orElseThrow();
        String fingerprint = "f".repeat(64);
        var d = new Description(owner.id(), fingerprint, "Allocates inventory", "model", "host",
                Map.of((long) call.startByte(), "Prevent overselling", 999999L, "Phantom dependency"));
        encoded.add("descriptions", json.toJsonTree(Map.of(owner.id(), d)));
        var q = new Queries(json.fromJson(encoded, Snapshot.class), null,
                p -> CODE.getBytes(StandardCharsets.UTF_8), null);
        var symbol = enrichedRows(q, "get_symbol", "{'symbol':'checkOut'}").get(0).getAsJsonObject();
        assertEquals(owner.summary(), symbol.get("summary").getAsString());
        assertEquals(d.summary(), symbol.get("derived_summary").getAsString());
        var provenance = symbol.getAsJsonObject("provenance");
        assertEquals("derived", provenance.get("kind").getAsString());
        assertEquals(fingerprint, provenance.get("fingerprint").getAsString());
        assertEquals(d.model(), provenance.get("model").getAsString());
        assertEquals(d.host(), provenance.get("host").getAsString());
        var args = new JsonObject();
        for (var key : List.of("snapshot", "source_id", "source_sha256")) args.add(key, symbol.get(key));
        assertFalse(q.run("get_source", args).toString().contains(d.summary()));

        var search = enrichedRows(q, "search", "{'query':'INVENTORY'}").get(0).getAsJsonObject();
        assertEquals("derived_summary", search.get("basis").getAsString());
        assertEquals(owner.id(), search.get("id").getAsString());
        var hit = enrichedRows(q, "search", "{'query':'overselling','kinds':['call']}").get(0).getAsJsonObject();
        assertEquals("derived_rationale", hit.get("basis").getAsString());
        assertTrue(enrichedRows(q, "search", "{'query':'phantom','kinds':['call']}").isEmpty());
        var calls = enrichedRows(q, "get_calls", "{'symbol':'checkOut','direction':'out'}");
        assertEquals(1, calls.size());
        var row = calls.get(0).getAsJsonObject();
        assertEquals("Prevent overselling", row.get("derived_rationale").getAsString());
        assertEquals(provenance, row.getAsJsonObject("provenance"));
        var path = enrichedRows(q, "find_path", "{'from':'checkOut','to':'demo.Stock#reserveItems()'}");
        var step = path.get(0).getAsJsonObject().getAsJsonArray("steps").get(0).getAsJsonObject();
        assertEquals(row.get("derived_rationale"), step.get("derived_rationale"));
        var possible = enrichedRows(q, "get_calls",
                "{'symbol':'demo.Warehouse#reserveItems()','direction':'in','expand_dispatch':true}");
        assertFalse(possible.get(0).getAsJsonObject().has("derived_rationale"));
    }

    @Test void dispatchIsOptInAndCarriesTheDeclaredTarget() throws Exception {
        String impl = "demo.Warehouse#reserveItems()";
        assertTrue(rows("find_path", "{'from':'checkOut','to':'" + impl + "'}").isEmpty());
        var row = rows("get_calls", "{'symbol':'" + impl + "','direction':'in','expand_dispatch':true}")
                .get(0).getAsJsonObject();
        assertEquals("possible_dispatch", row.get("binding").getAsString());
        assertEquals("demo.Stock#reserveItems()", row.get("declared_target").getAsString());
        assertEquals("unknown", row.get("runtime_target").getAsString());
    }

    @Test void ambiguousByteOffsetsCannotAttachRationalesToChainedCalls() throws Exception {
        var source = source("Chain.java", """
                class Chain {
                    Chain next() { return this; }
                    void finish() {}
                    void start() { next().finish(); }
                }
                """);
        var snapshot = snapshot("chain", List.of(source));
        var owner = new QueryGraph(snapshot).resolve("start").getFirst();
        var sites = snapshot.analysis().sites().stream()
                .filter(s -> owner.id().equals(s.owner()) && s.op().equals("CALL")).toList();
        assertEquals(2, sites.size());
        assertEquals(sites.getFirst().startByte(), sites.getLast().startByte());
        var description = new Description(owner.id(), "a".repeat(64), "Finishes the chain", "model", "host",
                Map.of((long) sites.getFirst().startByte(), "Ambiguous explanation"));
        var enriched = new Snapshot(snapshot.id(), snapshot.hashes(), snapshot.analysis(), Map.of(owner.id(), description));
        var q = new Queries(enriched, null, null, null);
        var calls = enrichedRows(q, "get_calls", "{'symbol':'start','direction':'out'}");
        assertEquals(2, calls.size());
        calls.forEach(c -> assertFalse(c.getAsJsonObject().has("derived_rationale")));
        assertTrue(enrichedRows(q, "search", "{'query':'ambiguous','kinds':['call']}").isEmpty());

        var inner = sites.getFirst();
        var outer = sites.getLast();
        var precise = new Description(owner.id(), "b".repeat(64), "", "model", "host",
                Map.of(QueryGraph.spanKey(inner), "Selects next", QueryGraph.spanKey(outer), "Finishes next"));
        var notes = Map.of(owner.id(), precise);
        var graph = new QueryGraph(new Snapshot(snapshot.id(), snapshot.hashes(), snapshot.analysis(), notes));
        assertNull(graph.explainedCall(owner, inner.startByte()));
        assertEquals(inner, graph.explainedCall(owner, QueryGraph.spanKey(inner)).site());
        assertEquals(outer, graph.explainedCall(owner, QueryGraph.spanKey(outer)).site());
        // A duplicate of the complete span also blocks the corresponding full key.
        var duplicate = new Model.Analysis(snapshot.analysis().symbols(), List.of(inner, inner, outer),
                List.of(), List.of());
        var blocked = new QueryGraph(new Snapshot(snapshot.id(), snapshot.hashes(), duplicate, notes));
        assertNull(blocked.explainedCall(owner, QueryGraph.spanKey(inner)));
        assertEquals(outer, blocked.explainedCall(owner, QueryGraph.spanKey(outer)).site());
    }

    @Test void impactUsesOldGraphForDeletedMethodsAndReportsMissingBase() throws Exception {
        Snapshot updated = snapshot("v2", List.of(source(BASKET, CODE.replace("void oldPath() { cycle(); }", "")),
                source(TEST, TEST_SOURCE.replace("new Basket().oldPath();", ""))));
        Queries compared = new Queries(updated, original, null, null);
        JsonObject args = JsonParser.parseString("{'symbol':'oldPath','base':'previous','head':'v2'}").getAsJsonObject();
        JsonObject answer = compared.run("impact", args);
        JsonObject test = answer.getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals("base", test.get("version").getAsString());
        assertEquals("demo.BasketTest#testOldPath()", test.get("symbol").getAsString());
        // The envelope names both snapshots, so a row repeats neither.
        assertEquals("v1", answer.get("base").getAsString());
        assertFalse(test.has("snapshot"), test::toString);
        assertTrue(queries.run("impact", JsonParser.parseString("{'symbol':'oldPath','base':'unknown'}")
                .getAsJsonObject()).getAsJsonArray("limitations").toString().contains("missing_base"));
    }

    @Test void testDependenciesReachFieldsViaWrites() throws Exception {
        JsonObject first = rows("impact", "{'symbol':'total'}").get(0).getAsJsonObject();
        assertEquals("demo.BasketTest#testStock()", first.get("symbol").getAsString());
        assertEquals(3, first.getAsJsonArray("steps").size());
        assertEquals(1, rows("get_calls", "{'symbol':'total','direction':'in','kinds':['WRITE']}").size());
        assertTrue(ask("get_calls", "{'symbol':'repeat','limit':1}").get("truncated").getAsBoolean());
    }

    @Test void hierarchyIsADependencyButNotAnExecutionPath() throws Exception {
        JsonArray affected = rows("impact", "{'symbol':'demo.Stock'}");
        assertTrue(affected.asList().stream().map(r -> r.getAsJsonObject())
                .anyMatch(r -> r.get("symbol").getAsString().equals("demo.Warehouse")
                        && r.getAsJsonArray("steps").get(0).getAsJsonObject().get("operation").getAsString().equals("IMPLEMENTS")));
        assertTrue(rows("find_path", "{'from':'demo.Warehouse','to':'demo.Stock'}").isEmpty());
    }

    @Test void neighborsRespectTheTestsAndPathFilters() throws Exception {
        JsonObject first = rows("search", "{'query':'repeat','path_prefix':'src','include_neighbors':true,'include_tests':false}")
                .get(0).getAsJsonObject();
        JsonArray neighbors = first.getAsJsonArray("neighbors");
        assertFalse(neighbors.isEmpty());
        neighbors.forEach(n -> assertEquals(BASKET, n.getAsJsonObject().get("file").getAsString()));
    }

    private static JsonObject sourceRef(String name) throws IOException {
        JsonObject entry = rows("get_symbol", "{'symbol':'" + name + "'}").get(0).getAsJsonObject();
        JsonObject ref = new JsonObject();
        for (var key : List.of("source_id", "source_sha256")) ref.add(key, entry.get(key));
        return ref;
    }

    @Test void sourceResolvesOnlyMetadataAndRetainsUtf8ByteSpans() throws Exception {
        var args = sourceRef("oldPath");
        args.addProperty("snapshot", "v1");
        var noSource = new Queries(original, null, p -> { throw new AssertionError("unexpected read"); }, null);
        var row = noSource.run("get_source", args).getAsJsonArray("results").get(0).getAsJsonObject();
        assertFalse(row.has("source"));
        assertEquals(0, row.get("context_lines").getAsInt());
        var span = row.getAsJsonArray("span");
        int lo = span.get(0).getAsInt(), hi = span.get(1).getAsInt();
        assertEquals("void oldPath() { cycle(); }", new String(CODE.getBytes(StandardCharsets.UTF_8),
                lo, hi - lo, StandardCharsets.UTF_8));
        args.addProperty("context_lines", 1);
        assertEquals(1, queries.run("get_source", args).getAsJsonArray("results")
                .get(0).getAsJsonObject().get("context_lines").getAsInt());
        args.addProperty("snapshot", "v0");
        assertEquals("source_unavailable", queries.run("get_source", args).get("error").getAsString());
    }

    @Test void batchResolvesInRequestOrderAndRejectsEveryReferenceOnOneFailure() throws Exception {
        var args = new JsonObject();
        args.addProperty("snapshot", "v1");
        var items = new JsonArray();
        var first = sourceRef("testStock");
        first.addProperty("context_lines", 20);
        items.add(first);
        var second = sourceRef("oldPath");
        items.add(second);
        args.add("items", items);
        var refs = queries.run("get_source", args).getAsJsonArray("results");
        assertEquals(2, refs.size());
        assertEquals(TEST, refs.get(0).getAsJsonObject().get("file").getAsString());
        assertEquals(20, refs.get(0).getAsJsonObject().get("context_lines").getAsInt());
        assertEquals(BASKET, refs.get(1).getAsJsonObject().get("file").getAsString());
        assertEquals(0, refs.get(1).getAsJsonObject().get("context_lines").getAsInt());
        second.addProperty("source_sha256", "stale");
        var stale = queries.run("get_source", args);
        assertEquals("source_changed", stale.get("error").getAsString());
        assertTrue(stale.getAsJsonArray("results").isEmpty());
        second.addProperty("source_id", "unknown");
        var missing = queries.run("get_source", args);
        assertEquals("source_unavailable", missing.get("error").getAsString());
        assertTrue(missing.getAsJsonArray("results").isEmpty());
    }

    @Test void batchRequiresOneToTenDistinctReferencesAndPerItemContext() {
        String item = "{'source_id':'s','source_sha256':'h'}";
        for (String body : List.of("[]", "[1]", "[{}]", "[{'source_id':'s'}]",
                "[" + item + ",{'source_id':' s ','source_sha256':'other'}]",
                "[" + item + "],'context_lines':0", "[" + item + "],'source_id':'s'",
                "[{'source_id':'s','source_sha256':'h','context_lines':21}]",
                "[{'source_id':'s','source_sha256':'h','cursor':'x'}]",
                "[" + (item + ",").repeat(10) + item + "]")) {
            assertThrows(QueryInput.Invalid.class, () -> ask("get_source", "{'snapshot':'v1','items':" + body + "}"), body);
        }
        assertThrows(QueryInput.Invalid.class, () -> ask("get_source", "{'snapshot':'v1'}"));
        assertThrows(QueryInput.Invalid.class, () -> ask("get_source", "{'items':[" + item + "]}"));
    }

    @Test void outlinesDrillDownAndRejectInvalidArguments() throws Exception {
        assertEquals("demo", rows("outline", "{}").get(0).getAsJsonObject().get("target").getAsString());
        assertEquals(2, rows("outline", "{'target':'demo'}").size());
        assertEquals(3, rows("outline", "{'target':'src/demo/Basket.java'}").size());
        assertTrue(rows("outline", "{'target':'demo.Basket'}").size() > 3);
        assertThrows(IllegalArgumentException.class, () -> ask("search", "{'query':'stock','path_prefix':'../secrets'}"));
        assertThrows(IllegalArgumentException.class, () -> ask("get_calls", "{'symbol':'stock','depth':6}"));
        assertThrows(IllegalArgumentException.class, () -> ask("get_symbol", "{'symbol':'stock','root':'dir'}"));
        assertThrows(IllegalArgumentException.class, () -> ask("search", "{'query':'stock','include_tests':'yes'}"));
        assertThrows(IllegalArgumentException.class, () -> ask("search", "{'query':'stock','kinds':['file','file']}"));
    }

    @Test void impactContinuesThroughAnonymousClassesAndInitializers() throws Exception {
        var snapshot = snapshot("jobs", List.of(source("Jobs.java", """
                class Registry {
                    static final Registry SHARED = new Registry();
                    static void register() {}
                    void work() {}
                }
                class Jobs {
                    static { Registry.register(); }
                    Runnable job() {
                        return new Runnable() { public void run() { Registry.SHARED.work(); } };
                    }
                    void start() { job().run(); }
                }
                class Boot {
                    public static void main(String[] args) { new Jobs().start(); }
                }
                """)));
        var q = new Queries(snapshot, null, null, null);
        var work = enrichedRows(q, "impact", "{'symbol':'Registry#work()'}");
        var reached = work.asList().stream().map(r -> r.getAsJsonObject().get("symbol").getAsString()).toList();
        assertTrue(reached.containsAll(List.of("Jobs#job().<anonymous>@1#run()", "Jobs#job().<anonymous>@1", "Jobs#job()",
                "Jobs#start()", "Boot#main(java.lang.String[])")), reached::toString);
        var main = work.asList().stream().map(r -> r.getAsJsonObject())
                .filter(r -> r.get("symbol").getAsString().equals("Boot#main(java.lang.String[])")).findFirst().orElseThrow();
        var operations = main.getAsJsonArray("steps").asList().stream()
                .map(step -> step.getAsJsonObject().get("operation").getAsString()).toList();
        assertEquals(1, operations.stream().filter("CONTAINS"::equals).count(), operations::toString);

        var register = enrichedRows(q, "impact", "{'symbol':'Registry#register()'}").asList().stream()
                .map(r -> r.getAsJsonObject().get("symbol").getAsString()).toList();
        assertTrue(register.containsAll(List.of("Jobs#<clinit>@1", "Jobs", "Boot#main(java.lang.String[])")),
                register::toString);
        for (String expand : List.of("false", "true")) {
            assertTrue(enrichedRows(q, "find_path",
                    "{'from':'Jobs#start()','to':'Registry#work()','expand_dispatch':" + expand + "}").isEmpty());
        }
    }

    @Test void getSymbolNeighborsIncludePossibleDispatchCallers() throws Exception {
        var snapshot = snapshot("gates", List.of(source("Gates.java", """
                interface Gate { void pass(); }
                class Door implements Gate { public void pass() {} }
                class Window implements Gate { public void pass() {} }
                class Hall { Gate gate; void enter() { gate.pass(); } void leave() { gate.pass(); } void watch(Gate g) { g.pass(); } }
                class Porch { void knock(Door d) { d.pass(); } void ring(Door d) { d.pass(); } }
                """)));
        var q = new Queries(snapshot, null, null, (x, n) -> List.of());
        var window = enrichedRows(q, "get_symbol", "{'symbol':'Window#pass()'}").get(0).getAsJsonObject();
        var incoming = window.getAsJsonArray("neighbors").asList().stream().map(n -> n.getAsJsonObject())
                .filter(n -> n.get("direction").getAsString().equals("in")).toList();
        assertEquals(2, incoming.size(), incoming::toString);
        for (var row : incoming) {
            assertEquals("possible_dispatch", row.get("binding").getAsString());
            assertEquals("Gate#pass()", row.get("declared_target").getAsString());
            assertEquals("unknown", row.get("runtime_target").getAsString());
        }
        var door = enrichedRows(q, "get_symbol", "{'symbol':'Door#pass()'}").get(0).getAsJsonObject();
        var direct = door.getAsJsonArray("neighbors").asList().stream().map(n -> n.getAsJsonObject())
                .filter(n -> n.get("direction").getAsString().equals("in")).toList();
        assertEquals(List.of("Porch#knock(Door)", "Porch#ring(Door)"),
                direct.stream().map(n -> n.get("caller").getAsString()).toList());
        direct.forEach(n -> assertNotEquals("possible_dispatch", n.get("binding").getAsString()));
        var searched = enrichedRows(q, "search", "{'query':'Window#pass()','include_neighbors':true}");
        assertFalse(searched.toString().contains("possible_dispatch"), searched::toString);
        assertEquals("Window#pass()", searched.get(0).getAsJsonObject().get("symbol").getAsString());
    }

    @Test void impactStepsAreCompactAndImplyTheirCallers() throws Exception {
        var keys = java.util.Set.of("caller", "target", "target_id", "operation", "resolution", "line", "dispatch",
                "binding", "declared_target", "condition", "derived_rationale");
        String impl = "demo.Warehouse#reserveItems()";
        boolean possible = false;
        for (var element : rows("impact", "{'symbol':'" + impl + "','limit':100}")) {
            var row = element.getAsJsonObject();
            String caller = row.get("symbol").getAsString();
            for (var item : row.getAsJsonArray("steps")) {
                var step = item.getAsJsonObject();
                assertTrue(keys.containsAll(step.keySet()), step::toString);
                for (var key : List.of("target", "operation", "resolution", "line")) {
                    assertTrue(step.has(key), step::toString);
                }
                // The row names the first caller and each step's target the next one.
                assertFalse(step.has("caller"), step::toString);
                assertFalse(step.has("target_id"), step::toString);
                if (step.has("dispatch")) {
                    assertTrue(List.of("virtual", "interface").contains(step.get("dispatch").getAsString()), step::toString);
                }
                assertEquals(step.has("binding"), step.has("declared_target"), step::toString);
                if (step.has("binding")) {
                    assertEquals("possible_dispatch", step.get("binding").getAsString());
                    assertEquals("demo.Stock#reserveItems()", step.get("declared_target").getAsString());
                    possible = true;
                }
                caller = step.get("target").getAsString();
            }
            assertEquals(impl, caller, row::toString);
        }
        assertTrue(possible);
        var steps = rows("find_path", "{'from':'repeat','to':'demo.Stock#reserveItems()'}")
                .get(0).getAsJsonObject().getAsJsonArray("steps");
        assertEquals("demo.Basket#checkOut(demo.Stock)", steps.get(0).getAsJsonObject().get("target").getAsString());
        assertEquals("interface", steps.get(1).getAsJsonObject().get("dispatch").getAsString());
        steps.forEach(step -> assertFalse(step.getAsJsonObject().has("caller"), step::toString));
    }

    @Test void impactRowsLeaveOutWhatTheEnvelopeOrAnotherFieldSays() throws Exception {
        var plain = snapshot("boot", List.of(source("Boot.java", """
                class Engine {
                    void start() {}
                }
                class Boot {
                    public static void main(String[] args) { new Engine().start(); }
                    void again() { new Engine().start(); }
                }
                """)));
        var start = new QueryGraph(plain).resolve("Engine#start()").getFirst();
        var again = new QueryGraph(plain).resolve("Boot#again()").getFirst();
        Site call = plain.analysis().sites().stream()
                .filter(s -> again.id().equals(s.owner()) && s.op().equals("CALL")).findFirst().orElseThrow();
        var described = new Snapshot(plain.id(), plain.hashes(), plain.analysis(), Map.of(
                start.id(), new Description(start.id(), "c".repeat(64), "Starts the engine", "model", "host", Map.of()),
                again.id(), new Description(again.id(), "d".repeat(64), "Restarts the engine", "model", "host",
                        Map.of(QueryGraph.spanKey(call), "Starts it once more"))));
        var rows = enrichedRows(new Queries(described, null, null, null), "impact", "{'symbol':'Engine#start()'}");
        assertEquals(List.of("Boot#main(java.lang.String[])", "Engine#start()", "Boot#again()"),
                rows.asList().stream().map(r -> r.getAsJsonObject().get("symbol").getAsString()).toList());
        for (var element : rows) {
            var row = element.getAsJsonObject();
            for (var key : List.of("snapshot", "span", "id", "line", "version", "provenance", "description_status", "test")) {
                assertFalse(row.has(key), row::toString);
            }
            for (var key : List.of("symbol", "kind", "file", "start_line", "end_line", "source_id", "source_sha256",
                    "reason", "steps")) {
                assertTrue(row.has(key), row::toString);
            }
            // Only an entry point keeps the static summary, which names its entry marker.
            boolean entry = row.get("symbol").getAsString().startsWith("Boot#main");
            assertEquals(entry, row.has("entry_point"), row::toString);
            assertEquals(entry, row.has("summary"), row::toString);
            assertEquals(!entry, row.has("derived_summary"), row::toString);
        }
        var main = rows.get(0).getAsJsonObject();
        assertTrue(main.get("entry_point").getAsBoolean());
        assertTrue(main.get("summary").getAsString().contains("Declares a Java main method."), main::toString);
        assertEquals("Starts the engine", rows.get(1).getAsJsonObject().get("derived_summary").getAsString());
        // An explained call keeps its reason on the step, without the provenance.
        var step = rows.get(2).getAsJsonObject().getAsJsonArray("steps").get(0).getAsJsonObject();
        assertEquals("Starts it once more", step.get("derived_rationale").getAsString(), step::toString);
        assertFalse(step.has("provenance"));
        var test = rows("impact", "{'symbol':'oldPath'}").asList().stream().map(r -> r.getAsJsonObject())
                .filter(r -> r.has("test")).toList();
        assertEquals(List.of("demo.BasketTest#testOldPath()"), test.stream().map(r -> r.get("symbol").getAsString()).toList());
        assertTrue(test.getFirst().get("test").getAsBoolean());
    }

    @Test void stepsNameACallerOrTargetIdOnlyWhenTheChainCannot() throws Exception {
        String a = "src/a/Twin.java", b = "src/b/Twin.java";
        var symbols = List.of(
                new Model.Symbol("a", "type", "Twin", "demo.Twin", a, 1, 2, 0, 40, "", false, false, null, null),
                new Model.Symbol("a.go", "method", "go", "demo.Twin#go()", a, 2, 2, 10, 30, "a", false, false, null, null),
                new Model.Symbol("b", "type", "Twin", "demo.Twin", b, 1, 4, 0, 90, "", false, false, null, null),
                new Model.Symbol("b.go", "method", "go", "demo.Twin#go()", b, 2, 2, 10, 30, "b", false, false, null, null),
                new Model.Symbol("b.run", "method", "run", "demo.Twin#run()", b, 3, 3, 31, 60, "b", false, false, null, null),
                new Model.Symbol("b.start", "method", "start", "demo.Twin#start()", b, 4, 4, 61, 89, "b", false, false,
                        null, null));
        var sites = List.of(
                new Site("b.run", "b.go", "go", "CALL", "resolved", 3, 40, 44, "virtual", "if branch", List.of("b.go")),
                new Site("b.start", "b.run", "run", "CALL", "resolved", 4, 70, 75, "static", "", List.of("b.run")));
        var twins = new Snapshot("twins", Map.of(a, "0".repeat(64), b, "1".repeat(64)),
                new Model.Analysis(symbols, sites, List.of(), List.of()));
        var start = enrichedRows(new Queries(twins, null, null, null), "impact", "{'symbol':'b.go'}").asList().stream()
                .map(r -> r.getAsJsonObject()).filter(r -> r.get("symbol").getAsString().equals("demo.Twin#start()"))
                .findFirst().orElseThrow();
        var steps = start.getAsJsonArray("steps");
        assertEquals(2, steps.size(), steps::toString);
        var first = steps.get(0).getAsJsonObject();
        var second = steps.get(1).getAsJsonObject();
        assertEquals("demo.Twin#run()", first.get("target").getAsString());
        assertFalse(first.has("target_id") || first.has("dispatch") || first.has("condition"), first::toString);
        assertEquals("demo.Twin#go()", second.get("target").getAsString());
        assertEquals("b.go", second.get("target_id").getAsString());
        assertEquals("virtual", second.get("dispatch").getAsString());
        assertEquals("if branch", second.get("condition").getAsString());
        var graph = new QueryGraph(twins);
        var run = graph.symbols.get("b.run");
        var edge = new QueryGraph.Edge(run, sites.getFirst(), graph.symbols.get("b.go"), false);
        assertFalse(graph.step(edge, run).has("caller"));
        assertEquals("demo.Twin#run()", graph.step(edge, graph.symbols.get("b.start")).get("caller").getAsString());
    }

    @Test void impactListsTheDependentsItCannotFollowAfterTheOthers() throws Exception {
        var overloads = snapshot("overloads", List.of(source("Use.java", """
                class Use {
                    void f(String s) {}
                    void f(Integer i) {}
                    void run(Missing m) {
                        f(m.a());
                        f(m.b());
                        f(m.c());
                        f(m.d());
                        Util.parse(m.v());
                    }
                    void outer() { run(null); }
                    void call() { f("x"); }
                }
                class Util {
                    static void parse(Object o) {}
                    static void parse(Object o, int radix) {}
                }
                """), source("test/UseTest.java", """
                class UseTest {
                    void testCall() { new Use().call(); }
                }
                """)));
        var q = new Queries(overloads, null, null, null);
        var outer = enrichedRows(q, "get_calls", "{'symbol':'Use#outer()','direction':'out'}").get(0).getAsJsonObject();
        assertEquals("resolved", outer.get("resolution").getAsString(), outer::toString);
        var answer = q.run("impact", JsonParser.parseString("{'symbol':'Use#f(java.lang.String)'}").getAsJsonObject());
        var rows = answer.getAsJsonArray("results");
        assertEquals(List.of("UseTest#testCall()", "Use#f(java.lang.String)", "Use#call()", "Use#run(Missing)"),
                rows.asList().stream().map(r -> r.getAsJsonObject().get("symbol").getAsString()).toList());
        var uncertain = rows.get(3).getAsJsonObject();
        assertEquals("uncertain", uncertain.get("reason").getAsString());
        assertFalse(uncertain.get("traversed").getAsBoolean());
        assertFalse(uncertain.has("steps"));
        var sites = uncertain.getAsJsonArray("sites");
        assertEquals(3, sites.size());
        assertEquals(1, uncertain.get("sites_more").getAsInt());
        for (var element : sites) {
            var site = element.getAsJsonObject();
            assertEquals("CALL", site.get("operation").getAsString());
            assertEquals("ambiguous", site.get("resolution").getAsString());
            // Only the declarations this walk reached are named.
            assertEquals("[\"Use#f(java.lang.String)\"]", site.getAsJsonArray("candidates").toString());
        }
        assertEquals(List.of(5, 6, 7), sites.asList().stream().map(s -> s.getAsJsonObject().get("line").getAsInt()).toList());
        assertEquals(1, answer.getAsJsonObject("coverage").get("uncertain_dependents").getAsInt());
        assertFalse(answer.getAsJsonArray("limitations").toString().contains("uncertain_dependency_skipped"));
        assertFalse(answer.get("truncated").getAsBoolean());
        // The limit cuts uncertain rows first. The count and the limitation keep them visible.
        var cut = q.run("impact", JsonParser.parseString("{'symbol':'Use#f(java.lang.String)','limit':3}").getAsJsonObject());
        assertEquals(3, cut.getAsJsonArray("results").size());
        assertFalse(cut.getAsJsonArray("results").toString().contains("uncertain"));
        assertEquals(1, cut.getAsJsonObject("coverage").get("uncertain_dependents").getAsInt());
        assertTrue(cut.getAsJsonArray("limitations").toString().contains("uncertain_dependency_skipped"));
        assertTrue(cut.get("truncated").getAsBoolean());
    }

    /** One method and many distinct callers. */
    private static Snapshot wide(int callers) {
        String file = "src/demo/Wide.java";
        var symbols = new java.util.ArrayList<Model.Symbol>();
        var sites = new java.util.ArrayList<Site>();
        symbols.add(new Model.Symbol("wide", "type", "Wide", "demo.Wide", file, 1, callers + 2, 0, 100 * (callers + 2),
                "", false, false, null, null));
        symbols.add(new Model.Symbol("wide.t", "method", "t", "demo.Wide#t()", file, 2, 2, 100, 199, "wide", false, false,
                null, null));
        for (int i = 0; i < callers; i++) {
            int start = 100 * (i + 2);
            symbols.add(new Model.Symbol("wide.c" + i, "method", "c" + i, "demo.Wide#c" + i + "()", file, i + 3, i + 3,
                    start, start + 99, "wide", false, false, null, null));
            sites.add(new Site("wide.c" + i, "wide.t", "t", "CALL", "resolved", i + 3, start + 10, start + 13, "virtual",
                    "", List.of("wide.t")));
        }
        return new Snapshot("wide", Map.of(file, "0".repeat(64)), new Model.Analysis(symbols, sites, List.of(), List.of()));
    }

    @Test void theTraversalBudgetCountsEntriesSoIdenticalRequestsAgree() throws Exception {
        var graph = wide(40_000);
        var args = JsonParser.parseString("{'symbol':'demo.Wide#t()'}").getAsJsonObject();
        var first = new Queries(graph, null, null, null).run("impact", args);
        assertTrue(first.getAsJsonArray("limitations").toString().contains("traversal_budget_exhausted"),
                first.get("limitations")::toString);
        assertTrue(first.get("truncated").getAsBoolean());
        assertEquals(20, first.getAsJsonArray("results").size());
        // A clock that never moves gives the same value: only the count ends a traversal.
        assertEquals(first.toString(), new Queries(graph, null, null, null).run("impact", args).toString());
        assertEquals(first.toString(), new Queries(graph, null, null, null, () -> 0L).run("impact", args).toString());
    }

    @Test void aTraversalPastTheTimeGuardEndsTheCallWithoutRows() throws Exception {
        var reads = new java.util.concurrent.atomic.AtomicLong();
        // Three seconds pass between the start and the first check.
        var late = new Queries(wide(1_000), null, null, null, () -> reads.getAndIncrement() == 0 ? 0 : 3_000_000_000L);
        for (String request : List.of("{'tool':'impact','symbol':'demo.Wide#t()'}",
                "{'tool':'get_calls','symbol':'demo.Wide#t()','direction':'in','limit':100}")) {
            reads.set(0);
            var args = JsonParser.parseString(request).getAsJsonObject();
            String tool = args.remove("tool").getAsString();
            var answer = late.run(tool, args);
            assertEquals("traversal_timeout", answer.get("error").getAsString(), answer::toString);
            assertTrue(answer.getAsJsonArray("results").isEmpty());
            assertFalse(answer.has("cursor") || answer.has("matched_symbols"), answer::toString);
            assertFalse(answer.getAsJsonArray("limitations").toString().contains("traversal_budget_exhausted"));
            // Impact walks to its depth whatever its limit, so only get_calls is told to lower the limit.
            assertEquals(tool.equals("get_calls"), answer.get("hint").getAsString().contains("limit"), answer::toString);
        }
    }

    /** The version and reason of each row about one declaration, in row order. */
    private static List<String> versions(JsonObject answer, String symbol) {
        return answer.getAsJsonArray("results").asList().stream().map(r -> r.getAsJsonObject())
                .filter(row -> row.get("symbol").getAsString().equals(symbol))
                .map(row -> row.get("version").getAsString() + " " + row.get("reason").getAsString()).toList();
    }

    @Test void aComparisonListsADependentThatOnlyOneVersionCanFollow() throws Exception {
        String code = """
                class Use {
                    void f(String s) {}
                    void f(Integer i) {}
                    Known k;
                    void run() { f(k.a()); }
                }
                class Known {
                    String a() { return ""; }
                }
                """;
        var followed = snapshot("followed", List.of(source("Use.java", code)));
        // An edit in progress leaves the argument's type unknown, so run() may call either overload.
        var editing = snapshot("editing", List.of(source("Use.java", code.replace("Known k;", "Missing k;"))));
        String request = "{'symbol':'Use#f(java.lang.String)','base':'previous'}";
        for (var pair : List.of(List.of(editing, followed), List.of(followed, editing))) {
            var answer = new Queries(pair.get(0), pair.get(1), null, null).run("impact",
                    JsonParser.parseString(request).getAsJsonObject());
            String uncertain = pair.get(0) == editing ? "head" : "base";
            String traversed = pair.get(0) == editing ? "base" : "head";
            // The followed row keeps its own version, and the uncertain row names the version that cannot follow.
            assertEquals(List.of(traversed + " reverse_dependency", uncertain + " uncertain"),
                    versions(answer, "Use#run()"), answer::toString);
            assertEquals(1, answer.getAsJsonObject("coverage").get("uncertain_dependents").getAsInt(), answer::toString);
            assertFalse(answer.getAsJsonArray("limitations").toString().contains("uncertain_dependency_skipped"));
        }
    }

    @Test void theTimeGuardStartsWithTheTraversal() throws Exception {
        var now = new java.util.concurrent.atomic.AtomicLong();
        var budget = new QueryGraph.Budget(now::get);
        // Work before the first entry, such as building a base graph, does not count.
        now.set(3_000_000_000L);
        for (int i = 0; i < 1_000; i++) assertTrue(budget.take());
        now.addAndGet(3_000_000_000L);
        assertThrows(QueryGraph.Timeout.class, () -> {
            for (int i = 0; i < 1_000; i++) budget.take();
        });
        // Building the base graph of a comparison takes three seconds and its walks take none.
        var graph = wide(1_000);
        var symbols = graph.analysis().symbols();
        var slow = new java.util.AbstractList<Model.Symbol>() {
            @Override public Model.Symbol get(int i) { return symbols.get(i); }
            @Override public int size() { return symbols.size(); }
            @Override public java.util.stream.Stream<Model.Symbol> stream() {
                now.addAndGet(3_000_000_000L);
                return symbols.stream();
            }
        };
        var base = new Snapshot("base", graph.hashes(),
                new Model.Analysis(slow, graph.analysis().sites(), List.of(), List.of()));
        var compared = new Queries(graph, base, null, null, now::get).run("impact",
                JsonParser.parseString("{'symbol':'demo.Wide#t()','base':'previous'}").getAsJsonObject());
        assertFalse(compared.has("error"), compared::toString);
        assertEquals(20, compared.getAsJsonArray("results").size());
        // Reading the sources that locate matches takes three seconds per file.
        var located = new Queries(graph, null, file -> {
            now.addAndGet(3_000_000_000L);
            return null;
        }, null, now::get).run("locate", JsonParser.parseString("{'query':'demo.Wide#t()','mode':'code'}")
                .getAsJsonObject());
        assertFalse(located.has("error"), located::toString);
        assertEquals("demo.Wide#t()", located.getAsJsonArray("results").get(0).getAsJsonObject().get("symbol")
                .getAsString());
    }

    @Test void anUncertainSiteNamesAtMostThreeCandidates() throws Exception {
        var code = new StringBuilder("class Out {\n");
        for (int i = 0; i < 10; i++) code.append("    void print(V").append(i).append(" v) {}\n");
        code.append("}\nclass User {\n    void run(Missing m) { new Out().print(m.a()); }\n}\n");
        for (int i = 0; i < 10; i++) code.append("class V").append(i).append(" {}\n");
        var overloads = snapshot("overloads", List.of(source("Out.java", code.toString())));
        var rows = enrichedRows(new Queries(overloads, null, null, null), "impact",
                "{'file':'Out.java','start_line':2,'end_line':11,'limit':100}");
        var uncertain = rows.asList().stream().map(r -> r.getAsJsonObject())
                .filter(r -> r.get("reason").getAsString().equals("uncertain")).toList();
        assertEquals(List.of("User#run(Missing)"), uncertain.stream().map(r -> r.get("symbol").getAsString()).toList());
        var site = uncertain.getFirst().getAsJsonArray("sites").get(0).getAsJsonObject();
        assertEquals("ambiguous", site.get("resolution").getAsString(), site::toString);
        // Ten overloads match the call. The row names three and counts the rest.
        assertEquals("[\"Out#print(V0)\",\"Out#print(V1)\",\"Out#print(V2)\"]",
                site.getAsJsonArray("candidates").toString(), site::toString);
        assertEquals(7, site.get("candidates_more").getAsInt(), site::toString);
    }
}
