package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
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

    @Test void dispatchIsOptInAndCarriesTheDeclaredTarget() throws Exception {
        String impl = "demo.Warehouse#reserveItems()";
        assertTrue(rows("find_path", "{'from':'checkOut','to':'" + impl + "'}").isEmpty());
        var row = rows("get_calls", "{'symbol':'" + impl + "','direction':'in','expand_dispatch':true}")
                .get(0).getAsJsonObject();
        assertEquals("possible_dispatch", row.get("binding").getAsString());
        assertEquals("demo.Stock#reserveItems()", row.get("declared_target").getAsString());
        assertEquals("unknown", row.get("runtime_target").getAsString());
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
        assertEquals("v1", test.get("snapshot").getAsString());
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

    @Test void sourceChecksSnapshotAndHashAndPreservesUtf8Positions() throws Exception {
        JsonObject entry = rows("get_symbol", "{'symbol':'oldPath'}").get(0).getAsJsonObject();
        JsonObject args = new JsonObject();
        for (var key : List.of("snapshot", "source_id", "source_sha256")) args.add(key, entry.get(key));
        assertEquals("void oldPath() { cycle(); }", queries.run("get_source", args).getAsJsonArray("results")
                .get(0).getAsJsonObject().get("source").getAsString());
        args.addProperty("context_lines", 1);
        String around = queries.run("get_source", args).getAsJsonArray("results")
                .get(0).getAsJsonObject().get("source").getAsString();
        assertTrue(around.contains("🍏") && around.contains("\r\n"), around);
        Queries revoked = new Queries(original, null, p -> { throw new IOException("untrusted"); }, null);
        assertEquals("source_unavailable", revoked.run("get_source", args).get("error").getAsString());
        Queries changed = new Queries(original, null, p -> new byte[0], null);
        assertEquals("source_changed", changed.run("get_source", args).get("error").getAsString());
        args.addProperty("snapshot", "v0");
        assertEquals("source_unavailable", queries.run("get_source", args).get("error").getAsString());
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
}
