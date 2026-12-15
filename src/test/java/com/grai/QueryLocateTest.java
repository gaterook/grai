package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.grai.Model.Description;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class QueryLocateTest {
    private static final String FILE = "src/demo/Checkout.java";
    private static final String TEST = "test/demo/CheckoutTest.java";
    private static final String CODE = """
            package demo;
            @interface Route { String value(); }
            class Checkout {
                String currency = "€";
                @Route("/v1/cart/submit/check") void other() {}
                // "/forged/comment" must never produce a match.
                @Route("/v1/cart/submit")
                void pay() { reserveItems(); }
                void reserveItems() { /* "fake-message" */ }
                void reserveItems(int n) { throw new IllegalArgumentException("Unrecognized ticket in cart"); }
                void submit() { pay(); }
                class Nested { String scope() { return "catalogue"; } }
            }
            """;
    private static final String TEST_CODE = """
            package demo;
            class CheckoutTest {
                void pay() { new Checkout().pay(); }
                String example() { return "outstanding invoices"; }
            }
            """;
    private static Snapshot snapshot;
    private static Queries queries;
    private static Symbol payment;

    @BeforeAll static void prepare() throws Exception {
        var base = QueriesTest.snapshot("check", List.of(QueriesTest.source(FILE, CODE), QueriesTest.source(TEST, TEST_CODE)));
        payment = new QueryGraph(base).resolve("demo.Checkout#pay()").getFirst();
        var call = base.analysis().sites().stream().filter(s -> s.owner().equals(payment.id()) && s.op().equals("CALL"))
                .findFirst().orElseThrow();
        var description = new Description(payment.id(), "hash", "Collects outstanding invoices", "model", "host",
                Map.of((long) call.startByte(), "Protect warehouse capacity", 999999L, "Phantom evidence"));
        snapshot = new Snapshot(base.id(), base.hashes(), base.analysis(), Map.of(payment.id(), description));
        queries = new Queries(snapshot, null,
                p -> (p.equals(FILE) ? CODE : TEST_CODE).getBytes(StandardCharsets.UTF_8), (q, n) -> List.of(payment.id()));
    }

    private static JsonObject locate(String args) throws IOException {
        return queries.run("locate", JsonParser.parseString(args).getAsJsonObject());
    }

    private static JsonObject first(String args) throws IOException {
        return locate(args).getAsJsonArray("results").get(0).getAsJsonObject();
    }

    @Test void editPointHasVerifiedSourceAndDistinctContext() throws Exception {
        var row = first("{'query':'pay'}");
        assertEquals(payment.id(), row.get("id").getAsString());
        assertEquals("identifier", row.get("basis").getAsString());
        assertEquals(1, row.get("rank").getAsInt());
        assertEquals(FILE, row.get("file").getAsString());
        assertEquals(payment.startLine(), row.get("line").getAsInt());
        assertEquals(".grai/src/" + FILE + ".grai", row.get("map").getAsString());
        assertEquals("demo.Checkout#submit()", row.getAsJsonArray("callers").get(0).getAsJsonObject().get("symbol").getAsString());
        assertEquals(TEST, row.getAsJsonArray("tests").get(0).getAsJsonObject().get("file").getAsString());
        var dependency = row.getAsJsonArray("dependencies").get(0).getAsJsonObject();
        assertEquals("demo.Checkout#reserveItems()", dependency.get("symbol").getAsString());
        assertEquals("resolved", dependency.get("resolution").getAsString());
        assertEquals("Protect warehouse capacity", dependency.get("derived_rationale").getAsString());
        var input = new JsonObject();
        for (var key : List.of("source_id", "snapshot", "source_sha256")) input.add(key, row.get(key));
        var source = queries.run("get_source", input).getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals(payment.id(), source.get("source_id").getAsString());
        assertEquals(payment.startByte(), source.getAsJsonArray("span").get(0).getAsInt());
        assertEquals(payment.endByte(), source.getAsJsonArray("span").get(1).getAsInt());
    }

    @Test void distinguishesOverloadsAndReportsIndirectTest() throws Exception {
        var row = first("{'query':'demo.Checkout#reserveItems()'}");
        assertEquals("exact_signature", row.get("basis").getAsString());
        assertEquals(payment.signature(), row.getAsJsonArray("tests").get(0).getAsJsonObject().get("via").getAsString());
        assertEquals("demo.Checkout#reserveItems(int)", first("{'query':'unrecognized ticket'}").get("symbol").getAsString());
        assertEquals("identifier_parts", first("{'query':'reserve items'}").get("basis").getAsString());
    }

    @Test void findsRoutesAndDerivedEvidenceWithoutReturningLiteralsOrTrustingComments() throws Exception {
        var route = first("{'query':'/v1/cart/submit'}");
        assertEquals(payment.id(), route.get("id").getAsString());
        assertEquals("literal", route.get("basis").getAsString());
        assertFalse(route.toString().contains("/v1/cart/submit"));
        assertEquals("derived_summary", first("{'query':'outstanding invoices'}").get("basis").getAsString());
        assertEquals("derived_rationale", first("{'query':'warehouse capacity'}").get("basis").getAsString());
        for (var key : List.of("forged", "fake-message", "phantom", "ZzzNoSuchMethodOrMessage")) {
            assertTrue(locate("{'query':'" + key + "'}").getAsJsonArray("results").isEmpty());
        }
    }

    @Test void respectsFiltersAndRejectsInvalidOptions() throws Exception {
        var scoped = first("{'query':'pay','path_prefix':'test'}");
        assertTrue(scoped.get("test").getAsBoolean());
        var hidden = locate("{'query':'pay','include_tests':false}");
        assertFalse(hidden.toString().contains(TEST));
        var narrowed = locate("{'query':'reserve','limit':1}");
        assertEquals(1, narrowed.getAsJsonArray("results").size());
        assertTrue(narrowed.get("truncated").getAsBoolean());
        assertEquals(narrowed, locate("{'query':'reserve','limit':1}"));
        for (var args : List.of("{}", "{'query':' '}", "{'query':'pay','limit':11}",
                "{'query':'pay','path_prefix':'../outside'}", "{'query':'pay','include_tests':1}",
                "{'query':'pay','foreign':false}")) {
            assertThrows(IllegalArgumentException.class, () -> locate(args));
        }
    }

    @Test void creditsLiteralsOnlyToTheirDeclaringMember() throws Exception {
        JsonArray rows = locate("{'query':'catalogue'}").getAsJsonArray("results");
        assertEquals(1, rows.size());
        assertEquals("demo.Checkout.Nested#scope()", rows.get(0).getAsJsonObject().get("symbol").getAsString());
    }

    @Test void prefersProductionAndKeepsWeakMatchesOnlyAsFallback() throws Exception {
        var production = first("{'query':'outstanding invoices'}");
        assertEquals(payment.id(), production.get("id").getAsString());
        assertTrue(first("{'query':'example'}").get("test").getAsBoolean());
        var hits = locate("{'query':'collects warehouse unrelated'}");
        assertEquals(1, hits.get("matches").getAsInt());
        assertFalse(hits.getAsJsonArray("limitations").toString().contains("partial_intent_match"));
        var fallback = locate("{'query':'collects unrelated otherword'}");
        assertTrue(fallback.getAsJsonArray("limitations").toString().contains("partial_intent_match"));
        assertEquals(payment.id(), fallback.getAsJsonArray("results").get(0).getAsJsonObject().get("id").getAsString());
    }

    @Test void fileQueriesPreferTheNamedTopLevelTypeAndExcludeUnrelatedMethods() throws Exception {
        for (String file : List.of("Checkout.java", FILE)) {
            var result = locate("{'query':'" + file + "'}");
            var first = result.getAsJsonArray("results").get(0).getAsJsonObject();
            assertEquals("demo.Checkout", first.get("symbol").getAsString());
            assertEquals("file", first.get("basis").getAsString());
            result.getAsJsonArray("results").forEach(r -> {
                assertEquals(FILE, r.getAsJsonObject().get("file").getAsString());
                assertEquals("type", r.getAsJsonObject().get("kind").getAsString());
            });
        }
        var result = locate("{'query':'Checkout','limit':10}");
        assertTrue(result.get("matches").getAsInt() < 8);
        result.getAsJsonArray("results").forEach(r -> assertEquals("type", r.getAsJsonObject().get("kind").getAsString()));
    }

    @Test void changedBytesCannotSupplyLiteralEvidence() throws Exception {
        var changed = new Queries(snapshot, null, p -> CODE.replace("cart", "hidden").getBytes(StandardCharsets.UTF_8), null);
        var response = changed.run("locate", JsonParser.parseString("{'query':'hidden'}").getAsJsonObject());
        assertTrue(response.getAsJsonArray("results").isEmpty());
        assertTrue(response.getAsJsonArray("limitations").toString().contains("source_changed"));
    }

    private static final String PAY = "Collects outstanding invoices";

    private static JsonObject json(String raw) { return JsonParser.parseString(raw).getAsJsonObject(); }

    private static JsonObject described(Symbol s, String text) {
        var hit = json("{'basis':'derived_summary','signals':['derived_summary'],'match_kind':'semantic'}");
        hit.addProperty("id", s.id());
        hit.addProperty("match_text", text);
        return hit;
    }

    /** A private ranking as the host sends it; pending counts declarations without a description. */
    private static JsonObject ranked(int pending, JsonObject... hits) {
        var ranking = json("{'strategy':'behavior','limitations':[],'results':[]}");
        var coverage = new JsonObject();
        coverage.addProperty("completed", hits.length);
        coverage.addProperty("eligible", hits.length + pending);
        coverage.addProperty("pending", pending);
        ranking.add("coverage", coverage);
        ranking.addProperty("matches", hits.length);
        for (var hit : hits) ranking.getAsJsonArray("results").add(hit);
        return ranking;
    }

    private static List<String> symbols(JsonObject response) {
        return response.getAsJsonArray("results").asList().stream()
                .map(row -> row.getAsJsonObject().get("symbol").getAsString()).toList();
    }

    private static String basis(JsonObject response, int row) {
        return response.getAsJsonArray("results").get(row).getAsJsonObject().get("basis").getAsString();
    }

    @Test void autoListsExactCodeMatchesBeforeDescriptions() throws Exception {
        var response = queries.run("locate", json("{'query':'reserveItems'}"), ranked(0, described(payment, PAY)));
        assertEquals(List.of("demo.Checkout#reserveItems()", "demo.Checkout#reserveItems(int)", payment.signature()),
                symbols(response));
        assertEquals("identifier", basis(response, 0));
        assertEquals("identifier", basis(response, 1));
        assertEquals(PAY, response.getAsJsonArray("results").get(2).getAsJsonObject().get("match_text").getAsString());
        assertEquals("mixed", response.get("strategy").getAsString());
        assertEquals(3, response.get("matches").getAsInt());
        assertFalse(response.get("truncated").getAsBoolean());
    }

    @Test void autoListsExactSignaturesAndLiteralsFirst() throws Exception {
        var signature = queries.run("locate", json("{'query':'demo.Checkout#submit()'}"), ranked(0, described(payment, PAY)));
        assertEquals(List.of("demo.Checkout#submit()", payment.signature()), symbols(signature));
        assertEquals("exact_signature", basis(signature, 0));
        assertEquals("derived_summary", basis(signature, 1));
        var literal = queries.run("locate", json("{'query':'Unrecognized ticket in cart'}"), ranked(0, described(payment, PAY)));
        assertEquals(List.of("demo.Checkout#reserveItems(int)", payment.signature()), symbols(literal));
        assertEquals("literal", basis(literal, 0));
        assertEquals("mixed", literal.get("strategy").getAsString());
    }

    @Test void autoKeepsDescriptionsUnlessCoverageIsPartial() throws Exception {
        var args = json("{'query':'reserve items'}");
        var complete = queries.run("locate", args, ranked(0, described(payment, PAY)));
        assertEquals("behavior", complete.get("strategy").getAsString());
        assertEquals(List.of(payment.signature()), symbols(complete));
        var partial = queries.run("locate", args, ranked(3, described(payment, PAY)));
        assertEquals("mixed", partial.get("strategy").getAsString());
        assertEquals(List.of(payment.signature(), "demo.Checkout#reserveItems()", "demo.Checkout#reserveItems(int)"),
                symbols(partial));
        assertEquals(3, partial.get("matches").getAsInt());

        var submit = new QueryGraph(snapshot).resolve("demo.Checkout#submit()").getFirst();
        var notes = Map.of(payment.id(), snapshot.description(payment.id()),
                submit.id(), new Description(submit.id(), "hash", "Submits the order", "model", "host", Map.of()));
        var both = new Queries(new Snapshot(snapshot.id(), snapshot.hashes(), snapshot.analysis(), notes), null,
                p -> (p.equals(FILE) ? CODE : TEST_CODE).getBytes(StandardCharsets.UTF_8), (q, n) -> List.of());
        var limited = both.run("locate", json("{'query':'reserve items','limit':2}"),
                ranked(3, described(payment, PAY), described(submit, "Submits the order")));
        assertEquals(List.of(payment.signature(), "demo.Checkout#reserveItems()"), symbols(limited));
        assertEquals(4, limited.get("matches").getAsInt());
        assertTrue(limited.get("truncated").getAsBoolean());
    }

    @Test void autoFallsBackToCodeWhenNoDescriptionIsGrounded() throws Exception {
        var response = queries.run("locate", json("{'query':'reserve items'}"), ranked(0, described(payment, "Stale text")));
        assertEquals("code", response.get("strategy").getAsString());
        assertEquals(List.of("demo.Checkout#reserveItems()", "demo.Checkout#reserveItems(int)"), symbols(response));
        assertEquals(2, response.get("matches").getAsInt());
        var limitations = response.getAsJsonArray("limitations").toString();
        assertTrue(limitations.contains("no_behavior_match"), limitations);
        assertTrue(limitations.contains("behavior_evidence_mismatch"), limitations);
        assertFalse(response.toString().contains("Stale text"));
    }

    @Test void termsMatchIdentifierPartsNotSubstrings() throws Exception {
        var texts = Map.of(
                "src/demo/User.java", "package demo; class User { long id; long getId() { return id; } }",
                "src/demo/UserValidator.java", "package demo; class UserValidator { boolean validate() { return true; } }",
                "src/demo/FileIO.java", "package demo; class FileIO { void read() {} }",
                "src/demo/FileConfiguration.java", "package demo; class FileConfiguration {}",
                "src/demo/FileSession.java", "package demo; class FileSession {}",
                "src/demo/Orders.java", """
                        package demo;
                        class Orders {
                            void find(String key) { throw new IllegalStateException("Order not found"); }
                            void notifyOwner() {}
                        }
                        """);
        var sources = new java.util.ArrayList<Model.Source>();
        for (var entry : texts.entrySet()) sources.add(QueriesTest.source(entry.getKey(), entry.getValue()));
        var q = new Queries(QueriesTest.snapshot("parts", sources), null,
                p -> texts.get(p).getBytes(StandardCharsets.UTF_8), (x, n) -> List.of());
        var user = symbols(q.run("locate", json("{'query':'user id','mode':'code'}")));
        assertEquals("demo.User#getId()", user.getFirst());
        assertTrue(user.stream().noneMatch(s -> s.contains("UserValidator")), user::toString);
        assertEquals(List.of("demo.FileIO"), symbols(q.run("locate", json("{'query':'file io','mode':'code'}"))));
        var orders = symbols(q.run("locate", json("{'query':'order not found','mode':'code'}")));
        assertEquals("demo.Orders#find(java.lang.String)", orders.getFirst());
        assertTrue(orders.stream().noneMatch(s -> s.contains("notifyOwner")), orders::toString);
    }

    @Test void initializerBlocksAndAnonymousClassesAreEditPoints() throws Exception {
        String file = "src/demo/Registry.java";
        String code = """
                package demo;
                class Registry {
                    static java.util.List<String> names = new java.util.ArrayList<>();
                    static { names.add("euro"); }
                    Runnable reset() {
                        return new Runnable() {
                            public void run() { names.clear(); }
                        };
                    }
                }
                """;
        var base = QueriesTest.snapshot("registry", List.of(QueriesTest.source(file, code)));
        var graph = new QueryGraph(base);
        var block = graph.resolve("demo.Registry#<clinit>@1").getFirst();
        var anonymous = graph.resolve("demo.Registry#reset().<anonymous>@1").getFirst();
        var reset = graph.resolve("demo.Registry#reset()").getFirst();
        String blockText = "Registers the euro currency.", clearText = "Clears every name.", resetText = "Returns a reset task.";
        var notes = Map.of(block.id(), new Description(block.id(), "a", blockText, "model", "host", Map.of()),
                anonymous.id(), new Description(anonymous.id(), "b", clearText, "model", "host", Map.of()),
                reset.id(), new Description(reset.id(), "c", resetText, "model", "host", Map.of()));
        var q = new Queries(new Snapshot(base.id(), base.hashes(), base.analysis(), notes), null,
                p -> code.getBytes(StandardCharsets.UTF_8), (x, n) -> List.of());

        var euro = q.run("locate", json("{'query':'euro','mode':'code'}"));
        assertEquals("demo.Registry#<clinit>@1", symbols(euro).getFirst());
        assertEquals("literal", basis(euro, 0));

        var args = json("{'query':'registered names','mode':'behavior'}");
        var own = q.run("locate", args, ranked(0, described(block, blockText)));
        assertEquals(List.of("demo.Registry#<clinit>@1"), symbols(own));
        assertFalse(own.getAsJsonArray("limitations").toString().contains("behavior_evidence_mismatch"));

        var created = q.run("locate", args, ranked(0, described(anonymous, clearText)));
        assertEquals(List.of("demo.Registry#reset()"), symbols(created));
        var row = created.getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals(anonymous.signature(), row.get("match_symbol").getAsString());
        assertEquals(anonymous.startLine(), row.get("match_line").getAsInt());
        assertEquals(clearText, row.get("match_text").getAsString());

        var once = q.run("locate", args, ranked(0, described(anonymous, clearText), described(reset, resetText)));
        assertEquals(List.of("demo.Registry#reset()"), symbols(once));
        assertEquals(1, once.get("matches").getAsInt());
        assertFalse(once.get("truncated").getAsBoolean());
        assertFalse(once.getAsJsonArray("limitations").toString().contains("behavior_evidence_mismatch"));

        args.addProperty("limit", 1);
        var refilled = q.run("locate", args, ranked(0, described(block, "Stale text"), described(reset, resetText)));
        assertEquals(List.of("demo.Registry#reset()"), symbols(refilled));
    }

    @Test void implementationsShowCallersAndTestsThroughTheirInterface() throws Exception {
        var texts = Map.of(
                "src/demo/Gate.java", "package demo; interface Gate { void pass(int n); }",
                "src/demo/Door.java", """
                        package demo;
                        class Door implements Gate {
                            public void pass(int n) { if (n < 0) throw new IllegalStateException("Door is locked"); }
                        }
                        """,
                "src/demo/Window.java", """
                        package demo;
                        class Window implements Gate {
                            public void pass(int n) { throw new IllegalStateException("Window is shut"); }
                        }
                        """,
                "src/demo/Hall.java", "package demo; class Hall { Gate gate; void enter() { gate.pass(1); } }",
                "src/demo/Street.java", "package demo; class Street { void open(Window w) { w.pass(2); } }",
                "test/demo/HallTest.java", "package demo; class HallTest { void enters() { new Hall().enter(); } }");
        var sources = new java.util.ArrayList<Model.Source>();
        for (var entry : texts.entrySet()) sources.add(QueriesTest.source(entry.getKey(), entry.getValue()));
        var q = new Queries(QueriesTest.snapshot("gates", sources), null,
                p -> texts.get(p).getBytes(StandardCharsets.UTF_8), (x, n) -> List.of());

        var door = q.run("locate", json("{'query':'Door is locked','mode':'code'}"))
                .getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals("demo.Door#pass(int)", door.get("symbol").getAsString());
        var caller = door.getAsJsonArray("callers").get(0).getAsJsonObject();
        assertEquals("demo.Hall#enter()", caller.get("symbol").getAsString());
        assertEquals("possible_dispatch", caller.get("binding").getAsString());
        assertEquals("demo.Gate#pass(int)", caller.get("declared_target").getAsString());
        var test = door.getAsJsonArray("tests").get(0).getAsJsonObject();
        assertEquals("demo.HallTest#enters()", test.get("symbol").getAsString());
        assertEquals("demo.Hall#enter()", test.get("via").getAsString());
        assertEquals("possible_dispatch", test.get("binding").getAsString());
        assertEquals("demo.Gate#pass(int)", test.get("declared_target").getAsString());

        var window = q.run("locate", json("{'query':'Window is shut','mode':'code'}"))
                .getAsJsonArray("results").get(0).getAsJsonObject();
        var callers = window.getAsJsonArray("callers");
        assertEquals(2, callers.size());
        assertEquals("demo.Street#open(demo.Window)", callers.get(0).getAsJsonObject().get("symbol").getAsString());
        assertFalse(callers.get(0).getAsJsonObject().has("binding"));
        assertEquals("demo.Hall#enter()", callers.get(1).getAsJsonObject().get("symbol").getAsString());
        assertEquals("possible_dispatch", callers.get(1).getAsJsonObject().get("binding").getAsString());
    }

    @Test void literalsInScriptsWrittenWithoutSpacesMatchInsideText() throws Exception {
        String file = "src/demo/Stock.java";
        String code = """
                package demo;
                class Stock {
                    void reserve(int left) { if (left < 0) throw new IllegalStateException("订单库存不足"); }
                    void release() { throw new IllegalStateException("在庫が足りません"); }
                    void validate() {}
                }
                """;
        var q = new Queries(QueriesTest.snapshot("unspaced", List.of(QueriesTest.source(file, code))), null,
                p -> code.getBytes(StandardCharsets.UTF_8), (x, n) -> List.of());
        for (var query : List.of("库存不足", "库存")) {
            var response = q.run("locate", json("{'query':'" + query + "','mode':'code'}"));
            assertEquals(List.of("demo.Stock#reserve(int)"), symbols(response), query);
            assertEquals("literal", basis(response, 0));
        }
        assertEquals(List.of("demo.Stock#release()"), symbols(q.run("locate", json("{'query':'足りません','mode':'code'}"))));
        assertTrue(symbols(q.run("locate", json("{'query':'id','mode':'code'}"))).isEmpty());
    }

    /** One file with an interface method, its implementation and a method that calls the implementation often. */
    private static Queries hot(int calls) {
        String file = "src/demo/Hot.java";
        var symbols = List.of(
                new Symbol("gate", "type", "Gate", "demo.Gate", file, 1, 1, 0, 10, "", false, false, "Declares an interface.", null),
                new Symbol("gate.pass", "method", "pass", "demo.Gate#pass()", file, 2, 2, 10, 20, "gate", false, false, null, null),
                new Symbol("door", "type", "Door", "demo.Door", file, 3, 3, 20, 30, "", false, false, "Declares a class.", null),
                new Symbol("door.pass", "method", "pass", "demo.Door#pass()", file, 4, 4, 30, 40, "door", false, false, null, null),
                new Symbol("hall", "type", "Hall", "demo.Hall", file, 5, 5, 40, 50, "", false, false, "Declares a class.", null),
                new Symbol("hall.enter", "method", "enter", "demo.Hall#enter()", file, 6, 6, 50, 60, "hall", false, false, null, null),
                new Symbol("busy", "type", "Busy", "demo.Busy", file, 7, 7, 60, 70, "", false, false, "Declares a class.", null),
                new Symbol("busy.run", "method", "run", "demo.Busy#run()", file, 8, 8, 70, 80, "busy", false, false, null, null));
        var sites = new java.util.ArrayList<Model.Site>();
        sites.add(new Model.Site("hall.enter", "gate.pass", "pass", "CALL", "resolved", 6, 52, 58, "interface", "",
                List.of("gate.pass")));
        for (int i = 0; i < calls; i++) {
            sites.add(new Model.Site("busy.run", "door.pass", "pass", "CALL", "resolved", 8, 72, 78, "virtual", "",
                    List.of("door.pass")));
        }
        var analysis = new Model.Analysis(symbols, sites, List.of(new Model.Relation("door.pass", "gate.pass", "OVERRIDES")),
                List.of());
        return new Queries(new Snapshot("hot", Map.of(file, "0".repeat(64)), analysis), null, null, null);
    }

    @Test void possibleCallersDoNotWalkTheDirectCallersAgain() throws Exception {
        var response = hot(40_000).run("locate", json("{'query':'demo.Door#pass()','mode':'code','limit':1}"));
        var limitations = response.getAsJsonArray("limitations").toString();
        assertFalse(limitations.contains("traversal_budget_exhausted"), limitations);
        var callers = response.getAsJsonArray("results").get(0).getAsJsonObject().getAsJsonArray("callers");
        assertEquals(2, callers.size(), callers::toString);
        assertEquals("demo.Busy#run()", callers.get(0).getAsJsonObject().get("symbol").getAsString());
        assertFalse(callers.get(0).getAsJsonObject().has("binding"));
        assertEquals("demo.Hall#enter()", callers.get(1).getAsJsonObject().get("symbol").getAsString());
        assertEquals("possible_dispatch", callers.get(1).getAsJsonObject().get("binding").getAsString());
        assertEquals("demo.Gate#pass()", callers.get(1).getAsJsonObject().get("declared_target").getAsString());
    }

    @Test void partialCoverageKeepsADescriptionRowThatTheCodePassFoundToo() throws Exception {
        var reserve = new QueryGraph(snapshot).resolve("demo.Checkout#reserveItems()").getFirst();
        String text = "Reserves the items in stock";
        var notes = Map.of(payment.id(), snapshot.description(payment.id()),
                reserve.id(), new Description(reserve.id(), "hash", text, "model", "host", Map.of()));
        var q = new Queries(new Snapshot(snapshot.id(), snapshot.hashes(), snapshot.analysis(), notes), null,
                p -> (p.equals(FILE) ? CODE : TEST_CODE).getBytes(StandardCharsets.UTF_8), (x, n) -> List.of());
        var ranking = ranked(3, described(payment, PAY), described(reserve, text));
        var page = q.run("locate", json("{'query':'reserve items','limit':2}"), ranking);
        assertEquals(List.of(payment.signature(), reserve.signature()), symbols(page));
        assertEquals(text, page.getAsJsonArray("results").get(1).getAsJsonObject().get("match_text").getAsString());
        assertEquals("behavior", page.get("strategy").getAsString());
        assertEquals(3, page.get("matches").getAsInt());
        assertTrue(page.get("truncated").getAsBoolean());
        // A description left off a full page and the code match of the same method count once.
        var single = q.run("locate", json("{'query':'reserve items','limit':1}"), ranking);
        assertEquals(List.of(payment.signature()), symbols(single));
        assertEquals(3, single.get("matches").getAsInt());
    }

    @Test void exactRowsThatFillThePageAreCountedOnce() throws Exception {
        for (int limit : List.of(1, 5)) {
            var response = queries.run("locate", json("{'query':'pay','include_tests':false,'limit':" + limit + "}"),
                    ranked(0, described(payment, PAY)));
            assertEquals(List.of(payment.signature()), symbols(response));
            assertEquals("identifier", basis(response, 0));
            assertEquals(1, response.get("matches").getAsInt(), "limit " + limit);
            assertFalse(response.get("truncated").getAsBoolean(), "limit " + limit);
        }
    }
}
