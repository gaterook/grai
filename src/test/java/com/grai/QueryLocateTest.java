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
}
