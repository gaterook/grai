package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.grai.Model.Description;
import com.grai.Model.Site;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

final class QueryBehaviorTest {
    private static final String STORE = "src/shop/Store.java";
    private static final String STOCK = "src/warehouse/Stock.java";
    private static final String REASON = "Reserves available items before charging.";
    private static final String SUMMARY = "Completes checkout after checking inventory.";
    private static final String OTHER = "Reduces the remaining quantity.";
    private static final String TEST = "Checks that purchased items are held.";
    private static Queries queries;
    private static Symbol owner;
    private static Symbol target;
    private static Symbol test;
    private static Site site;

    @BeforeAll static void setup() throws Exception {
        var original = QueriesTest.snapshot("version", List.of(
                QueriesTest.source(STORE, "class Store { void checkout() { Stock.hold(); } void begin() { checkout(); } }"),
                QueriesTest.source(STOCK, "class Stock { static void hold() {} }"),
                QueriesTest.source("test/StoreTest.java", "class StoreTest { void verify() { new Store().checkout(); } }")));
        var graph = new QueryGraph(original);
        owner = graph.resolve("checkout").getFirst();
        target = graph.resolve("hold").getFirst();
        test = graph.resolve("verify").getFirst();
        site = original.analysis().sites().stream().filter(s -> s.owner().equals(owner.id())
                && target.id().equals(s.target()) && s.op().equals("CALL")).findFirst().orElseThrow();
        var snapshot = new Snapshot(original.id(), original.hashes(), original.analysis(), Map.of(
                owner.id(), new Description(owner.id(), "a", SUMMARY, "model", "host", Map.of((long) site.startByte(), REASON)),
                target.id(), new Description(target.id(), "b", OTHER, "model", "host", Map.of()),
                test.id(), new Description(test.id(), "c", TEST, "model", "host", Map.of())));
        queries = new Queries(snapshot, null, path -> fail("Behavior search read Java bytes"),
                (q, limit) -> fail("Behavior search consulted the code index"));
    }

    private static JsonObject json(String raw) { return JsonParser.parseString(raw).getAsJsonObject(); }

    private static JsonObject summary(Symbol s, String text) {
        var hit = json("{'basis':'derived_summary','signals':['derived_summary'],'match_kind':'semantic'}");
        hit.addProperty("id", s.id());
        hit.addProperty("match_text", text);
        return hit;
    }

    private static JsonObject rationale() {
        var hit = json("{'basis':'derived_rationale','signals':['derived_rationale'],'match_kind':'hybrid'}");
        hit.addProperty("id", owner.id());
        hit.addProperty("match_text", REASON);
        hit.addProperty("match_site", site.startByte());
        return hit;
    }

    private static JsonObject ranked(JsonObject... hits) {
        var ranking = json("""
                {"strategy":"behavior", "coverage":{"completed":3,"eligible":4,"links":1},
                 "limitations":["partial_descriptions"], "results":[]}
                """);
        ranking.addProperty("matches", hits.length);
        for (var hit : hits) ranking.getAsJsonArray("results").add(hit);
        return ranking;
    }

    @Test void behaviorPreservesRankingAndVerifiedAnchorsWithoutConsultingCode() throws IOException {
        var args = json("{'query':'hold','mode':'behavior','alternatives':['save items','purchase goods']}");
        var ranking = ranked(summary(owner, SUMMARY), summary(target, OTHER));
        var response = queries.run("locate", args, ranking);
        assertEquals("behavior", response.get("strategy").getAsString());
        assertEquals(2, response.get("matches").getAsInt());
        var coverage = response.getAsJsonObject("coverage");
        assertEquals(3, coverage.get("completed").getAsInt());
        assertEquals("indexed_java_sources", coverage.get("scope").getAsString());
        assertTrue(response.getAsJsonArray("limitations").toString().contains("partial_descriptions"));
        var results = response.getAsJsonArray("results");
        var row = results.get(0).getAsJsonObject();
        assertEquals(owner.id(), row.get("source_id").getAsString());
        assertEquals(1, row.get("rank").getAsInt());
        assertEquals(SUMMARY, row.get("match_text").getAsString());
        assertEquals(SUMMARY, row.get("derived_summary").getAsString());
        assertEquals("semantic", row.get("match_kind").getAsString());
        assertEquals("version", row.get("snapshot").getAsString());
        assertTrue(row.has("source_sha256"));
        assertFalse(row.has("source"));
        assertEquals(1, row.getAsJsonArray("callers").size());
        assertEquals(1, row.getAsJsonArray("tests").size());
        assertEquals(target.id(), results.get(1).getAsJsonObject().get("source_id").getAsString());
        args.addProperty("limit", 1);
        var limited = queries.run("locate", args, ranking);
        assertTrue(limited.get("truncated").getAsBoolean());
        assertEquals(1, limited.getAsJsonArray("results").size());
    }

    @Test void behaviorGroundsTheMatchedCallAndAllowsContextOutsideTheAnchorPrefix() throws IOException {
        var args = json("{'query':'reserve before billing','mode':'behavior','path_prefix':'src/shop/','include_tests':false}");
        var response = queries.run("locate", args, ranked(rationale()));
        assertEquals("behavior", response.get("strategy").getAsString());
        var row = response.getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals(SUMMARY, row.get("derived_summary").getAsString());
        assertEquals(REASON, row.get("match_text").getAsString());
        assertEquals(STOCK, row.get("match_file").getAsString());
        assertEquals(target.signature(), row.get("match_target").getAsString());
        assertEquals(target.startLine(), row.get("match_target_line").getAsInt());
        assertEquals(site.line(), row.get("match_line").getAsInt());
        assertEquals(site.startByte(), row.get("match_site").getAsInt());
        assertEquals(target.signature(), row.getAsJsonArray("dependencies").get(0).getAsJsonObject().get("symbol").getAsString());
        assertTrue(row.getAsJsonArray("tests").isEmpty());
    }

    @Test void strictModeNeverFallsBackToIdentifiersOrStaleEvidence() throws IOException {
        var args = json("{'query':'checkout','mode':'behavior'}");
        var absent = queries.run("locate", args);
        assertEquals(0, absent.get("matches").getAsInt());
        assertTrue(absent.getAsJsonArray("limitations").toString().contains("behavior_unavailable"));
        assertTrue(queries.run("locate", args, ranked()).getAsJsonArray("results").isEmpty());
        var wrongOffset = rationale();
        wrongOffset.addProperty("match_site", site.startByte() + 1);
        var wrongReason = rationale();
        wrongReason.addProperty("match_text", "Mismatched");
        var displaced = rationale();
        displaced.addProperty("id", target.id());
        var badSummary = summary(owner, "Mismatched");
        var invalid = queries.run("locate", args, ranked(wrongOffset, wrongReason, displaced, badSummary));
        assertEquals(0, invalid.get("matches").getAsInt());
        assertTrue(invalid.getAsJsonArray("results").isEmpty());
        assertTrue(invalid.getAsJsonArray("limitations").toString().contains("behavior_evidence_mismatch"));
        assertFalse(invalid.toString().contains("Mismatched"));
    }

    @Test void filtersAreEnforcedEvenOnPrivatelySuppliedMatches() throws IOException {
        var query = json("{'query':'pay','mode':'behavior','path_prefix':'src/shop','include_tests':false}");
        var response = queries.run("locate", query, ranked(summary(target, OTHER), summary(test, TEST), summary(owner, SUMMARY)));
        assertEquals(1, response.get("matches").getAsInt());
        assertEquals(owner.id(), response.getAsJsonArray("results").get(0).getAsJsonObject().get("id").getAsString());
        assertFalse(response.toString().contains(TEST));
        query.remove("path_prefix");
        assertTrue(queries.run("locate", query, ranked(summary(test, TEST))).getAsJsonArray("results").isEmpty());
        query.addProperty("path_prefix", "../shop");
        assertThrows(IllegalArgumentException.class, () -> queries.run("locate", query, ranked()));
    }

    @Test void validatesThePublicSchemaAndKeepsRankingPrivate() {
        var properties = Queries.schema("locate").getAsJsonObject("properties");
        assertEquals("auto", properties.getAsJsonObject("mode").get("default").getAsString());
        assertFalse(properties.has("behavior"));
        for (String extra : List.of("'mode':'invalid'", "'behavior':{}", "'alternatives':[]",
                "'alternatives':'x'", "'alternatives':[1]", "'alternatives':['  ']",
                "'alternatives':['x', 'x']", "'alternatives':['a','b','c','d']",
                "'alternatives':['" + "x".repeat(513) + "']")) {
            var args = json("{'query':'intent'," + extra + "}");
            assertThrows(IllegalArgumentException.class, () -> queries.run("locate", args, ranked()));
        }
        var args = json("{'query':'intent','mode':'behavior'}");
        var alternatives = new JsonArray();
        alternatives.add("x".repeat(512));
        args.add("alternatives", alternatives);
        assertDoesNotThrow(() -> queries.run("locate", args, ranked()));
    }
}
