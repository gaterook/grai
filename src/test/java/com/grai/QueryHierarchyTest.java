package com.grai;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.grai.Model.Analysis;
import com.grai.Model.Relation;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class QueryHierarchyTest {
    private static Snapshot snapshot;
    private static Queries queries;

    @BeforeAll static void setup() throws Exception {
        var code = QueriesTest.source("src/Base.java", """
                package demo;
                interface Base { void run(); }
                interface Left extends Base {}
                interface Right extends Base {}
                class Both implements Left, Right { public void run() {} }
                class Leaf extends Both { public void run() {} }
                class Sibling implements Right { public void run() {} }
                """);
        var test = QueriesTest.source("test/Stub.java",
                "package demo; class Stub implements Base { public void run() {} }");
        snapshot = QueriesTest.snapshot("v1", List.of(code, test));
        queries = new Queries(snapshot, null, null, null);
    }

    private static JsonObject ask(String json) throws IOException {
        return queries.run("get_hierarchy", JsonParser.parseString(json).getAsJsonObject());
    }

    private static List<JsonObject> rows(String json) throws IOException {
        var reply = ask(json);
        assertFalse(reply.has("error"), reply::toString);
        return reply.getAsJsonArray("results").asList().stream().map(r -> r.getAsJsonObject()).toList();
    }

    @Test void diamondsKeepShortestPathsAndEvidenceWithoutVisitingSiblings() throws Exception {
        var subtree = rows("{'symbol':'Base','direction':'in','depth':3,'include_tests':false}");
        assertEquals(List.of(1, 1, 2, 2, 3), subtree.stream().map(s -> s.get("depth").getAsInt()).toList());
        var leaf = subtree.getLast();
        assertEquals("demo.Leaf", leaf.get("symbol").getAsString());
        assertEquals("EXTENDS", leaf.get("relation").getAsString());
        assertEquals("in", leaf.get("direction").getAsString());
        assertEquals(leaf.get("id"), leaf.get("source_id"));
        assertEquals(snapshot.hashes().get("src/Base.java"), leaf.get("source_sha256").getAsString());
        assertEquals("v1", leaf.get("snapshot").getAsString());
        var both = rows("{'symbol':'Left','depth':4}");
        assertEquals(List.of("demo.Base", "demo.Both", "demo.Leaf"),
                both.stream().map(s -> s.get("symbol").getAsString()).sorted().toList());
        assertEquals("demo.Leaf", both.getLast().get("symbol").getAsString());
        assertEquals(2, both.getLast().get("depth").getAsInt());
        assertEquals(leaf.get("via_id"), both.getLast().get("via_id"));
        assertEquals(1, rows("{'symbol':'Base','kinds':['IMPLEMENTS']}").size());
        assertEquals(2, rows("{'symbol':'Both','direction':'out'}").size());
        assertEquals(3, rows("{'symbol':'Both','direction':'out','depth':2}").size());
    }

    @Test void methodsUseStaticOverridesAndFiltersAreValidated() throws Exception {
        var row = rows("{'symbol':'Both.run','direction':'in','kinds':['OVERRIDES']}").getFirst();
        assertEquals("demo.Leaf#run()", row.get("symbol").getAsString());
        assertEquals("OVERRIDES", row.get("relation").getAsString());
        assertTrue(rows("{'symbol':'Both.run','kinds':['IMPLEMENTS']}").isEmpty());
        assertThrows(IllegalArgumentException.class, () -> ask("{'symbol':'Both','kinds':['CALL']}"));
        assertThrows(IllegalArgumentException.class, () -> ask("{'symbol':'Both','depth':9}"));
        assertThrows(IllegalArgumentException.class, () -> ask("{'symbol':'Both','direction':'side'}"));
    }

    @Test void filteredRelationsAlsoConsumeBudget() throws Exception {
        var graph = new QueryGraph(snapshot);
        var edge = new Relation(graph.resolve("Left").getFirst().id(), graph.resolve("Base").getFirst().id(), "EXTENDS");
        var analysis = new Analysis(snapshot.analysis().symbols(), List.of(), Collections.nCopies(30_001, edge), List.of());
        var q = new Queries(new Snapshot("v1", snapshot.hashes(), analysis), null, null, null);
        var result = q.run("get_hierarchy", JsonParser.parseString("{'symbol':'Base','kinds':['IMPLEMENTS']}").getAsJsonObject());
        assertTrue(result.get("truncated").getAsBoolean());
        assertTrue(result.getAsJsonArray("limitations").toString().contains("traversal_budget_exhausted"));
        assertTrue(result.getAsJsonArray("results").isEmpty());
    }

    @Test void manyImplementationsAreReachableAndAmbiguityReportsTheFullCount() throws Exception {
        var code = new StringBuilder("interface Task { void run(); }\n");
        for (int i = 0; i < 15; i++) code.append("class T").append(i).append(" implements Task { public void run() {} }\n");
        var input = QueriesTest.snapshot("v2", List.of(QueriesTest.source("Task.java", code.toString())));
        var q = new Queries(input, null, null, null);
        var args = new JsonObject();
        args.addProperty("symbol", "Task");
        var full = q.run("get_hierarchy", args);
        assertEquals(15, full.getAsJsonArray("results").size());
        assertFalse(full.get("truncated").getAsBoolean());
        args.addProperty("limit", 14);
        assertTrue(q.run("get_hierarchy", args).get("truncated").getAsBoolean());
        args.addProperty("symbol", "run");
        var ambiguous = q.run("get_hierarchy", args);
        assertEquals("ambiguous_symbol", ambiguous.get("error").getAsString());
        assertEquals(16, ambiguous.get("total_candidates").getAsInt());
        assertEquals(5, ambiguous.getAsJsonArray("candidates").size());
        assertTrue(ambiguous.get("hint").getAsString().contains("id"));
    }

    @Test void indexPreservesAliasMatchingAndExactPrecedence() throws Exception {
        var code = QueriesTest.source("Task.java", """
                class Task { void run(java.sql.Date d) { Runnable r = () -> {}; } }
                class Another { void run(java.util.Date d) {} }
                """);
        var extra = QueriesTest.source("demo/Task.java", "package demo; class Task { void run(java.sql.Date d) {} }");
        var graph = new QueryGraph(QueriesTest.snapshot("v3", List.of(code, extra)));
        for (var key : List.of("Task", "run", "run(java.sql.Date)", "Task#run(java.sql.Date)", "Task.run",
                "Task#run", "demo.Task.run(java.sql.Date)", "<lambda>", "<lambda>@1", "missing")) {
            List<Symbol> exact = graph.symbols.values().stream().filter(s -> s.signature().equals(key)).toList();
            List<Symbol> aliases = graph.symbols.values().stream().filter(s -> QueryGraph.alias(s, key)).toList();
            assertEquals(exact.isEmpty() ? aliases : exact, graph.resolve(key), key);
        }
    }
}
