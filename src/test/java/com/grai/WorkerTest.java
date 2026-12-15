package com.grai;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class WorkerTest {
    private static List<JsonObject> exchange(String commands, int chunkSize) throws IOException {
        var input = new StringReader(commands) {
            @Override public int read(char[] buffer, int start, int length) throws IOException {
                return super.read(buffer, start, Math.min(length, chunkSize));
            }
        };
        var output = new StringWriter();
        new Worker().serve(input, new PrintWriter(output, true));
        return output.toString().lines().map(line -> JsonParser.parseString(line).getAsJsonObject()).toList();
    }

    @Test void chunkBoundariesAndMalformedFramesDoNotConsumeTheNextRequest() throws IOException {
        String analyze = """
                {"op":"analyze","threads":5,"files":[{"path":"X.java","text":"// %s\\nclass X {}"}]}
                """.formatted("🍊".repeat(10_000));
        String commands = "{] SECRET" + "x".repeat(20_000) + "\n" + analyze + "{\"op\":\"schemas\"}";
        for (int chunk : List.of(1, 8192)) {
            var replies = exchange(commands, chunk);
            assertEquals(3, replies.size());
            var error = replies.getFirst();
            assertTrue(error.get("worker_error").getAsBoolean());
            assertTrue(error.get("class").getAsString().matches("[A-Za-z0-9_.$]+"));
            assertFalse(error.toString().contains("SECRET"));
            assertEquals("X", replies.get(1).getAsJsonArray("symbols").get(0)
                    .getAsJsonObject().get("signature").getAsString());
            assertTrue(replies.getLast().has("impact"));
        }
    }

    @Test void behaviorEvidenceBelongsOnlyToTheCurrentPrivateFrame() throws IOException {
        String load = """
                {"op":"load","files":[],"current":{"id":"v1","hashes":{"X.java":"hash"},
                "analysis":{"symbols":[{"id":"s","name":"run","kind":"method","signature":"X#run()",
                "file":"X.java","startLine":1,"endLine":1,"startByte":0,"endByte":8,"parent":""}],
                "sites":[],"relations":[],"limitations":[]},
                "descriptions":{"s":{"owner":"s","summary":"Sends receipts","links":{}}}}}
                """.replace("\n", "");
        String ranking = """
                {"strategy":"behavior","matches":1,"results":[{"id":"s","basis":"derived_summary",
                "match_kind":"lexical","match_text":"Sends receipts","signals":["derived_summary"]}]}
                """.replace("\n", "");
        String request = """
                {"op":"query","tool":"locate","args":{"query":"send receipts","mode":"%s"%s}%s}
                """;
        String ranked = ",\"behavior\":" + ranking;
        var replies = exchange(load + "\n" + request.formatted("auto", "", ranked)
                + request.formatted("behavior", "", "") + request.formatted("auto", ranked, "")
                + request.formatted("code", "", ranked), 256);
        assertEquals("behavior", replies.get(1).get("strategy").getAsString());
        assertEquals(1, replies.get(1).getAsJsonArray("results").size());
        assertTrue(replies.get(2).getAsJsonArray("results").isEmpty());
        assertEquals("invalid_argument", replies.get(3).get("error").getAsString());
        assertEquals("arguments", replies.get(3).get("field").getAsString());
        assertFalse(replies.get(3).toString().contains("behavior"));
        assertEquals("code", replies.get(4).get("strategy").getAsString());
        assertEquals(1, replies.get(4).getAsJsonArray("results").size());
    }

    @Test void codeLocateUsesLazySourcesUntilTheGraphIsReplaced() throws Exception {
        var json = new Gson();
        var files = List.of(QueriesTest.source("X.java", "class X { String run() { return \"cranberry\"; } }"));
        var snapshot = QueriesTest.snapshot("v1", files);
        String load = json.toJson(Map.of("op", "load", "current", snapshot)) + "\n";
        String sources = json.toJson(Map.of("op", "sources", "files", files)) + "\n";
        String query = """
                {"op":"query","tool":"locate","args":{"mode":"code","query":"cranberry"}}
                """;
        var replies = exchange(load + query + sources + query + query + load + query, 32);
        for (int i : List.of(1, 6)) {
            assertTrue(replies.get(i).getAsJsonArray("results").isEmpty());
            assertTrue(replies.get(i).getAsJsonArray("limitations").toString().contains("source_unavailable"));
        }
        for (int i : List.of(3, 4)) {
            var row = replies.get(i).getAsJsonArray("results").get(0).getAsJsonObject();
            assertEquals("X#run()", row.get("symbol").getAsString());
            assertEquals("literal", row.get("basis").getAsString());
        }
    }

    @Test void validationExplainsTheSchemaWithoutEchoingUnknownKeysOrValues() throws IOException {
        String commands = """
                {"op":"load","files":[],"current":{"id":"v1","hashes":{},"analysis":{"symbols":[],"sites":[],"relations":[],"limitations":[]}}}
                {"op":"query","tool":"get_calls","args":{"symbol":"SECRET","depth":6}}
                {"op":"query","tool":"get_calls","args":{"symbol":"SECRET","direction":"SECRET"}}
                {"op":"query","tool":"get_calls","args":{"symbol":"SECRET","kinds":["SECRET"]}}
                {"op":"query","tool":"get_symbol","args":{}}
                {"op":"query","tool":"outline","args":{"SECRET":"SECRET"}}
                {"op":"query","tool":"outline","args":{}}
                """;
        var replies = exchange(commands, 32);
        assertEquals(7, replies.size());
        assertFalse(replies.toString().contains("SECRET"));
        var fields = List.of("depth", "direction", "kinds", "symbol", "arguments");
        for (int i = 0; i < fields.size(); i++) {
            var error = replies.get(i + 1);
            assertEquals("invalid_argument", error.get("error").getAsString());
            assertEquals(fields.get(i), error.get("field").getAsString());
        }
        assertEquals("integer 1..5", replies.get(1).get("expected").getAsString());
        assertTrue(replies.get(2).get("expected").getAsString().contains("both"));
        assertTrue(replies.get(3).get("expected").getAsString().contains("CONSTRUCT"));
        assertTrue(replies.get(4).get("expected").getAsString().startsWith("required"));
        assertEquals("v1", replies.getLast().get("snapshot").getAsString());
    }

    @Test void reloadReplacesBothSnapshotsAndFailedLoadCannotExposeOldGraph() throws IOException {
        String snapshot = """
                {"id":"%s","hashes":{},"analysis":{"symbols":[],"sites":[],"relations":[],"limitations":[]}}""";
        String load = "{\"op\":\"load\",\"current\":%s,\"previous\":%s,\"files\":[]}\n";
        String compare = """
                {"op":"query","tool":"impact","args":{"base":"previous"},"hits":[]}
                """;
        String replace = load.formatted(snapshot.formatted("second"), "null");
        var replies = exchange(load.formatted(snapshot.formatted("first"), snapshot.formatted("old"))
                + compare + replace + compare + load.formatted("null", "null") + compare
                + replace + load.formatted("[]", "null") + compare, 8192);
        assertEquals(9, replies.size());
        assertEquals("first", replies.get(1).get("head").getAsString());
        assertEquals("old", replies.get(1).get("base").getAsString());
        assertEquals("second", replies.get(3).get("head").getAsString());
        assertFalse(replies.get(3).has("base"));
        assertTrue(replies.get(4).has("worker_error"));
        assertTrue(replies.get(5).has("worker_error"));
        assertTrue(replies.get(7).has("worker_error"));
        assertTrue(replies.get(8).has("worker_error"));
    }

    @Test void workerErrorsNameOnlyTheExceptionClass() throws IOException {
        var replies = exchange("{\"op\":\"nope\"}\n", 8192);
        assertEquals(1, replies.size());
        var error = replies.getFirst();
        assertEquals(java.util.Set.of("worker_error", "class"), error.keySet());
        assertTrue(error.get("worker_error").getAsBoolean());
        assertEquals("java.lang.IllegalArgumentException", error.get("class").getAsString());
    }
}
