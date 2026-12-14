package com.grai;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.List;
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
            assertEquals("{\"worker_error\":true}", replies.getFirst().toString());
            assertEquals("X", replies.get(1).getAsJsonArray("symbols").get(0)
                    .getAsJsonObject().get("signature").getAsString());
            assertTrue(replies.getLast().has("impact"));
        }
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
}
