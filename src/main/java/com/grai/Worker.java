package com.grai;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.grai.Model.Snapshot;
import com.grai.Model.Source;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Private child protocol. The worker only sees source bytes supplied by the native host. */
public final class Worker {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final List<String> TOOLS = List.of(
            "search", "locate", "get_symbol", "get_calls", "get_hierarchy", "find_path", "impact", "outline", "get_source");

    private Queries queries;
    private Map<String, byte[]> sources = Map.of();
    private List<String> hits = List.of();

    private record Request(String op, int threads, List<Source> files, Snapshot current,
                           Snapshot previous, String tool, JsonObject args, List<String> hits, JsonObject behavior) {}

    public static void main(String[] args) throws IOException {
        new Worker().serve(new InputStreamReader(System.in, StandardCharsets.UTF_8),
                new PrintWriter(System.out, true, StandardCharsets.UTF_8));
    }

    void serve(Reader input, PrintWriter out) throws IOException {
        var in = new Frames(input);
        while (in.next()) {
            Request request = null;
            try {
                // Two snapshots can occupy hundreds of MB. Decode directly into records
                // without retaining the complete line and a second JSON object tree.
                request = JSON.fromJson(in, Request.class);
                Object result = handle(request);
                out.println(JSON.toJson(result));
            } catch (QueryInput.Invalid invalid) {
                var error = new JsonObject();
                error.addProperty("error", "invalid_argument");
                error.addProperty("field", invalid.field);
                error.addProperty("expected", invalid.expected);
                out.println(JSON.toJson(error));
            } catch (IOException | RuntimeException | StackOverflowError | AssertionError
                     | OutOfMemoryError failure) {
                boolean exhausted = failure instanceof OutOfMemoryError;
                // An undecodable frame could have been a snapshot replacement. After heap
                // exhaustion, free the graph and the request for the reply. The process
                // then exits.
                if (request == null || exhausted) reset();
                request = null;
                // Compiler exceptions and parse messages can contain excerpts of untrusted
                // input. The reply names only the exception class.
                var error = new JsonObject();
                error.addProperty("worker_error", true);
                error.addProperty("class", failure.getClass().getName());
                out.println(JSON.toJson(error));
                if (exhausted) break;
            }
            if (out.checkError()) break;
        }
    }

    private void reset() {
        queries = null;
        sources = Map.of();
        hits = List.of();
    }

    private byte[] readSource(String file) throws IOException {
        var bytes = sources.get(file);
        if (bytes == null) throw new IOException("Source unavailable.");
        return bytes;
    }

    private Object handle(Request request) throws IOException {
        return switch (request.op()) {
            case "schemas" -> {
                var schemas = new JsonObject();
                for (String name : TOOLS) schemas.add(name, QueryInput.schema(name));
                yield schemas;
            }
            case "analyze" -> {
                reset();
                yield JavaAnalyzer.analyze(request.files(), request.threads());
            }
            case "load" -> {
                reset();
                queries = new Queries(request.current(), request.previous(), this::readSource,
                        (query, limit) -> hits.subList(0, Math.min(hits.size(), limit)));
                yield new JsonObject();
            }
            case "sources" -> {
                // Code-mode locate verifies these bytes against the active graph.
                if (queries == null) throw new IllegalStateException();
                sources = Map.of();
                var files = new HashMap<String, byte[]>();
                for (var source : request.files()) {
                    files.put(source.path(), source.text().getBytes(StandardCharsets.UTF_8));
                }
                sources = files;
                yield new JsonObject();
            }
            case "query" -> {
                hits = request.hits() == null ? List.of() : request.hits();
                yield queries.run(request.tool(), request.args(), request.behavior());
            }
            default -> throw new IllegalArgumentException("Invalid worker command.");
        };
    }

    /** Present one newline-delimited request at a time, preserving any read-ahead. */
    private static final class Frames extends Reader {
        private final Reader input;
        private final char[] buffer = new char[8192];
        private int offset, limit;
        private boolean ended = true;

        Frames(Reader input) { this.input = input; }

        private boolean available() throws IOException {
            if (offset >= limit) {
                offset = 0;
                limit = input.read(buffer);
            }
            return limit > 0;
        }

        boolean next() throws IOException {
            // A decoder may stop early on malformed input. Discard only that frame.
            while (!ended && available()) ended = buffer[offset++] == '\n';
            ended = false;
            return available();
        }

        @Override public int read(char[] dst, int start, int length) throws IOException {
            if (length == 0) return 0;
            if (ended || !available()) return -1;
            int first = offset;
            int stop = offset + Math.min(length, limit - offset);
            while (offset < stop && buffer[offset] != '\n') offset++;
            int size = offset - first;
            if (offset < limit && buffer[offset] == '\n') {
                offset++;
                ended = true;
            }
            if (size == 0) return -1;
            System.arraycopy(buffer, first, dst, start, size);
            return size;
        }

        @Override public void close() throws IOException { input.close(); }
    }
}
