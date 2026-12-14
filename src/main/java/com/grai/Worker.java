package com.grai;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.grai.Model.Snapshot;
import com.grai.Model.Source;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;

/** Private child protocol. The worker only sees source bytes supplied by the native host. */
public final class Worker {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final List<String> TOOLS = List.of(
            "search", "get_symbol", "get_calls", "find_path", "impact", "outline", "get_source");

    private Queries queries;
    private List<String> hits = List.of();

    public static void main(String[] args) throws IOException {
        var worker = new Worker();
        var in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        var out = new PrintWriter(System.out, true, StandardCharsets.UTF_8);
        for (String line; (line = in.readLine()) != null;) {
            try {
                Object result = worker.handle(JsonParser.parseString(line).getAsJsonObject());
                out.println(JSON.toJson(result));
            } catch (IOException | RuntimeException | StackOverflowError | AssertionError failure) {
                // Compiler exceptions and parse messages can contain excerpts of untrusted input.
                out.println("{\"worker_error\":true}");
            }
            if (out.checkError()) break;
        }
    }

    private Object handle(JsonObject request) throws IOException {
        return switch (request.get("op").getAsString()) {
            case "schemas" -> {
                var schemas = new JsonObject();
                for (String name : TOOLS) schemas.add(name, QueryInput.schema(name));
                yield schemas;
            }
            case "analyze" -> {
                queries = null;
                var files = Arrays.asList(JSON.fromJson(request.get("files"), Source[].class));
                yield JavaAnalyzer.analyze(files, request.get("threads").getAsInt());
            }
            case "load" -> {
                queries = null;
                var files = new HashMap<String, byte[]>();
                for (var item : request.getAsJsonArray("files")) {
                    var source = JSON.fromJson(item, Source.class);
                    files.put(source.path(), source.text().getBytes(StandardCharsets.UTF_8));
                }
                queries = new Queries(JSON.fromJson(request.get("current"), Snapshot.class),
                        JSON.fromJson(request.get("previous"), Snapshot.class),
                        file -> {
                            var bytes = files.get(file);
                            if (bytes == null) throw new IOException("Source unavailable.");
                            return bytes;
                        },
                        (query, limit) -> hits.subList(0, Math.min(hits.size(), limit)));
                yield new JsonObject();
            }
            case "query" -> {
                hits = Arrays.asList(JSON.fromJson(request.get("hits"), String[].class));
                yield queries.run(request.get("tool").getAsString(), request.getAsJsonObject("args"));
            }
            default -> throw new IllegalArgumentException("Invalid worker command.");
        };
    }
}
