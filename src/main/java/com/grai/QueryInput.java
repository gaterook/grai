package com.grai;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Shared argument contract for the CLI and both MCP bundles. */
final class QueryInput {
    private static final Gson JSON = new Gson();
    private static final List<String> SYMBOL_KINDS = List.of("type", "method", "field", "constant", "file", "package", "call");
    private static final List<String> OPERATIONS = List.of("CALL", "CONSTRUCT", "REFERENCE", "READ", "WRITE", "USES_TYPE");
    private static final List<String> RESOLUTIONS = List.of("resolved", "inferred", "ambiguous", "unresolved");
    private final JsonObject args;

    QueryInput(String tool, JsonObject args) {
        this.args = args;
        JsonObject schema = schema(tool);
        for (JsonElement key : schema.getAsJsonArray("required")) {
            if (!args.has(key.getAsString())) throw new IllegalArgumentException("Missing " + key.getAsString());
        }
        for (String key : args.keySet()) {
            if (key.equals("max_tokens") || key.equals("cursor")) continue; // handled by the response pager
            JsonObject rule = schema.getAsJsonObject("properties").getAsJsonObject(key);
            if (rule == null || !accepts(rule, args.get(key))) {
                throw new IllegalArgumentException("Invalid argument for " + tool + ". Check the tool schema.");
            }
        }
    }

    private static boolean accepts(JsonObject rule, JsonElement value) {
        if (value.isJsonArray()) {
            if (!rule.has("items")) return false;
            JsonObject items = rule.getAsJsonObject("items");
            JsonArray array = value.getAsJsonArray();
            if (array.size() < rule.get("minItems").getAsInt() || array.size() > rule.get("maxItems").getAsInt()) return false;
            Set<String> seen = new HashSet<>();
            for (var item : array) {
                if (!accepts(items, item) || !seen.add(item.getAsString().strip())) return false;
            }
            return true;
        }
        if (!value.isJsonPrimitive()) return false;
        JsonPrimitive v = value.getAsJsonPrimitive();
        return switch (rule.get("type").getAsString()) {
            case "string" -> v.isString() && !v.getAsString().isBlank() && !v.getAsString().contains("\0")
                    && v.getAsString().codePointCount(0, v.getAsString().length()) <= rule.get("maxLength").getAsInt()
                    && (!rule.has("enum") || rule.getAsJsonArray("enum").contains(value));
            case "boolean" -> v.isBoolean();
            case "integer" -> v.isNumber() && v.getAsDouble() == Math.rint(v.getAsDouble())
                    && v.getAsDouble() >= rule.get("minimum").getAsInt() && v.getAsDouble() <= rule.get("maximum").getAsInt();
            default -> false;
        };
    }

    String str(String key, String fallback) { return args.has(key) ? args.get(key).getAsString().strip() : fallback; }
    boolean bool(String key, boolean fallback) { return args.has(key) ? args.get(key).getAsBoolean() : fallback; }
    int num(String key, int fallback) { return args.has(key) ? args.get(key).getAsInt() : fallback; }
    Set<String> kinds() {
        Set<String> choices = new HashSet<>();
        if (args.has("kinds")) for (var value : args.getAsJsonArray("kinds")) choices.add(value.getAsString());
        return choices;
    }

    static JsonObject schema(String tool) {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("additionalProperties", false);
        JsonObject p = new JsonObject();
        JsonArray required = new JsonArray();
        schema.add("properties", p);
        schema.add("required", required);
        JsonObject symbol = text("Indexed symbol ID, full signature or unique short name.");
        switch (tool) {
            case "locate" -> {
                required.add("query");
                var query = text("Edit intent, Java identifier, route or distinctive words from a message.");
                query.addProperty("maxLength", 4096);
                p.add("query", query);
                var mode = enumeration(List.of("auto", "behavior", "code"));
                mode.addProperty("default", "auto");
                mode.addProperty("description", "Use behavior to search saved descriptions and explained calls only. Use code for identifiers or routes. Auto can fall back to code.");
                p.add("mode", mode);
                var alternatives = new JsonObject();
                alternatives.addProperty("type", "array");
                alternatives.addProperty("description", "Optional paraphrases of the requested behavior for searching descriptions.");
                alternatives.addProperty("minItems", 1);
                alternatives.addProperty("maxItems", 3);
                alternatives.addProperty("uniqueItems", true);
                var alternative = text("A short restatement of the intent.");
                alternative.addProperty("maxLength", 512);
                alternatives.add("items", alternative);
                p.add("alternatives", alternatives);
                p.add("path_prefix", text("Restrict edit points to a relative file or directory. Context may cross this boundary."));
                p.add("include_tests", flag("Include test locations and references. Enabled by default."));
                p.add("limit", integer(1, 10, 3));
            }
            case "search" -> {
                required.add("query");
                p.add("query", text("Text, identifier or fully qualified signature."));
                p.add("kinds", choices(SYMBOL_KINDS));
                p.add("path_prefix", text("Repository-relative file or directory."));
                p.add("include_tests", flag("Include test declarations. Enabled by default."));
                p.add("include_neighbors", flag("Attach up to three related call sites per hit."));
                p.add("limit", integer(1, 50, 10));
            }
            case "get_symbol", "get_calls" -> {
                required.add("symbol");
                p.add("symbol", symbol);
                if (tool.equals("get_calls")) {
                    p.add("direction", enumeration(List.of("in", "out", "both")));
                    p.add("depth", integer(1, 5, 1));
                    p.add("kinds", choices(OPERATIONS));
                    p.add("include_tests", flag("Include callers in test files. Enabled by default."));
                    p.add("min_resolution", enumeration(RESOLUTIONS));
                    p.add("expand_dispatch", flag("Also show possible overriding implementations."));
                    p.add("limit", integer(1, 100, 30));
                }
            }
            case "find_path" -> {
                required.add("from");
                required.add("to");
                p.add("from", symbol);
                p.add("to", symbol);
                p.add("depth", integer(1, 8, 8));
                p.add("k", integer(1, 3, 3));
                p.add("expand_dispatch", flag("Allow possible overriding implementations in paths."));
            }
            case "impact" -> {
                p.add("symbol", symbol);
                p.add("file", text("Repository-relative Java source. Optional line range applies to this file."));
                p.add("start_line", integer(1, Integer.MAX_VALUE, 1));
                p.add("end_line", integer(1, Integer.MAX_VALUE, Integer.MAX_VALUE));
                p.add("base", text("Previous indexed snapshot ID or 'previous'. Omit for single-snapshot impact."));
                p.add("head", text("Current indexed snapshot ID or 'current'."));
                p.add("depth", integer(1, 8, 5));
                p.add("limit", integer(1, 100, 20));
            }
            case "outline" -> {
                p.add("target", text("Optional package, relative directory, file, or type."));
                p.add("depth", integer(1, 3, 1));
                p.add("limit", integer(1, 100, 30));
            }
            case "get_source" -> {
                for (String key : List.of("source_id", "snapshot", "source_sha256")) {
                    required.add(key);
                    p.add(key, text("Use the " + key + " from a recent query result."));
                }
                p.add("context_lines", integer(0, 20, 0));
            }
            default -> throw new IllegalArgumentException("Unknown query tool.");
        }
        return schema;
    }

    private static JsonObject text(String description) {
        JsonObject o = new JsonObject();
        o.addProperty("type", "string");
        o.addProperty("description", description);
        o.addProperty("minLength", 1);
        o.addProperty("maxLength", 1024);
        return o;
    }

    private static JsonObject flag(String description) {
        JsonObject o = new JsonObject();
        o.addProperty("type", "boolean");
        o.addProperty("description", description);
        return o;
    }

    private static JsonObject enumeration(List<String> options) {
        JsonObject o = text("Select one of the supported values.");
        o.add("enum", JSON.toJsonTree(options));
        return o;
    }

    private static JsonObject choices(List<String> options) {
        JsonObject o = new JsonObject();
        o.addProperty("type", "array");
        o.addProperty("minItems", 1);
        o.addProperty("maxItems", options.size());
        o.addProperty("uniqueItems", true);
        o.add("items", enumeration(options));
        return o;
    }

    private static JsonObject integer(int min, int max, int value) {
        JsonObject o = new JsonObject();
        o.addProperty("type", "integer");
        o.addProperty("minimum", min);
        o.addProperty("maximum", max);
        o.addProperty("default", value);
        return o;
    }
}
