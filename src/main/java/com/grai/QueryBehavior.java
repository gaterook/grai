package com.grai;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.grai.Queries.Reply;
import com.grai.QueryGraph.Edge;

import java.util.HashSet;
import java.util.Set;

/** Ground ranked host results against the selected snapshot. The public query cannot supply a ranking. */
final class QueryBehavior {
    private QueryBehavior() {}

    static void locate(QueryGraph graph, Reply out, JsonObject ranking, String prefix, boolean tests, int limit) {
        out.value.addProperty("matches", 0);
        if (ranking == null || !"behavior".equals(string(ranking, "strategy"))
                || !ranking.has("results") || !ranking.get("results").isJsonArray()) {
            out.limitations.add("behavior_unavailable");
            return;
        }
        if (ranking.has("coverage") && ranking.get("coverage").isJsonObject()) {
            ranking.getAsJsonObject("coverage").entrySet().forEach(entry -> {
                if (!out.coverage.has(entry.getKey())) out.coverage.add(entry.getKey(), entry.getValue());
            });
        }
        if (ranking.has("limitations") && ranking.get("limitations").isJsonArray()) {
            for (var item : ranking.getAsJsonArray("limitations")) out.limitations.add(item.getAsString());
        }
        var results = ranking.getAsJsonArray("results");
        int matches = Math.max(results.size(), number(ranking, "matches"));
        var seen = new HashSet<String>();
        for (var candidate : results) {
            if (out.rows.size() >= limit) break;
            if (candidate.isJsonObject() && add(graph, out, candidate.getAsJsonObject(), prefix, tests, limit, seen)) continue;
            // A stale or malformed hit never authorizes another declaration, even with the same name.
            out.limitations.add("behavior_evidence_mismatch");
            matches--;
        }
        out.value.addProperty("matches", matches);
        out.truncated = matches > out.rows.size();
    }

    private static boolean add(QueryGraph graph, Reply out, JsonObject hit, String prefix, boolean tests,
                               int limit, Set<String> seen) {
        String id = string(hit, "id");
        var symbol = graph.symbols.get(id);
        if (symbol == null || !QueryLocate.editable(symbol) || !tests && symbol.test()) return false;
        if (!prefix.isEmpty() && !symbol.file().equals(prefix) && !symbol.file().startsWith(prefix + "/")) return false;
        var description = graph.snapshot.description(id);
        String text = string(hit, "match_text");
        String basis = string(hit, "basis");
        String kind = string(hit, "match_kind");
        if (description == null || text.isBlank() || !Set.of("semantic", "lexical", "hybrid").contains(kind)) return false;
        Edge call = null;
        if ("derived_rationale".equals(basis)) {
            int start = number(hit, "match_site");
            if (start < symbol.startByte() || start >= symbol.endByte()) return false;
            call = graph.explainedCall(symbol, start);
            if (call == null || !tests && call.target().test() || !text.equals(graph.rationale(call))) return false;
        } else if (!"derived_summary".equals(basis) || !text.equals(description.summary())
                || hit.has("match_site") && !hit.get("match_site").isJsonNull()) {
            return false;
        }
        if (!seen.add(id)) return false;
        var row = QueryLocate.anchor(graph, symbol, out.rows.size() + 1);
        row.addProperty("basis", basis);
        row.addProperty("match_kind", kind);
        row.addProperty("match_text", text);
        if (hit.has("signals") && hit.get("signals").isJsonArray()) row.add("signals", hit.get("signals"));
        if (call != null) {
            row.addProperty("match_site", call.site().startByte());
            row.addProperty("match_line", call.site().line());
            row.addProperty("match_target", call.target().signature());
            row.addProperty("match_file", call.target().file());
            row.addProperty("match_target_line", call.target().startLine());
        }
        QueryLocate.behaviorContext(graph, symbol, out, tests, row, call);
        return out.add(row, limit);
    }

    private static String string(JsonObject item, String key) {
        JsonElement value = item.get(key);
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                ? value.getAsString() : "";
    }

    private static int number(JsonObject item, String key) {
        JsonElement value = item.get(key);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) return -1;
        try {
            return value.getAsBigDecimal().intValueExact();
        } catch (ArithmeticException | NumberFormatException invalid) {
            return -1;
        }
    }
}
