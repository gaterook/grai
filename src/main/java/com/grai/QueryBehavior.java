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

    /** Valid counts hits that name a listed edit point; matches counts distinct candidates. Hidden holds
     * the edit points of counted candidates that a full page left out. */
    record Grounded(int valid, long matches, Set<String> hidden) {}
    private enum Outcome { LISTED, DUPLICATE, REJECTED }

    static void locate(QueryGraph graph, Reply out, JsonObject ranking, String prefix, boolean tests, int limit) {
        out.value.addProperty("matches", 0);
        Grounded grounded = ground(graph, out, ranking, prefix, tests, limit, new HashSet<>());
        out.value.addProperty("matches", grounded.matches());
        out.truncated = grounded.matches() > out.rows.size();
    }

    /** True while some eligible declarations have no description yet. */
    static boolean partial(JsonObject ranking) {
        return ranking != null && ranking.has("coverage") && ranking.get("coverage").isJsonObject()
                && number(ranking.getAsJsonObject("coverage"), "pending") > 0;
    }

    /** Add verified rows until the page is full. Listed holds the edit points already on the page. */
    static Grounded ground(QueryGraph graph, Reply out, JsonObject ranking, String prefix, boolean tests, int limit,
                           Set<String> listed) {
        if (ranking == null || !"behavior".equals(string(ranking, "strategy"))
                || !ranking.has("results") || !ranking.get("results").isJsonArray()) {
            out.limitations.add("behavior_unavailable");
            return new Grounded(0, 0, Set.of());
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
        long matches = Math.max(results.size(), number(ranking, "matches"));
        int valid = 0;
        var hidden = new HashSet<String>();
        for (var candidate : results) {
            if (out.rows.size() >= limit) {
                // A full page lists nothing more, but an edit point that is already counted is no new match.
                String anchor = candidate.isJsonObject() ? anchor(graph, string(candidate.getAsJsonObject(), "id")) : null;
                if (anchor != null && (listed.contains(anchor) || !hidden.add(anchor))) matches--;
                continue;
            }
            var outcome = candidate.isJsonObject()
                    ? add(graph, out, candidate.getAsJsonObject(), prefix, tests, limit, listed) : Outcome.REJECTED;
            if (outcome != Outcome.REJECTED) valid++;
            if (outcome == Outcome.LISTED) continue;
            // A stale or malformed hit never authorizes another declaration, even with the same name.
            if (outcome == Outcome.REJECTED) out.limitations.add("behavior_evidence_mismatch");
            matches--;
        }
        return new Grounded(valid, matches, hidden);
    }

    /** The id of the edit point a ranked hit names: the described declaration or the one that creates it. */
    private static String anchor(QueryGraph graph, String id) {
        var described = graph.symbols.get(id);
        var symbol = described == null ? null : QueryLocate.anchorOf(graph, described);
        return symbol == null ? null : symbol.id();
    }

    private static Outcome add(QueryGraph graph, Reply out, JsonObject hit, String prefix, boolean tests,
                               int limit, Set<String> listed) {
        String id = string(hit, "id");
        var described = graph.symbols.get(id);
        // A description of an anonymous class leads to the declaration that creates it.
        var symbol = described == null ? null : QueryLocate.anchorOf(graph, described);
        if (symbol == null || !tests && symbol.test()) return Outcome.REJECTED;
        if (!prefix.isEmpty() && !symbol.file().equals(prefix) && !symbol.file().startsWith(prefix + "/")) return Outcome.REJECTED;
        var description = graph.snapshot.description(id);
        String text = string(hit, "match_text");
        String basis = string(hit, "basis");
        String kind = string(hit, "match_kind");
        if (description == null || text.isBlank() || !Set.of("semantic", "lexical", "hybrid").contains(kind)) return Outcome.REJECTED;
        Edge call = null;
        if ("derived_rationale".equals(basis)) {
            call = graph.explainedCall(described, number(hit, "match_site"));
            if (call == null || !tests && call.target().test() || !text.equals(graph.rationale(call))) return Outcome.REJECTED;
        } else if (!"derived_summary".equals(basis) || !text.equals(description.summary())
                || hit.has("match_site") && !hit.get("match_site").isJsonNull()) {
            return Outcome.REJECTED;
        }
        if (!listed.add(symbol.id())) return Outcome.DUPLICATE;
        var row = QueryLocate.anchor(graph, symbol, out.rows.size() + 1);
        row.addProperty("basis", basis);
        row.addProperty("match_kind", kind);
        row.addProperty("match_text", text);
        if (hit.has("signals") && hit.get("signals").isJsonArray()) row.add("signals", hit.get("signals"));
        if (call != null) {
            row.addProperty("match_site", call.site().startByte());
            row.addProperty("match_site_end", call.site().endByte());
            row.addProperty("match_line", call.site().line());
            row.addProperty("match_target", call.target().signature());
            row.addProperty("match_file", call.target().file());
            row.addProperty("match_target_line", call.target().startLine());
        }
        if (symbol != described) {
            row.addProperty("match_symbol", described.signature());
            if (call == null) row.addProperty("match_line", described.startLine());
        }
        QueryLocate.behaviorContext(graph, symbol, out, tests, row, call);
        return out.add(row, limit) ? Outcome.LISTED : Outcome.REJECTED;
    }

    private static String string(JsonObject item, String key) {
        JsonElement value = item.get(key);
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                ? value.getAsString() : "";
    }

    private static long number(JsonObject item, String key) {
        JsonElement value = item.get(key);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) return -1;
        try {
            return value.getAsBigDecimal().longValueExact();
        } catch (ArithmeticException | NumberFormatException invalid) {
            return -1;
        }
    }
}
