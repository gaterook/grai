package com.grai;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.grai.Model.Reader;
import com.grai.Model.Search;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import com.grai.QueryGraph.Budget;
import com.grai.QueryGraph.Edge;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/** Requests use a single graph generation, even if a writer publishes during a traversal. */
final class Queries {
    private static final Gson JSON = new Gson();
    private final QueryGraph graph;
    private final Snapshot previous;
    private final Reader reader;
    private final Search search;
    private final LongSupplier clock;

    Queries(Snapshot current, Snapshot previous, Reader reader, Search search) {
        this(current, previous, reader, search, System::nanoTime);
    }

    /** The clock only feeds the traversal guard. */
    Queries(Snapshot current, Snapshot previous, Reader reader, Search search, LongSupplier clock) {
        this.graph = new QueryGraph(current);
        this.previous = previous;
        this.reader = reader;
        this.search = search;
        this.clock = clock;
    }

    static JsonObject schema(String tool) {
        return QueryInput.schema(tool);
    }

    JsonObject run(String name, JsonObject args) throws IOException {
        return run(name, args, null);
    }

    JsonObject run(String name, JsonObject args, JsonObject behavior) throws IOException {
        QueryInput in = new QueryInput(name, args);
        Reply out = new Reply(graph, name, new Budget(clock));
        try {
            switch (name) {
                case "search" -> QuerySearch.search(graph, in, out, search);
                case "locate" -> QueryLocate.run(graph, in, out, reader, search, behavior);
                case "get_symbol" -> describe(in, out);
                case "get_calls" -> calls(in, out);
                case "get_hierarchy" -> hierarchy(in, out);
                case "get_source" -> source(in, out);
                case "outline" -> QuerySearch.outline(graph, in, out);
                case "find_path" -> paths(in, out);
                case "impact" -> QueryImpact.compare(graph, previous, in, out);
                default -> throw new IllegalArgumentException("Unknown query tool.");
            }
        } catch (QueryGraph.Timeout timeout) {
            // Never return a page cut by time: no rows and no cursor.
            Reply failed = new Reply(graph, name, new Budget(clock));
            failed.error("traversal_timeout");
            // Name only the arguments that shorten this tool's walk: impact walks to its depth whatever its limit.
            String narrow = switch (name) {
                case "impact" -> "Reduce depth or narrow the target. A base adds a second walk.";
                case "find_path" -> "Reduce depth or k, or leave expand_dispatch off.";
                case "get_calls", "get_hierarchy" -> "Reduce depth or limit, or narrow kinds.";
                case "locate" -> "Narrow the query or path_prefix, or lower limit.";
                case "search" -> "Narrow the query or path_prefix, or leave out the call kind.";
                default -> "Narrow the target.";
            };
            failed.value.addProperty("hint", "The traversal ran longer than two seconds. " + narrow);
            return failed.finish();
        }
        return out.finish();
    }

    static final class Reply {
        final JsonObject value = new JsonObject();
        final JsonArray rows = new JsonArray();
        final Set<String> limitations = new LinkedHashSet<>();
        final Budget budget;
        final JsonObject coverage = new JsonObject();
        boolean truncated;

        Reply(QueryGraph graph, String tool, Budget budget) {
            this.budget = budget;
            value.addProperty("tool", tool);
            value.addProperty("snapshot", graph.snapshot.id());
            limitations.addAll(graph.snapshot.analysis().limitations());
            coverage.addProperty("scope", "indexed_java_sources");
            coverage.addProperty("unresolved_sites", graph.unresolved);
            coverage.addProperty("ambiguous_sites", graph.ambiguous);
            if (graph.unresolved + graph.ambiguous > 0) limitations.add("incomplete_reference_resolution");
        }

        void error(String code) {
            value.addProperty("error", code);
        }

        Symbol resolve(QueryGraph graph, String key) {
            List<Symbol> matches = graph.resolve(key);
            if (matches.isEmpty()) error("symbol_not_found");
            else if (matches.size() == 1) return matches.getFirst();
            else ambiguous(graph, matches);
            return null;
        }

        void ambiguous(QueryGraph graph, List<Symbol> matches) {
            error("ambiguous_symbol");
            JsonArray options = new JsonArray();
            matches.stream().limit(5).forEach(symbol -> options.add(graph.staticSymbol(symbol)));
            value.add("candidates", options);
            value.addProperty("total_candidates", matches.size());
            value.addProperty("hint", "Retry with a candidate id or a unique full signature. Use search with path_prefix or kinds to narrow the candidates.");
            truncated = matches.size() > options.size();
        }

        boolean add(JsonObject row, int limit) {
            if (rows.size() >= limit) {
                truncated = true;
                return false;
            }
            rows.add(row);
            return true;
        }

        JsonObject finish() {
            if (budget.exhausted) {
                limitations.add("traversal_budget_exhausted");
                truncated = true;
            }
            coverage.addProperty("partial", truncated || !limitations.isEmpty());
            value.add("coverage", coverage);
            value.add("limitations", JSON.toJsonTree(limitations));
            value.addProperty("truncated", truncated);
            value.add("results", rows);
            return value;
        }
    }

    private void describe(QueryInput in, Reply out) {
        Symbol sym = out.resolve(graph, in.str("symbol", ""));
        if (sym == null) return;
        JsonObject result = graph.symbol(sym);
        Symbol parent = graph.symbols.get(sym.parent());
        if (parent != null) result.addProperty("owner", parent.signature());
        JsonArray related = new JsonArray();
        for (var relation : graph.relations.getOrDefault(sym.id(), List.of())) {
            if (related.size() == 10) {
                out.truncated = true;
                break;
            }
            boolean outgoing = relation.from().equals(sym.id());
            Symbol target = graph.symbols.get(outgoing ? relation.to() : relation.from());
            JsonObject r = new JsonObject();
            r.addProperty("kind", relation.kind());
            r.addProperty("direction", outgoing ? "out" : "in");
            r.addProperty("id", target.id());
            r.addProperty("symbol", target.signature());
            related.add(r);
        }
        result.add("relations", related);
        result.add("neighbors", neighbors(graph, sym, out, 5, s -> true, true));
        out.rows.add(result);
    }

    /** With dispatch, callers through an overridden declaration follow the direct ones and fill two rows at most. */
    static JsonArray neighbors(QueryGraph graph, Symbol sym, Reply out, int max, Predicate<Symbol> allowed,
                               boolean dispatch) {
        JsonArray neighbors = new JsonArray();
        for (boolean incoming : List.of(true, false)) {
            graph.walk(sym, incoming, incoming && dispatch, out.budget, e -> {
                if (neighbors.size() >= max) return false;
                // Possible edges arrive after every direct one, so none can be accepted later.
                if (e.possible() && neighbors.size() >= 2) return false;
                Symbol other = incoming ? e.owner() : e.target();
                if (other != null && !allowed.test(other)) return true;
                JsonObject link = graph.edge(e);
                link.addProperty("direction", incoming ? "in" : "out");
                neighbors.add(link);
                return neighbors.size() < max;
            });
        }
        return neighbors;
    }

    private static final List<String> CONFIDENCE = List.of("unresolved", "ambiguous", "inferred", "resolved");
    private record Step(Symbol symbol, int depth) {}

    private void calls(QueryInput in, Reply out) {
        Symbol root = out.resolve(graph, in.str("symbol", ""));
        if (root == null) return;
        int depth = in.num("depth", 1);
        int limit = in.num("limit", 30);
        String direction = in.str("direction", "both");
        int confidence = CONFIDENCE.indexOf(in.str("min_resolution", "unresolved"));
        Set<String> operations = in.kinds();
        boolean tests = in.bool("include_tests", true);
        boolean expand = in.bool("expand_dispatch", false);
        out.value.addProperty("depth", depth);
        out.value.addProperty("direction", direction);
        out.limitations.add("static_relationships_only");
        Set<Edge> emitted = new HashSet<>();
        ArrayDeque<Step> queue = new ArrayDeque<>();
        Set<String> seen = new HashSet<>();
        queue.add(new Step(root, 0));
        seen.add(root.id());
        while (!queue.isEmpty() && !out.truncated && !out.budget.exhausted) {
            Step step = queue.remove();
            for (boolean incoming : List.of(true, false)) {
                if (direction.equals(incoming ? "out" : "in")) continue;
                graph.walk(step.symbol(), incoming, expand, out.budget, e -> {
                    Symbol next = incoming ? e.owner() : e.target();
                    if (!tests && (e.owner().test() || (e.target() != null && e.target().test()))) return true;
                    if (operations.isEmpty() ? !(e.isCall() || e.site().op().equals("REFERENCE"))
                            : !operations.contains(e.site().op())) return true;
                    int rank = CONFIDENCE.indexOf(e.site().resolution());
                    if (rank < confidence && !(confidence == 0 && rank == -1)) return true;
                    if (emitted.add(e)) {
                        JsonObject item = graph.edge(e);
                        item.addProperty("direction", incoming ? "in" : "out");
                        item.addProperty("depth", step.depth() + 1);
                        if (!out.add(item, limit)) return false;
                    }
                    if (e.isCall() && e.traversable() && step.depth() + 1 < depth && seen.add(next.id())) {
                        queue.add(new Step(next, step.depth() + 1));
                    }
                    return true;
                });
                if (out.truncated) break;
            }
        }
    }

    private record Branch(String id, int depth, String direction) {}

    private void hierarchy(QueryInput in, Reply out) {
        Symbol root = out.resolve(graph, in.str("symbol", ""));
        if (root == null) return;
        String direction = in.str("direction", "both");
        int depth = in.num("depth", 1);
        int limit = in.num("limit", 30);
        Set<String> kinds = in.kinds();
        boolean tests = in.bool("include_tests", true);
        out.value.addProperty("root_id", root.id());
        out.value.addProperty("depth", depth);
        out.value.addProperty("direction", direction);
        // A diamond contributes one result for each declaration at its shortest distance.
        // Only the root may follow both directions, so siblings are never descendants.
        Set<String> seen = new HashSet<>();
        ArrayDeque<Branch> queue = new ArrayDeque<>();
        seen.add(root.id());
        queue.add(new Branch(root.id(), 0, direction));
        while (!queue.isEmpty()) {
            Branch branch = queue.remove();
            for (var relation : graph.relations.getOrDefault(branch.id(), List.of())) {
                if (!out.budget.take()) return;
                if (!kinds.isEmpty() && !kinds.contains(relation.kind())) continue;
                boolean incoming = relation.to().equals(branch.id());
                String way = incoming ? "in" : "out";
                if (!branch.direction().equals("both") && !branch.direction().equals(way)) continue;
                Symbol next = graph.symbols.get(incoming ? relation.from() : relation.to());
                if ((!tests && next.test()) || !seen.add(next.id())) continue;
                JsonObject row = graph.staticSymbol(next);
                row.addProperty("relation", relation.kind());
                row.addProperty("direction", way);
                row.addProperty("via_id", branch.id());
                row.addProperty("depth", branch.depth() + 1);
                if (!out.add(row, limit)) return;
                if (branch.depth() + 1 < depth) queue.add(new Branch(next.id(), branch.depth() + 1, way));
            }
        }
    }

    private record Route(Symbol tip, List<Edge> edges) {}

    private void paths(QueryInput in, Reply out) {
        Symbol from = out.resolve(graph, in.str("from", ""));
        if (from == null) return;
        Symbol to = out.resolve(graph, in.str("to", ""));
        if (to == null) return;
        int depth = in.num("depth", 8);
        int k = in.num("k", 3);
        boolean expand = in.bool("expand_dispatch", false);
        out.value.addProperty("depth", depth);
        out.limitations.add("static_call_paths_only");
        if (!expand) out.limitations.add("dispatch_not_expanded");
        ArrayDeque<Route> queue = new ArrayDeque<>();
        queue.add(new Route(from, List.of()));
        // Keep only the first k + 1 ways into a vertex, so joins do not repeatedly
        // expand entire shared subgraphs. One extra path detects a truncated page.
        Map<String, Integer> visits = new HashMap<>();
        while (!queue.isEmpty() && !out.budget.exhausted) {
            Route route = queue.remove();
            if (route.tip().id().equals(to.id())) {
                JsonObject path = new JsonObject();
                JsonArray steps = new JsonArray();
                Symbol caller = from;
                for (Edge e : route.edges()) {
                    steps.add(graph.step(e, caller));
                    caller = e.target();
                }
                path.add("steps", steps);
                path.addProperty("length", steps.size());
                path.addProperty("from", from.signature());
                path.addProperty("to", to.signature());
                if (!out.add(path, k)) break;
                continue;
            }
            if (route.edges().size() >= depth) {
                out.limitations.add("depth_limit");
                continue;
            }
            graph.walk(route.tip(), false, expand, out.budget, e -> {
                if (!e.isCall() || !e.traversable()) return true;
                String target = e.target().id();
                if (from.id().equals(target) || route.edges().stream().anyMatch(p -> p.target().id().equals(target))) return true;
                if (visits.merge(target, 1, Integer::sum) > k + 1) {
                    out.limitations.add("alternate_paths_bounded");
                    return true;
                }
                List<Edge> next = new ArrayList<>(route.edges());
                next.add(e);
                queue.add(new Route(e.target(), next));
                return true;
            });
        }
    }

    // Resolve all references before returning any metadata. Only the native host
    // reads project files and verifies their current bytes for get_source.
    private void source(QueryInput in, Reply out) {
        if (!graph.snapshot.id().equals(in.str("snapshot", ""))) {
            out.error("source_unavailable");
            return;
        }
        var rows = new JsonArray();
        for (var ref : in.sources()) {
            Symbol s = graph.symbols.get(ref.id());
            if (s == null) {
                out.error("source_unavailable");
                return;
            }
            if (!ref.hash().equals(graph.snapshot.hashes().get(s.file()))) {
                out.error("source_changed");
                return;
            }
            JsonObject row = graph.staticSymbol(s);
            row.addProperty("context_lines", ref.context());
            rows.add(row);
        }
        out.rows.addAll(rows);
    }

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }
}
