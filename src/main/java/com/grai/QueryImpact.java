package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import com.grai.Queries.Reply;
import com.grai.QueryGraph.Edge;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Walk each version independently so an old declaration never points into a new graph. */
final class QueryImpact {
    private QueryImpact() {}

    private record Key(String file, String signature, String kind) {
        Key(Symbol s) { this(s.file(), s.signature(), s.kind()); }
    }
    private record Reason(Symbol symbol, List<Edge> steps) {}

    static void compare(QueryGraph current, Snapshot previous, QueryInput in, Reply out) {
        String head = in.str("head", "current");
        if (!head.equals("current") && !head.equals(current.snapshot.id())) {
            out.error("missing_head");
            return;
        }
        String base = in.str("base", "");
        boolean compare = !base.isEmpty();
        boolean available = compare && previous != null && (base.equals("previous") || base.equals(previous.id()));
        if (compare && !available) out.limitations.add("missing_base");
        QueryGraph old = available ? new QueryGraph(previous) : null;
        out.value.addProperty("mode", available ? "comparison" : "single_snapshot");
        out.value.addProperty("head", current.snapshot.id());
        if (available) {
            out.value.addProperty("base", old.snapshot.id());
            out.limitations.addAll(old.snapshot.analysis().limitations());
        }
        out.limitations.add("static_dependencies_only");
        out.limitations.add("runtime_and_configuration_dependencies_unknown");
        String symbol = in.str("symbol", "");
        String file = in.str("file", "");
        if (!file.isEmpty()) file = QuerySearch.path(file);
        int start = in.num("start_line", 1), end = in.num("end_line", Integer.MAX_VALUE);
        if (start > end || !file.isEmpty() && !symbol.isEmpty() ||
                file.isEmpty() && (start != 1 || end != Integer.MAX_VALUE)) {
            throw new IllegalArgumentException("Choose a symbol or a file with an inclusive line range.");
        }
        Set<String> files = new LinkedHashSet<>();
        if (!file.isEmpty()) files.add(file);
        if (symbol.isEmpty() && files.isEmpty()) {
            if (!available) {
                out.error(compare ? "missing_base" : "target_required");
                return;
            }
            for (var e : current.snapshot.hashes().entrySet()) {
                if (!e.getValue().equals(old.snapshot.hashes().get(e.getKey()))) files.add(e.getKey());
            }
            for (String removed : old.snapshot.hashes().keySet()) {
                if (!current.snapshot.hashes().containsKey(removed)) files.add(removed);
            }
            out.value.addProperty("changed_file_count", files.size());
            if (files.isEmpty()) return;
        }
        List<Symbol> newer = targets(current, symbol, files, start, end, out);
        if (out.value.has("error")) return;
        List<Symbol> older = available ? targets(old, symbol, files, start, end, out) : List.of();
        if (out.value.has("error")) return;
        if (newer.isEmpty() && older.isEmpty()) {
            out.error(available || !compare ? "target_not_found" : "missing_base");
            return;
        }
        int depth = in.num("depth", 5);
        out.value.addProperty("depth", depth);
        Map<Key, Reason> now = trace(current, newer, depth, out);
        Map<Key, Reason> before = available ? trace(old, older, depth, out) : Map.of();
        Set<Key> keys = new LinkedHashSet<>(now.keySet());
        keys.addAll(before.keySet());
        List<Key> ordered = new ArrayList<>(keys);
        Comparator<Reason> priority = Comparator
                .comparingInt((Reason r) -> r.symbol().test() ? 0 : r.symbol().entry() ? 1 : 2)
                .thenComparingInt(r -> r.steps().size()).thenComparing(Reason::symbol, QueryGraph.ORDER);
        ordered.sort(Comparator.comparing(key -> now.getOrDefault(key, before.get(key)), priority));
        out.value.addProperty("matched_symbols", ordered.size());
        int limit = in.num("limit", 20);
        for (Key key : ordered) {
            Reason h = now.get(key), b = before.get(key);
            Reason selected = h != null ? h : b;
            QueryGraph graph = h != null ? current : old;
            JsonObject row = graph.symbol(selected.symbol());
            row.addProperty("version", h == null ? "base" : b == null ? "head" : "both");
            row.addProperty("reason", selected.steps().isEmpty() ? "target" : "reverse_dependency");
            row.add("steps", chain(graph, selected));
            if (h != null && b != null) {
                row.add("base_steps", chain(old, b));
                row.addProperty("base_source_id", b.symbol().id());
                row.addProperty("base_file", b.symbol().file());
                row.addProperty("base_line", b.symbol().startLine());
            }
            if (!out.add(row, limit)) break;
        }
    }

    private static List<Symbol> targets(QueryGraph graph, String name, Set<String> files, int start, int end, Reply out) {
        if (!name.isEmpty()) {
            List<Symbol> resolved = graph.resolve(name);
            if (resolved.size() > 1) out.ambiguous(graph, resolved);
            return resolved;
        }
        List<Symbol> matches = graph.symbols.values().stream().filter(s -> files.contains(s.file())
                && s.endLine() >= start && s.startLine() <= end).toList();
        if (start == 1 && end == Integer.MAX_VALUE) return matches;
        // A range wholly inside a method should not select every other member in its class.
        List<Symbol> members = matches.stream().filter(s -> !s.kind().equals("type")).toList();
        return members.isEmpty() ? matches : members;
    }

    private static Map<Key, Reason> trace(QueryGraph graph, List<Symbol> roots, int depth, Reply out) {
        Map<Key, Reason> visited = new LinkedHashMap<>();
        ArrayDeque<Reason> queue = new ArrayDeque<>();
        for (Symbol s : roots) {
            Reason initial = new Reason(s, List.of());
            if (visited.putIfAbsent(new Key(s), initial) == null) queue.add(initial);
        }
        while (!queue.isEmpty() && out.budget.take()) {
            Reason current = queue.remove();
            if (current.steps().size() >= depth) {
                out.limitations.add("depth_limit");
                continue;
            }
            graph.dependents(current.symbol(), out.budget, edge -> {
                if (!edge.traversable()) {
                    out.limitations.add("uncertain_dependency_skipped");
                    return true;
                }
                Key key = new Key(edge.owner());
                if (visited.containsKey(key)) return true;
                List<Edge> chain = new ArrayList<>(current.steps().size() + 1);
                chain.add(edge);
                chain.addAll(current.steps());
                Reason next = new Reason(edge.owner(), chain);
                visited.put(key, next);
                queue.add(next);
                return true;
            });
        }
        return visited;
    }

    private static JsonArray chain(QueryGraph graph, Reason reason) {
        JsonArray steps = new JsonArray();
        for (Edge link : reason.steps()) steps.add(graph.edge(link));
        return steps;
    }
}
