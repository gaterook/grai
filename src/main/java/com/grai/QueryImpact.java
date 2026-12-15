package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.grai.Model.Site;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;
import com.grai.Queries.Reply;
import com.grai.QueryGraph.Edge;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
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
    /** A dependent the walk cannot follow: its sites name the declaration being expanded among the
     *  overloads javac could not choose between. depth is the chain length it would have had. */
    private record Uncertain(Symbol owner, int depth, Set<Site> sites) {}
    private record Trace(Map<Key, Reason> visited, Map<Key, Uncertain> uncertain) {}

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
        out.coverage.addProperty("uncertain_dependents", 0);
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
        Trace now = trace(current, newer, depth, out);
        Trace before = available ? trace(old, older, depth, out) : new Trace(Map.of(), Map.of());
        Set<Key> keys = new LinkedHashSet<>(now.visited().keySet());
        keys.addAll(before.visited().keySet());
        List<Key> ordered = new ArrayList<>(keys);
        Comparator<Reason> priority = Comparator
                .comparingInt((Reason r) -> r.symbol().test() ? 0 : r.symbol().entry() ? 1 : 2)
                .thenComparingInt(r -> r.steps().size()).thenComparing(Reason::symbol, QueryGraph.ORDER);
        ordered.sort(Comparator.comparing(key -> now.visited().getOrDefault(key, before.visited().get(key)), priority));
        out.value.addProperty("matched_symbols", ordered.size());
        int limit = in.num("limit", 20);
        boolean full = false;
        for (Key key : ordered) {
            Reason h = now.visited().get(key), b = before.visited().get(key);
            Reason selected = h != null ? h : b;
            QueryGraph graph = h != null ? current : old;
            JsonObject row = graph.row(selected.symbol());
            if (available) row.addProperty("version", h == null ? "base" : b == null ? "head" : "both");
            row.addProperty("reason", selected.steps().isEmpty() ? "target" : "reverse_dependency");
            row.add("steps", chain(graph, selected));
            if (h != null && b != null) {
                row.add("base_steps", chain(old, b));
                row.addProperty("base_source_id", b.symbol().id());
                row.addProperty("base_file", b.symbol().file());
                row.addProperty("base_line", b.symbol().startLine());
            }
            if (!out.add(row, limit)) {
                full = true;
                break;
            }
        }
        uncertain(current, old, now, before, full ? 0 : limit, out);
    }

    /** After every affected declaration, one row per dependent the walk could not follow. These rows
     *  take the slots that remain under limit, are never expanded and are all counted in coverage.
     *  A version that follows a dependent drops it, so in a comparison a dependent that only one
     *  version follows is both a followed row and an uncertain row of the other version. */
    private static void uncertain(QueryGraph current, QueryGraph old, Trace now, Trace before, int limit, Reply out) {
        Map<Key, Uncertain> head = unfollowed(now), base = unfollowed(before);
        Set<Key> owners = new LinkedHashSet<>(head.keySet());
        owners.addAll(base.keySet());
        List<Key> ordered = new ArrayList<>(owners);
        Comparator<Uncertain> priority = Comparator
                .comparingInt((Uncertain u) -> u.owner().test() ? 0 : u.owner().entry() ? 1 : 2)
                .thenComparingInt(Uncertain::depth).thenComparing(Uncertain::owner, QueryGraph.ORDER);
        ordered.sort(Comparator.comparing(key -> head.getOrDefault(key, base.get(key)), priority));
        out.coverage.addProperty("uncertain_dependents", ordered.size());
        Set<String> reachedNow = ids(now), reachedBefore = ids(before);
        int listed = 0;
        for (Key key : ordered) {
            Uncertain h = head.get(key), b = base.get(key);
            Uncertain selected = h != null ? h : b;
            QueryGraph graph = h != null ? current : old;
            Set<String> reached = h != null ? reachedNow : reachedBefore;
            JsonObject row = graph.row(selected.owner());
            if (old != null) row.addProperty("version", h == null ? "base" : b == null ? "head" : "both");
            row.addProperty("reason", "uncertain");
            row.addProperty("traversed", false);
            List<Site> sites = new ArrayList<>(selected.sites());
            sites.sort(Comparator.comparingInt(Site::startByte).thenComparingInt(Site::endByte)
                    .thenComparing(Site::op));
            JsonArray shown = new JsonArray();
            for (Site site : sites.subList(0, Math.min(3, sites.size()))) {
                JsonObject entry = new JsonObject();
                entry.addProperty("line", site.line());
                entry.addProperty("operation", site.op());
                entry.addProperty("resolution", site.resolution());
                JsonArray candidates = new JsonArray();
                int more = 0;
                for (String id : site.candidates()) {
                    if (!reached.contains(id)) continue;
                    // Overloads that share a name could otherwise make one row larger than a page.
                    if (candidates.size() < 3) candidates.add(graph.symbols.get(id).signature());
                    else more++;
                }
                entry.add("candidates", candidates);
                if (more > 0) entry.addProperty("candidates_more", more);
                shown.add(entry);
            }
            row.add("sites", shown);
            if (sites.size() > 3) row.addProperty("sites_more", sites.size() - 3);
            if (limit == 0 || !out.add(row, limit)) break;
            listed++;
        }
        // Keep the flag only when the rows leave an uncertain dependent out.
        if (listed < ordered.size()) out.limitations.add("uncertain_dependency_skipped");
    }

    /** The uncertain dependents that the same walk never followed through another site. */
    private static Map<Key, Uncertain> unfollowed(Trace trace) {
        Map<Key, Uncertain> left = new LinkedHashMap<>(trace.uncertain());
        left.keySet().removeAll(trace.visited().keySet());
        return left;
    }

    private static Set<String> ids(Trace trace) {
        Set<String> ids = new HashSet<>();
        for (Reason reason : trace.visited().values()) ids.add(reason.symbol().id());
        return ids;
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

    private static Trace trace(QueryGraph graph, List<Symbol> roots, int depth, Reply out) {
        Map<Key, Reason> visited = new LinkedHashMap<>();
        Map<Key, Uncertain> uncertain = new LinkedHashMap<>();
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
                    List<String> candidates = edge.site().candidates();
                    if (candidates != null && candidates.contains(current.symbol().id())) {
                        uncertain.computeIfAbsent(new Key(edge.owner()), key -> new Uncertain(edge.owner(),
                                current.steps().size() + 1, new LinkedHashSet<>())).sites().add(edge.site());
                    } else {
                        // Possible dispatch through such a site names no declaration of this walk.
                        out.limitations.add("uncertain_dependency_skipped");
                    }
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
        return new Trace(visited, uncertain);
    }

    // Each step's caller is the row's declaration or the previous step's target.
    private static JsonArray chain(QueryGraph graph, Reason reason) {
        JsonArray steps = new JsonArray();
        Symbol caller = reason.symbol();
        for (Edge link : reason.steps()) {
            steps.add(graph.step(link, caller));
            caller = link.target();
        }
        return steps;
    }
}
