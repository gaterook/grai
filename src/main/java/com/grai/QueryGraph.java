package com.grai;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.grai.Model.Description;
import com.grai.Model.Relation;
import com.grai.Model.Site;
import com.grai.Model.Snapshot;
import com.grai.Model.Symbol;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/** One immutable snapshot. No untrusted tool argument is ever used to open a file. */
final class QueryGraph {
    private static final Gson JSON = new Gson();
    static final Comparator<Symbol> ORDER = Comparator.comparing(Symbol::file)
            .thenComparingInt(Symbol::startByte).thenComparing(Symbol::signature).thenComparing(Symbol::id);

    final Snapshot snapshot;
    final int unresolved;
    final int ambiguous;
    final Map<String, Symbol> symbols = new LinkedHashMap<>();
    final Map<String, List<Symbol>> children = new HashMap<>();
    final Map<String, List<Relation>> relations = new HashMap<>();
    private final Map<String, List<Site>> incoming = new HashMap<>();
    private final Map<String, List<Site>> outgoing = new HashMap<>();
    private final Map<Site, String> rationales = new IdentityHashMap<>();

    QueryGraph(Snapshot snapshot) {
        this.snapshot = snapshot;
        snapshot.analysis().symbols().stream().sorted(ORDER).forEach(s -> {
            symbols.put(s.id(), s);
            children.computeIfAbsent(s.parent(), k -> new ArrayList<>()).add(s);
        });
        for (Relation r : snapshot.analysis().relations()) {
            if (symbols.containsKey(r.from()) && symbols.containsKey(r.to())) {
                relations.computeIfAbsent(r.from(), k -> new ArrayList<>()).add(r);
                relations.computeIfAbsent(r.to(), k -> new ArrayList<>()).add(r);
            }
        }
        int unknown = 0, multiple = 0;
        for (Site site : snapshot.analysis().sites()) {
            if (!symbols.containsKey(site.owner())) continue;
            if ("unresolved".equals(site.resolution())) unknown++;
            if ("ambiguous".equals(site.resolution())) multiple++;
            outgoing.computeIfAbsent(site.owner(), k -> new ArrayList<>()).add(site);
            for (String target : targets(site)) {
                if (symbols.containsKey(target)) incoming.computeIfAbsent(target, k -> new ArrayList<>()).add(site);
            }
        }
        unresolved = unknown;
        ambiguous = multiple;
        Comparator<Site> order = Comparator.comparing((Site s) -> symbols.get(s.owner()), ORDER)
                .thenComparingInt(Site::startByte).thenComparingInt(Site::endByte).thenComparing(Site::op);
        outgoing.values().forEach(list -> list.sort(order));
        incoming.values().forEach(list -> list.sort(order));
        for (String owner : snapshot.descriptions().keySet()) {
            Description description = snapshot.description(owner);
            if (description != null && description.links() != null && !description.links().isEmpty()) {
                attachRationales(outgoing.getOrDefault(owner, List.of()), description.links());
            }
        }
    }

    private void attachRationales(List<Site> sites, Map<Integer, String> links) {
        // Chained expressions can have multiple calls at the same byte. Only attach a
        // rationale when its offset identifies a single call in the owning declaration.
        Map<Integer, Site> unique = new HashMap<>();
        for (Site site : sites) {
            if (!links.containsKey(site.startByte()) ||
                    !(site.op().equals("CALL") || site.op().equals("CONSTRUCT"))) continue;
            unique.put(site.startByte(), unique.containsKey(site.startByte()) ? null : site);
        }
        for (Site site : unique.values()) {
            if (site != null && site.resolution().equals("resolved") && symbols.containsKey(site.target())) {
                rationales.put(site, links.get(site.startByte()));
            }
        }
    }

    private static List<String> targets(Site site) {
        if (site.target() != null && !site.target().isBlank()) return List.of(site.target());
        return site.candidates() == null ? List.of() : site.candidates();
    }

    static boolean alias(Symbol s, String key) {
        String signature = s.signature();
        if (signature.equals(key) || s.name().equals(key) || signature.replace('#', '.').equals(key)) return true;
        int stop = signature.indexOf('(');
        String simple = stop == -1 ? signature : signature.substring(0, stop);
        return simple.equals(key) || simple.endsWith("." + key)
                || simple.replace('#', '.').equals(key) || simple.replace('#', '.').endsWith("." + key)
                || signature.endsWith("#" + key) || signature.endsWith("." + key)
                || signature.replace('#', '.').endsWith("." + key);
    }

    List<Symbol> resolve(String key) {
        Symbol id = symbols.get(key);
        if (id != null) return List.of(id);
        List<Symbol> exact = symbols.values().stream().filter(s -> s.signature().equals(key)).limit(6).toList();
        if (!exact.isEmpty()) return exact;
        return symbols.values().stream().filter(s -> alias(s, key)).limit(6).toList();
    }

    JsonObject symbol(Symbol s) {
        JsonObject result = staticSymbol(s);
        Description description = snapshot.description(s.id());
        if (description != null) {
            if (!description.summary().isEmpty()) result.addProperty("derived_summary", description.summary());
            else result.addProperty("description_status", description.links().isEmpty() ? "unknown" : "sites_only");
            result.add("provenance", provenance(description));
        }
        return result;
    }

    private static JsonObject provenance(Description description) {
        JsonObject provenance = new JsonObject();
        provenance.addProperty("kind", "derived");
        provenance.addProperty("host", description.host());
        provenance.addProperty("model", description.model());
        provenance.addProperty("fingerprint", description.fingerprint());
        return provenance;
    }

    JsonObject staticSymbol(Symbol s) {
        JsonObject result = location(s, s.startLine(), s.startByte(), s.endByte());
        result.addProperty("id", s.id());
        result.addProperty("kind", s.kind());
        result.addProperty("symbol", s.signature());
        result.addProperty("start_line", s.startLine());
        result.addProperty("end_line", s.endLine());
        result.addProperty("test", s.test());
        result.addProperty("entry_point", s.entry());
        if (s.summary() != null && !s.summary().isBlank()) result.addProperty("summary", s.summary());
        return result;
    }

    private JsonObject location(Symbol s, int line, int start, int end) {
        JsonObject r = new JsonObject();
        r.addProperty("snapshot", snapshot.id());
        r.addProperty("file", s.file());
        r.addProperty("line", line);
        r.addProperty("source_id", s.id());
        r.addProperty("source_sha256", snapshot.hashes().get(s.file()));
        r.add("span", JSON.toJsonTree(new int[]{start, end}));
        return r;
    }

    record Edge(Symbol owner, Site site, Symbol target, boolean possible) {
        boolean isCall() {
            return site.op().equals("CALL") || site.op().equals("CONSTRUCT");
        }
        boolean traversable() {
            return target != null && (site.resolution().equals("resolved") || site.resolution().equals("inferred"));
        }
    }

    void forEachRationale(java.util.function.BiConsumer<Site, String> visitor) {
        rationales.forEach(visitor);
    }

    Edge explainedCall(Symbol owner, int startByte) {
        // The identity map only contains unique, resolved calls to indexed targets.
        for (Site site : outgoing.getOrDefault(owner.id(), List.of())) {
            if (site.startByte() > startByte) break;
            if (site.startByte() == startByte && rationales.containsKey(site)) {
                return new Edge(owner, site, symbols.get(site.target()), false);
            }
        }
        return null;
    }

    String rationale(Edge e) {
        return e.possible() ? null : rationales.get(e.site());
    }

    JsonObject edge(Edge e) {
        Site s = e.site();
        JsonObject r = location(e.owner(), s.line(), s.startByte(), s.endByte());
        r.addProperty("caller", e.owner().signature());
        r.addProperty("operation", s.op());
        r.addProperty("resolution", s.resolution());
        r.addProperty("dispatch", s.dispatch());
        r.addProperty("target", e.target() == null ? s.name() : e.target().signature());
        if (e.target() != null) r.addProperty("target_id", e.target().id());
        if (s.condition() != null && !s.condition().isBlank()) r.addProperty("condition", s.condition());
        if (e.possible()) {
            r.addProperty("binding", "possible_dispatch");
            Symbol declaration = symbols.get(s.target());
            if (declaration != null) r.addProperty("declared_target", declaration.signature());
        } else if (e.target() != null) {
            r.addProperty("binding", s.resolution().equals("resolved") ? "declaration" : "candidate");
        }
        if (s.dispatch().equals("interface") || s.dispatch().equals("virtual")) {
            r.addProperty("runtime_target", "unknown");
        }
        String rationale = rationale(e);
        if (rationale != null) {
            r.addProperty("derived_rationale", rationale);
            r.add("provenance", provenance(snapshot.description(s.owner())));
        }
        return r;
    }

    /** Count inspected adjacency entries, including rejected and repeated entries. */
    static final class Budget {
        private int remaining = 30_000;
        private final long start = System.nanoTime();
        boolean exhausted;
        boolean take() {
            if (--remaining < 0 || (remaining % 128 == 0 && System.nanoTime() - start > 2_000_000_000L)) {
                exhausted = true;
            }
            return !exhausted;
        }
    }

    /** A false return from visitor stops iteration. Dispatch expansion is lazy to avoid dense joins. */
    void walk(Symbol start, boolean in, boolean expand, Budget budget, Predicate<Edge> visitor) {
        if (in) {
            for (String id : overrideFamily(start.id(), true, expand, budget)) {
                boolean possible = !start.id().equals(id);
                for (Site site : incoming.getOrDefault(id, List.of())) {
                    if (!budget.take()) return;
                    if (possible && !isVirtual(site)) continue;
                    if (!visitor.test(new Edge(symbols.get(site.owner()), site, start, possible))) return;
                }
            }
        } else {
            for (Site site : outgoing.getOrDefault(start.id(), List.of())) {
                if (!budget.take()) return;
                List<String> ids = targets(site);
                if (ids.isEmpty() && !visitor.test(new Edge(start, site, null, false))) return;
                for (String id : ids) {
                    if (!budget.take()) return;
                    if (!visitor.test(new Edge(start, site, symbols.get(id), false))) return;
                    if (expand && isVirtual(site)) {
                        for (String implementation : overrideFamily(id, false, true, budget)) {
                            if (!budget.take()) return;
                            if (!id.equals(implementation) && !visitor.test(
                                    new Edge(start, site, symbols.get(implementation), true))) return;
                        }
                    }
                }
            }
        }
    }

    private static boolean isVirtual(Site site) {
        return site.dispatch().equals("virtual") || site.dispatch().equals("interface");
    }

    /** Type and override dependencies are static relationships, never execution steps.
     * Only the declaring symbol's span is available for these facts. */
    void dependents(Symbol dependency, Budget budget, Predicate<Edge> visitor) {
        // Prefer an explanatory hierarchy edge over the redundant USES_TYPE
        // fact that javac emits at the same declaration.
        for (Relation r : relations.getOrDefault(dependency.id(), List.of())) {
            if (!budget.take()) return;
            if (!r.to().equals(dependency.id())) continue;
            Symbol child = symbols.get(r.from());
            Site relation = new Site(child.id(), dependency.id(), dependency.name(), r.kind(), "resolved",
                    child.startLine(), child.startByte(), child.endByte(), "declaration", "", List.of(dependency.id()));
            if (!visitor.test(new Edge(child, relation, dependency, false))) return;
        }
        walk(dependency, true, true, budget, visitor);
    }

    private Set<String> overrideFamily(String id, boolean parents, boolean expand, Budget budget) {
        if (!expand) return Set.of(id);
        Set<String> visited = new LinkedHashSet<>();
        ArrayDeque<String> queue = new ArrayDeque<>();
        queue.add(id);
        visited.add(id);
        while (!queue.isEmpty()) {
            String current = queue.remove();
            for (Relation r : relations.getOrDefault(current, List.of())) {
                if (!budget.take()) return visited;
                if (!r.kind().equals("OVERRIDES") || !(parents ? r.from() : r.to()).equals(current)) continue;
                String next = parents ? r.to() : r.from();
                if (visited.add(next)) queue.add(next);
            }
        }
        return visited;
    }
}
