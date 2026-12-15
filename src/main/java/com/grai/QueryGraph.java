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
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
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
    private final Map<String, List<Symbol>> signatures = new HashMap<>();
    private final Map<String, List<Symbol>> aliasTails = new HashMap<>();
    private final Map<String, List<Site>> incoming = new HashMap<>();
    private final Map<String, List<Site>> outgoing = new HashMap<>();
    private record Rationale(long key, String text) {}
    private final Map<Site, Rationale> rationales = new IdentityHashMap<>();

    QueryGraph(Snapshot snapshot) {
        this.snapshot = snapshot;
        snapshot.analysis().symbols().stream().sorted(ORDER).forEach(s -> {
            symbols.put(s.id(), s);
            children.computeIfAbsent(s.parent(), k -> new ArrayList<>()).add(s);
            signatures.computeIfAbsent(s.signature(), k -> new ArrayList<>(1)).add(s);
            indexAlias(s, s.name());
            indexAlias(s, s.signature());
            int stop = s.signature().indexOf('(');
            if (stop >= 0) indexAlias(s, s.signature().substring(0, stop));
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

    // Mirrors enrich::link_key. Older single-offset links never identify a chained call.
    static long spanKey(Site site) {
        return ((long) site.endByte() << Integer.SIZE) | site.startByte();
    }

    // Mirrors enrich::linkable: the operations a description can explain.
    static boolean linkable(Site site) {
        return switch (site.op()) {
            case "CALL", "CONSTRUCT", "REFERENCE" -> true;
            default -> false;
        };
    }

    private void attachRationales(List<Site> sites, Map<Long, String> links) {
        Map<Integer, Integer> starts = new HashMap<>();
        Map<Long, Site> unique = new HashMap<>();
        for (Site site : sites) {
            if (!linkable(site)) continue;
            starts.merge(site.startByte(), 1, Integer::sum);
            long span = spanKey(site);
            unique.put(span, unique.containsKey(span) ? null : site);
        }
        for (Site site : unique.values()) {
            if (site == null || !site.resolution().equals("resolved") || !symbols.containsKey(site.target())) continue;
            Symbol owner = symbols.get(site.owner());
            if (site.startByte() < owner.startByte() || site.startByte() >= site.endByte()
                    || site.endByte() > owner.endByte()) continue;
            if (site.candidates() != null && (site.candidates().size() > 1
                    || !site.candidates().isEmpty() && !site.target().equals(site.candidates().getFirst()))) continue;
            long key = starts.get(site.startByte()) == 1 ? site.startByte() : spanKey(site);
            String text = links.get(key);
            if (text != null) rationales.put(site, new Rationale(key, text));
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

    // All legal aliases end in the same final component as the name, signature,
    // or signature without parameters. This avoids indexing every package suffix.
    private static String tail(String text) {
        return text.substring(Math.max(text.lastIndexOf('.'), text.lastIndexOf('#')) + 1);
    }

    private void indexAlias(Symbol s, String alias) {
        var bucket = aliasTails.computeIfAbsent(tail(alias), k -> new ArrayList<>(1));
        if (bucket.isEmpty() || bucket.getLast() != s) bucket.add(s);
    }

    List<Symbol> resolve(String key) {
        Symbol id = symbols.get(key);
        if (id != null) return List.of(id);
        List<Symbol> exact = signatures.get(key);
        if (exact != null) return Collections.unmodifiableList(exact);
        String suffix = tail(key);
        List<Symbol> matches = aliasTails.getOrDefault(suffix, List.of());
        if (suffix.equals(key)) return Collections.unmodifiableList(matches);
        return matches.stream().filter(s -> alias(s, key)).toList();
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
        rationales.forEach((site, reason) -> visitor.accept(site, reason.text()));
    }

    Edge explainedCall(Symbol owner, long key) {
        // The identity map only contains unique, resolved calls to indexed targets.
        int startByte = (int) key;
        if (startByte < owner.startByte() || startByte >= owner.endByte()) return null;
        for (Site site : outgoing.getOrDefault(owner.id(), List.of())) {
            if (site.startByte() > startByte) break;
            Rationale reason = rationales.get(site);
            if (reason != null && reason.key() == key) {
                return new Edge(owner, site, symbols.get(site.target()), false);
            }
        }
        return null;
    }

    String rationale(Edge e) {
        Rationale reason = e.possible() ? null : rationales.get(e.site());
        return reason == null ? null : reason.text();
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

    /** Count inspected adjacency entries, including rejected and repeated entries. Only the count
     *  ends a traversal, so identical requests on one snapshot give identical answers and the
     *  pager's cursor key stays valid. The time guard starts at the first entry: building a base
     *  graph or reading the sources that locate matches happens before it and does not count. */
    static final class Budget {
        static final int ENTRIES = 30_000;
        private static final long GUARD_NANOS = 2_000_000_000L;
        private int remaining = ENTRIES;
        private final LongSupplier clock;
        private long start;
        boolean exhausted;

        Budget(LongSupplier clock) {
            this.clock = clock;
        }

        boolean take() {
            if (remaining == ENTRIES) start = clock.getAsLong();
            if (--remaining < 0) {
                exhausted = true;
            } else if (remaining % 128 == 0 && clock.getAsLong() - start > GUARD_NANOS) {
                // A page cut by time could differ between identical requests. End the call instead.
                throw new Timeout();
            }
            return !exhausted;
        }
    }

    /** A traversal still running two seconds after its first entry. The reply has no rows and no cursor. */
    static final class Timeout extends RuntimeException {
        Timeout() {
            super("traversal_timeout", null, false, false);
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

    /** The possible dispatch edges of walk(start, true, true, ...) alone: callers of the declarations
     * that start overrides. The direct callers of start are not visited and cost no budget. */
    void possibleCallers(Symbol start, Budget budget, Predicate<Edge> visitor) {
        for (String id : overrideFamily(start.id(), true, true, budget)) {
            if (id.equals(start.id())) continue;
            for (Site site : incoming.getOrDefault(id, List.of())) {
                if (!budget.take()) return;
                if (isVirtual(site) && !visitor.test(new Edge(symbols.get(site.owner()), site, start, true))) return;
            }
        }
    }

    /** Type and override dependencies are static relationships, never execution steps.
     * Only the declaring symbol's span is available for these facts. */
    void dependents(Symbol dependency, Budget budget, Predicate<Edge> visitor) {
        // Code in an initializer block or an anonymous class runs for whoever
        // initializes or creates its type, so impact continues from that type.
        Symbol container = container(dependency);
        if (container != null) {
            if (!budget.take()) return;
            Site contains = new Site(container.id(), dependency.id(), dependency.name(), "CONTAINS", "resolved",
                    dependency.startLine(), dependency.startByte(), dependency.endByte(), "declaration", "",
                    List.of(dependency.id()));
            if (!visitor.test(new Edge(container, contains, dependency, false))) return;
        }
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

    /** The type of an initializer block, or the anonymous class that declares a member. */
    private Symbol container(Symbol member) {
        Symbol parent = symbols.get(member.parent());
        if (parent == null || !parent.kind().equals("type")) return null;
        if (member.name().equals("<clinit>") || member.name().equals("<initializer>")) return parent;
        return parent.name().startsWith("<anonymous>") ? parent : null;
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

    /** One step of a chain. The caller is the row's declaration for the first step and the previous
     *  step's target after that, so it appears only when it differs. Fields that repeat the row,
     *  the envelope or a default are left out: get_calls and neighbors keep edge(). */
    JsonObject step(Edge e, Symbol impliedCaller) {
        Site s = e.site();
        JsonObject r = new JsonObject();
        if (impliedCaller == null || !impliedCaller.id().equals(e.owner().id())) {
            r.addProperty("caller", e.owner().signature());
        }
        r.addProperty("target", e.target() == null ? s.name() : e.target().signature());
        if (e.target() != null && signatures.getOrDefault(e.target().signature(), List.of()).size() > 1) {
            r.addProperty("target_id", e.target().id());
        }
        r.addProperty("operation", s.op());
        r.addProperty("resolution", s.resolution());
        r.addProperty("line", s.line());
        if (isVirtual(s)) r.addProperty("dispatch", s.dispatch());
        if (e.possible()) {
            r.addProperty("binding", "possible_dispatch");
            Symbol declaration = symbols.get(s.target());
            if (declaration != null) r.addProperty("declared_target", declaration.signature());
        }
        if (s.condition() != null && !s.condition().isBlank()) r.addProperty("condition", s.condition());
        String rationale = rationale(e);
        if (rationale != null) r.addProperty("derived_rationale", rationale);
        return r;
    }

    /** A compact declaration row. The envelope names the snapshot, and source_id with source_sha256
     *  feed get_source. Flags appear only when true. Only an entry point keeps the static summary,
     *  which names its entry marker. */
    JsonObject row(Symbol s) {
        JsonObject r = new JsonObject();
        r.addProperty("symbol", s.signature());
        r.addProperty("kind", s.kind());
        r.addProperty("file", s.file());
        r.addProperty("start_line", s.startLine());
        r.addProperty("end_line", s.endLine());
        r.addProperty("source_id", s.id());
        r.addProperty("source_sha256", snapshot.hashes().get(s.file()));
        if (s.test()) r.addProperty("test", true);
        if (s.entry()) {
            r.addProperty("entry_point", true);
            if (s.summary() != null && !s.summary().isBlank()) r.addProperty("summary", s.summary());
        }
        Description description = snapshot.description(s.id());
        if (description != null && !description.summary().isEmpty()) {
            r.addProperty("derived_summary", description.summary());
        }
        return r;
    }
}
