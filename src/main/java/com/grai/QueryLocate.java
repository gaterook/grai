package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.grai.Model.Description;
import com.grai.Model.Reader;
import com.grai.Model.Search;
import com.grai.Model.Symbol;
import com.grai.Queries.Reply;
import com.grai.QueryGraph.Edge;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.function.Predicate;

/** Find a small set of possible edit points. Only source-backed declarations can be anchors. */
final class QueryLocate {
    // The function words of the description normalizer in behavior.rs, except by and from, which
    // name identifier parts such as findById and fromJson. Not is prose here: a literal that
    // contains the whole query, such as "Order not found", still matches.
    private static final Set<String> FILLER = Set.of("a", "an", "the", "of", "for", "in", "to", "and", "or", "is",
            "how", "where", "do", "i", "should", "can", "we", "please", "find", "would", "with", "this",
            "on", "at", "it", "are", "does", "when", "what", "which", "that", "not", "if", "be", "been", "was",
            "will", "has", "have", "there", "they", "them", "their", "its", "already", "someone", "else", "s");
    private final String raw;
    private final String query;
    private final List<String> terms;
    private final boolean testIntent;

    private QueryLocate(String request) {
        raw = request;
        query = fold(request);
        terms = QuerySearch.SEPARATOR.splitAsStream(raw).filter(t -> !t.isBlank())
                .map(QueryLocate::fold).filter(t -> !FILLER.contains(t)).distinct().limit(24).toList();
        testIntent = terms.stream().anyMatch(t -> t.equals("test") || t.equals("tests") || t.equals("testing")
                || t.equals("junit") || t.equals("jest") || t.equals("vitest") || t.equals("spec"));
    }

    private static String fold(String value) { return value.toLowerCase(Locale.ROOT); }

    /** Count a term only once across overlapping evidence such as a type name and its file name.
     * Text keeps its case: a term must start an identifier part or a word, as in search. */
    private int mask(String text) {
        String lower = fold(text);
        QuerySearch.Parts parts = null;
        int bits = 0;
        for (int i = 0; i < terms.size(); i++) {
            if (!lower.contains(terms.get(i))) continue;
            if (parts == null) parts = QuerySearch.Parts.of(text);
            if (parts.has(terms.get(i))) bits |= 1 << i;
        }
        return bits;
    }

    private record Hit(Symbol symbol, int score, int ftsRank, boolean strong, List<String> signals, boolean exact) {}
    private static final Comparator<Hit> BEST = Comparator.comparingInt(Hit::score).reversed()
            .thenComparingInt(Hit::ftsRank).thenComparing(Hit::symbol, QueryGraph.ORDER);
    /** The best hits in order, all matching candidates, the exact ones among them, and whether any is strong. */
    private record Found(List<Hit> top, int matches, int exact, boolean strong) {}

    static void run(QueryGraph graph, QueryInput in, Reply out, Reader reader, Search search, JsonObject behavior) {
        String mode = in.str("mode", "auto");
        boolean tests = in.bool("include_tests", true);
        int limit = in.num("limit", 3);
        String path = in.str("path_prefix", "");
        String prefix = path.isEmpty() ? "" : QuerySearch.path(path);
        out.limitations.add("static_relationships_only");
        if (mode.equals("behavior")) {
            // No identifier, file content or lexical index can add candidates to this branch.
            out.value.addProperty("strategy", "behavior");
            QueryBehavior.locate(graph, out, behavior, prefix, tests, limit);
            return;
        }
        if (behavior != null && !mode.equals("code")) {
            new QueryLocate(in.str("query", "")).auto(graph, out, reader, search, behavior, prefix, tests, limit);
            return;
        }
        out.value.addProperty("strategy", "code");
        new QueryLocate(in.str("query", "")).locate(graph, out, reader, search, prefix, tests, limit);
    }

    private void locate(QueryGraph graph, Reply out, Reader reader, Search search, String prefix, boolean tests, int limit) {
        Found found = find(graph, out, reader, search, prefix, tests, limit);
        if (!found.strong() && found.matches() > 0) out.limitations.add("partial_intent_match");
        out.value.addProperty("matches", found.matches());
        out.truncated = found.matches() > limit;
        var listed = new HashSet<String>();
        for (Hit hit : found.top()) render(graph, out, hit, tests, limit, listed);
    }

    /** Exact code matches come first and descriptions next. While descriptions cover only part of
     * the project, strong code matches fill the page. Without a usable description, as in code mode. */
    private void auto(QueryGraph graph, Reply out, Reader reader, Search search, JsonObject ranking,
                      String prefix, boolean tests, int limit) {
        Found code = find(graph, out, reader, search, prefix, tests, 2 * limit);
        var listed = new HashSet<String>();
        for (Hit hit : code.top()) {
            if (hit.exact() && out.rows.size() < limit) render(graph, out, hit, tests, limit, listed);
        }
        int exact = out.rows.size();
        QueryBehavior.Grounded grounded = QueryBehavior.ground(graph, out, ranking, prefix, tests, limit, listed);
        long matches = code.exact() + grounded.matches();
        // An exact match left off a full page counts once, even when a description names it too.
        for (Hit hit : code.top()) {
            if (hit.exact() && grounded.hidden().contains(hit.symbol().id())) matches--;
        }
        // A page of exact matches leaves no room to check any description.
        if (grounded.valid() == 0 && exact < limit) {
            out.limitations.add("no_behavior_match");
            if (!code.strong() && code.matches() > 0) out.limitations.add("partial_intent_match");
            for (Hit hit : code.top()) {
                if (!hit.exact() && out.rows.size() < limit) render(graph, out, hit, tests, limit, listed);
            }
            matches = code.matches();
        } else if (QueryBehavior.partial(ranking) && code.strong()) {
            var extra = new ArrayList<Hit>();
            int repeated = 0;
            for (Hit hit : code.top()) {
                if (hit.exact()) continue;
                String id = hit.symbol().id();
                // Count each edit point once, even when a description row lists it or a full page left it out.
                if (listed.contains(id) || grounded.hidden().contains(id)) repeated++;
                if (!listed.contains(id)) extra.add(hit);
            }
            matches += code.matches() - code.exact() - repeated;
            // The last description row gives its slot to a strong code match unless the code pass found it too.
            if (!extra.isEmpty() && out.rows.size() >= limit && out.rows.size() - exact >= 2) {
                String last = out.rows.get(out.rows.size() - 1).getAsJsonObject().get("id").getAsString();
                if (code.top().stream().noneMatch(hit -> hit.symbol().id().equals(last))) {
                    out.rows.remove(out.rows.size() - 1);
                    listed.remove(last);
                }
            }
            for (Hit hit : extra) {
                if (out.rows.size() < limit) render(graph, out, hit, tests, limit, listed);
            }
        }
        boolean described = false, coded = false;
        for (var row : out.rows) {
            if (row.getAsJsonObject().has("match_text")) described = true;
            else coded = true;
        }
        out.value.addProperty("strategy", described && coded ? "mixed" : described ? "behavior" : "code");
        out.value.addProperty("matches", matches);
        out.truncated = matches > out.rows.size();
    }

    private void render(QueryGraph graph, Reply out, Hit hit, boolean tests, int limit, Set<String> listed) {
        var row = anchor(graph, hit.symbol(), out.rows.size() + 1);
        row.addProperty("basis", hit.signals().getFirst());
        JsonArray signals = new JsonArray();
        hit.signals().forEach(signals::add);
        row.add("signals", signals);
        context(graph, hit.symbol(), out, tests, row, null);
        if (out.add(row, limit)) listed.add(hit.symbol().id());
    }

    private Found find(QueryGraph graph, Reply out, Reader reader, Search search, String prefix, boolean tests, int keep) {
        var ranks = new HashMap<String, Integer>();
        if (search != null) {
            try {
                var hits = search.find(raw, 5000);
                if (hits.size() >= 5000) out.limitations.add("full_text_candidate_limit");
                for (String id : hits) ranks.putIfAbsent(id, ranks.size() + 1);
            } catch (IOException unavailable) {
                out.limitations.add("full_text_unavailable");
            }
        }
        // Only the unique, resolved sites validated by QueryGraph can contribute a rationale.
        var reasons = new HashMap<String, Integer>();
        graph.forEachRationale((site, text) -> {
            int found = mask(text);
            if (found != 0) reasons.merge(site.owner(), found, (a, b) -> a | b);
        });
        var top = new PriorityQueue<>(keep, BEST.reversed());
        int matches = 0, exact = 0;
        boolean strong = false;
        boolean filename = (query.endsWith(".java") || QueryGraph.typescript(query))
                && graph.snapshot.hashes().keySet().stream()
                .anyMatch(file -> fold(file).equals(query) || fold(file).endsWith("/" + query));
        String last = null;
        int file = 0;
        byte[] bytes = null;
        for (Symbol s : graph.symbols.values()) {
            if (!tests && s.test()) continue;
            if (!prefix.isEmpty() && !s.file().equals(prefix) && !s.file().startsWith(prefix + "/")) continue;
            if (!editable(s) && !(filename && QueryGraph.module(s))) continue;
            if (filename && (!graph.outlineRoot(s)
                    || !(fold(s.file()).equals(query) || fold(s.file()).endsWith("/" + query)))) continue;
            if (!s.file().equals(last)) {
                last = s.file();
                file = mask(last);
                if (!filename) bytes = verified(graph, reader, last, out);
            }
            boolean named = filename && s.file().substring(s.file().lastIndexOf('/') + 1,
                    s.file().lastIndexOf('.')).equalsIgnoreCase(s.name());
            var hit = filename
                    ? new Hit(s, named ? 1 : 0, 0, true, List.of("file"), named)
                    : match(graph, s, file, bytes, ranks.getOrDefault(s.id(), Integer.MAX_VALUE),
                            reasons.getOrDefault(s.id(), 0));
            if (hit == null || strong && !hit.strong()) continue;
            // Retain weaker suggestions only when nothing covers two thirds of the intent.
            if (!strong && hit.strong()) {
                strong = true;
                top.clear();
                matches = 0;
            }
            matches++;
            if (hit.exact()) exact++;
            top.add(hit);
            if (top.size() > keep) top.remove();
        }
        return new Found(top.stream().sorted(BEST).toList(), matches, exact, strong);
    }

    static JsonObject anchor(QueryGraph graph, Symbol s, int rank) {
        JsonObject row = graph.staticSymbol(s);
        row.remove("summary");
        row.addProperty("map", ".grai/src/" + s.file() + ".grai");
        row.addProperty("rank", rank);
        Description description = graph.snapshot.description(s.id());
        if (description != null && !description.summary().isBlank()) {
            row.addProperty("derived_summary", description.summary());
        }
        return row;
    }

    static boolean editable(Symbol s) {
        return (!s.name().startsWith("<") || initializer(s))
                && (s.summary() == null || !s.summary().startsWith("Synthetic record accessor."));
    }

    /** An initializer block of a named type. A double-brace initializer belongs to the declaration that creates it. */
    static boolean initializer(Symbol s) {
        return s.kind().equals("method") && (s.name().equals("<clinit>") || s.name().equals("<initializer>"))
                && !s.signature().contains("<anonymous>@");
    }

    /** The nearest editable declaration that is or contains s, such as the method that creates an anonymous class. */
    static Symbol anchorOf(QueryGraph graph, Symbol s) {
        while (s != null && !editable(s)) s = graph.symbols.get(s.parent());
        return s;
    }

    private static byte[] verified(QueryGraph graph, Reader reader, String file, Reply out) {
        if (reader != null) {
            try {
                byte[] bytes = reader.read(file);
                if (bytes != null && Queries.sha256(bytes).equals(graph.snapshot.hashes().get(file))) return bytes;
                out.limitations.add("source_changed");
            } catch (IOException unavailable) {
                out.limitations.add("source_unavailable");
            }
        } else {
            out.limitations.add("source_unavailable");
        }
        return null;
    }

    private Hit match(QueryGraph graph, Symbol s, int file, byte[] bytes, int fts, int rationale) {
        boolean signature = s.signature().equals(raw) || s.id().equals(raw);
        boolean identifier = s.name().equalsIgnoreCase(raw) || QueryGraph.alias(s, raw);
        int name = mask(s.name());
        Symbol parent = graph.symbols.get(s.parent());
        int owner = parent == null || QueryGraph.module(parent) ? 0 : mask(parent.name());
        Description d = graph.snapshot.description(s.id());
        int summary = d == null ? 0 : mask(d.summary());
        int literals = bytes == null ? 0 : literals(graph, s, bytes);
        boolean exactLiteral = (literals & EXACT) != 0;
        boolean literalPhrase = (literals & PHRASE) != 0;
        literals &= ~(EXACT | PHRASE);
        int covered = name | owner | file | literals | summary | rationale;
        if (!signature && !identifier && !literalPhrase) {
            if (covered == 0 || Integer.bitCount(covered) * 3 < terms.size()) return null;
            // A class or file name alone must not produce one hit per method in that file.
            if ((name | literals | summary | rationale) == 0 && !s.kind().equals("type")) return null;
        }
        boolean strong = signature || identifier || literalPhrase || Integer.bitCount(covered) * 3 >= terms.size() * 2;
        var signals = new ArrayList<String>();
        if (signature) signals.add("exact_signature");
        else if (identifier) signals.add("identifier");
        if (literalPhrase) signals.add("literal");
        if (name != 0) signals.add("identifier_parts");
        if (literals != 0 && !literalPhrase) signals.add("literal");
        if (summary != 0) signals.add("derived_summary");
        if (rationale != 0) signals.add("derived_rationale");
        if (owner != 0 && name == 0) signals.add("owner");
        if (file != 0) signals.add("file");
        // A lexical match is required even for an FTS hit. Its body can include comments.
        int score = (signature ? 20000 : identifier ? 15000 : exactLiteral ? 10000 : literalPhrase && terms.size() > 1 ? 5000 : 0)
                + 100 * Integer.bitCount(covered) + 24 * Integer.bitCount(name)
                + 18 * Integer.bitCount(literals) + 14 * Integer.bitCount(summary)
                + 12 * Integer.bitCount(rationale) + 3 * Integer.bitCount(owner);
        // Prefer production anchors even when broad integration tests repeat several literals.
        // Explicit test searches and exact test identifiers remain discoverable.
        if (s.test() && !testIntent) score -= signature || identifier ? 35 : 15000;
        if (s.kind().equals("method") && (name | literals | summary | rationale) != 0) score += 4;
        if (s.kind().equals("type") && name != 0) score += 6;
        boolean exact = signature || identifier || exactLiteral && (!s.test() || testIntent);
        return new Hit(s, score, fts, strong, signals, exact);
    }

    private static final int EXACT = 1 << 30;
    private static final int PHRASE = 1 << 29;

    /** Match quoted strings within a declaration without returning their contents or matching comments. */
    private int literals(QueryGraph graph, Symbol s, byte[] bytes) {
        int end = s.endByte();
        if (s.startByte() < 0 || end > bytes.length) return 0;
        // Do not give a class credit for every string in its methods or nested types.
        // Ordered member spans let the outer scan jump over those bytes in constant time.
        List<Symbol> members = graph.children.getOrDefault(s.id(), List.of());
        boolean ts = QueryGraph.typescript(s.file());
        int found = 0, member = 0;
        for (int i = s.startByte(); i < end;) {
            while (member < members.size() && members.get(member).startByte() <= i) {
                Symbol child = members.get(member++);
                if (editable(child)) i = Math.max(i, child.endByte());
            }
            if (i >= end) break;
            byte c = bytes[i++];
            if (c == '/' && i < end && bytes[i] == '/') {
                while (i < end && bytes[i] != '\n' && bytes[i] != '\r') i++;
            } else if (c == '/' && i < end && bytes[i] == '*') {
                i++;
                while (i + 1 < end && (bytes[i] != '*' || bytes[i + 1] != '/')) i++;
                i += 2;
            } else if (c == '"' || c == '\'' || ts && c == '`') {
                boolean block = !ts && c == '"' && i + 1 < end && bytes[i] == '"' && bytes[i + 1] == '"';
                if (block) i += 2;
                int from = i;
                while (i < end) {
                    if (bytes[i] == '\\') {
                        i += 2;
                    } else if (bytes[i] == c && (!block || i + 2 < end && bytes[i + 1] == c && bytes[i + 2] == c)) {
                        if (c == '"' || ts) {
                            String text = new String(bytes, from, i - from, StandardCharsets.UTF_8);
                            String value = fold(text);
                            found |= mask(text);
                            if (value.equals(query)) found |= EXACT | PHRASE;
                            else if (phrase(value)) found |= PHRASE;
                        }
                        i += block ? 3 : 1;
                        break;
                    } else i++;
                }
            }
        }
        return found;
    }

    /** The whole query, at least three characters long, starts a word of the literal. In a script
     * written without spaces, any character can start a word, and a shorter query can be one. */
    private boolean phrase(String value) {
        if (query.length() < QuerySearch.PARTIAL && !QuerySearch.unspaced(query)) return false;
        for (int i = value.indexOf(query); i >= 0; i = value.indexOf(query, i + 1)) {
            if (i == 0 || !Character.isLetterOrDigit(value.codePointBefore(i))
                    || QuerySearch.unspaced(value.codePointAt(i)) || QuerySearch.unspaced(value.codePointBefore(i))) {
                return true;
            }
        }
        return false;
    }

    private record Link(Symbol symbol, Edge edge, Link via, int priority) {
        String resolution() {
            return via != null && !via.edge().site().resolution().equals("resolved")
                    ? via.edge().site().resolution() : edge.site().resolution();
        }
    }

    static void behaviorContext(QueryGraph graph, Symbol s, Reply out, boolean tests, JsonObject row, Edge match) {
        new QueryLocate("").context(graph, s, out, tests, row, match);
    }

    private void context(QueryGraph graph, Symbol s, Reply out, boolean tests, JsonObject row, Edge match) {
        var callers = new ArrayList<Link>();
        var dependencies = new ArrayList<Link>();
        var references = new ArrayList<Link>();
        if (match != null) dependencies.add(new Link(match.target(), match, null, Integer.MAX_VALUE));
        collect(graph, s, out, tests, true, callers, references, null, false);
        collect(graph, s, out, tests, false, dependencies, references, null, false);
        // Callers of an overridden declaration may reach this implementation. They rank below direct links.
        if (callers.size() < 2 || tests && references.size() < 2) {
            collect(graph, s, out, tests, true, callers, references, null, true);
        }
        if (tests && references.size() < 2) {
            for (Link caller : callers) {
                collect(graph, caller.symbol(), out, true, true, null, references, caller, false);
            }
        }
        row.add("callers", links(graph, callers));
        row.add("dependencies", links(graph, dependencies));
        row.add("tests", links(graph, references));
    }

    private void collect(QueryGraph graph, Symbol symbol, Reply out, boolean tests, boolean incoming,
                         List<Link> code, List<Link> references, Link via, boolean dispatch) {
        int[] visited = {0};
        Predicate<Edge> visit = edge -> {
            if (++visited[0] > 256) {
                out.limitations.add("locate_context_limit");
                return false;
            }
            if (!edge.isCall() || !edge.traversable()) return true;
            Symbol other = incoming ? edge.owner() : edge.target();
            if (other.equals(symbol) || !tests && other.test()) return true;
            List<Link> group = other.test() && incoming ? references : code;
            if (group == null) return true;
            String reason = graph.rationale(edge);
            boolean resolved = edge.site().resolution().equals("resolved")
                    && (via == null || via.resolution().equals("resolved"));
            // A possible link never displaces a direct one at the same distance.
            boolean possible = edge.possible() || via != null && via.edge().possible();
            int priority = (via == null ? 100 : 0) + (resolved ? 50 : 0) - (possible ? 150 : 0)
                    + Integer.bitCount(mask(other.name())) + (reason == null ? 0 : 1 + Integer.bitCount(mask(reason)));
            var link = new Link(other, edge, via, priority);
            for (int i = 0; i < group.size(); i++) {
                Link existing = group.get(i);
                if (!existing.symbol().equals(other)) continue;
                if (existing.priority() >= priority) return true;
                group.remove(i);
                break;
            }
            group.add(link);
            group.sort(Comparator.comparingInt(Link::priority).reversed());
            if (group.size() > 2) group.removeLast();
            return true;
        };
        // The direct pass has already seen the callers of symbol itself. Walking them again would
        // spend the reply's budget once more for every hot method, past the cap of 256 edges.
        if (dispatch) graph.possibleCallers(symbol, out.budget, visit);
        else graph.walk(symbol, incoming, false, out.budget, visit);
    }

    private static JsonArray links(QueryGraph graph, List<Link> group) {
        var array = new JsonArray();
        for (Link link : group) {
            var row = new JsonObject();
            var other = link.symbol();
            row.addProperty("symbol", other.signature());
            row.addProperty("file", other.file());
            row.addProperty("line", other.startLine());
            row.addProperty("call_line", link.edge().site().line());
            row.addProperty("resolution", link.resolution());
            if (link.via() != null) row.addProperty("via", link.via().symbol().signature());
            String rationale = graph.rationale(link.edge());
            if (rationale != null) row.addProperty("derived_rationale", rationale);
            Edge possible = link.edge().possible() ? link.edge()
                    : link.via() != null && link.via().edge().possible() ? link.via().edge() : null;
            if (possible != null) {
                row.addProperty("binding", "possible_dispatch");
                Symbol declared = graph.symbols.get(possible.site().target());
                if (declared != null) row.addProperty("declared_target", declared.signature());
            }
            array.add(row);
        }
        return array;
    }
}
