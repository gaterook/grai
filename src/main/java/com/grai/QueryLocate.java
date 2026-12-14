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
import java.util.List;
import java.util.Locale;
import java.util.PriorityQueue;
import java.util.Set;

/** Find a small set of possible edit points. Only source-backed declarations can be anchors. */
final class QueryLocate {
    private static final Set<String> FILLER = Set.of("a", "an", "the", "of", "for", "in", "to", "and", "or", "is",
            "how", "where", "do", "i", "should", "can", "we", "please", "find", "would", "with", "this");
    private final String raw;
    private final String query;
    private final List<String> terms;
    private final boolean testIntent;

    private QueryLocate(String request) {
        raw = request;
        query = fold(request);
        terms = QuerySearch.SEPARATOR.splitAsStream(raw).filter(t -> !t.isBlank())
                .map(QueryLocate::fold).filter(t -> !FILLER.contains(t)).distinct().limit(24).toList();
        testIntent = terms.stream().anyMatch(t -> t.equals("test") || t.equals("tests") || t.equals("testing") || t.equals("junit"));
    }

    private static String fold(String value) { return value.toLowerCase(Locale.ROOT); }

    /** Count a term only once across overlapping evidence such as a type name and its file name. */
    private int mask(String lower) {
        int bits = 0;
        for (int i = 0; i < terms.size(); i++) {
            if (lower.contains(terms.get(i))) bits |= 1 << i;
        }
        return bits;
    }

    private record Hit(Symbol symbol, int score, int ftsRank, boolean strong, List<String> signals) {}
    private static final Comparator<Hit> BEST = Comparator.comparingInt(Hit::score).reversed()
            .thenComparingInt(Hit::ftsRank).thenComparing(Hit::symbol, QueryGraph.ORDER);

    static void run(QueryGraph graph, QueryInput in, Reply out, Reader reader, Search search, JsonObject behavior) {
        String mode = in.str("mode", "auto");
        boolean tests = in.bool("include_tests", true);
        int limit = in.num("limit", 3);
        String path = in.str("path_prefix", "");
        String prefix = path.isEmpty() ? "" : QuerySearch.path(path);
        out.limitations.add("static_relationships_only");
        if (mode.equals("behavior") || behavior != null && !mode.equals("code")) {
            // No identifier, file content or lexical index can add candidates to this branch.
            out.value.addProperty("strategy", "behavior");
            QueryBehavior.locate(graph, out, behavior, prefix, tests, limit);
            return;
        }
        out.value.addProperty("strategy", "code");
        new QueryLocate(in.str("query", "")).locate(graph, out, reader, search, prefix, tests, limit);
    }

    private void locate(QueryGraph graph, Reply out, Reader reader, Search search, String prefix, boolean tests, int limit) {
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
            int found = mask(fold(text));
            if (found != 0) reasons.merge(site.owner(), found, (a, b) -> a | b);
        });
        var top = new PriorityQueue<>(limit, BEST.reversed());
        int matches = 0;
        boolean strong = false;
        boolean filename = query.endsWith(".java") && graph.snapshot.hashes().keySet().stream()
                .anyMatch(file -> fold(file).equals(query) || fold(file).endsWith("/" + query));
        String last = null;
        int file = 0;
        byte[] bytes = null;
        for (Symbol s : graph.symbols.values()) {
            if (!tests && s.test()) continue;
            if (!prefix.isEmpty() && !s.file().equals(prefix) && !s.file().startsWith(prefix + "/")) continue;
            if (!editable(s)) continue;
            if (filename && (!s.kind().equals("type") || !s.parent().isEmpty()
                    || !(fold(s.file()).equals(query) || fold(s.file()).endsWith("/" + query)))) continue;
            if (!s.file().equals(last)) {
                last = s.file();
                file = mask(fold(last));
                if (!filename) bytes = verified(graph, reader, last, out);
            }
            var hit = filename
                    ? new Hit(s, fold(s.file()).endsWith("/" + fold(s.name()) + ".java")
                            || s.file().equalsIgnoreCase(s.name() + ".java") ? 1 : 0, 0, true, List.of("file"))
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
            top.add(hit);
            if (top.size() > limit) top.remove();
        }
        if (!strong && matches > 0) out.limitations.add("partial_intent_match");
        out.value.addProperty("matches", matches);
        out.truncated = matches > limit;
        int rank = 0;
        for (Hit hit : top.stream().sorted(BEST).toList()) {
            var row = anchor(graph, hit.symbol(), ++rank);
            row.addProperty("basis", hit.signals().getFirst());
            JsonArray signals = new JsonArray();
            hit.signals().forEach(signals::add);
            row.add("signals", signals);
            context(graph, hit.symbol(), out, tests, row, null);
            out.add(row, limit);
        }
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
        return !s.name().startsWith("<") && (s.summary() == null || !s.summary().startsWith("Synthetic record accessor."));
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
        int name = mask(fold(s.name()));
        Symbol parent = graph.symbols.get(s.parent());
        int owner = parent == null ? 0 : mask(fold(parent.name()));
        Description d = graph.snapshot.description(s.id());
        int summary = d == null ? 0 : mask(fold(d.summary()));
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
        return new Hit(s, score, fts, strong, signals);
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
            } else if (c == '"' || c == '\'') {
                boolean block = c == '"' && i + 1 < end && bytes[i] == '"' && bytes[i + 1] == '"';
                if (block) i += 2;
                int from = i;
                while (i < end) {
                    if (bytes[i] == '\\') {
                        i += 2;
                    } else if (bytes[i] == c && (!block || i + 2 < end && bytes[i + 1] == c && bytes[i + 2] == c)) {
                        if (c == '"') {
                            String value = fold(new String(bytes, from, i - from, StandardCharsets.UTF_8));
                            found |= mask(value);
                            if (value.equals(query)) found |= EXACT | PHRASE;
                            else if (value.contains(query)) found |= PHRASE;
                        }
                        i += block ? 3 : 1;
                        break;
                    } else i++;
                }
            }
        }
        return found;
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
        collect(graph, s, out, tests, true, callers, references, null);
        collect(graph, s, out, tests, false, dependencies, references, null);
        if (tests && references.size() < 2) {
            for (Link caller : callers) {
                collect(graph, caller.symbol(), out, true, true, null, references, caller);
            }
        }
        row.add("callers", links(graph, callers));
        row.add("dependencies", links(graph, dependencies));
        row.add("tests", links(graph, references));
    }

    private void collect(QueryGraph graph, Symbol symbol, Reply out, boolean tests, boolean incoming,
                         List<Link> code, List<Link> references, Link via) {
        int[] visited = {0};
        graph.walk(symbol, incoming, false, out.budget, edge -> {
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
            int priority = (via == null ? 100 : 0) + (resolved ? 50 : 0)
                    + Integer.bitCount(mask(fold(other.name()))) + (reason == null ? 0 : 1 + Integer.bitCount(mask(fold(reason))));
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
        });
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
            array.add(row);
        }
        return array;
    }
}
