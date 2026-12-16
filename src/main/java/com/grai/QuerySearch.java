package com.grai;

import com.google.gson.JsonObject;
import com.grai.Model.Description;
import com.grai.Model.Search;
import com.grai.Model.Symbol;
import com.grai.Queries.Reply;
import com.grai.QueryGraph.Edge;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.regex.Pattern;

final class QuerySearch {
    private QuerySearch() {}

    static String path(String raw) {
        String file = raw.endsWith("/") ? raw.substring(0, raw.length() - 1) : raw;
        if (file.isBlank() || file.contains("\\") || file.contains(":") || file.chars().anyMatch(Character::isISOControl)
                || Arrays.stream(file.split("/", -1)).anyMatch(p -> p.isEmpty() || p.equals(".") || p.equals("..") || p.equals(".grai"))) {
            throw new IllegalArgumentException("Expected a relative source path.");
        }
        return file;
    }

    private static boolean under(String path, String prefix) {
        return prefix.isEmpty() || path.equals(prefix) || path.startsWith(prefix + "/");
    }

    private static String packageName(QueryGraph graph, Symbol s) {
        if (QueryGraph.typescript(s.file())) {
            int slash = s.file().lastIndexOf('/');
            return slash < 0 ? "" : s.file().substring(0, slash).replace('/', '.');
        }
        while (graph.symbols.containsKey(s.parent())) s = graph.symbols.get(s.parent());
        int i = s.signature().lastIndexOf('.');
        return i < 0 ? "" : s.signature().substring(0, i);
    }

    // Keep these boundaries in sync with split_identifiers in store.rs.
    static final Pattern SEPARATOR = Pattern.compile("(?<=\\p{Ll})(?=\\p{Lu})|(?<=\\p{Lu})(?=\\p{Lu}\\p{Ll})"
            + "|(?<=\\p{L})(?=\\p{N})|(?<=\\p{N})(?=\\p{L})|[^\\p{L}\\p{N}]+");

    private static String fold(String text) { return text.toLowerCase(Locale.ROOT); }

    /** Shorter terms must equal an identifier part, and shorter queries never match inside a word. */
    static final int PARTIAL = 3;

    /** Scripts written without spaces between words. Their text shows no word starts, and one or two
     * characters often make a whole word, so a term may match at any of their characters. */
    private static final Set<Character.UnicodeScript> UNSPACED = Set.of(Character.UnicodeScript.HAN,
            Character.UnicodeScript.HIRAGANA, Character.UnicodeScript.KATAKANA, Character.UnicodeScript.BOPOMOFO,
            Character.UnicodeScript.THAI, Character.UnicodeScript.LAO, Character.UnicodeScript.KHMER,
            Character.UnicodeScript.MYANMAR, Character.UnicodeScript.TIBETAN);

    static boolean unspaced(int codePoint) {
        // No character of these scripts lies below U+02EA, so Latin text skips the table lookup.
        return codePoint >= 0x02EA && UNSPACED.contains(Character.UnicodeScript.of(codePoint));
    }

    static boolean unspaced(String text) {
        return text.codePoints().anyMatch(QuerySearch::unspaced);
    }

    /** The folded identifier parts of a text, joined, with every offset where a part starts or ends.
     * Each character of a script written without spaces is a part of its own. */
    record Parts(String joined, BitSet bounds) {
        static Parts of(String text) {
            var joined = new StringBuilder();
            var bounds = new BitSet();
            for (String part : SEPARATOR.split(text)) {
                int from = 0;
                for (int i = 0, next; i < part.length(); i = next) {
                    int codePoint = part.codePointAt(i);
                    next = i + Character.charCount(codePoint);
                    if (!unspaced(codePoint)) continue;
                    add(joined, bounds, part.substring(from, i));
                    add(joined, bounds, part.substring(i, next));
                    from = next;
                }
                add(joined, bounds, part.substring(from));
            }
            return new Parts(joined.toString(), bounds);
        }

        private static void add(StringBuilder joined, BitSet bounds, String part) {
            if (part.isEmpty()) return;
            bounds.set(joined.length());
            joined.append(fold(part));
            bounds.set(joined.length());
        }

        /** True when a part starts with term. A short term must also end the part or precede its final s. */
        boolean has(String term) {
            if (term.isEmpty()) return false;
            for (int i = joined.indexOf(term); i >= 0; i = joined.indexOf(term, i + 1)) {
                if (!bounds.get(i)) continue;
                int end = i + term.length();
                if (term.length() >= PARTIAL || bounds.get(end)
                        || end < joined.length() && joined.charAt(end) == 's' && bounds.get(end + 1)) return true;
            }
            return false;
        }
    }

    private record Hit(Symbol symbol, String kind, String label, Edge call, int priority,
                       String basis, int ftsRank) {}

    /** Fields keep their case so that camelCase boundaries survive. The substring test is a cheap filter. */
    private static boolean covered(List<String> terms, String... fields) {
        outer: for (String term : terms) {
            for (String field : fields) {
                if (fold(field).contains(term) && Parts.of(field).has(term)) continue outer;
            }
            return false;
        }
        return true;
    }

    private static boolean initials(String name, String raw) {
        if (raw.length() < 2 || raw.length() > 8 || !Character.isUpperCase(raw.charAt(1))) return false;
        int i = 0;
        for (String part : SEPARATOR.split(name)) {
            if (part.isEmpty()) continue;
            if (i >= raw.length() || part.charAt(0) != raw.charAt(i++)) return false;
        }
        return i == raw.length();
    }

    private static boolean endsWithTerms(String label, List<String> terms) {
        String[] parts = SEPARATOR.split(label);
        int first = parts.length - terms.size();
        if (first < 0) return false;
        for (int i = 0; i < terms.size(); i++) {
            if (!parts[first + i].equalsIgnoreCase(terms.get(i))) return false;
        }
        return true;
    }

    /** Names and tokens are matched locally even if no model or full text index is available. */
    private static Hit match(String raw, String query, List<String> terms, Symbol symbol,
                             String kind, String label, Edge call, int fts, String derived) {
        boolean declaration = call == null && symbol.kind().equals(kind);
        String name = declaration ? symbol.name() : label;
        String lower = fold(name);
        if (label.equals(raw) || declaration && symbol.id().equals(raw)) {
            return new Hit(symbol, kind, label, call, 7, "exact_signature", fts);
        }
        if (lower.equals(query) || declaration && QueryGraph.alias(symbol, raw)) {
            return new Hit(symbol, kind, label, call, 6, "identifier", fts);
        }
        if (lower.startsWith(query)) return new Hit(symbol, kind, label, call, 4, "prefix", fts);
        String signature = declaration ? fold(label) : lower;
        // One or two characters can make a whole word in a script written without spaces.
        boolean words = query.length() >= PARTIAL || unspaced(query);
        if (words && (lower.contains(query) || signature.contains(query))) {
            return new Hit(symbol, kind, label, call, 3, "substring", fts);
        }
        if (declaration && initials(name, raw)) {
            return new Hit(symbol, kind, label, call, 5, "initials", fts);
        }
        boolean compound = terms.size() > 1;
        if (!terms.isEmpty() && covered(terms, name)) {
            return new Hit(symbol, kind, label, call, endsWithTerms(name, terms) ? 5 : 3, "identifier_parts", fts);
        }
        if (compound && declaration && covered(terms, label)) {
            int params = label.indexOf('(');
            boolean qualified = endsWithTerms(params < 0 ? label : label.substring(0, params), terms);
            return new Hit(symbol, kind, label, call, qualified ? 5 : 2, "signature_parts", fts);
        }
        String file = declaration ? symbol.file() : "";
        String summary = declaration && symbol.summary() != null ? symbol.summary() : "";
        if (words && (fold(file).contains(query) || fold(summary).contains(query))
                || compound && covered(terms, label, file, summary)) {
            return new Hit(symbol, kind, label, call, 1, "path_or_summary", fts);
        }
        if (derived != null && (words && fold(derived).contains(query)
                || compound && covered(terms, label, file, summary, derived))) {
            String basis = call == null ? "derived_summary" : "derived_rationale";
            return new Hit(symbol, kind, label, call, 1, basis, fts);
        }
        return fts == 0 ? null : new Hit(symbol, kind, label, call, 0, "full_text", fts);
    }

    static void search(QueryGraph graph, QueryInput in, Reply out, Search search) throws IOException {
        String raw = in.str("query", "");
        String query = fold(raw);
        String requested = in.str("path_prefix", "");
        String prefix = requested.isEmpty() ? "" : path(requested);
        boolean tests = in.bool("include_tests", true);
        Predicate<Symbol> allowed = s -> (tests || !s.test()) && under(s.file(), prefix);
        Set<String> kinds = in.kinds();
        int limit = in.num("limit", 10);
        List<String> terms = SEPARATOR.splitAsStream(raw).filter(t -> !t.isBlank())
                .map(QuerySearch::fold).distinct().limit(24).toList();
        Map<String, Integer> ranks = new HashMap<>();
        int candidates = 5000;
        if (!terms.isEmpty() && search != null) {
            try {
                List<String> hits = search.find(raw, candidates);
                if (hits.size() >= candidates) out.limitations.add("full_text_candidate_limit");
                for (String id : hits) {
                    Symbol sym = graph.symbols.get(id);
                    if (sym != null && allowed.test(sym)
                            && (kinds.isEmpty() || kinds.contains(sym.kind()))) {
                        ranks.putIfAbsent(id, ranks.size() + 1);
                    }
                }
            } catch (IOException unavailable) {
                out.limitations.add("full_text_unavailable");
            }
        }
        List<Hit> found = new ArrayList<>();
        Set<String> groups = new HashSet<>();
        for (Symbol s : graph.symbols.values()) {
            if (!allowed.test(s)) continue;
            if (kinds.isEmpty() || kinds.contains(s.kind())) {
                Description description = graph.snapshot.description(s.id());
                Hit match = match(raw, query, terms, s, s.kind(), s.signature(), null,
                        ranks.getOrDefault(s.id(), 0), description == null ? null : description.summary());
                if (match != null) found.add(match);
            }
            if (kinds.contains("file") && groups.add("file:" + s.file())) {
                Hit match = match(raw, query, terms, s, "file", s.file(), null, 0, null);
                if (match != null) found.add(match);
            }
            if (kinds.contains("package") && s.kind().equals("type")) {
                String pkg = packageName(graph, s);
                if (groups.add("package:" + pkg)) {
                    Hit match = match(raw, query, terms, s, "package", pkg, null, 0, null);
                    if (match != null) found.add(match);
                }
            }
            if (kinds.contains("call") && !out.budget.exhausted) {
                graph.walk(s, false, false, out.budget, e -> {
                    if (!e.isCall() || !tests && e.target() != null && e.target().test()) return true;
                    String label = e.target() == null ? e.site().name() : e.target().signature();
                    Hit match = match(raw, query, terms, s, "call", label, e, 0, graph.rationale(e));
                    if (match != null) found.add(match);
                    return true;
                });
            }
        }
        // Lexical tiers are ties, not ordinal ranks. Break them with filtered
        // BM25 relevance and use the file order only for deterministic ties.
        found.sort(Comparator.comparingInt(Hit::priority).reversed()
                .thenComparingInt(h -> h.ftsRank() == 0 ? Integer.MAX_VALUE : h.ftsRank())
                .thenComparing(Hit::symbol, QueryGraph.ORDER));
        out.value.addProperty("matches", found.size());
        int rank = 0;
        for (Hit hit : found) {
            JsonObject row;
            if (hit.call() != null) {
                row = graph.edge(hit.call());
                row.addProperty("id", hit.symbol().id() + ":" + hit.call().site().startByte()
                        + ":" + hit.call().site().endByte());
                row.addProperty("kind", "call");
                row.addProperty("symbol", hit.label());
            } else if (hit.kind().equals("file") || hit.kind().equals("package")) {
                row = group(hit.kind(), hit.label());
            } else {
                row = graph.symbol(hit.symbol());
                if (in.bool("include_neighbors", false)) {
                    row.add("neighbors", Queries.neighbors(graph, hit.symbol(), out, 3, allowed, false));
                }
            }
            row.addProperty("basis", hit.basis());
            if (hit.ftsRank() != 0) row.addProperty("full_text_rank", hit.ftsRank());
            row.addProperty("rank", ++rank);
            if (!out.add(row, limit)) break;
        }
    }

    private static JsonObject group(String kind, String label) {
        JsonObject result = new JsonObject();
        result.addProperty("kind", kind);
        result.addProperty("symbol", label);
        result.addProperty("id", kind + ":" + label);
        result.addProperty("target", label);
        return result;
    }

    static void outline(QueryGraph graph, QueryInput in, Reply out) {
        String target = in.str("target", "");
        int depth = in.num("depth", 1);
        int limit = in.num("limit", 30);
        boolean file = graph.snapshot.hashes().containsKey(target);
        boolean directory = !target.isEmpty() && graph.snapshot.hashes().keySet().stream()
                .anyMatch(p -> p.startsWith(target.endsWith("/") ? target : target + "/"));
        String prefix = directory ? path(target) : target;
        if (!file && !directory && !target.isEmpty()) {
            List<Symbol> matches = graph.resolve(target).stream().filter(s -> s.kind().equals("type")).toList();
            if (matches.size() > 1) {
                out.ambiguous(graph, matches);
                return;
            }
            if (matches.size() == 1) {
                addMembers(graph, matches.getFirst(), depth, out, limit);
                return;
            }
        }
        Map<String, JsonObject> groups = new TreeMap<>();
        for (Symbol s : graph.symbols.values()) {
            if (!graph.outlineRoot(s)) continue;
            String pkg = packageName(graph, s);
            if (file || directory) {
                if (!under(s.file(), prefix)) continue;
            } else if (!(pkg.equals(prefix) || prefix.isEmpty() || pkg.startsWith(prefix + "."))) continue;
            if (depth == 1 && !file) {
                String group = directory || !target.isEmpty() ? s.file() : pkg;
                String kind = directory || !target.isEmpty() ? "file" : "package";
                if (group.isEmpty()) {
                    group = s.file();
                    kind = "file";
                }
                groups.putIfAbsent(group, group(kind, group));
                JsonObject summary = groups.get(group);
                String counter = s.kind().equals("type") ? "types" : "members";
                summary.addProperty(counter, summary.has(counter) ? summary.get(counter).getAsInt() + 1 : 1);
            } else {
                int childDepth = depth - (file ? 1 : 2);
                if (!out.add(graph.symbol(s), limit)) break;
                if (childDepth > 0) addMembers(graph, s, childDepth, out, limit);
            }
        }
        for (JsonObject group : groups.values()) if (!out.add(group, limit)) break;
        if (out.rows.isEmpty() && !target.isEmpty() && !file && !directory) out.error("target_not_found");
    }

    private static void addMembers(QueryGraph graph, Symbol root, int depth, Reply out, int limit) {
        for (Symbol child : graph.children.getOrDefault(root.id(), List.of())) {
            if (!out.add(graph.symbol(child), limit)) return;
            if (depth > 1) addMembers(graph, child, depth - 1, out, limit);
        }
    }
}
