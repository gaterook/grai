package com.gaterook.connectors.neo4j;

import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.neo4j.driver.Value;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The answer of {@code neo4j_explain}: Neo4j's plan of one statement, or its profile, in a bounded summary.
 *
 * <ul>
 *   <li>the operators in pre-order from the root, each with its depth, Neo4j's id, details, identifiers and
 *       estimated rows, and for a profile the rows, db hits, page cache hits and misses and time Neo4j reports;</li>
 *   <li>how often each operator occurs, the indexes the plan uses, the operators that scan every node of a label or
 *       every relationship of a type without one, the labels and relationship types it names;</li>
 *   <li>the query type Neo4j reports, its notifications, and totals over the whole plan;</li>
 *   <li>the plan as Neo4j sent it, only when it and the summary fit half the response size.</li>
 * </ul>
 *
 * <p>A deep or wide plan is cut: below {@value #MAX_DEPTH} levels, past {@value #MAX_CHILDREN} branches of one
 * operator, and past {@value #MAX_OPERATORS} operators or a quarter of the response size, a marker in the list says
 * how many operators it stands for. Totals count every operator. Everything in a plan is the server's: names and
 * texts are cut to the call's cell size and their invisible characters made visible ({@link OutputSanitizer}).
 * Labels, types and indexes are read from the operators' details, which Neo4j writes for people: what can't be read
 * there is left out, never guessed.
 */
final class Neo4jPlans {

  /** Levels below the root that are listed; the operators below them are a marker. */
  static final int MAX_DEPTH = 32;
  /** Branches listed of one operator; the rest are a marker. */
  static final int MAX_CHILDREN = 16;
  /** Operators listed in all. */
  static final int MAX_OPERATORS = 300;
  /** Plans deeper than this aren't sent as they came: JSON that deep is more than readers take. */
  static final int MAX_RAW_DEPTH = 100;
  static final int MAX_DETAILS = 1_000;
  static final int MAX_NAME = 200;
  static final int MAX_IDENTIFIERS = 32;
  static final int MAX_LISTED = 100;
  static final int MAX_NOTE = 500;
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  /** {@code RANGE INDEX p:Person(name) WHERE …}, {@code UNIQUE p:Person(id) WHERE …}. */
  private static final Pattern INDEX = Pattern.compile("^(?:([A-Z][A-Z_]*) INDEX|(UNIQUE)) (.*)$", Pattern.DOTALL);

  private Neo4jPlans() {}

  /** One operator of the plan, flattened in pre-order. */
  private record Node(Bolt.Plan plan, int depth, int parent, List<Integer> children) {}

  /** The answer for what an {@code EXPLAIN} or a {@code PROFILE} returned. */
  static ToolResult result(Bolt.Summary summary, boolean profiled, String database, Limits limits) {
    int cell = Math.max(16, limits.maxCellChars());
    long response = Math.max(1_024, limits.maxResponseBytes());
    ObjectNode out = F.objectNode().put("database", database).put("profiled", profiled);
    String type = summary.queryType();
    if (type == null) {
      out.putNull("queryType");
    } else {
      out.put("queryType", type);
    }
    out.put("statementType", Neo4jConnector.typeName(type));
    Bolt.Plan root = summary.plan();
    List<Node> nodes = root == null ? List.of() : flatten(root);
    if (root != null) {
      for (String key : List.of("version", "planner", "runtime", "runtime-version")) {
        String v = text(root.arguments().get(key));
        if (v != null && !v.isBlank()) {
          out.put(switch (key) {
            case "version" -> "cypherVersion";
            case "runtime-version" -> "runtimeVersion";
            default -> key;
          }, clean(v, MAX_NAME));
        }
      }
    }
    ArrayNode notifications = notifications(summary.notifications(), cell);

    // What the whole plan holds, every operator counted.
    Map<String, Integer> counts = new LinkedHashMap<>();
    Map<String, ObjectNode> indexes = new LinkedHashMap<>();
    Map<String, ObjectNode> scans = new LinkedHashMap<>();
    Set<String> labels = new LinkedHashSet<>();
    Set<String> types = new LinkedHashSet<>();
    long[] sums = new long[3];
    boolean[] reported = new boolean[3];
    long timeNanos = 0;
    boolean timed = false;
    for (Node n : nodes) {
      Bolt.Plan p = n.plan();
      String operator = clean(p.operator(), MAX_NAME);
      counts.merge(operator, 1, Integer::sum);
      String details = p.details() == null ? null : p.details().strip();
      if (details != null && !details.isEmpty()) {
        names(details, labels, types);
        ObjectNode index = index(operator, details);
        if (index != null && indexes.size() < MAX_LISTED) {
          indexes.putIfAbsent(index.path("index").asString() + " " + operator, index);
        }
      }
      if (operator.endsWith("Scan") && !operator.contains("Index") && scans.size() < MAX_LISTED) {
        ObjectNode scan = F.objectNode().put("operator", operator);
        if (details != null && !details.isEmpty()) {
          scan.put("details", clean(details, Math.min(cell, MAX_NAME)));
        }
        scans.putIfAbsent(scan.toString(), scan);
      }
      if (p.profile() != null) {
        Long[] stats = {p.profile().dbHits(), p.profile().pageCacheHits(), p.profile().pageCacheMisses()};
        for (int i = 0; i < stats.length; i++) {
          if (stats[i] != null) {
            sums[i] += stats[i];
            reported[i] = true;
          }
        }
        if (p.profile().time() != null) {
          timeNanos += p.profile().time().toNanos();
          timed = true;
        }
      }
    }

    ObjectNode totals = F.objectNode().put("operators", nodes.size());
    if (root != null && root.estimatedRows() != null) {
      totals.set("estimatedRows", Neo4jJson.real(root.estimatedRows()));
    }
    if (profiled && root != null) {
      if (root.profile() != null && root.profile().rows() != null) {
        totals.put("rows", root.profile().rows());
      }
      String[] names = {"dbHits", "pageCacheHits", "pageCacheMisses"};
      for (int i = 0; i < names.length; i++) {
        if (reported[i]) {
          totals.put(names[i], sums[i]);
        }
      }
      if (timed) {
        totals.set("timeMs", millis(timeNanos));
      }
      Long memory = whole(root.arguments().get("GlobalMemory"));
      if (memory != null) {
        totals.put("memoryBytes", memory);
      }
    }

    // The listed operators: as many as the limits allow, each cut marked.
    long room = Math.max(4_096, response / 4);
    ArrayNode operators = F.arrayNode();
    StringBuilder tree = new StringBuilder();
    int cut = list(nodes, profiled, cell, room, operators, tree);

    out.set("operators", operators);
    ObjectNode countsNode = out.putObject("operatorCounts");
    counts.forEach(countsNode::put);
    ArrayNode indexList = out.putArray("indexes");
    indexes.values().forEach(indexList::add);
    ArrayNode scanList = out.putArray("scans");
    scans.values().forEach(scanList::add);
    ArrayNode labelList = out.putArray("labels");
    labels.stream().limit(MAX_LISTED).forEach(l -> labelList.add(clean(l, Math.min(cell, MAX_NAME))));
    ArrayNode typeList = out.putArray("relationshipTypes");
    types.stream().limit(MAX_LISTED).forEach(t -> typeList.add(clean(t, Math.min(cell, MAX_NAME))));
    out.set("notifications", notifications);
    out.set("totals", totals);
    boolean namesCut = labels.size() > MAX_LISTED || types.size() > MAX_LISTED;

    // The plan as Neo4j sent it, when it and the rest fit half the response size.
    String rawLeftOut = null;
    JsonNode raw = null;
    if (root != null) {
      long half = Math.max(4_096, response / 2);
      long rest = bytes(out);
      int depth = nodes.stream().mapToInt(Node::depth).max().orElse(0);
      if (depth > MAX_RAW_DEPTH) {
        rawLeftOut = "deeper than " + MAX_RAW_DEPTH + " levels";
      } else {
        raw = raw(root, cell, half - rest);
        if (raw == null || rest + bytes(raw) > half) {
          raw = null;
          rawLeftOut = "larger than half the response size";
        }
      }
    }
    if (raw == null) {
      out.putNull("plan");
    } else {
      out.set("plan", raw);
    }
    boolean truncated = cut > 0 || rawLeftOut != null || namesCut;
    out.put("truncated", truncated);

    String text = text(out, tree, cut, root != null, rawLeftOut);
    ToolResult result = ToolResult.json(out, text);
    return truncated ? result.truncated("size_limit") : result;
  }

  // ── The tree ────────────────────────────────────────────────────────────────────────────────────────────────

  /** Every operator in pre-order, without recursion. */
  private static List<Node> flatten(Bolt.Plan root) {
    List<Node> nodes = new ArrayList<>();
    Deque<int[]> pending = new ArrayDeque<>();
    Deque<Bolt.Plan> plans = new ArrayDeque<>();
    plans.push(root);
    pending.push(new int[] {0, -1});
    while (!plans.isEmpty()) {
      Bolt.Plan p = plans.pop();
      int[] at = pending.pop();
      int index = nodes.size();
      nodes.add(new Node(p, at[0], at[1], new ArrayList<>()));
      if (at[1] >= 0) {
        nodes.get(at[1]).children().add(index);
      }
      // Pushed last to first, so the first child comes out first.
      for (int i = p.children().size() - 1; i >= 0; i--) {
        plans.push(p.children().get(i));
        pending.push(new int[] {at[0] + 1, index});
      }
    }
    return nodes;
  }

  /**
   * Lists the operators in pre-order into {@code operators} and {@code tree}, a line each, within the limits; returns
   * how many operators the markers stand for.
   */
  private static int list(List<Node> nodes, boolean profiled, int cell, long room, ArrayNode operators,
      StringBuilder tree) {
    if (nodes.isEmpty()) {
      return 0;
    }
    int[] size = new int[nodes.size()];
    for (int i = nodes.size() - 1; i >= 0; i--) {
      size[i] += 1;
      if (nodes.get(i).parent() >= 0) {
        size[nodes.get(i).parent()] += size[i];
      }
    }
    // An item is an operator (its index) or a marker: {-1, depth, operators, 0 for depth or 1 for width}.
    Deque<int[]> pending = new ArrayDeque<>();
    pending.push(new int[] {0});
    int listed = 0;
    int cut = 0;
    long spent = 0;
    while (!pending.isEmpty()) {
      int[] item = pending.pop();
      if (item[0] < 0) {
        marker(operators, tree, item[1], item[2], item[3] == 0 ? "depth" : "width");
        cut += item[2];
        continue;
      }
      Node n = nodes.get(item[0]);
      if (listed >= MAX_OPERATORS || spent >= room) {
        // Everything not listed and not marked yet, pending markers included.
        int left = nodes.size() - listed - cut;
        marker(operators, tree, n.depth(), left, "size");
        cut += left;
        break;
      }
      ObjectNode o = operator(n, profiled, cell);
      operators.add(o);
      tree.append('\n').append("  ".repeat(n.depth())).append(line(o, profiled));
      spent += bytes(o);
      listed++;
      List<Integer> children = n.children();
      if (children.isEmpty()) {
        continue;
      }
      if (n.depth() >= MAX_DEPTH) {
        pending.push(new int[] {-1, n.depth() + 1, size[item[0]] - 1, 0});
        continue;
      }
      int shown = Math.min(children.size(), MAX_CHILDREN);
      if (children.size() > shown) {
        int rest = 0;
        for (int i = shown; i < children.size(); i++) {
          rest += size[children.get(i)];
        }
        pending.push(new int[] {-1, n.depth() + 1, rest, 1});
      }
      for (int i = shown - 1; i >= 0; i--) {
        pending.push(new int[] {children.get(i)});
      }
    }
    return cut;
  }

  private static void marker(ArrayNode operators, StringBuilder tree, int depth, int count, String reason) {
    operators.addObject().put("depth", depth).put("operator", "…").put("cut", reason).put("operatorsCut", count);
    tree.append('\n').append("  ".repeat(depth)).append("… ").append(count).append(count == 1 ? " operator" :
        " operators").append(switch (reason) {
          case "depth" -> " deeper than " + MAX_DEPTH + " levels";
          case "width" -> " in more branches than " + MAX_CHILDREN;
          default -> " past what the answer holds";
        }).append(", cut");
  }

  private static ObjectNode operator(Node n, boolean profiled, int cell) {
    Bolt.Plan p = n.plan();
    ObjectNode o = F.objectNode();
    Long id = whole(p.arguments().get("Id"));
    if (id != null) {
      o.put("id", id);
    }
    o.put("depth", n.depth()).put("operator", clean(p.operator(), MAX_NAME));
    if (p.details() != null && !p.details().isBlank()) {
      o.put("details", clean(p.details().strip(), Math.min(cell, MAX_DETAILS)));
    }
    if (!p.identifiers().isEmpty()) {
      ArrayNode ids = o.putArray("identifiers");
      for (String identifier : p.identifiers()) {
        if (ids.size() == MAX_IDENTIFIERS) {
          ids.add("…‹" + (p.identifiers().size() - MAX_IDENTIFIERS) + " more›");
          break;
        }
        ids.add(clean(identifier, Math.min(cell, MAX_NAME)));
      }
    }
    if (p.estimatedRows() != null) {
      o.set("estimatedRows", Neo4jJson.real(p.estimatedRows()));
    }
    String order = text(p.arguments().get("Order"));
    if (order != null && !order.isBlank()) {
      o.put("order", clean(order, Math.min(cell, MAX_NAME)));
    }
    Bolt.Profile stats = p.profile();
    if (profiled && stats != null) {
      putLong(o, "rows", stats.rows());
      putLong(o, "dbHits", stats.dbHits());
      putLong(o, "pageCacheHits", stats.pageCacheHits());
      putLong(o, "pageCacheMisses", stats.pageCacheMisses());
      if (stats.time() != null) {
        o.set("timeMs", millis(stats.time().toNanos()));
      }
    }
    if (profiled) {
      putLong(o, "memoryBytes", whole(p.arguments().get("Memory")));
    }
    return o;
  }

  /** {@code NodeIndexSeek: RANGE INDEX p:Person(name) WHERE name = $name (est. 0.5; 1 row, 2 db hits)}. */
  private static String line(ObjectNode o, boolean profiled) {
    StringBuilder s = new StringBuilder(o.path("operator").asString());
    if (o.has("details")) {
      s.append(": ").append(o.get("details").asString());
    }
    List<String> facts = new ArrayList<>();
    if (o.has("estimatedRows")) {
      facts.add("est. " + number(o.get("estimatedRows")));
    }
    List<String> ran = new ArrayList<>();
    if (profiled) {
      if (o.has("rows")) {
        long rows = o.get("rows").asLong();
        ran.add(String.format(Locale.ROOT, "%,d", rows) + (rows == 1 ? " row" : " rows"));
      }
      if (o.has("dbHits")) {
        ran.add(hits(o.get("dbHits").asLong()));
      }
      if (o.has("pageCacheHits") || o.has("pageCacheMisses")) {
        ran.add("page cache " + o.path("pageCacheHits").asLong() + "/" + o.path("pageCacheMisses").asLong());
      }
      if (o.has("timeMs")) {
        ran.add(number(o.get("timeMs")) + " ms");
      }
      if (o.has("memoryBytes")) {
        ran.add(String.format(Locale.ROOT, "%,d", o.get("memoryBytes").asLong()) + " bytes of memory");
      }
    }
    if (!ran.isEmpty()) {
      facts.add(String.join(", ", ran));
    }
    if (o.has("order")) {
      facts.add("ordered by " + o.get("order").asString());
    }
    if (!facts.isEmpty()) {
      s.append(" (").append(String.join("; ", facts)).append(')');
    }
    return s.toString();
  }

  // ── What the plan names ─────────────────────────────────────────────────────────────────────────────────────

  /**
   * The labels and relationship types an operator's details name: {@code n:Person}, {@code (:Person)},
   * {@code p:Person&Item}, {@code [r:KNOWS|LIKES*1..3]}, {@code RANGE INDEX p:Person(name)},
   * {@code (a)-[k:KNOWS(since)]->(b)}. A colon counts after a name or an opening bracket and before a name: map keys
   * ({@code {x: 1}}), type predicates ({@code IS :: INTEGER}) and parameters don't. Quoted strings and backticked
   * names are skipped whole; inside square brackets a name is a relationship type.
   */
  static void names(String details, Set<String> labels, Set<String> types) {
    int n = details.length();
    Deque<Character> open = new ArrayDeque<>();
    int i = 0;
    int afterParameter = -1;
    while (i < n) {
      char c = details.charAt(i);
      if (c == '`') {
        i = name(details, i, null);
      } else if (c == '$') {
        // A parameter is no variable: $p:x names nothing.
        i = i + 1 < n && (details.charAt(i + 1) == '`' || Character.isLetterOrDigit(details.charAt(i + 1))
            || details.charAt(i + 1) == '_') ? name(details, i + 1, null) : i + 1;
        afterParameter = i;
      } else if (c == '\'' || c == '"') {
        int j = i + 1;
        while (j < n && details.charAt(j) != c) {
          j += details.charAt(j) == '\\' ? 2 : 1;
        }
        i = j + 1;
      } else if (c == '(' || c == '[' || c == '{') {
        open.push(c);
        i++;
      } else if (c == ')' || c == ']' || c == '}') {
        if (!open.isEmpty()) {
          open.pop();
        }
        i++;
      } else if (c == ':' && i + 1 < n && expressionStart(details.charAt(i + 1)) && i > 0 && i != afterParameter
          && before(details.charAt(i - 1))) {
        boolean type = !open.isEmpty() && open.peek() == '[';
        i = expression(details, i + 1, type ? types : labels);
      } else {
        i++;
      }
    }
  }

  /** Whether a label or type may follow this character and a colon: the end of a variable, or an opening bracket. */
  private static boolean before(char c) {
    return Character.isLetterOrDigit(c) || c == '_' || c == '`' || c == '(' || c == '[';
  }

  /** Whether a label expression may start with this character: a name, a negation, a group or any label. */
  private static boolean expressionStart(char c) {
    return Character.isLetter(c) || c == '_' || c == '`' || c == '!' || c == '(' || c == '%';
  }

  /**
   * A label expression from {@code at} ({@code Person}, {@code Person&Item}, {@code A|B}, {@code !Old}): its names
   * into {@code into}; the index after it. A bracket right after a name opens a property list and ends it.
   */
  private static int expression(String s, int at, Set<String> into) {
    int i = at;
    int groups = 0;
    boolean afterName = false;
    while (i < s.length()) {
      char c = s.charAt(i);
      if (c == '`' || Character.isLetter(c) || c == '_') {
        if (afterName) {
          break;
        }
        StringBuilder name = new StringBuilder();
        i = name(s, i, name);
        if (!name.isEmpty()) {
          into.add(name.toString());
        }
        afterName = true;
      } else if (c == '&' || c == '|' || c == '!' || c == '%' || (c == ':' && i + 1 < s.length()
          && (Character.isLetter(s.charAt(i + 1)) || s.charAt(i + 1) == '_' || s.charAt(i + 1) == '`'))) {
        // n:A:B and the old r:A|:B join names as & and | do; % is any label.
        afterName = c == '%';
        i++;
      } else if (c == '(' && !afterName) {
        groups++;
        i++;
      } else if (c == ')' && groups > 0) {
        groups--;
        i++;
      } else {
        break;
      }
    }
    return i;
  }

  /**
   * A name from {@code at}: backticked (doubled backticks are one) or letters, digits and underscores; appended to
   * {@code into} when given. Returns the index after it.
   */
  private static int name(String s, int at, StringBuilder into) {
    int i = at;
    if (s.charAt(i) == '`') {
      i++;
      while (i < s.length()) {
        char c = s.charAt(i);
        if (c == '`') {
          if (i + 1 < s.length() && s.charAt(i + 1) == '`') {
            if (into != null) {
              into.append('`');
            }
            i += 2;
            continue;
          }
          return i + 1;
        }
        if (into != null) {
          into.append(c);
        }
        i++;
      }
      return i;
    }
    while (i < s.length() && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '_')) {
      if (into != null) {
        into.append(s.charAt(i));
      }
      i++;
    }
    return i;
  }

  /**
   * The index an operator uses, from its details: {@code RANGE INDEX p:Person(name) WHERE name = $name},
   * {@code UNIQUE p:Person(id) WHERE …}, {@code TEXT INDEX (a)-[k:KNOWS(since)]->(b) WHERE …}. Only the operators
   * that seek or scan an index use one ({@code NodeIndexSeek}, {@code DirectedRelationshipIndexScan} …), not those
   * that create or drop one. {@code null} when the operator uses none; without the label or type and properties when
   * the details don't say them plainly.
   */
  static ObjectNode index(String operator, String details) {
    if (!operator.contains("Index") || !(operator.contains("Seek") || operator.contains("Scan"))) {
      return null;
    }
    Matcher m = INDEX.matcher(details);
    if (!m.matches()) {
      return F.objectNode().put("operator", operator).put("index", clean(head(details), MAX_NAME));
    }
    String kind = m.group(1) != null ? m.group(1) : m.group(2);
    String rest = m.group(3);
    ObjectNode o = F.objectNode().put("operator", operator)
        .put("index", clean(head(details), MAX_NAME)).put("type", kind);
    StringBuilder labelOrType = new StringBuilder();
    List<String> properties = new ArrayList<>();
    String entity = null;
    try {
      int i;
      if (rest.startsWith("(")) {
        // (a)-[r:TYPE(props)]->(b)
        i = rest.indexOf('[');
        if (i < 0) {
          throw new IllegalArgumentException();
        }
        i = skipVariable(rest, i + 1);
        entity = "RELATIONSHIP";
      } else {
        i = skipVariable(rest, 0);
        entity = "NODE";
      }
      if (i >= rest.length() || rest.charAt(i) != ':') {
        throw new IllegalArgumentException();
      }
      i = name(rest, i + 1, labelOrType);
      if (labelOrType.isEmpty() || i >= rest.length() || rest.charAt(i) != '(') {
        throw new IllegalArgumentException();
      }
      i++;
      while (i < rest.length() && rest.charAt(i) != ')') {
        while (i < rest.length() && rest.charAt(i) == ' ') {
          i++;
        }
        StringBuilder property = new StringBuilder();
        int next = name(rest, i, property);
        if (property.isEmpty() || next == i) {
          throw new IllegalArgumentException();
        }
        properties.add(property.toString());
        i = next;
        while (i < rest.length() && rest.charAt(i) == ' ') {
          i++;
        }
        if (i < rest.length() && rest.charAt(i) == ',') {
          i++;
        }
      }
      if (i >= rest.length() || properties.isEmpty()) {
        throw new IllegalArgumentException();
      }
    } catch (IllegalArgumentException | StringIndexOutOfBoundsException e) {
      return o;
    }
    o.put("entityType", entity).put("labelOrType", clean(labelOrType.toString(), MAX_NAME));
    ArrayNode props = o.putArray("properties");
    properties.stream().limit(MAX_IDENTIFIERS).forEach(p -> props.add(clean(p, MAX_NAME)));
    return o;
  }

  /** Past a variable at {@code at} (plain or backticked, or none): the index of what follows it. */
  private static int skipVariable(String s, int at) {
    if (at < s.length() && (s.charAt(at) == '`' || Character.isLetter(s.charAt(at)) || s.charAt(at) == '_')) {
      return name(s, at, null);
    }
    return at;
  }

  /** The details of an index operator up to its predicate: {@code RANGE INDEX p:Person(name)}. */
  private static String head(String details) {
    int end = details.length();
    for (String stop : List.of(" WHERE ", ", cache[")) {
      int at = details.indexOf(stop);
      if (at >= 0 && at < end) {
        end = at;
      }
    }
    return details.substring(0, end).strip();
  }

  // ── Notifications ───────────────────────────────────────────────────────────────────────────────────────────

  private static ArrayNode notifications(List<Bolt.Note> notes, int cell) {
    ArrayNode out = F.arrayNode();
    for (Bolt.Note note : notes) {
      String code = note.code() == null ? "" : clean(note.code(), 64);
      String description = note.description() != null ? note.description() : note.title();
      ObjectNode o = out.addObject().put("code", code).put("description",
          description == null ? "" : clean(description, Math.min(cell, MAX_NOTE)));
      if (note.severity() != null) {
        o.put("severity", clean(note.severity(), 64));
      }
      if (note.classification() != null) {
        o.put("category", clean(note.classification(), 64));
      }
      if (note.line() != null && note.column() != null) {
        o.putObject("position").put("line", note.line()).put("column", note.column());
      }
    }
    return out;
  }

  // ── The plan as Neo4j sent it ───────────────────────────────────────────────────────────────────────────────

  /**
   * The plan as Neo4j sent it: each operator's type, identifiers and arguments, its operators below it as
   * {@code children}, its values as {@link Neo4jJson} writes them; {@code null} once it costs more than
   * {@code room} characters.
   */
  private static JsonNode raw(Bolt.Plan root, int cell, long room) {
    if (room <= 0) {
      return null;
    }
    Neo4jJson.Budget budget = new Neo4jJson.Budget(room);
    ObjectNode top = F.objectNode();
    Deque<Object[]> pending = new ArrayDeque<>();
    pending.push(new Object[] {root, top});
    while (!pending.isEmpty()) {
      Object[] item = pending.pop();
      Bolt.Plan p = (Bolt.Plan) item[0];
      ObjectNode o = (ObjectNode) item[1];
      o.put("operatorType", p.operator());
      budget.take(p.operator().length() + 40L);
      ArrayNode ids = o.putArray("identifiers");
      for (String id : p.identifiers()) {
        ids.add(Neo4jJson.text(id, cell));
        budget.take(id.length() + 3L);
      }
      ObjectNode arguments = o.putObject("arguments");
      for (Map.Entry<String, Value> e : p.arguments().entrySet()) {
        budget.take(e.getKey().length() + 4L);
        arguments.set(e.getKey(), Neo4jJson.value(e.getValue(), cell, budget));
      }
      if (budget.spent()) {
        return null;
      }
      ArrayNode children = o.putArray("children");
      List<ObjectNode> below = new ArrayList<>();
      for (int i = 0; i < p.children().size(); i++) {
        below.add(children.addObject());
      }
      for (int i = p.children().size() - 1; i >= 0; i--) {
        pending.push(new Object[] {p.children().get(i), below.get(i)});
      }
    }
    return top;
  }

  // ── Text ────────────────────────────────────────────────────────────────────────────────────────────────────

  /** The answer in words: what ran, the operators as a tree, what the plan uses, notifications and totals. */
  private static String text(ObjectNode d, StringBuilder tree, int cut, boolean hasPlan, String rawLeftOut) {
    boolean profiled = d.path("profiled").asBoolean();
    JsonNode totals = d.path("totals");
    String type = d.path("queryType").isString() ? " (" + d.get("queryType").asString() + ")" : "";
    StringBuilder s = new StringBuilder(profiled ? "Profile" : "Plan").append(" of the statement on ")
        .append(d.path("database").asString()).append(": ").append(d.path("statementType").asString()).append(type);
    if (profiled) {
      long rows = totals.path("rows").asLong(-1);
      s.append(". It ran in a READ transaction").append(rows < 0 ? "" : " and returned "
          + String.format(Locale.ROOT, "%,d", rows) + (rows == 1 ? " row" : " rows")).append(", not shown.");
    } else {
      s.append(". Nothing ran.");
    }
    List<String> engine = new ArrayList<>();
    if (d.has("cypherVersion")) {
      engine.add("Cypher " + d.get("cypherVersion").asString());
    }
    if (d.has("planner")) {
      engine.add("planner " + d.get("planner").asString());
    }
    if (d.has("runtime")) {
      engine.add("runtime " + d.get("runtime").asString() + (d.has("runtimeVersion") ? " "
          + d.get("runtimeVersion").asString() : ""));
    }
    if (!engine.isEmpty()) {
      s.append(' ').append(String.join(" · ", engine)).append('.');
    }
    if (!hasPlan) {
      s.append("\nNeo4j sent no plan.");
    } else {
      s.append(tree);
    }
    List<String> used = new ArrayList<>();
    for (JsonNode i : d.path("indexes")) {
      used.add(i.path("index").asString() + " (" + i.path("operator").asString() + ")");
    }
    s.append("\nIndexes: ").append(used.isEmpty() ? "none" : String.join(", ", used)).append('.');
    List<String> scans = new ArrayList<>();
    for (JsonNode i : d.path("scans")) {
      scans.add(i.path("operator").asString() + (i.has("details") ? " " + i.get("details").asString() : ""));
    }
    if (!scans.isEmpty()) {
      s.append("\nScans without an index: ").append(String.join(", ", scans)).append('.');
    }
    s.append("\nLabels: ").append(names(d.path("labels"))).append(". Relationship types: ")
        .append(names(d.path("relationshipTypes"))).append('.');
    JsonNode notes = d.path("notifications");
    if (notes.isEmpty()) {
      s.append("\nNotifications: none.");
    } else {
      s.append("\nNotifications:");
      for (JsonNode n : notes) {
        List<String> about = new ArrayList<>();
        if (n.has("category")) {
          about.add(n.get("category").asString());
        }
        if (n.has("severity")) {
          about.add(n.get("severity").asString());
        }
        if (n.has("position")) {
          about.add("line " + n.at("/position/line").asInt() + ", column " + n.at("/position/column").asInt());
        }
        s.append("\n- ").append(n.path("code").asString()).append(' ').append(n.path("description").asString())
            .append(about.isEmpty() ? "" : " (" + String.join(", ", about) + ")");
      }
    }
    List<String> sums = new ArrayList<>();
    int operators = totals.path("operators").asInt();
    sums.add(operators + (operators == 1 ? " operator" : " operators") + (cut > 0 ? " (" + cut + " cut)" : ""));
    if (totals.has("estimatedRows")) {
      sums.add("est. " + number(totals.get("estimatedRows")) + " rows");
    }
    if (totals.has("dbHits")) {
      sums.add(hits(totals.get("dbHits").asLong()));
    }
    if (totals.has("pageCacheHits") || totals.has("pageCacheMisses")) {
      sums.add("page cache " + totals.path("pageCacheHits").asLong() + " hits and "
          + totals.path("pageCacheMisses").asLong() + " misses");
    }
    if (totals.has("timeMs")) {
      sums.add(number(totals.get("timeMs")) + " ms");
    }
    if (totals.has("memoryBytes")) {
      sums.add(String.format(Locale.ROOT, "%,d", totals.get("memoryBytes").asLong()) + " bytes of memory");
    }
    s.append("\nTotals: ").append(String.join(", ", sums)).append('.');
    if (rawLeftOut != null) {
      s.append("\nThe plan as Neo4j sent it is left out: ").append(rawLeftOut).append(". The operators above are "
          + "its summary.");
    }
    return s.toString();
  }

  private static String hits(long n) {
    return String.format(Locale.ROOT, "%,d", n) + (n == 1 ? " db hit" : " db hits");
  }

  private static String names(JsonNode list) {
    List<String> out = new ArrayList<>();
    list.forEach(n -> out.add(n.asString()));
    return out.isEmpty() ? "none" : String.join(", ", out);
  }

  // ── Values ──────────────────────────────────────────────────────────────────────────────────────────────────

  /** Server text for an answer: invisible characters made visible, at most {@code max} characters. */
  static String clean(String s, int max) {
    String sanitized = OutputSanitizer.sanitize(s);
    return sanitized.length() <= max ? sanitized : Neo4jJson.text(sanitized, max).asString();
  }

  /** A text argument, or {@code null}. */
  private static String text(Value v) {
    if (v == null || v.isNull()) {
      return null;
    }
    Object o = v.asObject();
    return o instanceof String s ? s : null;
  }

  /** An integer argument, or {@code null}. */
  private static Long whole(Value v) {
    if (v == null || v.isNull()) {
      return null;
    }
    Object o = v.asObject();
    return o instanceof Long || o instanceof Integer || o instanceof Short || o instanceof Byte
        ? ((Number) o).longValue() : null;
  }

  private static void putLong(ObjectNode o, String field, Long value) {
    if (value != null) {
      o.put(field, value);
    }
  }

  private static JsonNode millis(long nanos) {
    return F.numberNode(Math.round(nanos / 1_000.0) / 1_000.0);
  }

  /** A number for people: {@code 0.15}, {@code 32}, {@code 1,234}. */
  static String number(JsonNode n) {
    if (!n.isNumber()) {
      return n.asString();
    }
    double d = n.asDouble();
    if (Math.abs(d) >= 100 || d == Math.rint(d)) {
      return String.format(Locale.ROOT, "%,.0f", d);
    }
    String s = String.format(Locale.ROOT, Math.abs(d) >= 1 ? "%.2f" : "%.3f", d);
    s = s.replaceAll("0+$", "");
    return s.endsWith(".") ? s.substring(0, s.length() - 1) : s;
  }

  private static long bytes(JsonNode n) {
    return n.toString().getBytes(StandardCharsets.UTF_8).length;
  }
}
