package com.gaterook.connectors.sql;

import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import java.io.StringReader;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The plans of {@code sql_explain}: what each dialect's EXPLAIN returns, read into one summary (the operators with
 * their depth, the tables scanned in full, the indexes used, estimated rows and cost, actual rows and time when the
 * query ran), and the database's own plan line by line, both cut to the call's limits ({@link SqlBounds}).
 *
 * <p>The plan is the database's answer, read here as data: JSON and XML are parsed without external entities, and a
 * plan that can't be read keeps its raw lines with a note.
 */
final class SqlPlans {

  /** Operators the summary shows; the full scans and indexes come from all of them. */
  static final int MAX_NODES = 250;
  /** Operators read from one plan at most. */
  private static final int MAX_READ_NODES = 10_000;
  /** Characters of an operator's label in the summary. */
  private static final int MAX_LABEL = 300;
  private static final String SHOWPLAN_NS = "http://schemas.microsoft.com/sqlserver/2004/07/showplan";

  private SqlPlans() {}

  /** Statements of the call: escape processing off, the call's timeout, cancelled with the call. */
  interface Statements {
    Statement plain(Connection c) throws SQLException;

    /** A statement of the connector's own SQL, with bind parameters. */
    PreparedStatement prepared(Connection c, String sql) throws SQLException;
  }

  /**
   * What a dialect explains: one admitted read as it would run, whether to run it ({@code analyze}), and how many
   * characters of the plan it reads at most.
   */
  record Request(String sql, boolean analyze, Statements statements, int maxChars) {

    Statement statement(Connection c) throws SQLException {
      return statements.plain(c);
    }

    PreparedStatement prepared(Connection c, String sql) throws SQLException {
      return statements.prepared(c, sql);
    }
  }

  /** The first column of every row of a statement's first result, at most {@code maxChars} in all. */
  static SqlBounds.Lines column(Statement st, String sql, int maxChars) throws SQLException {
    List<String> lines = new ArrayList<>();
    boolean cut = false;
    if (st.execute(sql)) {
      try (ResultSet rs = st.getResultSet()) {
        long chars = 0;
        while (rs.next()) {
          String line = rs.getString(1);
          chars += line == null ? 1 : line.length() + 1;
          if (chars > maxChars || lines.size() >= MAX_READ_NODES * 4) {
            cut = true;
            break;
          }
          lines.add(line == null ? "" : line);
        }
      }
    }
    return new SqlBounds.Lines(List.copyOf(lines), cut);
  }

  /** The first column of a statement's first row, read up to {@code maxChars}; {@code null} without one. */
  static SqlBounds.Text cell(Statement st, String sql, int maxChars) throws SQLException {
    if (!st.execute(sql)) {
      return null;
    }
    try (ResultSet rs = st.getResultSet()) {
      return rs.next() ? SqlBounds.read(rs, 1, maxChars) : null;
    }
  }

  /** One operator. Numbers are {@code null} where the plan doesn't say. */
  record Op(int depth, String operator, String object, String index, Double estimatedRows, Double estimatedCost,
      Double actualRows, Double actualTimeMs, Double loops, boolean fullScan) {}

  /** An index SQL Server's optimizer says it was missing. */
  record MissingIndex(String table, Double impact, List<String> equality, List<String> inequality,
      List<String> include) {}

  /**
   * A plan as the dialect read it.
   *
   * @param command the EXPLAIN that ran, without the statement
   * @param format  {@code json}, {@code xml} or {@code text}: what the raw lines are
   * @param rawCut  whether the raw plan was longer than the connector reads
   * @param refusal why the dialect can't explain this, in words for the agent; nothing else is set then
   */
  record Plan(String command, String format, List<String> raw, boolean rawCut, List<Op> ops, boolean opsCut,
      Double estimatedRows, Double estimatedCost, Double actualRows, Double actualTimeMs, Double planningTimeMs,
      List<MissingIndex> missingIndexes, List<String> notes, String refusal) {

    static Plan refused(String why) {
      return new Plan(null, null, List.of(), false, List.of(), false, null, null, null, null, null, List.of(),
          List.of(), why);
    }
  }

  /** Collects a plan while a parser reads it. */
  static final class Builder {
    private final String command;
    private final String format;
    private List<String> raw = List.of();
    private boolean rawCut;
    private final List<Op> ops = new ArrayList<>();
    private boolean opsCut;
    Double estimatedRows;
    Double estimatedCost;
    Double actualRows;
    Double actualTimeMs;
    Double planningTimeMs;
    private final List<MissingIndex> missing = new ArrayList<>();
    private final List<String> notes = new ArrayList<>();

    Builder(String command, String format) {
      this.command = command;
      this.format = format;
    }

    Builder raw(List<String> lines, boolean cut) {
      raw = List.copyOf(lines);
      rawCut |= cut;
      return this;
    }

    Builder add(Op op) {
      if (ops.size() < MAX_READ_NODES) {
        ops.add(op);
      } else {
        opsCut = true;
      }
      return this;
    }

    Builder missing(MissingIndex m) {
      if (missing.size() < 50) {
        missing.add(m);
      }
      return this;
    }

    /** A note for the agent: at most twenty, each of at most a thousand characters. */
    Builder note(String note) {
      if (notes.size() < 20) {
        notes.add(SqlBounds.cutAt(note, 1_000));
      }
      return this;
    }

    Plan build() {
      return new Plan(command, format, raw, rawCut, List.copyOf(ops), opsCut, estimatedRows, estimatedCost,
          actualRows, actualTimeMs, planningTimeMs, List.copyOf(missing), List.copyOf(notes), null);
    }
  }

  // ── PostgreSQL ──────────────────────────────────────────────────────────────────────────────────────────────

  /** {@code EXPLAIN (FORMAT JSON)}: {@code [{"Plan": {…}, "Planning Time": …, "Execution Time": …}]}. */
  static Plan postgres(String command, SqlBounds.Text json, boolean analyze) {
    Builder b = new Builder(command, "json");
    JsonNode root = parseJson(json, b);
    if (root == null) {
      return b.build();
    }
    JsonNode first = root.isArray() ? root.path(0) : root;
    JsonNode plan = first.path("Plan");
    walkPostgres(plan, 0, b);
    b.estimatedRows = number(plan.path("Plan Rows"));
    b.estimatedCost = number(plan.path("Total Cost"));
    if (analyze) {
      b.actualRows = number(plan.path("Actual Rows"));
      b.actualTimeMs = number(first.path("Execution Time"));
      b.planningTimeMs = number(first.path("Planning Time"));
    }
    return b.build();
  }

  private static void walkPostgres(JsonNode node, int depth, Builder b) {
    String type = node.path("Node Type").asString(null);
    if (type == null) {
      return;
    }
    String join = node.path("Join Type").asString(null);
    String operator = join != null && !"Inner".equals(join) ? type + " (" + join + ")" : type;
    String object = node.path("Relation Name").asString(null);
    if (object != null && node.path("Schema").isString()) {
      object = node.get("Schema").asString() + "." + object;
    }
    if (object == null) {
      object = node.path("CTE Name").asString(node.path("Function Name").asString(null));
    }
    b.add(new Op(depth, operator, object, node.path("Index Name").asString(null), number(node.path("Plan Rows")),
        number(node.path("Total Cost")), number(node.path("Actual Rows")), number(node.path("Actual Total Time")),
        number(node.path("Actual Loops")), "Seq Scan".equals(type)));
    for (JsonNode child : node.path("Plans")) {
      walkPostgres(child, depth + 1, b);
    }
  }

  // ── CockroachDB ─────────────────────────────────────────────────────────────────────────────────────────────

  private static final Pattern CRDB_ROWS = Pattern.compile("^(estimated|actual) row count: ([\\d,]+)");
  private static final Pattern DURATION = Pattern.compile("(\\d+(?:\\.\\d+)?)(ns|µs|us|ms|s|m|h)");

  /**
   * CockroachDB's text plan, a node per {@code •} with its attributes below it ({@code estimated row count: 2},
   * {@code table: orders@orders_pkey}, {@code spans: FULL SCAN}); with ANALYZE the times and actual counts too.
   */
  static Plan cockroach(String command, List<String> lines, boolean cut, boolean analyze) {
    Builder b = new Builder(command, "text").raw(lines, cut);
    MutableOp current = null;
    boolean recommendations = false;
    for (String line : lines) {
      if (line.startsWith("index recommendations:")) {
        recommendations = true;
        continue;
      }
      if (recommendations) {
        // "1. type: index creation", then "   SQL command: CREATE INDEX ON …;": the database's own advice.
        String l = line.strip();
        if (l.startsWith("SQL command: ")) {
          b.note("CockroachDB recommends: " + l.substring(13));
        }
        continue;
      }
      int bullet = line.indexOf('•');
      if (bullet >= 0) {
        if (current != null) {
          b.add(current.op());
        }
        current = new MutableOp(line.codePointCount(0, bullet) / 4, line.substring(bullet + 1).strip());
        continue;
      }
      String attribute = line.replaceFirst("^[\\s│├└─]+", "").strip();
      if (attribute.isEmpty()) {
        continue;
      }
      if (current == null) {
        if (attribute.startsWith("execution time:")) {
          b.actualTimeMs = duration(attribute.substring(15));
        } else if (attribute.startsWith("planning time:")) {
          b.planningTimeMs = duration(attribute.substring(14));
        }
        continue;
      }
      Matcher rows = CRDB_ROWS.matcher(attribute);
      if (rows.find()) {
        double n = Double.parseDouble(rows.group(2).replace(",", ""));
        if ("estimated".equals(rows.group(1))) {
          current.estimatedRows = n;
        } else {
          current.actualRows = n;
        }
      } else if (attribute.startsWith("table: ")) {
        String table = attribute.substring(7).strip();
        int at = table.indexOf('@');
        current.object = at < 0 ? table : table.substring(0, at);
        current.index = at < 0 ? null : table.substring(at + 1);
      } else if (attribute.startsWith("spans: ")) {
        current.fullScan |= attribute.contains("FULL SCAN");
      } else if (attribute.startsWith("execution time: ")) {
        current.actualTimeMs = duration(attribute.substring(16));
      }
    }
    if (current != null) {
      b.add(current.op());
    }
    Plan plan = b.build();
    if (!plan.ops().isEmpty()) {
      Op root = plan.ops().getFirst();
      b.estimatedRows = root.estimatedRows();
      b.actualRows = analyze ? root.actualRows() : null;
      if (!analyze) {
        b.actualTimeMs = null;
      }
      plan = b.build();
    }
    return plan;
  }

  /** {@code 1ms}, {@code 102µs}, {@code 1m2.5s} in milliseconds; {@code null} when it isn't one. */
  static Double duration(String text) {
    Matcher m = DURATION.matcher(text.strip());
    double ms = 0;
    boolean any = false;
    while (m.find()) {
      any = true;
      double v = Double.parseDouble(m.group(1));
      ms += switch (m.group(2)) {
        case "ns" -> v / 1_000_000;
        case "µs", "us" -> v / 1_000;
        case "ms" -> v;
        case "s" -> v * 1_000;
        case "m" -> v * 60_000;
        default -> v * 3_600_000;
      };
    }
    return any ? ms : null;
  }

  /** An operator of a text plan while its attributes are read. */
  private static final class MutableOp {
    final int depth;
    final String operator;
    String object;
    String index;
    Double estimatedRows;
    Double estimatedCost;
    Double actualRows;
    Double actualTimeMs;
    Double loops;
    boolean fullScan;

    MutableOp(int depth, String operator) {
      this.depth = depth;
      this.operator = operator;
    }

    /** A full scan reads the table through its primary index, which is the table: no index of its own then. */
    Op op() {
      boolean primary = index != null && (index.endsWith("_pkey") || index.equals("primary"));
      return new Op(depth, operator, object, fullScan && primary ? null : index, estimatedRows, estimatedCost,
          actualRows, actualTimeMs, loops, fullScan);
    }
  }

  // ── MySQL and MariaDB ───────────────────────────────────────────────────────────────────────────────────────

  /** What a table's {@code access_type} means. */
  private static final Map<String, String> ACCESS = Map.ofEntries(Map.entry("ALL", "Table scan"),
      Map.entry("index", "Full index scan"), Map.entry("range", "Index range scan"),
      Map.entry("ref", "Index lookup"), Map.entry("eq_ref", "Unique index lookup"),
      Map.entry("const", "Constant row"), Map.entry("system", "System table row"),
      Map.entry("ref_or_null", "Index lookup with NULL"), Map.entry("fulltext", "Full-text index"),
      Map.entry("index_merge", "Index merge"), Map.entry("unique_subquery", "Unique subquery lookup"),
      Map.entry("index_subquery", "Subquery index lookup"), Map.entry("hash", "Hash lookup"));

  /** The fields of a plan that hold the next level: an operator with what it works on below it. */
  private static final Map<String, String> MYSQL_OPERATIONS = Map.ofEntries(
      Map.entry("nested_loop", "Nested loop"), Map.entry("ordering_operation", "Ordering"),
      Map.entry("grouping_operation", "Group"), Map.entry("duplicates_removal", "Remove duplicates"),
      Map.entry("windowing", "Window"), Map.entry("union_result", "Union"), Map.entry("filesort", "Sort (filesort)"),
      Map.entry("temporary_table", "Temporary table"), Map.entry("read_sorted_file", "Read sorted file"),
      Map.entry("materialized_from_subquery", "Materialized subquery"), Map.entry("block-nl-join", "Block join"));

  /**
   * {@code EXPLAIN FORMAT=JSON} of MySQL, and of MariaDB with its {@code ANALYZE FORMAT=JSON}: a tree of query blocks
   * whose tables carry their access type, key and row counts.
   */
  static Plan mysqlJson(String command, SqlBounds.Text json, boolean analyze) {
    Builder b = new Builder(command, "json");
    JsonNode root = parseJson(json, b);
    if (root == null) {
      return b.build();
    }
    walkMysql(root, 0, b, analyze);
    JsonNode block = root.path("query_block");
    b.estimatedCost = firstNumber(block.at("/cost_info/query_cost"), block.path("cost"));
    if (analyze) {
      b.actualTimeMs = number(block.path("r_total_time_ms"));
      b.planningTimeMs = number(root.at("/query_optimization/r_total_time_ms"));
    }
    return b.build();
  }

  private static void walkMysql(JsonNode node, int depth, Builder b, boolean analyze) {
    if (node.isArray()) {
      for (JsonNode element : node) {
        walkMysql(element, depth, b, analyze);
      }
      return;
    }
    if (!node.isObject()) {
      return;
    }
    int below = depth;
    if (node.has("table_name")) {
      String access = node.path("access_type").asString("");
      String key = node.path("key").asString(null);
      // "index" reads the whole index tree: InnoDB's PRIMARY is the table itself.
      boolean full = "ALL".equals(access) || "index".equals(access);
      b.add(new Op(depth, ACCESS.getOrDefault(access, access.isEmpty() ? "Table" : access),
          node.path("table_name").asString(), full && "PRIMARY".equals(key) ? null : key,
          firstNumber(node.path("rows_examined_per_scan"), node.path("rows")),
          firstNumber(node.at("/cost_info/prefix_cost"), node.at("/cost_info/read_cost"), node.path("cost")),
          analyze ? number(node.path("r_rows")) : null,
          analyze ? firstNumber(node.path("r_table_time_ms"), node.path("r_total_time_ms")) : null,
          analyze ? number(node.path("r_loops")) : null, full));
      below = depth + 1;
    }
    for (Map.Entry<String, JsonNode> e : node.properties()) {
      String operation = MYSQL_OPERATIONS.get(e.getKey());
      if (operation != null && (e.getValue().isObject() || e.getValue().isArray())) {
        JsonNode v = e.getValue();
        String label = operation;
        if (v.path("using_filesort").asBoolean(false)) {
          label = operation + " (filesort)";
        } else if (v.path("using_temporary_table").asBoolean(false)) {
          label = operation + " (temporary table)";
        }
        b.add(new Op(below, label, null, null, null, null, null, null, null, false));
        walkMysql(v, below + 1, b, analyze);
      } else if (e.getValue().isObject() || e.getValue().isArray()) {
        walkMysql(e.getValue(), below, b, analyze);
      }
    }
  }

  private static final String NUM = "[0-9]+(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?";
  /** {@code -> Table scan on o  (cost=0.55 rows=3) (actual time=0.0261..0.0302 rows=3 loops=1)}. */
  private static final Pattern MYSQL_TREE = Pattern.compile("^(?<indent> *)-> (?<op>.*?)"
      + "(?:\\s+\\(cost=(?<cost>" + NUM + ")(?:\\.\\.(?<total>" + NUM + "))?\\s+rows=(?<rows>" + NUM + ")\\))?"
      + "(?:\\s+\\(actual time=" + NUM + "\\.\\.(?<time>" + NUM + ") rows=(?<actual>" + NUM + ") loops=(?<loops>"
      + NUM + ")\\)|\\s+\\(never executed\\))?\\s*$");
  private static final Pattern ON_TABLE = Pattern.compile("\\bon (`[^`]+`|\\S+)");
  private static final Pattern USING_INDEX = Pattern.compile("\\busing (`[^`]+`|\\S+)");

  /** MySQL's {@code EXPLAIN ANALYZE}: its tree, an operator per line, indented four spaces a level. */
  static Plan mysqlTree(String command, SqlBounds.Text text) {
    List<String> lines = SqlBounds.lines(text == null ? "" : text.text());
    Builder b = new Builder(command, "text").raw(lines, text != null && text.cut());
    for (String line : lines) {
      Matcher m = MYSQL_TREE.matcher(line);
      if (!m.matches()) {
        continue;
      }
      String operator = m.group("op").strip();
      Double cost = parse(m.group("total") != null ? m.group("total") : m.group("cost"));
      boolean full = operator.startsWith("Table scan on ") || operator.startsWith("Index scan on ")
          || operator.startsWith("Covering index scan on ");
      Matcher on = ON_TABLE.matcher(operator);
      Matcher using = USING_INDEX.matcher(operator);
      String index = using.find() ? unquote(using.group(1)) : null;
      b.add(new Op(m.group("indent").length() / 4, operator, on.find() ? unquote(on.group(1)) : null,
          full && "PRIMARY".equals(index) ? null : index, parse(m.group("rows")), cost, parse(m.group("actual")),
          parse(m.group("time")), parse(m.group("loops")), full));
    }
    Plan plan = b.build();
    if (!plan.ops().isEmpty()) {
      Op root = plan.ops().getFirst();
      b.estimatedRows = root.estimatedRows();
      b.estimatedCost = root.estimatedCost();
      b.actualRows = root.actualRows();
      b.actualTimeMs = root.actualTimeMs();
      plan = b.build();
    }
    return plan;
  }

  // ── SQLite ──────────────────────────────────────────────────────────────────────────────────────────────────

  /** A row of {@code EXPLAIN QUERY PLAN}: its id, its parent's and what it does. */
  record SqliteRow(int id, int parent, String detail) {}

  private static final Pattern SQLITE_TABLE = Pattern.compile("^(?:SCAN|SEARCH) (?:TABLE )?(\"[^\"]+\"|\\S+)");
  private static final Pattern SQLITE_INDEX = Pattern.compile(
      "USING (?:AUTOMATIC )?(?:COVERING |PARTIAL )*INDEX (\"[^\"]+\"|\\S+)|USING (INTEGER PRIMARY KEY)");

  /**
   * SQLite's {@code EXPLAIN QUERY PLAN}: rows of a tree by their parent's id, drawn as its shell draws them
   * ({@code QUERY PLAN}, {@code |--SCAN o}, {@code `--SEARCH c USING INTEGER PRIMARY KEY (rowid=?)}). SQLite gives no
   * row counts or costs.
   */
  static Plan sqlite(String command, List<SqliteRow> rows, boolean cut) {
    Builder b = new Builder(command, "text");
    List<String> lines = new ArrayList<>();
    lines.add("QUERY PLAN");
    draw(rows, 0, "", lines, b, 0);
    b.raw(lines, cut);
    return b.build();
  }

  private static void draw(List<SqliteRow> rows, int parent, String prefix, List<String> lines, Builder b,
      int depth) {
    List<SqliteRow> children = rows.stream().filter(r -> r.parent() == parent && r.id() != parent).toList();
    for (int i = 0; i < children.size(); i++) {
      SqliteRow r = children.get(i);
      boolean last = i == children.size() - 1;
      lines.add(prefix + (last ? "`--" : "|--") + r.detail());
      String detail = r.detail() == null ? "" : r.detail();
      Matcher table = SQLITE_TABLE.matcher(detail);
      Matcher index = SQLITE_INDEX.matcher(detail);
      String indexName = index.find() ? unquote(index.group(1) != null ? index.group(1) : index.group(2)) : null;
      if (indexName != null && indexName.startsWith("(")) {
        // SQLite's automatic index has no name: what follows INDEX is its search condition.
        indexName = "automatic index";
      }
      boolean full = detail.startsWith("SCAN ") && !detail.startsWith("SCAN CONSTANT ROW")
          && !detail.contains("VIRTUAL TABLE");
      b.add(new Op(depth, detail, table.find() ? unquote(table.group(1)) : null, indexName, null, null, null, null,
          null, full));
      if (depth < 64) {
        draw(rows, r.id(), prefix + (last ? "   " : "|  "), lines, b, depth + 1);
      }
    }
  }

  // ── SQL Server ──────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * SQL Server's XML showplan ({@code SET SHOWPLAN_XML}), or the actual plan of {@code SET STATISTICS XML}: the
   * operators ({@code RelOp}) with their objects and estimates, the actual rows and time per operator from
   * {@code RunTimeInformation}, and the optimizer's missing-index hints.
   */
  static Plan sqlServer(String command, SqlBounds.Text xml, boolean analyze) {
    Builder b = new Builder(command, "xml");
    if (xml == null || xml.text().isBlank()) {
      return b.note("SQL Server returned no plan.").build();
    }
    b.raw(xmlLines(xml.text()), xml.cut());
    if (xml.cut()) {
      return b.note("The plan is larger than GateRook reads, so it isn't summarized.").build();
    }
    Element root;
    try {
      root = secureXml().newDocumentBuilder().parse(new InputSource(new StringReader(xml.text())))
          .getDocumentElement();
    } catch (Exception e) {
      return b.note("The plan couldn't be read as XML.").build();
    }
    Element statement = first(root, "StmtSimple");
    if (statement != null) {
      b.estimatedRows = parse(statement.getAttribute("StatementEstRows"));
      b.estimatedCost = parse(statement.getAttribute("StatementSubTreeCost"));
    }
    Element queryPlan = first(root, "QueryPlan");
    if (queryPlan != null) {
      Element top = null;
      for (Node n = queryPlan.getFirstChild(); n != null; n = n.getNextSibling()) {
        if (n instanceof Element e && "RelOp".equals(e.getLocalName())) {
          top = e;
          break;
        }
      }
      if (top != null) {
        walkRelOp(top, 0, b, analyze);
      }
      if (analyze) {
        Element times = first(queryPlan, "QueryTimeStats");
        if (times != null) {
          b.actualTimeMs = parse(times.getAttribute("ElapsedTime"));
        }
        if (top != null) {
          b.actualRows = actual(top, "ActualRows");
        }
      }
      for (Element group : children(first(queryPlan, "MissingIndexes"), "MissingIndexGroup")) {
        Double impact = parse(group.getAttribute("Impact"));
        for (Element index : children(group, "MissingIndex")) {
          List<String> equality = new ArrayList<>();
          List<String> inequality = new ArrayList<>();
          List<String> include = new ArrayList<>();
          for (Element columns : children(index, "ColumnGroup")) {
            List<String> target = switch (columns.getAttribute("Usage")) {
              case "EQUALITY" -> equality;
              case "INEQUALITY" -> inequality;
              default -> include;
            };
            for (Element column : children(columns, "Column")) {
              target.add(unbracket(column.getAttribute("Name")));
            }
          }
          b.missing(new MissingIndex(qualified(index.getAttribute("Schema"), index.getAttribute("Table")), impact,
              List.copyOf(equality), List.copyOf(inequality), List.copyOf(include)));
        }
      }
    }
    return b.build();
  }

  private static void walkRelOp(Element relOp, int depth, Builder b, boolean analyze) {
    String physical = relOp.getAttribute("PhysicalOp");
    String logical = relOp.getAttribute("LogicalOp");
    String operator = logical.isEmpty() || logical.equals(physical) ? physical : physical + " (" + logical + ")";
    Element object = null;
    List<Element> below = new ArrayList<>();
    collect(relOp, below);
    for (Node n = relOp.getFirstChild(); n != null && object == null; n = n.getNextSibling()) {
      if (n instanceof Element e && !"RelOp".equals(e.getLocalName())) {
        object = directChild(e, "Object");
      }
    }
    String table = object == null ? null : qualified(object.getAttribute("Schema"), object.getAttribute("Table"));
    String index = object == null || object.getAttribute("Index").isEmpty() ? null
        : unbracket(object.getAttribute("Index"));
    // A clustered index is the table: scanning it is a table scan. An Index Scan reads a whole nonclustered index.
    boolean tableScan = "Table Scan".equals(physical) || "Clustered Index Scan".equals(physical);
    boolean full = tableScan || "Index Scan".equals(physical);
    b.add(new Op(depth, operator, table, tableScan ? null : index, parse(relOp.getAttribute("EstimateRows")),
        parse(relOp.getAttribute("EstimatedTotalSubtreeCost")), analyze ? actual(relOp, "ActualRows") : null,
        analyze ? actualMax(relOp, "ActualElapsedms") : null, analyze ? actual(relOp, "ActualExecutions") : null,
        full));
    for (Element child : below) {
      walkRelOp(child, depth + 1, b, analyze);
    }
  }

  /** The RelOps right below {@code relOp}: those whose nearest RelOp above is it. */
  private static void collect(Element parent, List<Element> out) {
    for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
      if (n instanceof Element e) {
        if ("RelOp".equals(e.getLocalName())) {
          out.add(e);
        } else {
          collect(e, out);
        }
      }
    }
  }

  /** The sum of a counter over the threads of an operator's {@code RunTimeInformation}. */
  private static Double actual(Element relOp, String attribute) {
    Element info = directChild(relOp, "RunTimeInformation");
    Double sum = null;
    for (Element thread : children(info, "RunTimeCountersPerThread")) {
      Double v = parse(thread.getAttribute(attribute));
      if (v != null) {
        sum = (sum == null ? 0 : sum) + v;
      }
    }
    return sum;
  }

  /** The largest value of a counter over the threads: time runs in parallel. */
  private static Double actualMax(Element relOp, String attribute) {
    Element info = directChild(relOp, "RunTimeInformation");
    Double max = null;
    for (Element thread : children(info, "RunTimeCountersPerThread")) {
      Double v = parse(thread.getAttribute(attribute));
      if (v != null && (max == null || v > max)) {
        max = v;
      }
    }
    return max;
  }

  private static DocumentBuilderFactory secureXml() throws Exception {
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
    f.setNamespaceAware(true);
    f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    f.setFeature("http://xml.org/sax/features/external-general-entities", false);
    f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
    f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
    f.setXIncludeAware(false);
    f.setExpandEntityReferences(false);
    return f;
  }

  /** The first element of that name in the showplan namespace, in document order. */
  private static Element first(Element root, String name) {
    var list = root.getElementsByTagNameNS(SHOWPLAN_NS, name);
    return list.getLength() == 0 ? null : (Element) list.item(0);
  }

  private static Element directChild(Element parent, String name) {
    List<Element> all = children(parent, name);
    return all.isEmpty() ? null : all.getFirst();
  }

  private static List<Element> children(Element parent, String name) {
    List<Element> out = new ArrayList<>();
    if (parent == null) {
      return out;
    }
    for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
      if (n instanceof Element e && name.equals(e.getLocalName())) {
        out.add(e);
      }
    }
    return out;
  }

  /** {@code [dbo]} and {@code [orders]} as {@code dbo.orders}. */
  private static String qualified(String schema, String table) {
    if (table == null || table.isEmpty()) {
      return null;
    }
    return schema == null || schema.isEmpty() ? unbracket(table) : unbracket(schema) + "." + unbracket(table);
  }

  private static String unbracket(String name) {
    return name != null && name.length() >= 2 && name.startsWith("[") && name.endsWith("]")
        ? name.substring(1, name.length() - 1).replace("]]", "]") : name;
  }

  /**
   * The XML a tag a line, indented by its depth: SQL Server writes a plan on one line, which no cell limit would
   * keep. Attribute values stay as they are, whatever they hold.
   */
  static List<String> xmlLines(String xml) {
    List<String> out = new ArrayList<>();
    int depth = 0;
    int i = 0;
    while (i < xml.length()) {
      int open = xml.indexOf('<', i);
      if (open < 0) {
        String rest = xml.substring(i).strip();
        if (!rest.isEmpty()) {
          out.add("  ".repeat(depth) + rest);
        }
        break;
      }
      String text = xml.substring(i, open).strip();
      if (!text.isEmpty()) {
        out.add("  ".repeat(depth) + text);
      }
      int close = tagEnd(xml, open);
      if (close < 0) {
        out.add("  ".repeat(depth) + xml.substring(open));
        break;
      }
      String tag = xml.substring(open, close + 1);
      boolean closing = tag.startsWith("</");
      boolean selfClosing = tag.endsWith("/>") || tag.startsWith("<?") || tag.startsWith("<!");
      if (closing) {
        depth = Math.max(0, depth - 1);
      }
      out.add("  ".repeat(depth) + tag);
      if (!closing && !selfClosing) {
        depth++;
      }
      i = close + 1;
    }
    return out;
  }

  /** Where a tag that starts at {@code open} ends: its {@code >} outside quoted attribute values. */
  private static int tagEnd(String xml, int open) {
    char quote = 0;
    for (int j = open + 1; j < xml.length(); j++) {
      char c = xml.charAt(j);
      if (quote != 0) {
        if (c == quote) {
          quote = 0;
        }
      } else if (c == '"' || c == '\'') {
        quote = c;
      } else if (c == '>') {
        return j;
      }
    }
    return -1;
  }

  // ── Oracle ──────────────────────────────────────────────────────────────────────────────────────────────────

  /** A row of {@code PLAN_TABLE} for one statement. */
  record OracleRow(int id, int depth, String operation, String options, String owner, String objectName,
      String objectType, Double cardinality, Double cost) {}

  /** Oracle's {@code PLAN_TABLE} rows for the summary and {@code DBMS_XPLAN.DISPLAY}'s lines for the raw plan. */
  static Plan oracle(String command, List<OracleRow> rows, List<String> display, boolean cut) {
    Builder b = new Builder(command, "text").raw(display, cut);
    for (OracleRow r : rows) {
      String operator = r.operation() + (r.options() == null || r.options().isBlank() ? "" : " " + r.options());
      boolean index = r.objectType() != null && r.objectType().startsWith("INDEX");
      String object = r.objectName() == null ? null : r.owner() == null ? r.objectName()
          : r.owner() + "." + r.objectName();
      boolean full = "TABLE ACCESS".equals(r.operation()) && r.options() != null && r.options().contains("FULL");
      b.add(new Op(r.depth(), operator, index ? null : object, index ? object : null, r.cardinality(), r.cost(),
          null, null, null, full));
      if (r.id() == 0) {
        b.estimatedRows = r.cardinality();
        b.estimatedCost = r.cost();
      }
    }
    return b.build();
  }

  // ── The answer ──────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The answer of {@code sql_explain}: the summary and the raw plan as structured content, and as text the operators
   * as a tree followed by the raw plan. The raw plan takes what the call's limits leave, half in each.
   *
   * @param server what explained it, {@code PostgreSQL 16}
   */
  static ToolResult result(Plan plan, String server, boolean analyzed, Limits limits) {
    JsonNodeFactory f = JsonNodeFactory.instance;
    ObjectNode out = f.objectNode();
    out.put("explain", plan.command());
    out.put("analyzed", analyzed);
    ObjectNode summary = out.putObject("summary");
    summary.set("estimatedRows", SqlBounds.number(plan.estimatedRows()));
    summary.set("estimatedCost", SqlBounds.number(plan.estimatedCost()));
    if (analyzed) {
      summary.set("actualRows", SqlBounds.number(plan.actualRows()));
      summary.set("actualTimeMs", SqlBounds.number(plan.actualTimeMs()));
      if (plan.planningTimeMs() != null) {
        summary.set("planningTimeMs", SqlBounds.number(plan.planningTimeMs()));
      }
    }
    int cell = Math.max(16, Math.min(limits.maxCellChars(), MAX_LABEL));
    Set<String> fullScans = new LinkedHashSet<>();
    Set<String> indexes = new LinkedHashSet<>();
    for (Op op : plan.ops()) {
      if (op.fullScan() && op.object() != null) {
        fullScans.add(SqlBounds.cell(op.object(), cell));
      }
      if (op.index() != null) {
        indexes.add(SqlBounds.cell(op.index(), cell));
      }
    }
    ArrayNode scans = summary.putArray("fullScans");
    fullScans.stream().limit(MAX_NODES).forEach(scans::add);
    ArrayNode used = summary.putArray("indexes");
    indexes.stream().limit(MAX_NODES).forEach(used::add);
    ArrayNode ops = summary.putArray("operators");
    StringBuilder text = new StringBuilder();
    text.append(server).append(" plan · ").append(plan.command()).append(": ").append(estimate(plan.estimatedRows(),
        plan.estimatedCost()));
    if (analyzed) {
      text.append(" · actual ").append(rows(plan.actualRows()));
      if (plan.actualTimeMs() != null) {
        text.append(" in ").append(SqlBounds.format(plan.actualTimeMs())).append(" ms");
      }
    }
    for (int i = 0; i < plan.ops().size() && i < MAX_NODES; i++) {
      Op op = plan.ops().get(i);
      ObjectNode o = ops.addObject().put("depth", op.depth()).put("operator", SqlBounds.cell(op.operator(), cell));
      if (op.object() != null) {
        o.put("object", SqlBounds.cell(op.object(), cell));
      }
      if (op.index() != null) {
        o.put("index", SqlBounds.cell(op.index(), cell));
      }
      putNumber(o, "estimatedRows", op.estimatedRows());
      putNumber(o, "estimatedCost", op.estimatedCost());
      putNumber(o, "actualRows", op.actualRows());
      putNumber(o, "actualTimeMs", op.actualTimeMs());
      putNumber(o, "loops", op.loops());
      if (op.fullScan()) {
        o.put("fullScan", true);
      }
      text.append('\n').append("  ".repeat(Math.min(op.depth(), 32))).append(line(op, cell));
    }
    boolean opsCut = plan.opsCut() || plan.ops().size() > MAX_NODES;
    summary.put("operatorsTruncated", opsCut);
    if (opsCut) {
      text.append("\n… ").append(plan.ops().size() - Math.min(plan.ops().size(), MAX_NODES))
          .append(plan.opsCut() ? "+" : "").append(" more operators");
    }
    text.append("\nFull scans: ").append(fullScans.isEmpty() ? "none" : String.join(", ", fullScans))
        .append(". Indexes used: ").append(indexes.isEmpty() ? "none" : String.join(", ", indexes)).append('.');
    if (!plan.missingIndexes().isEmpty()) {
      ArrayNode missing = summary.putArray("missingIndexes");
      for (MissingIndex m : plan.missingIndexes()) {
        ObjectNode o = missing.addObject().put("table", m.table());
        o.set("impact", SqlBounds.number(m.impact()));
        m.equality().forEach(o.putArray("equality")::add);
        m.inequality().forEach(o.putArray("inequality")::add);
        m.include().forEach(o.putArray("include")::add);
        text.append("\nMissing index on ").append(m.table()).append(": ")
            .append(columns(m)).append(m.impact() == null ? "" : ", impact " + SqlBounds.format(m.impact()) + "%");
      }
    }
    out.put("format", plan.format());
    if (!plan.notes().isEmpty()) {
      ArrayNode notes = out.putArray("notes");
      plan.notes().forEach(notes::add);
      plan.notes().forEach(n -> text.append("\nNote: ").append(n));
    }
    long other = SqlBounds.jsonBytes(out) + text.length() * 3L + 64;
    SqlBounds.Lines raw = SqlBounds.bound(plan.raw(), limits.maxCellChars(),
        SqlBounds.share(limits.maxResponseBytes(), other));
    ArrayNode lines = out.putArray("plan");
    raw.lines().forEach(lines::add);
    boolean truncated = raw.truncated() || plan.rawCut();
    out.put("truncated", truncated);
    text.append("\nPlan (").append(plan.format()).append("):\n").append(raw.joined());
    if (truncated) {
      text.append("\n… the plan was cut to the call's limits.");
    }
    ToolResult result = ToolResult.json(out, text.toString());
    return truncated || opsCut ? result.truncated("size_limit") : result;
  }

  private static String line(Op op, int cell) {
    StringBuilder s = new StringBuilder(SqlBounds.cell(op.operator(), cell));
    if (op.object() != null && !op.operator().contains(op.object())) {
      s.append(" on ").append(SqlBounds.cell(op.object(), cell));
    }
    if (op.index() != null && !op.operator().contains(op.index())) {
      s.append(" using ").append(SqlBounds.cell(op.index(), cell));
    }
    List<String> facts = new ArrayList<>();
    if (op.estimatedRows() != null || op.estimatedCost() != null) {
      facts.add(estimate(op.estimatedRows(), op.estimatedCost()));
    }
    if (op.actualRows() != null || op.actualTimeMs() != null) {
      facts.add("actual " + rows(op.actualRows()) + (op.actualTimeMs() == null ? ""
          : ", " + SqlBounds.format(op.actualTimeMs()) + " ms") + (op.loops() == null || op.loops() == 1 ? ""
          : " × " + SqlBounds.format(op.loops())));
    }
    if (!facts.isEmpty()) {
      s.append(" (").append(String.join("; ", facts)).append(')');
    }
    if (op.fullScan()) {
      s.append(" · full scan");
    }
    return s.toString();
  }

  private static String estimate(Double rows, Double cost) {
    String r = rows == null ? "rows unknown" : "~" + rows(rows);
    return cost == null ? r : r + ", cost " + SqlBounds.format(cost);
  }

  private static String rows(Double n) {
    return n == null ? "? rows" : SqlBounds.format(n) + (n == 1 ? " row" : " rows");
  }

  private static String columns(MissingIndex m) {
    List<String> key = new ArrayList<>(m.equality());
    key.addAll(m.inequality());
    return "(" + String.join(", ", key) + ")" + (m.include().isEmpty() ? "" : " INCLUDE ("
        + String.join(", ", m.include()) + ")");
  }

  private static void putNumber(ObjectNode o, String field, Double value) {
    if (value != null) {
      o.set(field, SqlBounds.number(value));
    }
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** A JSON plan, its raw lines pretty-printed; {@code null} with a note and the text as it came when it isn't JSON. */
  private static JsonNode parseJson(SqlBounds.Text json, Builder b) {
    if (json == null || json.text().isBlank()) {
      b.note("The database returned no plan.");
      return null;
    }
    if (json.cut()) {
      b.raw(SqlBounds.lines(json.text()), true).note("The plan is larger than GateRook reads, so it isn't "
          + "summarized.");
      return null;
    }
    try {
      JsonNode root = SqlBounds.JSON.readTree(json.text());
      b.raw(SqlBounds.lines(SqlBounds.pretty(root)), false);
      return root;
    } catch (RuntimeException e) {
      b.raw(SqlBounds.lines(json.text()), false).note("The plan couldn't be read as JSON.");
      return null;
    }
  }

  /** A number of a plan: JSON numbers, and the strings MySQL writes for costs. */
  private static Double number(JsonNode n) {
    if (n == null || n.isMissingNode() || n.isNull()) {
      return null;
    }
    if (n.isNumber()) {
      return n.asDouble();
    }
    return n.isString() ? parse(n.asString()) : null;
  }

  private static Double firstNumber(JsonNode... candidates) {
    for (JsonNode n : candidates) {
      Double v = number(n);
      if (v != null) {
        return v;
      }
    }
    return null;
  }

  static Double parse(String text) {
    if (text == null || text.isBlank()) {
      return null;
    }
    try {
      double v = Double.parseDouble(text.strip().replace(",", ""));
      return Double.isFinite(v) ? v : null;
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static String unquote(String name) {
    if (name == null || name.length() < 2) {
      return name;
    }
    char q = name.charAt(0);
    if ((q == '"' || q == '`') && name.charAt(name.length() - 1) == q) {
      return name.substring(1, name.length() - 1);
    }
    return name;
  }
}
