package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cloudflare_d1}: the account's D1 databases ({@code GET …/d1/database}, paged), one database's details, the
 * tables, views, indexes and triggers of one with their {@code CREATE} statements (from {@code sqlite_schema}, without
 * Cloudflare's own {@code _cf_*} tables), and one statement that reads ({@link D1Sql#read}) with its parameters, sent
 * to {@code POST …/raw}. Rows come back as a table within the call's row limit, response size and cell size, for the
 * core's masker like any result, with D1's meta: rows read and written, duration. A statement GateRook read as a read
 * but that D1 reports as having written is reported loudly.
 */
final class D1Read {

  static final Set<String> ARGS = Set.of("connection", "view", "database", "sql", "params", "page", "perPage");
  static final Set<String> VIEWS = Set.of("databases", "database", "tables", "query");
  /** The schema of a database, without Cloudflare's own tables and SQLite's automatic indexes. */
  static final String TABLES = "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE substr(name, 1, 4) <> "
      + "'_cf_' AND substr(tbl_name, 1, 4) <> '_cf_' AND substr(name, 1, 17) <> 'sqlite_autoindex_' ORDER BY CASE "
      + "type WHEN 'table' THEN 0 WHEN 'view' THEN 1 WHEN 'index' THEN 2 ELSE 3 END, tbl_name, name";
  /** What agents see of D1's meta of a statement. */
  static final String[] META = {"rows_read", "rows_written", "duration", "changed_db", "changes", "last_row_id",
      "size_after", "served_by_primary", "served_by_region"};
  static final String TABLE_COUNT_NOTE = "num_tables is Cloudflare's count, which its reference says is no longer "
      + "accurate: view tables lists them.";
  private static final BigInteger MAX_SAFE_INTEGER = BigInteger.valueOf(9_007_199_254_740_991L);
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private final String view;
  private final D1Databases.Ref database;
  private final String sql;
  private final ArrayNode params;
  private final String kind;
  private final Integer page;
  private final Integer perPage;

  private D1Read(String view, D1Databases.Ref database, String sql, ArrayNode params, String kind, Integer page,
      Integer perPage) {
    this.view = view;
    this.database = database;
    this.sql = sql;
    this.params = params;
    this.kind = kind;
    this.page = page;
    this.perPage = perPage;
  }

  static D1Read parse(ObjectNode args) throws Refusal {
    Args.only(args, CloudflareTools.D1, ARGS);
    String view = Args.choice(args, "view", VIEWS, "databases");
    D1Databases.Ref database = D1Databases.Ref.parse(args, "database");
    if (!view.equals("databases") && database == null) {
      throw Refusal.badInput("View " + view + " needs database.", "Pass its uuid or name from view databases.");
    }
    switch (view) {
      case "databases" -> Args.notFor(args, view, "database", "sql", "params");
      case "database", "tables" -> Args.notFor(args, view, "sql", "params", "page", "perPage");
      default -> Args.notFor(args, view, "page", "perPage");
    }
    String sql = null;
    ArrayNode params = null;
    String kind = null;
    if (view.equals("query")) {
      sql = D1Sql.sql(args);
      if (sql == null) {
        throw Refusal.badInput("View query needs sql: one statement that reads.", null);
      }
      D1Sql.Read read = D1Sql.read(sql);
      params = D1Sql.params(args, read.parameters());
      kind = read.kind();
    }
    return new D1Read(view, database, sql, params, kind, Args.integer(args, "page", 1, 10_000),
        Args.integer(args, "perPage", 10, 1_000));
  }

  ToolResult run(Call c) throws ConnectorException {
    String a = c.settings().accountId();
    CloudflareApi api = c.api();
    ObjectNode s = Answers.envelope(c, view);
    List<String> notes = new ArrayList<>();
    switch (view) {
      case "databases" -> {
        int size = perPage == null ? 100 : perPage;
        Map<String, String> q = new LinkedHashMap<>();
        q.put("page", page == null ? null : String.valueOf(page));
        q.put("per_page", String.valueOf(size));
        CloudflareApi.Answer r = api.get(c, api.uri(List.of("accounts", a, "d1", "database"), q), "D1");
        ArrayNode items = F.arrayNode();
        for (JsonNode d : r.result()) {
          items.add(Answers.pick(d, D1Databases.FIELDS));
        }
        s.set("items", items);
        Answers.paging(s, r.info());
        if (items.size() >= size) {
          notes.add("More databases may follow: call again with page " + ((page == null ? 1 : page) + 1) + ".");
        }
        if (items.toString().contains("\"num_tables\"")) {
          notes.add(TABLE_COUNT_NOTE);
        }
        return Answers.answer(c, "D1 databases · " + c.cfg().name(), s, notes);
      }
      case "database" -> {
        D1Databases.Database d = D1Databases.details(c, database);
        s.set("item", d.details().deepCopy());
        if (d.details().has("num_tables")) {
          notes.add(TABLE_COUNT_NOTE);
        }
        return Answers.answer(c, "D1 database " + d.text() + " · " + c.cfg().name(), s, notes);
      }
      case "tables" -> {
        D1Databases.Database d = D1Databases.uuid(c, database);
        Result r = raw(c, d.uuid(), TABLES, null);
        int cell = Math.max(16, c.ctx().limits().maxCellChars());
        ArrayNode items = F.arrayNode();
        for (JsonNode row : r.rows()) {
          ObjectNode o = items.addObject();
          o.set("type", r.cell(row, "type", cell));
          o.set("name", r.cell(row, "name", cell));
          o.set("table", r.cell(row, "tbl_name", cell));
          o.set("sql", r.cell(row, "sql", cell));
        }
        s.set("database", d.node());
        s.set("items", items);
        notes.add("Without Cloudflare's own _cf_ tables and SQLite's automatic indexes. Read a table with view "
            + "query.");
        return Answers.answer(c, "D1 tables · " + d.text() + " · " + c.cfg().name(), s, notes);
      }
      default -> {
        return query(c, s);
      }
    }
  }

  /** The rows of the statement as a table, within the call's limits; D1's meta and what it says in the facts. */
  private ToolResult query(Call c, ObjectNode s) throws ConnectorException {
    D1Databases.Database d = D1Databases.uuid(c, database);
    Result r = raw(c, d.uuid(), sql, params);
    Limits limits = c.ctx().limits();
    int maxRows = Math.max(0, limits.maxRows());
    int cell = Math.max(16, limits.maxCellChars());
    long budget = c.budget();
    List<String> names = new ArrayList<>();
    for (JsonNode n : r.columns()) {
      names.add(n.asString(""));
    }
    String[] types = new String[names.size()];
    ArrayNode rows = F.arrayNode();
    long bytes = 0;
    String truncated = null;
    for (JsonNode row : r.rows()) {
      if (rows.size() >= maxRows) {
        truncated = "row_limit";
        break;
      }
      ArrayNode out = F.arrayNode();
      long size = 2;
      for (int i = 0; i < names.size(); i++) {
        JsonNode raw = row.path(i);
        if (types[i] == null) {
          types[i] = type(raw);
        }
        JsonNode v = cell(raw, cell);
        out.add(v);
        size += v.toString().length() + 1;
      }
      if (!rows.isEmpty() && bytes + size > budget) {
        truncated = "size_limit";
        break;
      }
      bytes += size;
      rows.add(out);
    }
    List<ToolResult.Column> columns = new ArrayList<>();
    for (int i = 0; i < names.size(); i++) {
      columns.add(new ToolResult.Column(names.get(i), types[i] == null ? "unknown" : types[i], null, null, null));
    }
    s.set("database", d.node());
    s.put("statement", kind);
    ObjectNode meta = Answers.pick(r.meta(), META);
    s.set("meta", meta);
    s.put("returned", r.rows().size());
    List<String> notes = new ArrayList<>();
    String warning = wrote(meta);
    if (warning != null) {
      s.put("wrote", true);
      s.put("warning", warning);
      notes.add(warning);
      c.ctx().log().log(System.Logger.Level.WARNING, "cloudflare_d1 call {0}: D1 reports that a statement read as "
          + "a read wrote ({1})", c.ctx().callId(), meta.toString());
    }
    if ("row_limit".equals(truncated)) {
      notes.add("D1 returned " + r.rows().size() + " rows; the first " + rows.size() + " are shown. Narrow the "
          + "statement with WHERE or LIMIT.");
    } else if ("size_limit".equals(truncated)) {
      notes.add("Cut at the response size: select fewer or narrower columns, or fewer rows.");
    }
    notes.add(Answers.DATA_NOTE);
    s.put("truncated", truncated != null);
    ArrayNode list = s.putArray("notes");
    notes.forEach(list::add);
    List<ToolResult.Content> content = new ArrayList<>();
    content.add(ToolResult.Content.text("D1 " + d.text() + " · " + kind + " · " + summary(meta)
        + (warning == null ? "" : "\n" + warning)));
    return new ToolResult(content, s, false, new ToolResult.Table(List.copyOf(columns), rows, null),
        truncated != null, truncated, List.of(), 0, 0, null);
  }

  /** The loud report of a statement GateRook read as a read but that D1 says wrote, or {@code null}. */
  static String wrote(JsonNode meta) {
    long written = meta.path("rows_written").asLong(0);
    if (written <= 0 && !meta.path("changed_db").asBoolean(false)) {
      return null;
    }
    return "Warning: D1 reports that this statement " + (written > 0 ? "wrote " + written + (written == 1 ? " row"
        : " rows") : "changed the database") + ", though GateRook read it as a read. Tell the person: no read should "
        + "change D1, and changes go through cloudflare_d1_execute with approval.";
  }

  /** {@code 12 rows read · 0 written · 0.41 ms}. */
  static String summary(JsonNode meta) {
    List<String> parts = new ArrayList<>();
    if (meta.path("rows_read").isNumber()) {
      parts.add(meta.path("rows_read").asLong() + " rows read");
    }
    if (meta.path("rows_written").isNumber()) {
      parts.add(meta.path("rows_written").asLong() + " written");
    }
    if (meta.path("duration").isNumber()) {
      parts.add(String.format(Locale.ROOT, "%.2f ms", meta.path("duration").asDouble()));
    }
    return parts.isEmpty() ? "no meta" : String.join(" · ", parts);
  }

  /** The answer of one statement on {@code POST …/raw}: its columns, rows and meta. */
  record Result(JsonNode columns, JsonNode rows, JsonNode meta) {

    /** A cell of a row by its column's name, as agents see it. */
    JsonNode cell(JsonNode row, String column, int max) {
      for (int i = 0; i < columns.size(); i++) {
        if (column.equals(columns.get(i).asString(""))) {
          return D1Read.cell(row.path(i), max);
        }
      }
      return F.nullNode();
    }
  }

  /** One statement sent to D1's raw endpoint, which answers rows as lists in the order of its columns. */
  static Result raw(Call c, String uuid, String sql, ArrayNode params) throws ConnectorException {
    ObjectNode body = F.objectNode().put("sql", sql);
    if (params != null) {
      body.set("params", params.deepCopy());
    }
    JsonNode result = c.api().send(c, "POST", c.api().uri("accounts", c.settings().accountId(), "d1", "database",
        uuid, "raw"), body, "D1", false).result();
    JsonNode first = result.path(0);
    if (!first.isObject()) {
      throw ConnectorException.resourceError("D1 answered without a result for the statement.", null);
    }
    if (first.path("success").isBoolean() && !first.path("success").asBoolean()) {
      throw ConnectorException.resourceError("D1 refused the statement: " + CloudflareApi.excerpt(first.path("error")
          .asString(first.toString())), null);
    }
    JsonNode results = first.path("results");
    return new Result(results.path("columns").isArray() ? results.path("columns") : F.arrayNode(),
        results.path("rows").isArray() ? results.path("rows") : F.arrayNode(),
        first.path("meta").isObject() ? first.path("meta") : F.objectNode());
  }

  /**
   * One cell as agents see it: an integer that JavaScript can't hold exactly as its digits, a long text cut to
   * {@code max} characters, a blob as its size.
   */
  static JsonNode cell(JsonNode v, int max) {
    if (v == null || v.isNull() || v.isMissingNode()) {
      return F.nullNode();
    }
    if (v.isIntegralNumber()) {
      BigInteger b = v.bigIntegerValue();
      return b.abs().compareTo(MAX_SAFE_INTEGER) <= 0 ? F.numberNode(b.longValue()) : F.stringNode(b.toString());
    }
    if (v.isNumber()) {
      double d = v.doubleValue();
      return Double.isFinite(d) ? F.numberNode(d) : F.stringNode(String.valueOf(d));
    }
    if (v.isBoolean()) {
      return F.booleanNode(v.asBoolean());
    }
    if (blob(v)) {
      return F.stringNode("‹blob, " + v.size() + (v.size() == 1 ? " byte›" : " bytes›"));
    }
    return text(v.isString() ? v.asString() : v.toString(), max);
  }

  private static String type(JsonNode v) {
    if (v == null || v.isNull() || v.isMissingNode()) {
      return null;
    }
    if (v.isIntegralNumber()) {
      return "integer";
    }
    if (v.isNumber()) {
      return "real";
    }
    if (v.isBoolean()) {
      return "boolean";
    }
    return blob(v) ? "blob" : "text";
  }

  /** D1 answers a blob as a list of its bytes. */
  private static boolean blob(JsonNode v) {
    if (!v.isArray()) {
      return false;
    }
    for (JsonNode b : v) {
      if (!b.isIntegralNumber() || b.asInt() < 0 || b.asInt() > 255) {
        return false;
      }
    }
    return true;
  }

  static JsonNode text(String v, int max) {
    if (v.length() <= max) {
      return F.stringNode(v);
    }
    int end = Character.isHighSurrogate(v.charAt(max - 1)) ? max - 1 : max;
    return F.stringNode(v.substring(0, end) + "…‹" + v.length() + " characters›");
  }
}
