package com.gaterook.connectors.sql;

import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The objects of {@code sql_list_objects} and {@code sql_describe_object}: views, materialized views, functions,
 * procedures, triggers, sequences and types, as each dialect's catalog ({@link SqlCatalog#objects},
 * {@link SqlCatalog#describeObject}) reads them, and the answers they become.
 *
 * <p>The table allowlist names tables, so it opens objects by schema: with a restricted list only the schemas it may
 * allow show objects at all, a view or a materialized view must itself be on the list, as {@code sql_query} would
 * read it, and a trigger needs its table on the list.
 */
final class SqlObjects {

  /** Most objects one name describes: overloads of a routine, or objects of different kinds. */
  static final int MAX_DESCRIBED = 20;
  /** Default and largest number of objects a listing returns. */
  static final int DEFAULT_LIMIT = 200;
  static final int MAX_LIMIT = 1_000;

  private SqlObjects() {}

  /** A kind of object, as the tools' arguments name it. */
  enum Kind {
    VIEW("view"), MATERIALIZED_VIEW("materialized_view"), FUNCTION("function"), PROCEDURE("procedure"),
    TRIGGER("trigger"), SEQUENCE("sequence"), TYPE("type");

    final String id;

    Kind(String id) {
      this.id = id;
    }

    /** The kind of {@code id}, or {@code null}. */
    static Kind of(String id) {
      for (Kind k : values()) {
        if (k.id.equals(id)) {
          return k;
        }
      }
      return null;
    }

    /** {@code materialized view}, for the text the agent reads. */
    String words() {
      return id.replace('_', ' ');
    }

    String plural() {
      return words() + "s";
    }
  }

  /**
   * One object of a listing.
   *
   * @param signature a routine's name with its arguments, {@code f_read(x integer)}
   * @param returns   a function's result type
   * @param table     a trigger's table, as its catalog spells it
   * @param timing    a trigger's timing and events, {@code BEFORE INSERT OR UPDATE FOR EACH ROW}
   */
  record Entry(Kind kind, String schema, String name, String signature, String returns, String tableSchema,
      String table, String timing, String comment) {}

  /** What a listing found, in order, and whether more matched than it returns. */
  record Listing(List<Entry> entries, boolean truncated) {}

  /** A kind a dialect doesn't have, and why. */
  record Skipped(Kind kind, String reason) {}

  /**
   * One object's definition.
   *
   * @param language   a routine's language
   * @param parameters what else the kind has: a sequence's start, increment and bounds, a routine's characteristics
   * @param definition the source as the database keeps it, read up to the connector's limit; {@code null} when the
   *                   database doesn't show it to this user
   * @param note       why something is missing, for the agent
   */
  record Description(Kind kind, String schema, String name, String signature, String returns, String language,
      String tableSchema, String table, String timing, ObjectNode parameters, String comment,
      SqlBounds.Text definition, String note) {}

  /** Which objects the call may show: by schema, and by table for the kinds that are or belong to one. */
  record Filter(Allowlist allowlist, SqlSyntax syntax) {

    boolean restricted() {
      return allowlist.restricted();
    }

    /** Whether any object of {@code schema} may be shown. */
    boolean schema(String schema) {
      return !allowlist.restricted() || (schema != null && allowlist.mayAllowSchema(schema));
    }

    boolean allows(Kind kind, String schema, String name, String tableSchema, String table) {
      if (!allowlist.restricted()) {
        return true;
      }
      if (!schema(schema)) {
        return false;
      }
      return switch (kind) {
        case VIEW, MATERIALIZED_VIEW -> allowlist.allows(ref(schema, name));
        case TRIGGER -> table != null && allowlist.allows(ref(tableSchema == null ? schema : tableSchema, table));
        default -> true;
      };
    }

    boolean allows(Entry e) {
      return allows(e.kind(), e.schema(), e.name(), e.tableSchema(), e.table());
    }

    boolean allows(Description d) {
      return allows(d.kind(), d.schema(), d.name(), d.tableSchema(), d.table());
    }

    /** SQLite compares names without ASCII case, as the allowlist's entries are kept. */
    private TableRef ref(String schema, String name) {
      return new TableRef(schema, syntax == SqlSyntax.SQLITE ? IdentifierRules.asciiLower(name) : name);
    }
  }

  // ── Listing ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** The answer of {@code sql_list_objects}. */
  static ToolResult listing(Listing listing, List<Skipped> skipped, SqlSyntax syntax, Limits limits) {
    int cell = Math.max(16, limits.maxCellChars());
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    ArrayNode objects = out.putArray("objects");
    Map<String, List<String>> bySchema = new LinkedHashMap<>();
    for (Entry e : listing.entries()) {
      ObjectNode o = objects.addObject().put("schema", e.schema()).put("name", e.name()).put("kind", e.kind().id);
      putText(o, "signature", e.signature(), cell);
      putText(o, "returns", e.returns(), cell);
      if (e.table() != null) {
        o.put("table", table(e.tableSchema() == null ? e.schema() : e.tableSchema(), e.table(), syntax));
      }
      putText(o, "timing", e.timing(), cell);
      o.set("comment", e.comment() == null ? JsonNodeFactory.instance.nullNode()
          : JsonNodeFactory.instance.stringNode(SqlBounds.cell(e.comment(), cell)));
      bySchema.computeIfAbsent(e.schema(), k -> new ArrayList<>()).add(e.kind().words() + " " + label(e, syntax));
    }
    ArrayNode skips = out.putArray("skipped");
    for (Skipped s : skipped) {
      skips.addObject().put("kind", s.kind().id).put("reason", s.reason());
    }
    out.put("truncated", listing.truncated());
    StringBuilder text = new StringBuilder();
    bySchema.forEach((schema, names) -> text.append(schema).append(" (").append(names.size())
        .append(names.size() == 1 ? " object" : " objects").append("): ").append(String.join(", ", names))
        .append('\n'));
    if (text.isEmpty()) {
      text.append("No objects you may use match.\n");
    }
    for (Skipped s : skipped) {
      text.append("No ").append(s.kind().plural()).append(": ").append(s.reason()).append('\n');
    }
    if (listing.truncated()) {
      text.append("More objects match: narrow it with schema, kinds or pattern.\n");
    }
    ToolResult result = ToolResult.json(out, text.toString().strip());
    return listing.truncated() ? result.truncated("row_limit") : result;
  }

  /**
   * {@code f_read(x integer) → integer}, {@code orders_audit on public.orders (AFTER INSERT)},
   * {@code daily_totals}.
   */
  private static String label(Entry e, SqlSyntax syntax) {
    String name = e.signature() != null ? e.signature() : IdentifierRules.quoteIfNeeded(e.name(), syntax);
    StringBuilder s = new StringBuilder(name);
    if (e.returns() != null) {
      s.append(" → ").append(e.returns());
    }
    if (e.table() != null) {
      s.append(" on ").append(table(e.tableSchema() == null ? e.schema() : e.tableSchema(), e.table(), syntax));
    }
    if (e.timing() != null) {
      s.append(" (").append(e.timing()).append(')');
    }
    return s.toString();
  }

  // ── Description ─────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The answer of {@code sql_describe_object}: each object with its definition, line by line cut to the cell limit,
   * all definitions together to what the response limit leaves, half for the structured content and half for the
   * text.
   */
  static ToolResult description(List<Description> found, boolean more, SqlSyntax syntax, Limits limits) {
    int cell = Math.max(16, limits.maxCellChars());
    JsonNodeFactory f = JsonNodeFactory.instance;
    ObjectNode out = f.objectNode();
    ArrayNode objects = out.putArray("objects");
    List<String> headers = new ArrayList<>();
    for (Description d : found) {
      ObjectNode o = objects.addObject().put("schema", d.schema()).put("name", d.name()).put("kind", d.kind().id);
      putText(o, "signature", d.signature(), cell);
      putText(o, "returns", d.returns(), cell);
      putText(o, "language", d.language(), cell);
      if (d.table() != null) {
        o.put("table", table(d.tableSchema() == null ? d.schema() : d.tableSchema(), d.table(), syntax));
      }
      putText(o, "timing", d.timing(), cell);
      if (d.parameters() != null && !d.parameters().isEmpty()) {
        o.set("parameters", d.parameters());
      }
      o.set("comment", d.comment() == null ? f.nullNode() : f.stringNode(SqlBounds.cell(d.comment(), cell)));
      if (d.note() != null) {
        o.put("note", d.note());
      }
      headers.add(header(d, syntax));
    }
    long other = SqlBounds.jsonBytes(out) + String.join("\n", headers).length() * 3L + 64;
    long share = SqlBounds.share(limits.maxResponseBytes(), other) / Math.max(1, found.size());
    StringBuilder text = new StringBuilder();
    boolean truncated = more;
    for (int i = 0; i < found.size(); i++) {
      Description d = found.get(i);
      ObjectNode o = (ObjectNode) objects.get(i);
      if (i > 0) {
        text.append("\n\n");
      }
      text.append(headers.get(i));
      if (d.definition() == null) {
        o.putNull("definition");
        o.put("definitionTruncated", false);
        continue;
      }
      SqlBounds.Lines lines = SqlBounds.bound(SqlBounds.lines(d.definition().text()), limits.maxCellChars(), share);
      boolean cut = lines.truncated() || d.definition().cut();
      o.put("definition", lines.joined());
      o.put("definitionTruncated", cut);
      truncated |= cut;
      text.append('\n').append(lines.joined());
      if (cut) {
        text.append("\n… the definition was cut to the call's limits.");
      }
    }
    out.put("truncated", truncated);
    if (more) {
      text.append("\n\nMore objects have this name than one answer shows: pass kind.");
    }
    ToolResult result = ToolResult.json(out, text.toString());
    return truncated ? result.truncated("size_limit") : result;
  }

  /** {@code public.f_read (function): f_read(x integer) → integer · language sql}. */
  private static String header(Description d, SqlSyntax syntax) {
    StringBuilder s = new StringBuilder(table(d.schema(), d.name(), syntax)).append(" (").append(d.kind().words())
        .append(')');
    List<String> facts = new ArrayList<>();
    if (d.signature() != null) {
      facts.add(d.signature() + (d.returns() == null ? "" : " → " + d.returns()));
    } else if (d.returns() != null) {
      facts.add("→ " + d.returns());
    }
    if (d.table() != null) {
      facts.add("on " + table(d.tableSchema() == null ? d.schema() : d.tableSchema(), d.table(), syntax)
          + (d.timing() == null ? "" : ", " + d.timing()));
    }
    if (d.language() != null) {
      facts.add("language " + d.language());
    }
    if (d.parameters() != null && !d.parameters().isEmpty()) {
      List<String> parts = new ArrayList<>();
      d.parameters().properties().forEach(e -> parts.add(e.getKey() + " " + (e.getValue().isString()
          ? e.getValue().asString() : e.getValue().toString())));
      facts.add(String.join(", ", parts));
    }
    if (!facts.isEmpty()) {
      s.append(": ").append(String.join(" · ", facts));
    }
    if (d.comment() != null) {
      s.append("\nComment: ").append(SqlBounds.cell(d.comment(), 500));
    }
    if (d.note() != null) {
      s.append("\nNote: ").append(d.note());
    }
    return s.toString();
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The entries of a listing in order (schema, name, kind), the first {@code limit} of them; {@code scanCut} when a
   * catalog query stopped at its scan limit, so more may have matched.
   */
  static Listing finish(List<Entry> all, int limit, boolean scanCut) {
    List<Entry> sorted = new ArrayList<>(all);
    sorted.sort(java.util.Comparator.comparing(Entry::schema).thenComparing(Entry::name)
        .thenComparing(Entry::kind).thenComparing(e -> e.signature() == null ? "" : e.signature()));
    boolean truncated = scanCut || sorted.size() > limit;
    return new Listing(List.copyOf(sorted.subList(0, Math.min(limit, sorted.size()))), truncated);
  }

  /** {@code schema.name}, quoted where the server needs it. */
  static String table(String schema, String name, SqlSyntax syntax) {
    return IdentifierRules.display(new TableRef(schema, name), syntax);
  }

  private static void putText(ObjectNode o, String field, String value, int cell) {
    if (value != null) {
      o.put(field, SqlBounds.cell(value, cell));
    }
  }

  /**
   * A parameter's value as JSON: integers that stay exact, booleans of {@code YES}/{@code NO} and {@code Y}/{@code N}
   * where the catalog says so, text otherwise.
   */
  static JsonNode value(String text) {
    JsonNodeFactory f = JsonNodeFactory.instance;
    if (text == null) {
      return f.nullNode();
    }
    String t = text.strip();
    if (t.matches("-?\\d{1,16}")) {
      long v = Long.parseLong(t);
      if (Math.abs(v) <= ResultReader.MAX_SAFE_INTEGER) {
        return f.numberNode(v);
      }
    }
    return f.stringNode(t);
  }

  /** {@code YES}, {@code Y}, {@code 1}, {@code true} as true. */
  static boolean yes(String text) {
    if (text == null) {
      return false;
    }
    String t = text.strip().toUpperCase(Locale.ROOT);
    return t.equals("YES") || t.equals("Y") || t.equals("1") || t.equals("TRUE");
  }

  /** The requested kinds in their order, every kind when none is named; unknown names are refused by the caller. */
  static List<Kind> kinds(JsonNode requested) {
    List<Kind> out = new ArrayList<>();
    if (requested != null && requested.isArray()) {
      for (JsonNode n : requested) {
        Kind k = Kind.of(n.asString(""));
        if (k != null && !out.contains(k)) {
          out.add(k);
        }
      }
    }
    if (out.isEmpty()) {
      out.addAll(List.of(Kind.values()));
    }
    out.sort(null);
    return List.copyOf(out);
  }
}
