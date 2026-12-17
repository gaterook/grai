package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cloudflare_d1_execute}: one statement that changes a D1 database, with its positional parameters, or up to
 * {@link D1Sql#MAX_STATEMENTS} of them as one D1 batch, on {@code POST …/d1/database/{uuid}/query}. What may run is
 * decided by {@link D1Sql#changes}, without I/O.
 *
 * <p>The approver sees the exact request, with the database's uuid, and every statement as it was written. An
 * {@code UPDATE} or {@code DELETE} without {@code WHERE} and a {@code DROP} are flagged, and the rows of the table that
 * such a statement or a {@code DROP TABLE} names are counted first with a {@code SELECT COUNT(*)} GateRook writes,
 * which reads and changes nothing. The statements run only while those counts still hold, and are never retried.
 */
final class D1Execute extends Change {

  static final Set<String> ARGS = Set.of("connection", "database", "sql", "params", "note");
  /** Tables counted for one approval at most. */
  static final int MAX_COUNTS = 3;
  /** Time left before another count is started. */
  static final Duration COUNT_MARGIN = Duration.ofMillis(1_500);
  /** What agents see of D1's meta of a statement that ran. */
  static final String[] META = {"changes", "last_row_id", "rows_read", "rows_written", "duration", "changed_db",
      "size_after"};
  /** Rows of a statement's RETURNING shown at most. */
  static final int MAX_RETURNED = 100;

  private final D1Databases.Ref ref;
  private final String sql;
  private final ArrayNode params;
  private final List<D1Sql.Write> writes;
  /** The database {@link #request} resolved: the context, the check before sending and the answer name it. */
  private D1Databases.Database database;

  private D1Execute(D1Databases.Ref ref, String sql, ArrayNode params, List<D1Sql.Write> writes) {
    this.ref = ref;
    this.sql = sql;
    this.params = params;
    this.writes = writes;
  }

  static D1Execute parse(ObjectNode args) throws Refusal {
    Args.only(args, CloudflareTools.D1_EXECUTE, ARGS);
    Args.note(args);
    D1Databases.Ref ref = D1Databases.Ref.parse(args, "database");
    if (ref == null) {
      throw Refusal.badInput("The call names no database.", "Pass its uuid or name from cloudflare_d1 view "
          + "databases.");
    }
    String sql = D1Sql.sql(args);
    if (sql == null) {
      throw Refusal.badInput("The call names no sql: the statements to run.", null);
    }
    D1Sql.Script script = D1Sql.changes(sql);
    return new D1Execute(ref, sql, D1Sql.params(args, script.parameters()), script.statements());
  }

  @Override
  String tool() {
    return CloudflareTools.D1_EXECUTE;
  }

  @Override
  String what() {
    return "D1";
  }

  @Override
  Classification classification(String connection) {
    ObjectNode facts = Answers.F.objectNode();
    facts.put("cloudflare.database", ref.text());
    facts.put("cloudflare.action", "d1.execute");
    ArrayNode kinds = facts.putArray("cloudflare.statements");
    writes.forEach(w -> kinds.add(w.kind()));
    String what = writes.size() == 1 ? writes.getFirst().title() : writes.size() + " statements ("
        + String.join(", ", writes.stream().limit(3).map(D1Sql.Write::title).toList())
        + (writes.size() > 3 ? ", …" : "") + ")";
    return Classification.mutation("Runs " + Args.abbreviate(what) + " on D1 database " + ref.text(), facts);
  }

  @Override
  Request request(Call c) throws ConnectorException {
    database = D1Databases.details(c, ref);
    ObjectNode body = Answers.F.objectNode();
    if (writes.size() == 1) {
      body.put("sql", sql);
      if (params != null) {
        body.set("params", params.deepCopy());
      }
    } else {
      ArrayNode batch = body.putArray("batch");
      for (D1Sql.Write w : writes) {
        batch.addObject().put("sql", w.text(sql));
      }
    }
    return new Request("POST", c.api().uri("accounts", c.settings().accountId(), "d1", "database", database.uuid(),
        "query"), body);
  }

  @Override
  Context context(Call c, Request r) throws ConnectorException {
    List<Field> fields = new ArrayList<>();
    JsonNode size = database.details().path("file_size");
    fields.add(new Field("Database", database.text() + (size.isNumber() ? String.format(Locale.ROOT, " · %,d bytes",
        size.asLong()) : "")));
    if (writes.size() > 1) {
      fields.add(new Field("Runs", writes.size() + " statements as one D1 batch"));
    }
    for (int i = 0; i < writes.size(); i++) {
      fields.add(new Field(writes.size() == 1 ? "Statement" : "Statement " + (i + 1), writes.get(i).text(sql)));
    }
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    ObjectNode counts = Answers.F.objectNode();
    for (D1Sql.Write w : writes) {
      boolean counted = (w.everyRow() || w.kind().equals("DROP TABLE")) && !w.name().isEmpty();
      String rows = counted && (counts.size() < MAX_COUNTS || counts.has(w.object())) ? rows(c, w, counts) : null;
      String now = rows != null && rows.matches("\\d+") ? " (" + rows + " now)" : "";
      if (w.everyRow()) {
        warnings.add(w.title() + " has no WHERE: it " + (w.kind().equals("DELETE") ? "deletes" : "changes")
            + " every row of " + w.object() + now + ".");
      }
      if (w.kind().equals("DROP TABLE")) {
        warnings.add(w.title() + " drops the table and its rows" + now + ": only D1 Time Travel, which restores the "
            + "whole database, brings them back.");
      } else if (w.dropped() != null) {
        warnings.add(w.title() + " drops " + w.dropped() + ".");
      }
      if (rows != null) {
        impact.add(new Field("Rows of " + w.object(), rows));
      }
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("cloudflare.database", database.name() == null || database.name().isEmpty() ? database.uuid()
        : database.name());
    facets.put("cloudflare.action", "d1.execute");
    ObjectNode state = Answers.F.objectNode().put("database", database.uuid());
    state.set("counts", counts);
    String target = database.name() == null || database.name().isEmpty() ? database.uuid() : database.name();
    return new Context("D1 database " + database.text(), "Run " + (writes.size() == 1 ? writes.getFirst().title()
        : writes.size() + " statements") + " on " + target, fields, impact, warnings, facets, state);
  }

  /**
   * The rows of the table a statement names, as text: a number, kept in {@code counts} to hold when the change runs,
   * or why it isn't known. The count is a {@code SELECT COUNT(*)} GateRook writes, read as a read like any other.
   */
  private String rows(Call c, D1Sql.Write w, ObjectNode counts) {
    if (counts.has(w.object())) {
      return counts.path(w.object()).asString();
    }
    if (c.ctx().remaining().compareTo(COUNT_MARGIN) <= 0) {
      return "not counted: the preparation ran out of time";
    }
    try {
      long n = count(c, w.name());
      counts.put(w.object(), String.valueOf(n));
      return String.valueOf(n);
    } catch (ConnectorException | Refusal e) {
      return "unknown: " + CloudflareApi.excerpt(e.getMessage());
    }
  }

  private long count(Call c, List<String> name) throws ConnectorException, Refusal {
    String counting = "SELECT COUNT(*) FROM " + String.join(".", name.stream().map(D1Execute::quote).toList());
    D1Sql.read(counting);
    D1Read.Result r = D1Read.raw(c, database.uuid(), counting, null);
    JsonNode n = r.rows().path(0).path(0);
    if (!n.canConvertToLong()) {
      throw ConnectorException.resourceError("D1 answered no count.", null);
    }
    return n.asLong();
  }

  /** A name in double quotes, its quotes doubled: one identifier whatever it holds. */
  static String quote(String name) {
    return "\"" + name.replace("\"", "\"\"") + "\"";
  }

  @Override
  void stillCurrent(Call c, Request r, JsonNode state) throws ConnectorException {
    if (state == null || !database.uuid().equals(state.path("database").asString(null))
        || !state.path("counts").isObject()) {
      throw ConnectorException.denied("GateRook has no record of what these statements were approved against. Not "
          + "executed: call cloudflare_d1_execute again.");
    }
    for (D1Sql.Write w : writes) {
      String then = state.path("counts").path(w.object()).asString(null);
      if (then == null || w.name().isEmpty()) {
        continue;
      }
      long now;
      try {
        now = count(c, w.name());
      } catch (Refusal | ConnectorException e) {
        throw ConnectorException.denied("The rows of " + w.object() + " can't be counted now ("
            + CloudflareApi.excerpt(e.getMessage()) + "); the approval showed " + then + ". Not executed: ask for a "
            + "new approval.");
      }
      if (!then.equals(String.valueOf(now))) {
        throw ConnectorException.denied(w.object() + " has " + now + " rows now; the approval showed " + then
            + ". Not executed: ask for a new approval.");
      }
    }
  }

  @Override
  ToolResult answer(Call c, Request r, CloudflareApi.Answer a) {
    ObjectNode s = Answers.envelope(c, "d1.execute");
    s.set("database", database.node());
    s.put("request", r.method() + " " + c.api().relative(r.uri()));
    int cell = Math.max(16, c.ctx().limits().maxCellChars());
    int returned = Math.max(0, Math.min(MAX_RETURNED, c.ctx().limits().maxRows()));
    ArrayNode items = Answers.F.arrayNode();
    JsonNode results = a.result();
    for (int i = 0; i < writes.size(); i++) {
      JsonNode result = results.path(i);
      ObjectNode item = items.addObject();
      item.put("statement", writes.get(i).title());
      item.set("meta", Answers.pick(result.path("meta"), META));
      if (result.path("success").isBoolean()) {
        item.put("success", result.path("success").asBoolean());
      }
      JsonNode rows = result.path("results");
      if (rows.isArray() && !rows.isEmpty()) {
        ArrayNode out = item.putArray("rows");
        for (JsonNode row : rows) {
          if (out.size() >= returned) {
            item.put("rowsCut", true);
            break;
          }
          ObjectNode o = out.addObject();
          row.properties().forEach(e -> o.set(e.getKey(), D1Read.cell(e.getValue(), cell)));
        }
      }
    }
    s.set("items", items);
    List<String> notes = new ArrayList<>();
    notes.add("D1's meta of each statement: changes, last_row_id, rows_written and duration.");
    if (results.size() < writes.size()) {
      notes.add("D1 answered for " + results.size() + " of " + writes.size() + " statements.");
    }
    return Answers.answer(c, "D1 statements run · " + database.text() + " · " + c.cfg().name(), s, notes);
  }
}
