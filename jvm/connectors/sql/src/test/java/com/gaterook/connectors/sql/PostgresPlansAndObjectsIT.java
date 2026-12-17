package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * sql_explain, sql_list_objects and sql_describe_object against a real PostgreSQL 16, the seed of
 * {@link LocalPostgres} with a trigger, an enum and a materialized view added. Plans run as {@code rw}, who may write:
 * what keeps EXPLAIN ANALYZE from writing is the READ ONLY transaction, as for sql_query.
 */
class PostgresPlansAndObjectsIT {

  @RegisterExtension
  static final LocalPostgres PG = new LocalPostgres();

  private static final JdbcSqlConnector CONNECTOR = new JdbcSqlConnector(new PostgresDialect());
  private static final Path WORK = Path.of("target", "pg-work").toAbsolutePath();

  @BeforeAll
  static void objects() throws SQLException {
    PG.exec("CREATE OR REPLACE FUNCTION f_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
        "DROP TRIGGER IF EXISTS orders_audit ON orders",
        "CREATE TRIGGER orders_audit BEFORE INSERT OR UPDATE ON orders FOR EACH ROW EXECUTE FUNCTION f_audit()",
        "DO $$ BEGIN CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy'); EXCEPTION WHEN duplicate_object THEN NULL; "
            + "END $$",
        "CREATE MATERIALIZED VIEW IF NOT EXISTS reporting.monthly AS SELECT date_trunc('month', created_at) AS month, "
            + "count(*) AS n FROM orders GROUP BY 1",
        "GRANT SELECT ON reporting.monthly TO ro, rw",
        "COMMENT ON FUNCTION f_read(int) IS 'Doubles its argument'");
  }

  @AfterAll
  static void close() {
    CONNECTOR.close();
  }

  private static ConnectionConfig cfg(String user) {
    return Fixtures.config("postgres", Env.DEV, "127.0.0.1", PG.port(), "app", user, null, null);
  }

  private static Fixtures.Secrets secrets(String user) {
    return Fixtures.Secrets.password(LocalPostgres.password(user));
  }

  private static Fixtures.Context ctx() {
    return Fixtures.Context.of(Env.DEV, WORK);
  }

  private static long count(String sql) throws SQLException {
    try (Connection c = PG.superuser(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
      rs.next();
      return rs.getLong(1);
    }
  }

  private static JsonNode output(String tool) {
    return CONNECTOR.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst().orElseThrow()
        .outputSchema();
  }

  /** A call classified as the core would, then run: the classification must be a read. */
  private static ToolResult run(String user, ToolCall call, ObjectNode policy, Fixtures.Context ctx)
      throws ConnectorException {
    Classification c = CONNECTOR.classify(call, cfg(user), Fixtures.policy(Env.DEV, policy));
    assertThat(c.kind()).as(String.valueOf(c.reason())).isEqualTo(Classification.Kind.READ);
    return CONNECTOR.execute(call, cfg(user), secrets(user), ctx);
  }

  private static ToolCall explain(String sql, boolean analyze) {
    return Fixtures.call("sql_explain", Fixtures.object().put("sql", sql).put("analyze", analyze));
  }

  // ── sql_explain ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void explainPlansAReadWithoutRunningIt() throws Exception {
    ToolResult r = run("ro", explain("SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id "
        + "WHERE o.note LIKE '%call%'", false), null, ctx());

    JsonNode s = r.structuredContent();
    assertThat(PostgresIT.validate(output("sql_explain"), s)).isEmpty();
    assertThat(s.path("explain").asString()).isEqualTo("EXPLAIN (FORMAT JSON)");
    assertThat(s.path("analyzed").asBoolean()).isFalse();
    assertThat(s.path("format").asString()).isEqualTo("json");
    assertThat(s.at("/summary/fullScans").toString()).contains("orders");
    assertThat(s.at("/summary/estimatedRows").isNumber()).isTrue();
    assertThat(s.at("/summary/estimatedCost").isNumber()).isTrue();
    assertThat(s.at("/summary/operators").findValuesAsString("operator")).contains("Seq Scan");
    assertThat(s.path("plan").get(0).asString()).isEqualTo("[");
    assertThat(s.has("summary") && !s.at("/summary").has("actualRows")).isTrue();
    assertThat(r.content().getFirst().text()).startsWith("PostgreSQL 16 plan · EXPLAIN (FORMAT JSON): ~")
        .contains("Full scans: ").contains("\nPlan (json):\n[");
  }

  @Test
  void analyzeRunsTheQueryInTheReadOnlyTransactionAndAddsActualRowsAndTime() throws Exception {
    ToolResult r = run("rw", explain("SELECT count(*) FROM order_items", true), null, ctx());

    JsonNode s = r.structuredContent();
    assertThat(PostgresIT.validate(output("sql_explain"), s)).isEmpty();
    assertThat(s.path("explain").asString()).isEqualTo("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)");
    assertThat(s.path("analyzed").asBoolean()).isTrue();
    assertThat(s.at("/summary/actualRows").asLong()).isEqualTo(1);
    assertThat(s.at("/summary/actualTimeMs").isNumber()).isTrue();
    assertThat(s.at("/summary/planningTimeMs").isNumber()).isTrue();
    assertThat(s.at("/summary/operators/1/actualRows").asLong()).isGreaterThanOrEqualTo(3);
    assertThat(s.path("plan").toString()).contains("Shared Hit Blocks");

    // nextval is built in, so analyze runs it, and the read-only transaction refuses its write.
    long before = count("SELECT last_value FROM ticket_seq");
    assertThatThrownBy(() -> run("rw", explain("SELECT nextval('ticket_seq')", true), null, ctx()))
        .hasMessageContaining("read-only transaction");
    assertThat(count("SELECT last_value FROM ticket_seq")).isEqualTo(before);
  }

  @Test
  void aWritingFunctionWaitsForAPersonAndEvenApprovedItsAnalyzeCantWrite() throws Exception {
    ConnectionConfig cfg = cfg("rw");
    long before = count("SELECT count(*) FROM audit_log");
    for (boolean analyze : new boolean[] {false, true}) {
      ToolCall call = explain("SELECT f_write()", analyze);
      assertThat(CONNECTOR.classify(call, cfg, Fixtures.policy(Env.DEV, null)).kind())
          .isEqualTo(Classification.Kind.MUTATION);
      assertThatThrownBy(() -> CONNECTOR.execute(call, cfg, secrets("rw"), ctx()))
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
      ActionPreview preview = CONNECTOR.describeAction(call, cfg);
      assertThat(preview.text()).isEqualTo("SELECT f_write()");
      if (analyze) {
        assertThatThrownBy(() -> CONNECTOR.execute(call, cfg, secrets("rw"), ctx().approved(preview.payload())))
            .hasMessageContaining("read-only transaction");
      } else {
        // EXPLAIN without ANALYZE plans the volatile call and never runs it.
        ToolResult r = CONNECTOR.execute(call, cfg, secrets("rw"), ctx().approved(preview.payload()));
        assertThat(r.structuredContent().path("analyzed").asBoolean()).isFalse();
      }
    }
    assertThat(count("SELECT count(*) FROM audit_log")).isEqualTo(before);
  }

  @Test
  void explainRefusesWritesKeepsTheAllowlistAndStopsAtTheStatementTimeout() throws Exception {
    ConnectionConfig cfg = cfg("rw");
    long items = count("SELECT count(*) FROM order_items");
    for (String sql : new String[] {"DELETE FROM order_items", "EXPLAIN ANALYZE DELETE FROM order_items",
        "WITH d AS (DELETE FROM order_items RETURNING *) SELECT count(*) FROM d"}) {
      Classification c = CONNECTOR.classify(explain(sql, true), cfg, Fixtures.policy(Env.DEV, null));
      assertThat(c.ruleId()).as(sql).isEqualTo("dev.sql.explain-writes");
      assertThatThrownBy(() -> CONNECTOR.execute(explain(sql, true), cfg, secrets("rw"), ctx())).as(sql)
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(count("SELECT count(*) FROM order_items")).isEqualTo(items);

    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("public.orders");
    assertThat(CONNECTOR.classify(explain("SELECT * FROM customers", false), cfg, Fixtures.policy(Env.DEV, policy))
        .ruleId()).isEqualTo("dev.sql.table-not-allowed");
    assertThat(run("rw", explain("SELECT * FROM orders", false), policy, ctx()).structuredContent()
        .at("/summary/operators").size()).isPositive();

    long started = System.nanoTime();
    assertThatThrownBy(() -> run("rw", explain("SELECT pg_sleep(10)", true), null,
        ctx().with(Fixtures.limits(100, Duration.ofMillis(500)))))
        .hasMessage("Statement timeout (0.5 s on dev) exceeded. Narrow the WHERE clause or add LIMIT.");
    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
    assertThatThrownBy(() -> run("rw", explain("SELECT * FROM ordrs", false), null, ctx()))
        .hasMessageStartingWith("ERROR 42P01: relation \"ordrs\" does not exist");
  }

  // ── sql_list_objects ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void listObjectsShowsWhatTheUserMayUse() throws Exception {
    ToolResult r = run("ro", Fixtures.call("sql_list_objects", Fixtures.object()), null, ctx());

    JsonNode s = r.structuredContent();
    assertThat(PostgresIT.validate(output("sql_list_objects"), s)).isEmpty();
    assertThat(s.path("skipped").isEmpty()).isTrue();
    assertThat(names(s, "view")).contains("reporting.daily_totals");
    assertThat(names(s, "materialized_view")).contains("reporting.monthly");
    assertThat(names(s, "function")).contains("public.f_write", "public.f_read", "public.f_audit");
    assertThat(names(s, "procedure")).contains("public.p_write");
    assertThat(names(s, "trigger")).containsExactly("public.orders_audit");
    assertThat(names(s, "sequence")).contains("public.ticket_seq", "public.orders_id_seq");
    assertThat(names(s, "type")).contains("public.mood");
    // secret_stuff isn't open to ro (no USAGE): nothing of it is listed.
    assertThat(s.path("objects").findValuesAsString("schema")).doesNotContain("secret_stuff");
    JsonNode fRead = object(s, "f_read");
    assertThat(fRead.path("signature").asString()).isEqualTo("f_read(x integer)");
    assertThat(fRead.path("returns").asString()).isEqualTo("integer");
    assertThat(fRead.path("comment").asString()).isEqualTo("Doubles its argument");
    JsonNode trigger = object(s, "orders_audit");
    assertThat(trigger.path("table").asString()).isEqualTo("public.orders");
    assertThat(trigger.path("timing").asString()).isEqualTo("BEFORE INSERT OR UPDATE FOR EACH ROW");
    assertThat(r.content().getFirst().text()).contains("public (").contains("function f_read(x integer) → integer");

    JsonNode functions = run("ro", Fixtures.call("sql_list_objects", Fixtures.object().put("pattern", "f\\_%")
        .set("kinds", Fixtures.JSON.createArrayNode().add("function"))), null, ctx()).structuredContent();
    assertThat(functions.path("objects").findValuesAsString("name")).containsExactly("f_audit", "f_read", "f_write");

    JsonNode two = run("ro", Fixtures.call("sql_list_objects", Fixtures.object().put("limit", 2)), null, ctx())
        .structuredContent();
    assertThat(two.path("objects").size()).isEqualTo(2);
    assertThat(two.path("truncated").asBoolean()).isTrue();
  }

  @Test
  void anAllowlistListsOnlyItsSchemasAndTheViewsAndTriggersOfItsTables() throws Exception {
    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("public.orders");

    JsonNode s = run("ro", Fixtures.call("sql_list_objects", Fixtures.object()), policy, ctx()).structuredContent();

    assertThat(s.path("objects").findValuesAsString("schema")).containsOnly("public");
    assertThat(names(s, "trigger")).containsExactly("public.orders_audit");
    assertThat(names(s, "function")).contains("public.f_read");
    assertThat(names(s, "view")).isEmpty();
    assertThat(names(s, "materialized_view")).isEmpty();

    ObjectNode customers = Fixtures.object();
    customers.putArray("allowlist").add("public.customers");
    JsonNode none = run("ro", Fixtures.call("sql_list_objects", Fixtures.object().set("kinds",
        Fixtures.JSON.createArrayNode().add("trigger"))), customers, ctx()).structuredContent();
    assertThat(none.path("objects").isEmpty()).as("orders_audit is on a table the list doesn't allow").isTrue();
  }

  // ── sql_describe_object ─────────────────────────────────────────────────────────────────────────────────────

  private static JsonNode describe(String user, String object, String kind) throws ConnectorException {
    ObjectNode args = Fixtures.object().put("object", object);
    if (kind != null) {
      args.put("kind", kind);
    }
    ToolResult r = run(user, Fixtures.call("sql_describe_object", args), null, ctx());
    assertThat(PostgresIT.validate(output("sql_describe_object"), r.structuredContent())).isEmpty();
    return r.structuredContent().path("objects");
  }

  @Test
  void describeObjectReturnsEachKindsDefinition() throws Exception {
    JsonNode view = describe("ro", "reporting.daily_totals", null).get(0);
    assertThat(view.path("kind").asString()).isEqualTo("view");
    assertThat(view.path("definition").asString()).contains("date_trunc('day'", "FROM orders");

    JsonNode fRead = describe("ro", "f_read", "function").get(0);
    assertThat(fRead.path("signature").asString()).isEqualTo("f_read(x integer)");
    assertThat(fRead.path("returns").asString()).isEqualTo("integer");
    assertThat(fRead.path("language").asString()).isEqualTo("sql");
    assertThat(fRead.path("comment").asString()).isEqualTo("Doubles its argument");
    assertThat(fRead.path("definition").asString()).startsWith("CREATE OR REPLACE FUNCTION public.f_read(x integer)");

    JsonNode procedure = describe("ro", "public.p_write", null).get(0);
    assertThat(procedure.path("kind").asString()).isEqualTo("procedure");
    assertThat(procedure.path("definition").asString()).contains("CREATE OR REPLACE PROCEDURE public.p_write()");

    JsonNode trigger = describe("ro", "orders_audit", null).get(0);
    assertThat(trigger.path("kind").asString()).isEqualTo("trigger");
    assertThat(trigger.path("table").asString()).isEqualTo("public.orders");
    assertThat(trigger.path("definition").asString()).isEqualTo("CREATE TRIGGER orders_audit BEFORE INSERT OR UPDATE "
        + "ON orders FOR EACH ROW EXECUTE FUNCTION f_audit()");

    JsonNode sequence = describe("ro", "ticket_seq", null).get(0);
    assertThat(sequence.path("kind").asString()).isEqualTo("sequence");
    assertThat(sequence.at("/parameters/type").asString()).isEqualTo("bigint");
    assertThat(sequence.at("/parameters/start").asLong()).isEqualTo(1);
    assertThat(sequence.at("/parameters/maximum").asString()).isEqualTo("9223372036854775807");
    assertThat(sequence.at("/parameters/cycle").asBoolean()).isFalse();
    assertThat(sequence.path("definition").isNull()).isTrue();

    JsonNode mood = describe("ro", "mood", "type").get(0);
    assertThat(mood.path("definition").asString()).isEqualTo("CREATE TYPE public.mood AS ENUM ('sad', 'ok', 'happy')");
    assertThat(mood.at("/parameters/form").asString()).isEqualTo("enum");

    JsonNode monthly = describe("ro", "reporting.monthly", null).get(0);
    assertThat(monthly.path("kind").asString()).isEqualTo("materialized_view");
    assertThat(monthly.at("/parameters/populated").asBoolean()).isTrue();
  }

  @Test
  void describeObjectIsBoundedRefusedOffTheAllowlistAndNotFoundWithoutPrivileges() throws Exception {
    Limits l = Fixtures.limits(Env.DEV);
    Limits small = new Limits(l.maxRows(), l.maxLines(), l.maxResponseBytes(), l.maxRequestBytes(),
        l.maxOutputBytes(), l.maxStderrBytes(), 20, l.statementTimeout(), l.commandTimeout(), l.toolTimeout(),
        l.maxRange());
    JsonNode cut = run("ro", Fixtures.call("sql_describe_object", Fixtures.object().put("object", "f_read")), null,
        ctx().with(small)).structuredContent().at("/objects/0");
    assertThat(cut.path("definitionTruncated").asBoolean()).isTrue();
    assertThat(cut.path("definition").asString()).contains("…‹truncated ");

    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("public.orders");
    ToolCall reporting = Fixtures.call("sql_describe_object", Fixtures.object().put("object",
        "reporting.daily_totals"));
    assertThat(CONNECTOR.classify(reporting, cfg("ro"), Fixtures.policy(Env.DEV, policy)).ruleId())
        .isEqualTo("dev.sql.object-not-allowed");

    // A function of secret_stuff, which ro has no USAGE on: there is none as far as ro can tell.
    PG.exec("CREATE OR REPLACE FUNCTION secret_stuff.f_hidden() RETURNS int LANGUAGE sql AS $$ SELECT 42 $$");
    assertThatThrownBy(() -> describe("ro", "secret_stuff.f_hidden", null))
        .hasMessage("Object secret_stuff.f_hidden not found on dev-db. Call sql_list_objects to see the objects you "
            + "can use.");
    assertThat(describe("rw", "public.f_write", null).get(0).path("definition").asString()).contains("INSERT INTO "
        + "audit_log");
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** {@code schema.name} of every object of {@code kind}. */
  private static java.util.List<String> names(JsonNode listing, String kind) {
    java.util.List<String> out = new java.util.ArrayList<>();
    for (JsonNode o : listing.path("objects")) {
      if (o.path("kind").asString().equals(kind)) {
        out.add(o.path("schema").asString() + "." + o.path("name").asString());
      }
    }
    return out;
  }

  private static JsonNode object(JsonNode listing, String name) {
    for (JsonNode o : listing.path("objects")) {
      if (o.path("name").asString().equals(name)) {
        return o;
      }
    }
    throw new AssertionError(name + " isn't listed: " + listing);
  }
}
