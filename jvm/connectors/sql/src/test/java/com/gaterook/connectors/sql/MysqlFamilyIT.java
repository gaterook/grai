package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TemplateKind;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.TestResult.Hint;
import com.gaterook.connector.api.TestResult.Severity;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.sql.SqlExecutor.BoundSql;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.TimeZone;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The MySQL connector against a real server, MySQL 8.4 or MariaDB 11.4 (report 04 §8): the same scenarios as on
 * PostgreSQL where the server has them. Reads run as {@code rw}, who may write.
 */
abstract class MysqlFamilyIT {

  /** One connector per test: each subclass runs against its own server. */
  final JdbcSqlConnector CONNECTOR = new JdbcSqlConnector(new MySqlDialect());
  static final Path WORK = Path.of("target", "mysql-work").toAbsolutePath();

  abstract LocalMysql server();

  @Test
  void reportsStructuralIndexHealthForTheSelectedTable() throws Exception {
    var cfg = cfg("rw", Env.DEV);
    var call = Fixtures.call("sql_describe_table", Fixtures.object().put("table", "app.orders").put("indexHealth", true));
    var health = CONNECTOR.execute(call, cfg, secrets("rw"), ctx()).structuredContent().path("indexHealth");
    assertThat(health.path("hasPrimaryKey").asBoolean()).isTrue();
    assertThat(health.path("declaredIndexes").asInt()).isPositive();
    assertThat(health.path("checkedIndexStatus").asBoolean()).isTrue();
    assertThat(health.has("indexUsage")).isFalse();
    var privileged = CONNECTOR.execute(call, cfg("admin", Env.DEV), secrets("admin"), ctx())
        .structuredContent().path("indexHealth");
    try (Connection c = server().root(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(
        "SELECT COUNT(*) FROM performance_schema.setup_instruments WHERE NAME='wait/io/table/sql/handler' AND ENABLED='YES'")) {
      assertThat(rs.next()).isTrue();
      if (rs.getInt(1) == 0) {
        assertThat(privileged.has("indexUsage")).isFalse();
      } else {
        assertThat(privileged.path("usageMetric").asString()).isEqualTo("recorded_fetches");
        assertThat(privileged.path("indexUsage").isArray()).isTrue();
      }
    }
  }

  @Test
  void mysqlBatchRequiresTransactionalStorageAndRollsBackOnFailure() throws Exception {
    try (Connection c = server().root(); Statement st = c.createStatement()) {
      st.execute("CREATE TABLE app.batch_p2(id INT PRIMARY KEY) ENGINE=InnoDB");
      st.execute("CREATE TABLE app.batch_unlogged(id INT PRIMARY KEY) ENGINE=MyISAM");
      try {
        String sql = "INSERT INTO app.batch_p2 VALUES (1); INSERT INTO app.batch_p2 VALUES (2)";
        var cfg = cfg("admin", Env.DEV);
        var call = Fixtures.sql("sql_execute", sql);
        var payload = CONNECTOR.describeAction(call, cfg).payload();
        assertThatThrownBy(() -> CONNECTOR.execute(call, cfg("rw", Env.DEV), secrets("rw"), ctx().approved(payload)))
            .hasMessageContaining("verify transactional");
        assertThat(CONNECTOR.execute(call, cfg, secrets("admin"), ctx().approved(payload))
            .structuredContent().path("rowsAffected").asInt()).isEqualTo(2);
        for (String failure : List.of("INSERT INTO app.batch_p2 VALUES (1)",
            "INSERT INTO app.batch_unlogged VALUES (1)")) {
          var rejected = Fixtures.sql("sql_execute", "INSERT INTO app.batch_p2 VALUES (3); " + failure);
          assertThatThrownBy(() -> CONNECTOR.execute(rejected, cfg, secrets("admin"),
              ctx().approved(CONNECTOR.describeAction(rejected, cfg).payload()))).isInstanceOf(ConnectorException.class);
          assertThat(count("SELECT count(*) FROM app.batch_p2")).isEqualTo(2);
          assertThat(count("SELECT count(*) FROM app.batch_unlogged")).isZero();
        }
      } finally {
        st.execute("DROP TABLE app.batch_unlogged, app.batch_p2");
      }
    }
  }

  @Test
  void cancelsOnlyTheCallingClientsLiveRead() throws Exception {
    SqlActivityDriverChecks.verify(CONNECTOR, cfg("rw", Env.DEV), secrets("rw"), WORK, "SELECT SLEEP(8)");
  }

  /** A read that runs longer than half a second unless the server stops it. */
  abstract String slowQuery();

  /** MySQL 8.4 users authenticate with caching_sha2_password: without TLS that needs the server's RSA key. */
  abstract String sslMode();

  @AfterEach
  void close() {
    CONNECTOR.close();
  }

  ConnectionConfig cfg(String user, Env env) {
    ConnectionConfig base = Fixtures.config("mysql", env, "127.0.0.1", server().port(), "app", user, null, null);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    ((ObjectNode) c.get("connection")).put("sslMode", sslMode());
    return new ConnectionConfig(base.id() + "-" + server().flavor() + "-" + user, base.name(), base.type(), env, 1,
        c, base.secretFields(), null);
  }

  static Fixtures.Secrets secrets(String user) {
    return Fixtures.Secrets.password(LocalMysql.password(user));
  }

  static Fixtures.Context ctx() {
    return Fixtures.Context.of(Env.DEV, WORK);
  }

  long count(String sql) throws SQLException {
    try (Connection c = server().root(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
      rs.next();
      return rs.getLong(1);
    }
  }

  ToolResult read(String user, String sql) throws ConnectorException {
    ConnectionConfig cfg = cfg(user, Env.DEV);
    return CONNECTOR.runRead(cfg, ConnectionSettings.of(cfg, true), secrets(user), ctx(), BoundSql.plain(sql), 100);
  }

  // ── Setup helpers ───────────────────────────────────────────────────────────────────────────────────────

  @Test
  void signedInTheDatabasesTheUserMayUseAreOfferedForTheAllowlist() {
    Suggestions s = CONNECTOR.suggest(cfg("ro", Env.DEV), secrets("ro"), ctx(), Suggestions.Scope.SERVICE);

    assertThat(s.fields().get("/advanced/schemaAllowlist").options()).extracting(Suggestions.Option::value)
        .contains("app").doesNotContain("secret_stuff", "mysql", "information_schema");
    // app.f_write declares MODIFIES SQL DATA: it isn't offered as a function reads may call.
    assertThat(s.fields()).doesNotContainKey("/advanced/allowedFunctions");
    assertThat(s.notes()).singleElement().satisfies(n -> assertThat(n).startsWith("Signed in as ro@"));
  }

  // ── The guarantee ───────────────────────────────────────────────────────────────────────────────────────

  @Test
  void readOnlyStopsAWritingFunctionThatTheClassifierWouldLetThrough() throws Exception {
    long before = count("SELECT COUNT(*) FROM app.audit_log");

    assertThatThrownBy(() -> read("rw", "SELECT app.f_write()"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("read-only transaction refused it").contains("READ ONLY");
        });
    assertThat(count("SELECT COUNT(*) FROM app.audit_log")).isEqualTo(before);
  }

  @Test
  void aStatementThatFailsWithTheCodeOfAMissingDatabaseLeavesTheServerAvailable() {
    // "No database selected" is SQLSTATE 3D000, also what a session for a database that doesn't exist gets.
    ConnectionConfig app = cfg("rw", Env.DEV);
    ObjectNode c = (ObjectNode) app.config().deepCopy();
    ((ObjectNode) c.get("connection")).remove("database");
    ConnectionConfig cfg = new ConnectionConfig(app.id() + "-no-database", app.name(), app.type(), app.env(), 1, c,
        app.secretFields(), null);

    assertThatThrownBy(() -> CONNECTOR.runRead(cfg, ConnectionSettings.of(cfg, true), secrets("rw"), ctx(),
        BoundSql.plain("SELECT COUNT(*) FROM orders"), 1))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("3D000");
        });
  }

  @Test
  void aLoginTheServerRefusesWhileThePoolOpensASessionMakesItUnavailable() {
    ConnectionConfig cfg = cfg("rw", Env.DEV);

    assertThatThrownBy(() -> CONNECTOR.runRead(cfg, ConnectionSettings.of(cfg, true),
        Fixtures.Secrets.password("not-the-password-of-rw"), ctx(), BoundSql.plain("SELECT 1"), 1))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE));
  }

  @Test
  void readOnlyStopsAWriteOutright() throws Exception {
    long before = count("SELECT COUNT(*) FROM app.order_items");

    // Connector/J refuses it before the server can (S1009); either way the read-only transaction is the reason.
    assertThatThrownBy(() -> read("rw", "DELETE FROM app.order_items"))
        .hasMessageContaining("the read-only transaction refused it");
    assertThat(count("SELECT COUNT(*) FROM app.order_items")).isEqualTo(before);
  }

  @Test
  void theSessionReadsQuotesTheWayTheGatewayDoes() throws Exception {
    // A session that had ANSI_QUOTES or NO_BACKSLASH_ESCAPES would read these differently from the lexer.
    ToolResult r = read("rw", "SELECT 'it\\'s', \"double\", @@SESSION.sql_mode");

    JsonNode row = r.table().rows().get(0);
    assertThat(row.get(0).asString()).isEqualTo("it's");
    assertThat(row.get(1).asString()).isEqualTo("double");
    assertThat(row.get(2).asString()).doesNotContain("ANSI_QUOTES").doesNotContain("NO_BACKSLASH_ESCAPES");
  }

  @Test
  void aSlowQueryStopsAtTheStatementTimeout() {
    ConnectionConfig cfg = cfg("rw", Env.DEV);
    Fixtures.Context ctx = ctx().with(Fixtures.limits(100, Duration.ofMillis(500)));
    long started = System.nanoTime();

    assertThatThrownBy(() -> CONNECTOR.runRead(cfg, ConnectionSettings.of(cfg, true), secrets("rw"), ctx,
        BoundSql.plain(slowQuery()), 10))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
            .isEqualTo("Statement timeout (0.5 s on dev) exceeded. Narrow the WHERE clause or add LIMIT."));
    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(8));
  }

  // ── Tools ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void queryReturnsTypedRowsWithTheirOrigin() throws Exception {
    ToolCall call = Fixtures.sql("sql_query", "SELECT o.id, o.status, o.total, o.created_at, c.email AS contact "
        + "FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = 48213");
    assertThat(CONNECTOR.classify(call, cfg("ro", Env.DEV), Fixtures.policy(Env.DEV, null)).kind())
        .isEqualTo(Classification.Kind.READ);

    ToolResult r = CONNECTOR.execute(call, cfg("ro", Env.DEV), secrets("ro"), ctx());

    JsonNode row = r.table().rows().get(0);
    assertThat(row.get(0).asLong()).isEqualTo(48213);
    assertThat(row.get(2).asString()).isEqualTo("120.50");
    assertThat(row.get(3).asString()).matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}");
    ToolResult.Column contact = r.table().columns().get(4);
    assertThat(contact.name()).isEqualTo("contact");
    assertThat(contact.sourceSchema()).isEqualTo("app");
    assertThat(contact.sourceTable()).isEqualTo("customers");
    assertThat(contact.sourceColumn()).isEqualTo("email");
  }

  @Test
  void queryStopsAtTheRowLimit() throws Exception {
    ToolCall call = Fixtures.call("sql_query", Fixtures.object().put("sql",
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 500) SELECT n FROM r")
        .put("limit", 1000));

    ToolResult r = CONNECTOR.execute(call, cfg("ro", Env.DEV), secrets("ro"), ctx().with(Fixtures.limits(25,
        Duration.ofSeconds(5))));

    assertThat(r.table().rows()).hasSize(25);
    assertThat(r.truncatedReason()).isEqualTo("row_limit");
  }

  @Test
  void aChangeNeedsApprovalAndRunsAsApproved() throws Exception {
    server().exec("INSERT IGNORE INTO app.orders (id, customer_id, status) VALUES (90001, 1, 'pending')");
    ToolCall call = Fixtures.sql("sql_execute", "UPDATE orders SET status = 'cancelled' WHERE id = 90001");
    assertThatThrownBy(() -> CONNECTOR.execute(call, cfg("rw", Env.DEV), secrets("rw"), ctx()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));

    ActionPreview preview = CONNECTOR.describeAction(call, cfg("rw", Env.DEV));
    ToolResult r = CONNECTOR.execute(call, cfg("rw", Env.DEV), secrets("rw"), ctx().approved(preview.payload()));

    assertThat(r.content().getFirst().text()).isEqualTo("1 row updated");
    assertThat(count("SELECT COUNT(*) FROM app.orders WHERE id = 90001 AND status = 'cancelled'")).isEqualTo(1);
  }

  @Test
  void prepareEstimatesRowsWithoutChangingThem() throws Exception {
    ToolCall call = Fixtures.sql("sql_execute", "UPDATE orders SET status = 'cancelled' WHERE id = 48213");

    PreparedAction p = CONNECTOR.prepare(call, cfg("rw", Env.DEV), secrets("rw"), ctx());

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().impact()).contains(new ActionPreview.Field("Estimated rows", "1 (from EXPLAIN)"),
        new ActionPreview.Field("Target table", "orders"));
    assertThat(count("SELECT COUNT(*) FROM app.orders WHERE id = 48213 AND status = 'pending'")).isEqualTo(1);

    PreparedAction typo = CONNECTOR.prepare(Fixtures.sql("sql_execute", "UPDATE ordrs SET status = 'x'"),
        cfg("rw", Env.DEV), secrets("rw"), ctx());
    assertThat(typo.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(typo.message()).contains("ERROR 1146 (42S02): Table 'app.ordrs' doesn't exist");
  }

  @Test
  void prepareDoesntPlanAChangeThatCallsAFunctionThatIsntBuiltIn() throws Exception {
    // A deterministic function the optimizer may fold to a constant while it plans (MariaDB does, in EXPLAIN too); its
    // insert into a MyISAM table would survive the ROLLBACK that ends the preview.
    try (Connection c = server().root(); Statement st = c.createStatement()) {
      st.execute("CREATE TABLE IF NOT EXISTS app.plan_marks (n INT) ENGINE=MyISAM");
      st.execute("TRUNCATE TABLE app.plan_marks");
      st.execute("DROP FUNCTION IF EXISTS app.f_mark");
      st.execute("CREATE FUNCTION app.f_mark() RETURNS INT DETERMINISTIC MODIFIES SQL DATA BEGIN "
          + "INSERT INTO app.plan_marks VALUES (1); RETURN 48213; END");
    }
    ToolCall call = Fixtures.sql("sql_execute", "UPDATE orders SET status = 'cancelled' WHERE id = app.f_mark()");
    try {
      PreparedAction p = CONNECTOR.prepare(call, cfg("rw", Env.DEV), secrets("rw"), ctx());

      assertThat(count("SELECT COUNT(*) FROM app.plan_marks")).as("calls of f_mark before approval").isZero();
      assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
      assertThat(p.preview().impact()).extracting(ActionPreview.Field::label).doesNotContain("Estimated rows");
      assertThat(p.preview().warnings()).anySatisfy(w -> assertThat(w).contains("weren't estimated", "app.f_mark"));
      assertThat(count("SELECT COUNT(*) FROM app.orders WHERE id = 48213 AND status = 'pending'")).isEqualTo(1);
    } finally {
      try (Connection c = server().root(); Statement st = c.createStatement()) {
        st.execute("DROP FUNCTION IF EXISTS app.f_mark");
        st.execute("DROP TABLE IF EXISTS app.plan_marks");
      }
    }
  }

  @Test
  void templateValuesAreBoundByTheServer() throws Exception {
    TemplateKind.CompileResult compiled = CONNECTOR.templateKinds().getFirst().compile(Fixtures.json("""
        {"name": "orders_by_status",
         "sql": "SELECT id, status FROM orders WHERE status = :status AND (note IS NULL OR note <> :note) ORDER BY id",
         "params": [{"name": "status", "type": "enum", "values": ["pending", "paid", "shipped", "cancelled"]},
                    {"name": "note", "type": "string", "required": false, "default": "x"}]}
        """), cfg("ro", Env.DEV));
    assertThat(compiled.errors()).isEmpty();
    TemplateKind.CompiledTool tool = compiled.tools().getFirst();

    ToolCall ok = new ToolCall("tc_t1", "orders_by_status", "dev-db", Fixtures.object().put("status", "shipped"),
        new ToolCall.TemplateBinding("tpl", 1, "q", tool.binding()));
    assertThat(CONNECTOR.execute(ok, cfg("ro", Env.DEV), secrets("ro"), ctx()).table().rows())
        .extracting(r -> r.get(0).asLong()).containsExactly(48241L);

    ToolCall injection = new ToolCall("tc_t2", "orders_by_status", "dev-db", Fixtures.object()
        .put("status", "shipped").put("note", "x' OR '1'='1"), new ToolCall.TemplateBinding("tpl", 1, "q",
        tool.binding()));
    assertThat(CONNECTOR.execute(injection, cfg("ro", Env.DEV), secrets("ro"), ctx()).table().rows())
        .extracting(r -> r.get(0).asLong()).containsExactly(48241L);
  }

  @Test
  void aTemplatesTimestampMeansTheSameInstantWhateverTheGatewaysTimeZone() throws Exception {
    TimeZone before = TimeZone.getDefault();
    // Fourteen hours ahead of the server's UTC: Connector/J would send the local time of this zone.
    TimeZone.setDefault(TimeZone.getTimeZone("Pacific/Kiritimati"));
    try {
      TemplateKind.CompileResult compiled = CONNECTOR.templateKinds().getFirst().compile(Fixtures.json("""
          {"name": "recent_orders", "sql": "SELECT id FROM orders WHERE created_at > :since ORDER BY id",
           "params": [{"name": "since", "type": "timestamp"}]}
          """), cfg("ro", Env.DEV));
      assertThat(compiled.errors()).isEmpty();
      // The seed's orders are one hour, two hours and three days old (other tests add new ones).
      String since = Instant.now().minus(Duration.ofMinutes(150)).toString();
      ToolCall call = new ToolCall("tc_t3", "recent_orders", "dev-db", Fixtures.object().put("since", since),
          new ToolCall.TemplateBinding("tpl", 1, "q", compiled.tools().getFirst().binding()));

      assertThat(CONNECTOR.execute(call, cfg("ro", Env.DEV), secrets("ro"), ctx()).table().rows())
          .extracting(r -> r.get(0).asLong()).contains(48213L, 48241L).doesNotContain(48240L);
    } finally {
      TimeZone.setDefault(before);
    }
  }

  @Test
  void listSchemasAndDescribeTableShowWhatTheUserMaySee() throws Exception {
    ToolCall list = Fixtures.call("sql_list_schemas", Fixtures.object());
    CONNECTOR.classify(list, cfg("ro", Env.DEV), Fixtures.policy(Env.DEV, null));
    ToolResult all = CONNECTOR.execute(list, cfg("ro", Env.DEV), secrets("ro"), ctx());

    assertThat(all.structuredContent().path("schemas").findValuesAsString("name")).containsExactly("app");
    assertThat(all.structuredContent().path("tables").findValuesAsString("name"))
        .contains("orders", "customers").doesNotContain("keys");
    assertThat(PostgresIT.validate(CONNECTOR.manifest().tools().getFirst().outputSchema(), all.structuredContent()))
        .isEmpty();

    ToolResult d = CONNECTOR.execute(Fixtures.call("sql_describe_table", Fixtures.object().put("table", "orders")),
        cfg("ro", Env.DEV), secrets("ro"), ctx());
    JsonNode t = d.structuredContent();
    assertThat(t.path("schema").asString()).isEqualTo("app");
    assertThat(t.path("primaryKey").toString()).isEqualTo("[\"id\"]");
    assertThat(t.path("foreignKeys").get(0).path("refTable").asString()).isEqualTo("customers");
    assertThat(t.path("indexes").findValuesAsString("name")).contains("orders_status_idx");
    assertThat(PostgresIT.validate(CONNECTOR.manifest().tools().get(1).outputSchema(), t)).isEmpty();

    assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("sql_describe_table", Fixtures.object()
        .put("table", "secret_stuff.keys")), cfg("ro", Env.DEV), secrets("ro"), ctx()))
        .hasMessage("Table secret_stuff.keys not found on dev-db. Call sql_list_schemas to see the tables.");
  }

  // ── Plans and objects ───────────────────────────────────────────────────────────────────────────────────

  private JsonNode output(String tool) {
    return CONNECTOR.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst().orElseThrow()
        .outputSchema();
  }

  /** A call classified as the core would, then run: the classification must be a read. */
  private ToolResult run(String user, ToolCall call, ObjectNode policy) throws ConnectorException {
    Classification c = CONNECTOR.classify(call, cfg(user, Env.DEV), Fixtures.policy(Env.DEV, policy));
    assertThat(c.kind()).as(String.valueOf(c.reason())).isEqualTo(Classification.Kind.READ);
    return CONNECTOR.execute(call, cfg(user, Env.DEV), secrets(user), ctx());
  }

  private static ToolCall explain(String sql, boolean analyze) {
    return Fixtures.call("sql_explain", Fixtures.object().put("sql", sql).put("analyze", analyze));
  }

  boolean mariaDb() {
    return server().flavor() == LocalMysql.Flavor.MARIADB;
  }

  @Test
  void explainShowsTheJsonPlanAndAnalyzeRunsTheQueryReadOnly() throws Exception {
    ToolResult plan = run("ro", explain("SELECT o.id, i.sku FROM orders o JOIN order_items i ON i.order_id = o.id "
        + "WHERE i.qty > 1", false), null);

    JsonNode s = plan.structuredContent();
    assertThat(PostgresIT.validate(output("sql_explain"), s)).isEmpty();
    assertThat(s.path("explain").asString()).isEqualTo("EXPLAIN FORMAT=JSON");
    assertThat(s.path("format").asString()).isEqualTo("json");
    assertThat(s.at("/summary/operators").findValuesAsString("object")).contains("o", "i");
    assertThat(s.at("/summary/estimatedCost").isNumber()).isTrue();
    assertThat(plan.content().getFirst().text()).startsWith((mariaDb() ? "MariaDB 11.4" : "MySQL 8.4")
        + " plan · EXPLAIN FORMAT=JSON: ");

    ToolResult analyzed = run("ro", explain("SELECT COUNT(*) FROM order_items WHERE qty > 1", true), null);

    JsonNode a = analyzed.structuredContent();
    assertThat(PostgresIT.validate(output("sql_explain"), a)).isEmpty();
    assertThat(a.path("analyzed").asBoolean()).isTrue();
    assertThat(a.at("/summary/fullScans").toString()).contains("order_items");
    if (mariaDb()) {
      assertThat(a.path("explain").asString()).isEqualTo("ANALYZE FORMAT=JSON");
      assertThat(a.path("format").asString()).isEqualTo("json");
      assertThat(a.at("/summary/actualTimeMs").isNumber()).isTrue();
    } else {
      assertThat(a.path("explain").asString()).isEqualTo("EXPLAIN ANALYZE");
      assertThat(a.path("format").asString()).isEqualTo("text");
      assertThat(a.at("/summary/actualRows").asLong()).isEqualTo(1);
      assertThat(a.path("plan").get(0).asString()).startsWith("-> ");
    }
  }

  @Test
  void explainWaitsForAPersonForAWritingFunctionAndItsAnalyzeStillCantWrite() throws Exception {
    long before = count("SELECT COUNT(*) FROM app.audit_log");
    ConnectionConfig cfg = cfg("rw", Env.DEV);
    ToolCall call = explain("SELECT app.f_write()", true);
    assertThat(CONNECTOR.classify(call, cfg, Fixtures.policy(Env.DEV, null)).kind())
        .isEqualTo(Classification.Kind.MUTATION);
    assertThatThrownBy(() -> CONNECTOR.execute(call, cfg, secrets("rw"), ctx()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));

    ActionPreview preview = CONNECTOR.describeAction(call, cfg);
    assertThatThrownBy(() -> CONNECTOR.execute(call, cfg, secrets("rw"), ctx().approved(preview.payload())))
        .hasMessageContaining("read-only transaction refused it");
    assertThat(count("SELECT COUNT(*) FROM app.audit_log")).isEqualTo(before);
    for (String sql : List.of("DELETE FROM order_items", "EXPLAIN ANALYZE DELETE FROM order_items")) {
      assertThat(CONNECTOR.classify(explain(sql, true), cfg, Fixtures.policy(Env.DEV, null)).ruleId())
          .isEqualTo("dev.sql.explain-writes");
    }
  }

  @Test
  void listAndDescribeViewsRoutinesTriggersAndSequences() throws Exception {
    server().exec("CREATE OR REPLACE VIEW app.pending_orders AS SELECT id, total FROM app.orders "
            + "WHERE status = 'pending'",
        "DROP PROCEDURE IF EXISTS app.p_touch",
        "CREATE PROCEDURE app.p_touch(IN n INT, OUT m INT) COMMENT 'Adds one' BEGIN SET m = n + 1; END",
        "DROP TRIGGER IF EXISTS app.orders_note",
        "CREATE TRIGGER app.orders_note BEFORE UPDATE ON app.orders FOR EACH ROW SET NEW.note = NEW.note");

    ToolResult listed = run("admin", Fixtures.call("sql_list_objects", Fixtures.object().put("schema", "app")), null);

    JsonNode s = listed.structuredContent();
    assertThat(PostgresIT.validate(output("sql_list_objects"), s)).isEmpty();
    assertThat(s.path("objects").findValuesAsString("name")).contains("pending_orders", "f_write", "p_touch",
        "orders_note");
    assertThat(s.path("skipped").findValuesAsString("kind")).contains("materialized_view", "type");
    if (mariaDb()) {
      assertThat(s.path("objects").findValuesAsString("name")).contains("ticket_seq");
    } else {
      assertThat(s.path("skipped").findValuesAsString("kind")).contains("sequence");
    }
    JsonNode touch = null;
    JsonNode note = null;
    for (JsonNode o : s.path("objects")) {
      if (o.path("name").asString().equals("p_touch")) {
        touch = o;
      } else if (o.path("name").asString().equals("orders_note")) {
        note = o;
      }
    }
    assertThat(touch.path("kind").asString()).isEqualTo("procedure");
    // MariaDB writes the display width: int(11).
    assertThat(touch.path("signature").asString()).matches("p_touch\\(IN n int(\\(11\\))?, OUT m int(\\(11\\))?\\)");
    assertThat(touch.path("comment").asString()).isEqualTo("Adds one");
    assertThat(note.path("table").asString()).isEqualTo("app.orders");
    assertThat(note.path("timing").asString()).isEqualTo("BEFORE UPDATE FOR EACH ROW");

    JsonNode view = run("admin", Fixtures.call("sql_describe_object", Fixtures.object().put("object",
        "pending_orders")), null).structuredContent();
    assertThat(PostgresIT.validate(output("sql_describe_object"), view)).isEmpty();
    assertThat(view.at("/objects/0/kind").asString()).isEqualTo("view");
    assertThat(view.at("/objects/0/definition").asString()).containsIgnoringCase("where")
        .contains("pending");

    JsonNode function = run("admin", Fixtures.call("sql_describe_object", Fixtures.object().put("object",
        "app.f_write").put("kind", "function")), null).structuredContent().at("/objects/0");
    assertThat(function.path("signature").asString()).isEqualTo("f_write()");
    assertThat(function.path("returns").asString()).matches("int(\\(11\\))?");
    assertThat(function.path("definition").asString()).startsWith("CREATE FUNCTION app.f_write() RETURNS int")
        .contains("INSERT INTO app.audit_log");
    assertThat(function.at("/parameters/dataAccess").asString()).isEqualTo("MODIFIES SQL DATA");

    JsonNode trigger = run("admin", Fixtures.call("sql_describe_object", Fixtures.object().put("object",
        "orders_note")), null).structuredContent().at("/objects/0");
    assertThat(trigger.path("definition").asString()).startsWith("CREATE TRIGGER app.orders_note BEFORE UPDATE ON "
        + "app.orders FOR EACH ROW\n");

    if (mariaDb()) {
      JsonNode sequence = run("admin", Fixtures.call("sql_describe_object", Fixtures.object().put("object",
          "ticket_seq")), null).structuredContent().at("/objects/0");
      assertThat(sequence.path("kind").asString()).isEqualTo("sequence");
      assertThat(sequence.at("/parameters/increment").asLong()).isEqualTo(1);
      assertThat(sequence.at("/parameters/cycle").asBoolean()).isFalse();
    }

    // A database the connection's selection doesn't name, and an object off the allowlist.
    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("app.customers");
    JsonNode narrowed = run("admin", Fixtures.call("sql_list_objects", Fixtures.object()), policy)
        .structuredContent();
    assertThat(narrowed.path("objects").findValuesAsString("name")).contains("f_write", "p_touch")
        .doesNotContain("pending_orders", "orders_note");
    assertThat(CONNECTOR.classify(Fixtures.call("sql_describe_object", Fixtures.object().put("object",
        "secret_stuff.v")), cfg("admin", Env.DEV), Fixtures.policy(Env.DEV, policy)).ruleId())
        .isEqualTo("dev.sql.object-not-allowed");
  }

  // ── Test connection, health, rotation ───────────────────────────────────────────────────────────────────

  private TestResult test(String user, Env env) {
    return CONNECTOR.test(cfg(user, env), secrets(user), Fixtures.Context.of(env, WORK));
  }

  private static Hint hint(TestResult r, String code) {
    return r.hints().stream().filter(h -> h.code().equals(code)).findFirst().orElse(null);
  }

  @Test
  void testConnectionSaysWhatEachUserMayDo() {
    TestResult ro = test("ro", Env.DEV);
    assertThat(ro.ok()).as(String.valueOf(ro.error())).isTrue();
    assertThat(ro.identity()).isEqualTo("ro@%");
    assertThat(ro.permissions().level()).isEqualTo(TestResult.Level.READ);
    assertThat(ro.hints()).noneMatch(h -> h.severity() == Severity.DANGER);
    assertThat(hint(ro, "sql.user-can-write")).isNull();

    TestResult rw = test("rw", Env.PROD);
    assertThat(hint(rw, "sql.user-can-write").severity()).isEqualTo(Severity.WARNING);
    assertThat(rw.permissions().write()).contains("on app.*");
    assertThat(rw.details().at("/snippets/sql.user-can-write/text").asString()).contains("GRANT SELECT, SHOW VIEW ON")
        .doesNotContain(LocalMysql.password("rw"));

    TestResult filer = test("filer", Env.DEV);
    assertThat(hint(filer, "sql.dangerous-privilege").text()).isEqualTo("filer@% has FILE: it can read and write "
        + "files on the database server. Use a user without it.");

    TestResult admin = test("admin", Env.DEV);
    assertThat(hint(admin, "sql.superuser").severity()).isEqualTo(Severity.DANGER);
    assertThat(admin.permissions().level()).isEqualTo(TestResult.Level.ADMIN);

    TestResult wrong = CONNECTOR.test(cfg("ro", Env.DEV), Fixtures.Secrets.password("nope-nope"),
        Fixtures.Context.of(Env.DEV, WORK));
    assertThat(wrong.error().code()).isEqualTo("sql.auth");
    assertThat(wrong.error().message()).isEqualTo("Password authentication failed for user ro.");
  }

  @Test
  void healthIsADirectSelectOne() {
    HealthResult h = CONNECTOR.health(cfg("ro", Env.DEV), secrets("ro"), ctx());
    assertThat(h.state()).isEqualTo(HealthResult.State.HEALTHY);
  }

  @Test
  void rotateSetsTheNewPasswordOfTheConnectionsOwnUser() throws Exception {
    ConnectionConfig cfg = cfg("rotator", Env.DEV);

    CONNECTOR.rotate(cfg, secrets("rotator"), ConnectionSettings.PASSWORD, "rotated-pw-000000002".toCharArray(),
        ctx());

    try (Connection c = server().connect("rotator", "rotated-pw-000000002")) {
      assertThat(c.isValid(2)).isTrue();
    }
    assertThatThrownBy(() -> server().connect("rotator", LocalMysql.password("rotator")))
        .isInstanceOf(SQLException.class);
  }
}
