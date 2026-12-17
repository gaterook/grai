package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.sql.SqlDialect.ServerInfo;
import java.io.StringReader;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import tools.jackson.databind.node.ObjectNode;

/**
 * sql_explain without a server: the statement it explains gets sql_query's rules in every dialect, and each dialect
 * sends exactly its own EXPLAIN around the admitted statement, with its session options turned off again after.
 */
class SqlExplainTest {

  private static final JdbcSqlConnector POSTGRES = new JdbcSqlConnector(new PostgresDialect());
  private static final JdbcSqlConnector MYSQL = new JdbcSqlConnector(new MySqlDialect());
  private static final JdbcSqlConnector SQLITE = new JdbcSqlConnector(new SqliteDialect());
  private static final JdbcSqlConnector ORACLE = new JdbcSqlConnector(new OracleDialect());
  private static final JdbcSqlConnector SQLSERVER = new JdbcSqlConnector(new SqlServerDialect());

  private static ConnectionConfig cfg(JdbcSqlConnector connector) {
    String type = connector.manifest().id();
    if (type.equals("sqlite")) {
      ObjectNode c = Fixtures.object();
      c.putObject("connection").put("file", "/nonexistent/shop.sqlite3");
      return new ConnectionConfig("conn-sqlite-dev", "dev-db", "sqlite", Env.DEV, 1, c, Set.of(), null);
    }
    return Fixtures.config(type, Env.DEV, "db.dev.internal", 1, type.equals("oracle") ? "ORDERS" : "app",
        type.equals("oracle") ? "APP" : "app_ro", null, null);
  }

  private static ToolCall explain(String sql, boolean analyze) {
    return Fixtures.call(SqlTools.EXPLAIN, Fixtures.object().put("sql", sql).put("analyze", analyze));
  }

  private static Classification classify(JdbcSqlConnector connector, String sql, boolean analyze, ObjectNode policy) {
    return connector.classify(explain(sql, analyze), cfg(connector), Fixtures.policy(Env.DEV, policy));
  }

  private static String rule(Classification c) {
    return c.kind() == Classification.Kind.DENY ? c.ruleId() : c.kind().name();
  }

  // ── The explained statement gets sql_query's rules ──────────────────────────────────────────────────────────

  @Test
  void aQueryIsARead() {
    for (JdbcSqlConnector connector : List.of(POSTGRES, MYSQL, SQLITE, SQLSERVER)) {
      assertThat(rule(classify(connector, "SELECT id FROM orders WHERE id = 1", false, null)))
          .as(connector.manifest().id()).isEqualTo("READ");
    }
    assertThat(rule(classify(ORACLE, "SELECT ID FROM ORDERS WHERE ID = 1", false, null))).isEqualTo("READ");
    assertThat(rule(classify(POSTGRES, "WITH r AS (SELECT 1 AS n) SELECT n FROM r", true, null))).isEqualTo("READ");
    assertThat(rule(classify(POSTGRES, "VALUES (1), (2)", false, null))).isEqualTo("READ");
    assertThat(rule(classify(MYSQL, "SELECT id FROM orders", true, null))).isEqualTo("READ");
  }

  @Test
  void aWriteIsRefusedWithOrWithoutAnalyzeAndEvenHiddenInAnExplain() {
    for (String sql : List.of("DELETE FROM orders", "UPDATE orders SET status = 'x'",
        "EXPLAIN ANALYZE DELETE FROM orders", "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "SELECT * FROM orders FOR UPDATE", "SELECT * INTO new_orders FROM orders")) {
      for (boolean analyze : List.of(false, true)) {
        Classification c = classify(POSTGRES, sql, analyze, null);
        assertThat(c.kind()).as(sql).isEqualTo(Classification.Kind.DENY);
        assertThat(c.ruleId()).as(sql).isIn("dev.sql.explain-writes", "dev.sql.forbidden");
      }
    }
    assertThat(rule(classify(MYSQL, "EXPLAIN ANALYZE DELETE FROM orders", true, null)))
        .isEqualTo("dev.sql.explain-writes");
    assertThat(rule(classify(SQLITE, "INSERT INTO customers(id) VALUES (3)", false, null)))
        .isEqualTo("dev.sql.explain-writes");
    assertThat(classify(POSTGRES, "DELETE FROM orders", false, null).hint()).contains("sql_execute");
  }

  @Test
  void onlyAQueryIsExplained() {
    for (String sql : List.of("EXPLAIN SELECT 1", "EXPLAIN ANALYZE SELECT 1", "SHOW search_path")) {
      assertThat(rule(classify(POSTGRES, sql, false, null))).as(sql).isEqualTo("dev.sql.explain-not-a-query");
    }
    assertThat(rule(classify(MYSQL, "SHOW TABLES", false, null))).isEqualTo("dev.sql.explain-not-a-query");
    assertThat(rule(classify(MYSQL, "DESCRIBE orders", false, null))).isEqualTo("dev.sql.explain-not-a-query");
    assertThat(rule(classify(SQLITE, "EXPLAIN QUERY PLAN SELECT 1", false, null)))
        .isEqualTo("dev.sql.explain-not-a-query");
    // Oracle refuses EXPLAIN in a statement for every tool: the connector builds its own.
    assertThat(rule(classify(ORACLE, "EXPLAIN PLAN FOR SELECT 1 FROM DUAL", false, null)))
        .isEqualTo("dev.sql.forbidden");
    assertThat(rule(classify(POSTGRES, "SELECT 1; SELECT 2", false, null))).isEqualTo("dev.sql.multi-statement");
    assertThat(rule(classify(POSTGRES, "SELECT $tag$ x $tag$", false, null))).isEqualTo("dev.sql.unparsed");
  }

  @Test
  void deniedFunctionsTheAllowlistAndTheDatabaseOfTheCallHoldAsForSqlQuery() {
    assertThat(rule(classify(POSTGRES, "SELECT pg_terminate_backend(1)", false, null)))
        .isEqualTo("dev.sql.function-denied");
    assertThat(rule(classify(MYSQL, "SELECT GET_LOCK('a', 1)", false, null))).isEqualTo("dev.sql.function-denied");
    assertThat(rule(classify(SQLITE, "SELECT load_extension('/tmp/x')", false, null)))
        .isEqualTo("dev.sql.function-denied");
    ObjectNode policy = Fixtures.object();
    policy.putArray("deniedFunctions").add("lower");
    assertThat(rule(classify(POSTGRES, "SELECT lower(status) FROM orders", false, policy)))
        .isEqualTo("dev.sql.function-denied");

    ObjectNode allowlist = Fixtures.object();
    allowlist.putArray("allowlist").add("public.orders");
    assertThat(rule(classify(POSTGRES, "SELECT * FROM orders", false, allowlist))).isEqualTo("READ");
    assertThat(rule(classify(POSTGRES, "SELECT * FROM customers", true, allowlist)))
        .isEqualTo("dev.sql.table-not-allowed");
    assertThat(rule(classify(POSTGRES, "SELECT * FROM orders WHERE id IN (SELECT order_id FROM secret.keys)", false,
        allowlist))).isEqualTo("dev.sql.table-not-allowed");
    // CockroachDB reads another database by its name; the call's database is app.
    assertThat(rule(classify(POSTGRES, "SELECT * FROM other_db.public.orders", false, null)))
        .isEqualTo("dev.sql.table-not-allowed");
  }

  @Test
  void aFunctionThatIsntBuiltInWaitsForAPersonBecauseThePlannerMayRunIt() {
    for (boolean analyze : List.of(false, true)) {
      assertThat(classify(POSTGRES, "SELECT app.f_lookup(1)", analyze, null).kind())
          .isEqualTo(Classification.Kind.MUTATION);
    }
    // SQL Server has no read-only transaction to contain it; Oracle refuses stored routines outright.
    assertThat(rule(classify(SQLSERVER, "SELECT dbo.f_lookup(1)", false, null)))
        .isEqualTo("dev.sql.function-not-built-in");
    assertThat(rule(classify(ORACLE, "SELECT F_LOOKUP(1) FROM DUAL", false, null)))
        .isEqualTo("dev.sql.function-denied");
  }

  @Test
  void analyzeIsRefusedWhereTheDialectNeverRunsAStatementForAPlan() {
    Classification sqlite = classify(SQLITE, "SELECT * FROM customers", true, null);
    assertThat(sqlite.ruleId()).isEqualTo("dev.sql.explain-analyze");
    assertThat(sqlite.reason()).contains("EXPLAIN QUERY PLAN");
    Classification oracle = classify(ORACLE, "SELECT ID FROM ORDERS", true, null);
    assertThat(oracle.ruleId()).isEqualTo("dev.sql.explain-analyze");
    assertThat(oracle.hint()).isEqualTo("Call sql_explain without analyze.");
    assertThat(rule(classify(SQLITE, "SELECT * FROM customers", false, null))).isEqualTo("READ");
    // Only a JSON true is analyze.
    ToolCall text = Fixtures.call(SqlTools.EXPLAIN, Fixtures.object().put("sql", "SELECT 1").put("analyze", "true"));
    assertThat(SQLITE.classify(text, cfg(SQLITE), Fixtures.policy(Env.DEV, null)).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void withoutApprovalNothingReachesTheDatabase() {
    // No server listens: each refusal comes before a connection.
    Fixtures.Context ctx = Fixtures.Context.of(Env.DEV, null);
    for (String[] c : new String[][] {{"SELECT app.f_lookup(1)", "false"}, {"DELETE FROM orders", "false"},
        {"EXPLAIN ANALYZE DELETE FROM orders", "true"}, {"SELECT pg_terminate_backend(1)", "false"},
        {"SHOW search_path", "false"}, {"SELECT * FROM other_db.public.orders", "true"}}) {
      ToolCall call = explain(c[0], Boolean.parseBoolean(c[1]));
      assertThatThrownBy(() -> POSTGRES.execute(call, cfg(POSTGRES), Fixtures.Secrets.none(), ctx)).as(c[0])
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThatThrownBy(() -> SQLITE.execute(explain("SELECT 1", true), cfg(SQLITE), Fixtures.Secrets.none(), ctx))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("EXPLAIN QUERY PLAN"));
  }

  @Test
  void theApprovalShowsTheQueryAndHowItIsExplainedAndRunsWhatWasApproved() {
    ToolCall call = explain("SELECT app.f_lookup(1)", true);

    ActionPreview p = POSTGRES.describeAction(call, cfg(POSTGRES));

    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.SQL);
    assertThat(p.text()).isEqualTo("SELECT app.f_lookup(1)");
    assertThat(p.payload().path("sql").asString()).isEqualTo("SELECT app.f_lookup(1)");
    assertThat(p.payload().path("analyze").asBoolean()).isTrue();
    assertThat(p.fields()).singleElement().satisfies(f -> assertThat(f.value())
        .startsWith("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)").contains("rolled back"));
    assertThat(p.warnings()).anySatisfy(w -> assertThat(w).contains("app.f_lookup"));
    assertThat(p.summary()).isEqualTo("sql_explain on dev-db: SELECT (analyze)");
    assertThat(ORACLE.describeAction(explain("SELECT 1 FROM DUAL", false), cfg(ORACLE)).fields().getFirst().value())
        .startsWith("EXPLAIN PLAN SET STATEMENT_ID = '…' INTO SYS.PLAN_TABLE$ FOR");

    // An approved payload that holds a write still runs nothing: execute checks again what it can.
    ObjectNode tampered = Fixtures.object().put("sql", "DELETE FROM orders").put("analyze", true);
    assertThatThrownBy(() -> POSTGRES.execute(explain("SELECT 1", false), cfg(POSTGRES), Fixtures.Secrets.none(),
        Fixtures.Context.of(Env.DEV, null).approved(tampered)))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
  }

  // ── What each dialect sends ─────────────────────────────────────────────────────────────────────────────────

  /** A statement whose first result is one row of {@code value} in one column, recording what it ran. */
  private static Statement answering(String... rows) throws SQLException {
    Statement st = mock(Statement.class);
    ResultSet rs = mock(ResultSet.class);
    ResultSetMetaData md = mock(ResultSetMetaData.class);
    when(st.execute(anyString())).thenReturn(true);
    when(st.getResultSet()).thenReturn(rs);
    when(rs.getMetaData()).thenReturn(md);
    when(md.getColumnCount()).thenReturn(1);
    Boolean[] more = new Boolean[rows.length];
    java.util.Arrays.fill(more, true);
    when(rs.next()).thenReturn(rows.length > 0, rows.length > 1 ? java.util.Arrays.copyOfRange(more, 1, rows.length)
        : new Boolean[0]).thenReturn(false);
    if (rows.length > 0) {
      when(rs.getString(1)).thenReturn(rows[0], java.util.Arrays.copyOfRange(rows, 1, rows.length));
      when(rs.getCharacterStream(1)).thenAnswer(i -> new StringReader(rows[0]));
    }
    return st;
  }

  private static SqlPlans.Request request(String sql, boolean analyze, Statement plain, PreparedStatement... prepared)
      throws SQLException {
    SqlPlans.Statements statements = mock(SqlPlans.Statements.class);
    when(statements.plain(org.mockito.ArgumentMatchers.any())).thenReturn(plain);
    if (prepared.length > 0) {
      when(statements.prepared(org.mockito.ArgumentMatchers.any(), anyString())).thenReturn(prepared[0],
          java.util.Arrays.copyOfRange(prepared, 1, prepared.length));
    }
    return new SqlPlans.Request(sql, analyze, statements, SqlBounds.MAX_READ_CHARS);
  }

  private static final ServerInfo PG16 = ServerInfo.parse("PostgreSQL", "16.13");

  @Test
  void postgresSendsExplainFormatJsonAndWithAnalyzeBuffersToo() throws Exception {
    PostgresDialect d = new PostgresDialect();
    Statement plain = answering(SqlPlansTest.POSTGRES_ANALYZED);

    SqlPlans.Plan p = d.explain(mock(Connection.class), PG16, request("SELECT 1", false, plain));

    verify(plain).execute("EXPLAIN (FORMAT JSON) SELECT 1");
    assertThat(p.command()).isEqualTo("EXPLAIN (FORMAT JSON)");
    Statement analyzed = answering(SqlPlansTest.POSTGRES_ANALYZED);
    d.explain(mock(Connection.class), PG16, request("SELECT 1", true, analyzed));
    verify(analyzed).execute("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT 1");
  }

  @Test
  void cockroachHasNeitherFormatJsonNorBuffers() throws Exception {
    PostgresDialect d = new PostgresDialect();
    ServerInfo crdb = ServerInfo.parse("CockroachDB", "26.3.5");
    for (boolean analyze : List.of(false, true)) {
      Statement plain = answering("• scan", "  estimated row count: 2", "  table: orders@orders_pkey",
          "  spans: FULL SCAN");

      SqlPlans.Plan p = d.explain(mock(Connection.class), crdb, request("SELECT * FROM orders", analyze, plain));

      verify(plain).execute((analyze ? "EXPLAIN ANALYZE " : "EXPLAIN ") + "SELECT * FROM orders");
      assertThat(p.format()).isEqualTo("text");
      assertThat(p.ops()).singleElement().satisfies(op -> assertThat(op.fullScan()).isTrue());
    }
  }

  @Test
  void mysqlAndMariaDbSendTheirOwnExplainAndAnalyze() throws Exception {
    MySqlDialect d = new MySqlDialect();
    ServerInfo mysql = ServerInfo.parse("MySQL", "8.4.10");
    ServerInfo maria = ServerInfo.parse("MariaDB", "11.4.5");
    String[][] cases = {{"false", "MySQL", "EXPLAIN FORMAT=JSON SELECT 1"},
        {"true", "MySQL", "EXPLAIN ANALYZE SELECT 1"}, {"false", "MariaDB", "EXPLAIN FORMAT=JSON SELECT 1"},
        {"true", "MariaDB", "ANALYZE FORMAT=JSON SELECT 1"}};
    for (String[] c : cases) {
      Statement plain = answering(SqlPlansTest.MYSQL_JSON);
      d.explain(mock(Connection.class), c[1].equals("MySQL") ? mysql : maria,
          request("SELECT 1", Boolean.parseBoolean(c[0]), plain));
      verify(plain).execute(c[2]);
    }
  }

  @Test
  void mysqlBeforeEightZeroEighteenRefusesAnalyzeAndSendsNothing() throws Exception {
    Statement plain = answering();

    SqlPlans.Plan p = new MySqlDialect().explain(mock(Connection.class), ServerInfo.parse("MySQL", "8.0.17"),
        request("SELECT 1", true, plain));

    assertThat(p.refusal()).isEqualTo("EXPLAIN ANALYZE needs MySQL 8.0.18 or later, and this server is MySQL 8.0.17. "
        + "Call sql_explain without analyze.");
    verify(plain, never()).execute(anyString());
    assertThat(MySqlDialect.explainAnalyze(ServerInfo.parse("MySQL", "8.0.18"))).isTrue();
    assertThat(MySqlDialect.explainAnalyze(ServerInfo.parse("MySQL", "9.1.0"))).isTrue();
    assertThat(MySqlDialect.explainAnalyze(ServerInfo.parse("MySQL", "5.7.44"))).isFalse();
  }

  @Test
  void sqliteSendsExplainQueryPlan() throws Exception {
    Statement st = mock(Statement.class);
    ResultSet rs = mock(ResultSet.class);
    when(st.execute(anyString())).thenReturn(true);
    when(st.getResultSet()).thenReturn(rs);
    when(rs.next()).thenReturn(true, false);
    when(rs.getInt(1)).thenReturn(2);
    when(rs.getInt(2)).thenReturn(0);
    when(rs.getString(4)).thenReturn("SCAN customers");

    SqlPlans.Plan p = new SqliteDialect().explain(mock(Connection.class), null, request("SELECT * FROM customers",
        false, st));

    verify(st).execute("EXPLAIN QUERY PLAN SELECT * FROM customers");
    assertThat(p.raw()).containsExactly("QUERY PLAN", "`--SCAN customers");
    assertThat(new SqliteDialect().explain(mock(Connection.class), null, request("SELECT 1", true, st)).refusal())
        .contains("can't measure");
  }

  @Test
  void sqlServerTurnsItsPlanOptionOnRunsTheStatementAndTurnsItOffInBatchesOfTheirOwn() throws Exception {
    SqlServerDialect d = new SqlServerDialect();
    for (boolean analyze : List.of(false, true)) {
      Connection c = mock(Connection.class);
      Statement option = mock(Statement.class);
      when(c.createStatement()).thenReturn(option);
      Statement plain = answering(SqlPlansTest.SHOWPLAN);
      ResultSetMetaData md = plain.getResultSet().getMetaData();
      when(md.getColumnLabel(1)).thenReturn(SqlServerDialect.SHOWPLAN_COLUMN);
      when(plain.getMoreResults()).thenReturn(false);
      when(plain.getUpdateCount()).thenReturn(-1);

      SqlPlans.Plan p = d.explain(c, ServerInfo.parse("SQL Server", "16.0.4236"), request("SELECT name FROM dbo.orders",
          analyze, plain));

      String setting = analyze ? "STATISTICS XML" : "SHOWPLAN_XML";
      InOrder order = inOrder(option, plain);
      order.verify(option).execute("SET " + setting + " ON");
      order.verify(plain).execute("SELECT name FROM dbo.orders");
      order.verify(option).execute("SET " + setting + " OFF");
      assertThat(p.ops()).isNotEmpty();
      assertThat(p.command()).isEqualTo("SET " + setting + " ON");
    }
  }

  @Test
  void aFailedResetOfTheSqlServerPlanOptionAbortsTheConnection() throws Exception {
    Connection c = mock(Connection.class);
    Statement option = mock(Statement.class);
    when(c.createStatement()).thenReturn(option);
    when(option.execute("SET SHOWPLAN_XML OFF")).thenThrow(new SQLException("connection broken", "08S01"));

    assertThatThrownBy(() -> new SqlServerDialect().explain(c, null, request("SELECT 1", false,
        answering(SqlPlansTest.SHOWPLAN)))).isInstanceOf(SQLException.class);
    verify(c).abort(org.mockito.ArgumentMatchers.any());
  }

  @Test
  void oracleExplainsIntoItsOwnPlanTableUnderAnIdOfTheConnectorAndReadsThatIdBack() throws Exception {
    Statement plain = mock(Statement.class);
    PreparedStatement rows = mock(PreparedStatement.class);
    PreparedStatement display = mock(PreparedStatement.class);
    ResultSet none = mock(ResultSet.class);
    when(rows.executeQuery()).thenReturn(none);
    when(display.executeQuery()).thenReturn(none);
    SqlPlans.Request r = request("SELECT ID FROM ORDERS", false, plain, rows, display);

    new OracleDialect().explain(mock(Connection.class), null, r);

    ArgumentCaptor<String> sent = ArgumentCaptor.forClass(String.class);
    verify(plain).execute(sent.capture());
    Matcher m = Pattern.compile("^EXPLAIN PLAN SET STATEMENT_ID = '(GW[0-9A-F]{24})' INTO SYS\\.PLAN_TABLE\\$ FOR "
        + "SELECT ID FROM ORDERS$").matcher(sent.getValue());
    assertThat(m.matches()).as(sent.getValue()).isTrue();
    verify(rows).setString(1, m.group(1));
    verify(display).setString(1, m.group(1));
    ArgumentCaptor<String> prepared = ArgumentCaptor.forClass(String.class);
    verify(r.statements(), org.mockito.Mockito.times(2)).prepared(org.mockito.ArgumentMatchers.any(),
        prepared.capture());
    assertThat(prepared.getAllValues()).containsExactly("SELECT ID, DEPTH, OPERATION, OPTIONS, OBJECT_OWNER, "
        + "OBJECT_NAME, OBJECT_TYPE, CARDINALITY, COST FROM SYS.PLAN_TABLE$ WHERE STATEMENT_ID = ? ORDER BY ID",
        "SELECT PLAN_TABLE_OUTPUT FROM TABLE(DBMS_XPLAN.DISPLAY('SYS.PLAN_TABLE$', ?, 'TYPICAL'))");
    assertThat(OracleDialect.statementId()).matches("GW[0-9A-F]{24}").isNotEqualTo(OracleDialect.statementId());
    assertThatThrownBy(() -> OracleDialect.explainPlan("x' FOR DELETE", "SELECT 1 FROM DUAL"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(new OracleDialect().planWrites()).isTrue();
    assertThat(new PostgresDialect().planWrites()).isFalse();
  }

  @Test
  void anErrorOfTheDatabaseIsItsOwnAnswer() {
    SQLException denied = new SQLException("SHOWPLAN permission denied in database 'app'.", "S0001", 262);
    assertThat(SqlErrors.of(denied, SqlSyntax.SQLSERVER, "dev-db", "dev", java.time.Duration.ofSeconds(5))
        .getMessage()).startsWith("The database user of dev-db may not do this");
    SQLException missing = new SQLException("ORA-00942: table or view does not exist", "42000", 942);
    assertThat(SqlErrors.of(missing, SqlSyntax.ORACLE, "dev-db", "dev", java.time.Duration.ofSeconds(5)).kind())
        .isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
  }
}
