package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import com.gaterook.connectors.sql.SqlObjects.Description;
import com.gaterook.connectors.sql.SqlObjects.Entry;
import com.gaterook.connectors.sql.SqlObjects.Filter;
import com.gaterook.connectors.sql.SqlObjects.Kind;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * sql_list_objects and sql_describe_object without a server: which objects an allowlist lets through, how the calls
 * are classified, the answers cut to the call's limits, and the catalog queries with every name bound.
 */
class SqlObjectsTest {

  private static final JdbcSqlConnector POSTGRES = new JdbcSqlConnector(new PostgresDialect());
  private static final JdbcSqlConnector MYSQL = new JdbcSqlConnector(new MySqlDialect());

  static JsonNode output(String tool) {
    return POSTGRES.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst().orElseThrow()
        .outputSchema();
  }

  private static ConnectionConfig pg() {
    return Fixtures.config("postgres", Env.DEV, "db.dev.internal", 1, "app", "app_ro", null, null);
  }

  private static Filter filter(SqlSyntax syntax, String... allowlist) {
    return new Filter(Allowlist.of(List.of(allowlist), List.of(), syntax), syntax);
  }

  // ── The allowlist ───────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anAllowlistOpensObjectsByTheSchemasItNamesAndViewsAndTriggersByTheirTables() {
    Filter open = filter(SqlSyntax.POSTGRES);
    assertThat(open.allows(Kind.VIEW, "secret", "v", null, null)).isTrue();

    Filter orders = filter(SqlSyntax.POSTGRES, "public.orders", "reporting.*");
    assertThat(orders.allows(Kind.FUNCTION, "public", "f_read", null, null)).isTrue();
    assertThat(orders.allows(Kind.SEQUENCE, "public", "ticket_seq", null, null)).isTrue();
    assertThat(orders.allows(Kind.TYPE, "public", "mood", null, null)).isTrue();
    assertThat(orders.allows(Kind.FUNCTION, "secret", "f", null, null)).isFalse();
    // A view is a table to the allowlist, as for sql_describe_table and sql_query.
    assertThat(orders.allows(Kind.VIEW, "public", "orders", null, null)).isTrue();
    assertThat(orders.allows(Kind.VIEW, "public", "salaries_view", null, null)).isFalse();
    assertThat(orders.allows(Kind.MATERIALIZED_VIEW, "reporting", "daily", null, null)).isTrue();
    assertThat(orders.allows(Kind.TRIGGER, "public", "audit", "public", "orders")).isTrue();
    assertThat(orders.allows(Kind.TRIGGER, "public", "audit", "public", "customers")).isFalse();
    assertThat(orders.allows(Kind.TRIGGER, "public", "on_ddl", null, null)).isFalse();
    // System schemas only when the list names them.
    assertThat(filter(SqlSyntax.POSTGRES, "*.*").schema("pg_catalog")).isFalse();
    assertThat(filter(SqlSyntax.POSTGRES, "*.*").schema("public")).isTrue();
  }

  @Test
  void sqliteNamesAndMysqlsSelectedDatabasesFollowTheirServersRules() {
    Filter sqlite = filter(SqlSyntax.SQLITE, "main.orders");
    assertThat(sqlite.allows(Kind.VIEW, "main", "Orders", null, null)).isTrue();
    assertThat(sqlite.allows(Kind.TRIGGER, "main", "t", "main", "ORDERS")).isTrue();
    Filter selected = new Filter(Allowlist.of(List.of(), List.of(), SqlSyntax.MYSQL, List.of("app")), SqlSyntax.MYSQL);
    assertThat(selected.allows(Kind.FUNCTION, "app", "f", null, null)).isTrue();
    assertThat(selected.allows(Kind.FUNCTION, "other", "f", null, null)).isFalse();
  }

  // ── Classification ──────────────────────────────────────────────────────────────────────────────────────────

  private static Classification describe(String object, String kind, ObjectNode policy) {
    ObjectNode args = Fixtures.object().put("object", object);
    if (kind != null) {
      args.put("kind", kind);
    }
    return POSTGRES.classify(Fixtures.call(SqlTools.DESCRIBE_OBJECT, args), pg(), Fixtures.policy(Env.DEV, policy));
  }

  @Test
  void describeObjectRefusesSchemasTheAllowlistDoesntNameAndOtherDatabases() {
    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("public.orders");

    assertThat(describe("public.f_read", null, policy).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(describe("f_read", "function", policy).kind()).isEqualTo(Classification.Kind.READ);
    Classification secret = describe("secret.f", null, policy);
    assertThat(secret.ruleId()).isEqualTo("dev.sql.object-not-allowed");
    assertThat(secret.reason()).isEqualTo("secret.f is in a schema agents may not use on dev.");
    assertThat(describe("other_db.public.f", null, null).ruleId()).isEqualTo("dev.sql.object-not-allowed");
    assertThat(describe("app.public.f", null, null).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(describe("f", "package", null).ruleId()).isEqualTo("dev.sql.unknown-kind");
    ToolCall list = Fixtures.call(SqlTools.LIST_OBJECTS, Fixtures.object().set("kinds",
        Fixtures.JSON.createArrayNode().add("view").add("index")));
    assertThat(POSTGRES.classify(list, pg(), Fixtures.policy(Env.DEV, null)).ruleId())
        .isEqualTo("dev.sql.unknown-kind");
  }

  @Test
  void bothToolsRefuseToRunWithoutTheirClassification() {
    // Only classify knows the allowlist: an unclassified call shows nothing.
    Fixtures.Context ctx = Fixtures.Context.of(Env.DEV, null);
    for (ToolCall call : List.of(Fixtures.call(SqlTools.LIST_OBJECTS, Fixtures.object()),
        Fixtures.call(SqlTools.DESCRIBE_OBJECT, Fixtures.object().put("object", "f")))) {
      assertThatThrownBy(() -> POSTGRES.execute(call, pg(), Fixtures.Secrets.none(), ctx))
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).contains("wasn't classified");
          });
    }
  }

  @Test
  void aDescriptionInASchemaOffTheListIsRefusedBeforeAnyConnection() {
    ObjectNode policy = Fixtures.object();
    policy.putArray("allowlist").add("public.orders");
    ToolCall call = Fixtures.call(SqlTools.DESCRIBE_OBJECT, Fixtures.object().put("object", "f"));
    POSTGRES.classify(call, pg(), Fixtures.policy(Env.DEV, policy));
    // A connection whose default schema the list doesn't name: "f" is secret.f.
    ConnectionConfig secret = Fixtures.config("postgres", Env.DEV, "db.dev.internal", 1, "app", "app_ro",
        Fixtures.object().put("defaultSchema", "secret"), null);

    assertThatThrownBy(() -> POSTGRES.execute(call, secret, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV,
        null))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
  }

  // ── The answers ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aListingSaysWhatItSkippedAndValidatesAgainstItsSchema() {
    SqlObjects.Listing listing = SqlObjects.finish(List.of(
        new Entry(Kind.TRIGGER, "public", "orders_audit", null, null, "public", "orders", "AFTER INSERT FOR EACH ROW",
            null),
        new Entry(Kind.FUNCTION, "public", "f_read", "f_read(x integer)", "integer", null, null, null, "doubles"),
        new Entry(Kind.VIEW, "public", "Daily", null, null, null, null, null, null)), 2, false);

    ToolResult r = SqlObjects.listing(listing, List.of(new SqlObjects.Skipped(Kind.TYPE, "MySQL has no "
        + "user-defined types.")), SqlSyntax.POSTGRES, Fixtures.limits(Env.DEV));

    JsonNode s = r.structuredContent();
    assertThat(PostgresIT.validate(output(SqlTools.LIST_OBJECTS), s)).isEmpty();
    assertThat(s.path("objects").findValuesAsString("name")).containsExactly("Daily", "f_read");
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(s.at("/skipped/0/kind").asString()).isEqualTo("type");
    assertThat(r.content().getFirst().text()).isEqualTo("public (2 objects): view \"Daily\", function "
        + "f_read(x integer) → integer\nNo types: MySQL has no user-defined types.\nMore objects match: narrow it "
        + "with schema, kinds or pattern.");
  }

  @Test
  void aDefinitionIsCutLineByLineToTheCellLimitAndAllOfItToTheResponseLimit() {
    StringBuilder source = new StringBuilder("CREATE FUNCTION public.big() RETURNS int AS $$\n");
    for (int i = 0; i < 20_000; i++) {
      source.append("  -- line ").append(i).append(' ').append("z".repeat(80)).append('\n');
    }
    source.append("x".repeat(10_000)).append("\n$$");
    Description d = new Description(Kind.FUNCTION, "public", "big", "big()", "integer", "sql", null, null, null,
        null, null, new SqlBounds.Text(source.toString(), false), null);
    Limits small = new Limits(100, 100, 128 * 1024, 1024 * 1024, 64 * 1024, 64 * 1024, 64, Duration.ofSeconds(5),
        Duration.ofSeconds(5), Duration.ofSeconds(5), null);

    ToolResult r = SqlObjects.description(List.of(d), false, SqlSyntax.POSTGRES, small);

    JsonNode o = r.structuredContent().at("/objects/0");
    assertThat(PostgresIT.validate(output(SqlTools.DESCRIBE_OBJECT), r.structuredContent())).isEmpty();
    assertThat(o.path("definitionTruncated").asBoolean()).isTrue();
    for (String line : o.path("definition").asString().split("\n")) {
      assertThat(line.length()).isLessThanOrEqualTo(64 + 40);
    }
    long bytes = SqlBounds.jsonBytes(r.structuredContent()) + r.content().getFirst().text().getBytes(
        java.nio.charset.StandardCharsets.UTF_8).length;
    assertThat(bytes).isLessThanOrEqualTo(128 * 1024);
    assertThat(r.truncated()).isTrue();
    assertThat(r.content().getFirst().text()).startsWith("public.big (function): big() → integer · language sql\n"
        + "CREATE FUNCTION public.big()").endsWith("… the definition was cut to the call's limits.");
  }

  @Test
  void anObjectWhoseSourceTheDatabaseHidesSaysWhy() {
    Description hidden = new Description(Kind.VIEW, "app", "v", null, null, null, null, null, null, null, null, null,
        "The database shows a view's query only to its definer and to users with SHOW VIEW.");

    ToolResult r = SqlObjects.description(List.of(hidden), false, SqlSyntax.MYSQL, Fixtures.limits(Env.DEV));

    assertThat(r.structuredContent().at("/objects/0/definition").isNull()).isTrue();
    assertThat(r.structuredContent().at("/objects/0/note").asString()).contains("SHOW VIEW");
    assertThat(PostgresIT.validate(output(SqlTools.DESCRIBE_OBJECT), r.structuredContent())).isEmpty();
  }

  // ── Catalog SQL ─────────────────────────────────────────────────────────────────────────────────────────────

  /** A connection whose statements return no rows, recording each statement's SQL and binds. */
  private static final class Recorder {
    final Connection connection = mock(Connection.class);
    final List<String> sql = new ArrayList<>();
    final List<PreparedStatement> statements = new ArrayList<>();

    Recorder() throws Exception {
      when(connection.prepareStatement(anyString())).thenAnswer(i -> {
        sql.add(i.getArgument(0));
        PreparedStatement st = mock(PreparedStatement.class);
        ResultSet rs = mock(ResultSet.class);
        when(st.executeQuery()).thenReturn(rs);
        statements.add(st);
        return st;
      });
    }
  }

  @Test
  void postgresListsEachKindWithItsPrivilegeAndBindsTheAgentsText() throws Exception {
    Recorder r = new Recorder();

    PostgresObjects.list(r.connection, "it's; DROP", "f%'--", EnumSet.allOf(Kind.class),
        filter(SqlSyntax.POSTGRES), 10);

    assertThat(r.sql).hasSize(4);
    assertThat(r.sql.get(0)).contains("c.relkind IN ('v', 'm', 'S')", "has_table_privilege(oid, 'SELECT')",
        "has_sequence_privilege(oid, 'USAGE, SELECT')", "d.deptype IN ('e', 'i')");
    assertThat(r.sql.get(1)).contains("p.prokind IN ('f', 'a', 'w', 'p')", "has_function_privilege(oid, 'EXECUTE')",
        "pg_get_function_identity_arguments(oid)");
    assertThat(r.sql.get(2)).contains("NOT t.tgisinternal", "has_table_privilege(reloid, 'SELECT')");
    assertThat(r.sql.get(3)).contains("has_type_privilege(oid, 'USAGE')", "ty.typtype IN ('e', 'd', 'r')");
    for (int i = 0; i < 4; i++) {
      assertThat(r.sql.get(i)).doesNotContain("DROP").doesNotContain("f%'");
      verify(r.statements.get(i)).setString(1, "it's; DROP");
      verify(r.statements.get(i)).setString(2, "it's; DROP");
      verify(r.statements.get(i)).setString(3, "f%'--");
      verify(r.statements.get(i)).setString(4, "f%'--");
    }
    Recorder views = new Recorder();
    PostgresObjects.list(views.connection, null, null, EnumSet.of(Kind.VIEW), filter(SqlSyntax.POSTGRES), 10);
    assertThat(views.sql).singleElement().satisfies(s -> assertThat(s).contains("c.relkind IN ('v')"));
  }

  @Test
  void describingAPostgresObjectBindsItsSchemaAndName() throws Exception {
    Recorder r = new Recorder();

    List<Description> found = PostgresObjects.describe(r.connection, new TableRef("pub'lic", "f; --"), null, 1_000);

    assertThat(found).isEmpty();
    assertThat(r.sql).hasSize(4);
    for (int i = 0; i < r.sql.size(); i++) {
      assertThat(r.sql.get(i)).doesNotContain("pub'lic").doesNotContain("f; --");
      verify(r.statements.get(i)).setString(1, "pub'lic");
      verify(r.statements.get(i)).setString(2, "f; --");
    }
    assertThat(r.sql.get(1)).contains("pg_get_functiondef(oid)");
    assertThat(r.sql.get(2)).contains("pg_get_triggerdef(oid, true)");
  }

  @Test
  void mysqlReadsInformationSchemaWithBinds() throws Exception {
    Recorder r = new Recorder();

    MySqlObjects.list(r.connection, "app", "o%", EnumSet.of(Kind.VIEW, Kind.FUNCTION, Kind.PROCEDURE,
        Kind.TRIGGER), filter(SqlSyntax.MYSQL), 10);

    assertThat(r.sql).hasSize(4);
    assertThat(r.sql.get(0)).contains("FROM information_schema.TABLES WHERE TABLE_TYPE IN ('VIEW')");
    assertThat(r.sql.get(1)).contains("FROM information_schema.PARAMETERS");
    assertThat(r.sql.get(2)).contains("ROUTINE_TYPE IN ('FUNCTION', 'PROCEDURE')");
    assertThat(r.sql.get(3)).contains("FROM information_schema.TRIGGERS");
    for (PreparedStatement st : r.statements) {
      verify(st).setString(1, "app");
      verify(st).setString(3, "o%");
    }
    assertThat(MySqlObjects.missing(Kind.SEQUENCE, SqlDialect.ServerInfo.parse("MySQL", "8.4.10"))).contains(
        "AUTO_INCREMENT");
    assertThat(MySqlObjects.missing(Kind.SEQUENCE, SqlDialect.ServerInfo.parse("MariaDB", "11.4.5"))).isNull();
    assertThat(MySqlObjects.missing(Kind.SEQUENCE, SqlDialect.ServerInfo.parse("MariaDB", "10.2.44"))).contains(
        "10.3");
    assertThat(MySqlObjects.missing(Kind.MATERIALIZED_VIEW, null)).isEqualTo("MySQL has no materialized views.");
  }

  @Test
  void sqlServerAndOracleListTheirKindsWithBinds() throws Exception {
    Recorder r = new Recorder();
    SqlServerObjects.list(r.connection, "dbo", null, EnumSet.allOf(Kind.class), filter(SqlSyntax.SQLSERVER), 10);
    assertThat(r.sql).hasSize(3);
    assertThat(r.sql.get(0)).contains("FROM sys.parameters");
    assertThat(r.sql.get(1)).contains("o.type IN ('V', 'FN', 'IF', 'TF', 'FS', 'FT', 'P', 'PC', 'TR', 'SO')",
        "o.is_ms_shipped = 0", "OBJECTPROPERTY(o.object_id, 'ExecIsInsteadOfTrigger')");
    assertThat(r.sql.get(2)).contains("FROM sys.types t", "t.is_user_defined = 1");
    verify(r.statements.get(1)).setString(1, "dbo");
    assertThat(SqlServerObjects.missing(Kind.MATERIALIZED_VIEW)).contains("indexed view");

    Recorder o = new Recorder();
    new OracleObjects((c, sql) -> c.prepareStatement(sql)).list(o.connection, "APP", "GW%", EnumSet.allOf(Kind.class),
        filter(SqlSyntax.ORACLE), 10);
    assertThat(o.sql).hasSize(2);
    assertThat(o.sql.get(0)).contains("FROM ALL_ARGUMENTS a", "a.PACKAGE_NAME IS NULL");
    assertThat(o.sql.get(1)).contains("o.OBJECT_TYPE IN ('VIEW', 'MATERIALIZED VIEW', 'FUNCTION', 'PROCEDURE', "
        + "'TRIGGER', 'SEQUENCE', 'TYPE')", "u.ORACLE_MAINTAINED = 'N'");
    for (PreparedStatement st : o.statements) {
      verify(st).setString(1, "APP");
      verify(st).setString(3, "GW%");
      verify(st).setMaxRows(anyInt());
    }
  }

  @Test
  void sqliteHasViewsAndTriggersOnly() throws Exception {
    SqliteCatalog sqlite = new SqliteCatalog();
    for (Kind k : List.of(Kind.MATERIALIZED_VIEW, Kind.FUNCTION, Kind.PROCEDURE, Kind.SEQUENCE, Kind.TYPE)) {
      assertThat(sqlite.missing(k, null)).as(k.id).isNotBlank();
    }
    assertThat(sqlite.missing(Kind.VIEW, null)).isNull();
    assertThat(sqlite.missing(Kind.TRIGGER, null)).isNull();
    Recorder r = new Recorder();
    assertThat(sqlite.objects(r.connection, null, "other", "x", EnumSet.of(Kind.VIEW), filter(SqlSyntax.SQLITE), 10)
        .entries()).isEmpty();
    sqlite.objects(r.connection, null, null, "big%", EnumSet.of(Kind.VIEW, Kind.TRIGGER), filter(SqlSyntax.SQLITE),
        10);
    assertThat(r.sql).singleElement().satisfies(s -> assertThat(s).contains("type IN ('view', 'trigger')",
        "name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"));
    verify(r.statements.getFirst()).setString(1, "big%");
  }

  @Test
  void triggerTimingsInWords() {
    assertThat(PostgresObjects.timing(1 | 2 | 4 | 16)).isEqualTo("BEFORE INSERT OR UPDATE FOR EACH ROW");
    assertThat(PostgresObjects.timing(8 | 32)).isEqualTo("AFTER DELETE OR TRUNCATE FOR EACH STATEMENT");
    assertThat(PostgresObjects.timing(1 | 64 | 4)).isEqualTo("INSTEAD OF INSERT FOR EACH ROW");
    assertThat(SqlServerObjects.timing(0, 1, 1, 0)).isEqualTo("AFTER INSERT, UPDATE");
    assertThat(SqlServerObjects.timing(1, 0, 0, 1)).isEqualTo("INSTEAD OF DELETE");
    assertThat(OracleObjects.timing("BEFORE EACH ROW", "INSERT OR UPDATE")).isEqualTo("BEFORE INSERT OR UPDATE FOR "
        + "EACH ROW");
    assertThat(OracleObjects.timing("AFTER STATEMENT", "DELETE")).isEqualTo("AFTER DELETE FOR EACH STATEMENT");
    assertThat(SqliteCatalog.triggerTiming("CREATE TRIGGER t AFTER UPDATE OF total, note ON \"Orders\" BEGIN SELECT 1; "
        + "END")).isEqualTo("AFTER UPDATE OF total, note FOR EACH ROW");
    assertThat(SqliteCatalog.triggerTiming("CREATE TRIGGER t /* BEFORE */ delete ON o BEGIN SELECT 1; END"))
        .isEqualTo("BEFORE DELETE FOR EACH ROW");
  }

  @Test
  void aLongUpdateOfListWithoutSpacesIsReadAtOnce() {
    // The quoted name becomes a space in the scanned code, so the list never reaches ON; a run that accepts commas
    // would backtrack through every way to split the names.
    String names = String.join(",", IntStream.range(0, 40).mapToObj(i -> "c" + i).toList());
    assertTimeoutPreemptively(Duration.ofSeconds(5), () ->
        assertThat(SqliteCatalog.triggerTiming("CREATE TRIGGER t AFTER UPDATE OF " + names + " , \"q\" ON o BEGIN "
            + "SELECT 1; END")).isNull());
    assertThat(SqliteCatalog.triggerTiming("CREATE TRIGGER t AFTER UPDATE OF a,b , c ON o BEGIN SELECT 1; END"))
        .isEqualTo("AFTER UPDATE OF a,b , c FOR EACH ROW");
  }

  @Test
  void theKindsOfACallInTheirOrder() {
    assertThat(SqlObjects.kinds(null)).containsExactly(Kind.values());
    assertThat(SqlObjects.kinds(Fixtures.JSON.createArrayNode().add("trigger").add("view").add("trigger")))
        .containsExactly(Kind.VIEW, Kind.TRIGGER);
    assertThat(SqlObjects.value("9223372036854775807").isString()).isTrue();
    assertThat(SqlObjects.value("42").isNumber()).isTrue();
    assertThat(MYSQL.manifest().tools()).isEqualTo(POSTGRES.manifest().tools());
  }
}
