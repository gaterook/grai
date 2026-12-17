package com.gaterook.connectors.spanner;

import static com.gaterook.connectors.spanner.FakeSpanner.SESSION;
import static com.gaterook.connectors.spanner.FakeSpanner.body;
import static com.gaterook.connectors.spanner.FakeSpanner.field;
import static com.gaterook.connectors.spanner.FakeSpanner.first;
import static com.gaterook.connectors.spanner.FakeSpanner.gatewayStream;
import static com.gaterook.connectors.spanner.FakeSpanner.json;
import static com.gaterook.connectors.spanner.FakeSpanner.more;
import static com.gaterook.connectors.spanner.FakeSpanner.resultSet;
import static com.gaterook.connectors.spanner.FakeSpanner.stream;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.util.List;
import java.util.Map;
import java.util.Set;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The Spanner connector against a fake of Google's token server and Spanner's REST API. */
class SpannerConnectorTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final List<String> ORDER_FIELDS = List.of(field("id", "INT64"), field("note", "STRING"));

  private FakeSpanner google;
  private SpannerConnector spanner;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeEach
  void start() throws Exception {
    google = new FakeSpanner();
    spanner = new SpannerConnector(google.cloud);
  }

  @AfterEach
  void stop() {
    spanner.close();
    google.close();
  }

  private static ConnectionConfig config(Env env, String role) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", "acme-prod").put("instance", "orders-prod")
        .put("database", "orders");
    c.putObject("credentials").put("source", "adc");
    if (role != null) {
      c.putObject("advanced").put("databaseRole", role);
    }
    return new ConnectionConfig("conn-sp-" + env.id(), env.id() + "-spanner", "spanner", env, 1, c, Set.of(), null);
  }

  private static ConnectionConfig config() {
    return config(Env.DEV, null);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".spanner", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_" + Long.toHexString(System.nanoTime()), tool, "dev-spanner",
        (ObjectNode) JSON.readTree(args), null);
  }

  private static String sql(String sql) {
    return JSON.writeValueAsString(Map.of("sql", sql));
  }

  private Classification classify(String tool, String args) {
    return spanner.classify(call(tool, args), config(), policy(Env.DEV));
  }

  // ── Routes ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void publishesReadsAndOneApprovedChange() {
    assertThat(spanner.manifest().tools()).extracting(com.gaterook.connector.api.ToolDefinition::name)
        .containsExactly("spanner_list_tables", "spanner_describe_table", "spanner_explain", "spanner_query",
            "spanner_execute", "spanner_batch_dml");
    assertThat(spanner.manifest().description()).isEqualTo(spanner.manifest().configSchema()
        .at("/x-card/description").asString()).contains("query plans");
    for (var t : spanner.manifest().tools()) {
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("spanner_");
      assertThat(t.title()).as(t.name()).isNotEqualTo(t.name());
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection")).as(t.name())
          .isEqualTo(JsonNodeFactory.instance.objectNode().put("type", "string"));
      assertThat(t.inputSchema().has("oneOf") || t.inputSchema().has("anyOf")).as(t.name()).isFalse();
    }
    var explain = spanner.manifest().tools().get(2);
    assertThat(explain.nature()).isEqualTo(com.gaterook.connector.api.ToolDefinition.Nature.READ);
    assertThat(explain.annotations()).isEqualTo(com.gaterook.connector.api.ToolDefinition.Annotations.read());
    assertThat(List.of(explain.defaultMode(), explain.prodDefaultMode()))
        .containsOnly(com.gaterook.connector.api.ToolDefinition.Mode.READ_ONLY);
    assertThat(explain.outputSchema()).isNotNull();
    assertThat(explain.inputSchema().at("/properties/mode/enum").toString()).isEqualTo("[\"plan\",\"profile\"]");
    var execute = spanner.manifest().tools().getLast();
    assertThat(execute.mutating()).isTrue();
    assertThat(execute.outputSchema()).isNull();
  }

  @Test
  void readsAreQueriesAndChangesNeedApprovalOfTheExactStatement() {
    assertThat(classify("spanner_query", sql("SELECT * FROM Orders")).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify("spanner_query", sql("FROM Orders |> WHERE id > 3")).kind())
        .isEqualTo(Classification.Kind.READ);
    Classification write = classify("spanner_query", sql("DELETE FROM Orders WHERE true"));
    assertThat(write.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(write.ruleId()).isEqualTo("dev.spanner.query-writes");
    Classification dml = classify("spanner_execute", sql("UPDATE Orders SET note = 'x' WHERE id = 1"));
    assertThat(dml.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(dml.reason()).isEqualTo("UPDATE on Orders changes data");
    Classification ddl = classify("spanner_execute", sql("CREATE INDEX OrdersByNote ON Orders(note)"));
    assertThat(ddl.reason()).isEqualTo("CREATE on Orders changes the schema");
    assertThat(classify("spanner_execute", sql("SELECT 1")).ruleId()).isEqualTo("dev.spanner.execute-read");
    assertThat(classify("spanner_execute", sql("GRANT SELECT ON TABLE Orders TO ROLE r")).ruleId())
        .isEqualTo("dev.spanner.forbidden");
    assertThat(classify("spanner_query", sql("SELECT 1; DELETE FROM Orders WHERE true")).ruleId())
        .isEqualTo("dev.spanner.forbidden");
    assertThat(classify("spanner_describe_table", "{\"table\": \"bad name\"}").ruleId())
        .isEqualTo("dev.spanner.bad-argument");
    assertThat(classify("spanner_query", "{\"sql\": \"SELECT @n\", \"parameters\": [{\"name\": \"n\", "
        + "\"type\": \"INT64\", \"value\": \"x\"}]}").reason()).isEqualTo("Parameter n (INT64) needs a whole number.");
    ConnectionConfig bad = new ConnectionConfig("c", "dev-spanner", "spanner", Env.DEV, 1,
        JsonNodeFactory.instance.objectNode().put("project", "acme-prod"), Set.of(), null);
    assertThat(spanner.classify(call("spanner_query", sql("SELECT 1")), bad, policy(Env.DEV)).ruleId())
        .isEqualTo("dev.spanner.bad-config");
  }

  @Test
  void historyAndActiveQueriesCannotBeReadOrProfiledAcrossSessions() {
    for (String query : List.of("FROM SPANNER_SYS.OLDEST_ACTIVE_QUERIES |> SELECT *",
        "SELECT * FROM `spanner_sys.query_stats_top_10minute`",
        "WITH q AS (SELECT * FROM \"spanner_sys\" /* schema */ . \"query_stats_top_hour\") SELECT * FROM q",
        "SELECT * FROM SPANNER_SYS.ACTIVE_QUERIES_SUMMARY", "SELECT * FROM SPANNER_SYS.ACTIVE_PARTITIONED_DMLS",
        "SELECT * FROM SPANNER_SYS.READ_STATS_TOP_HOUR", "SELECT * FROM SPANNER_SYS.TXN_STATS_TOP_HOUR",
        "SELECT * FROM SPANNER_SYS.LOCK_STATS_TOP_HOUR")) {
      for (String tool : List.of("spanner_query", "spanner_explain")) {
        assertThat(classify(tool, sql(query)).kind()).as(query).isEqualTo(Classification.Kind.DENY);
        assertThatThrownBy(() -> spanner.execute(call(tool, sql(query)), config(), secrets, TestCtx.of()))
            .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
      }
    }
    assertThat(google.requests).isEmpty();
    for (String query : List.of("SELECT * FROM SPANNER_SYS.TABLE_SIZES_STATS_1HOUR",
        "SELECT * FROM SPANNER_SYS.TXN_STATS_TOTAL_HOUR",
        "SELECT 'SPANNER_SYS.OLDEST_ACTIVE_QUERIES' AS note", "SELECT * FROM app.query_stats_top_minute")) {
      assertThat(classify("spanner_query", sql(query)).kind()).as(query).isEqualTo(Classification.Kind.READ);
    }
    assertThat(classify("spanner_execute", sql("INSERT INTO reports SELECT * FROM SPANNER_SYS.QUERY_STATS_TOP_HOUR")).kind())
        .isEqualTo(Classification.Kind.DENY);
  }

  @Test
  void anApprovalShowsTheExactStatementWithWhatItTouches() {
    ActionPreview p = spanner.describeAction(call("spanner_execute", "{\"sql\": \"DELETE FROM Orders WHERE id = @id\","
        + " \"parameters\": [{\"name\": \"id\", \"type\": \"INT64\", \"value\": 7}]}"), config(Env.PROD, "agent"));
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.SQL);
    assertThat(p.payload().path("sql").asString()).isEqualTo("DELETE FROM Orders WHERE id = @id");
    assertThat(p.payload().path("parameters").get(0).path("value").asInt()).isEqualTo(7);
    assertThat(p.impact()).extracting(ActionPreview.Field::label).contains("Target", "Transaction", "Retried");
    assertThat(p.target()).contains("orders-prod/orders").contains("role agent");
  }

  // ── Reads ───────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void listsTablesInAReadOnlyTransactionOfItsOwnSessionInTheDatabaseRole() throws Exception {
    google.onSql("INFORMATION_SCHEMA.TABLES", r -> json(200, resultSet(List.of(field("TABLE_SCHEMA", "STRING"),
        field("TABLE_NAME", "STRING"), field("TABLE_TYPE", "STRING"), field("PARENT_TABLE_NAME", "STRING")),
        List.of(List.of("\"\"", "\"Customers\"", "\"BASE TABLE\"", "null"),
            List.of("\"\"", "\"Orders\"", "\"BASE TABLE\"", "\"Customers\""),
            List.of("\"sales\"", "\"Totals\"", "\"VIEW\"", "null")))));
    ToolResult r = spanner.execute(call("spanner_list_tables", "{}"), config(Env.DEV, "agent_reader"), secrets,
        TestCtx.of());
    assertThat(r.content().getFirst().text()).isEqualTo("3 tables: Customers, Orders (in Customers), "
        + "sales.Totals (view)");
    JsonNode session = body(google.to("POST /sessions").getFirst());
    assertThat(session.at("/session/creatorRole").asString()).isEqualTo("agent_reader");
    JsonNode query = google.statements().getFirst();
    assertThat(query.at("/transaction/singleUse/readOnly/strong").asBoolean()).isTrue();
    assertThat(google.to("DELETE /sessions/s-1")).hasSize(1);
  }

  @Test
  void describesColumnsKeysIndexesAndTheTablesOwnDdl() throws Exception {
    google.onSql("ON_DELETE_ACTION", r -> json(200, resultSet(List.of(field("TABLE_TYPE", "STRING"),
        field("PARENT_TABLE_NAME", "STRING"), field("ON_DELETE_ACTION", "STRING")),
        List.of(List.of("\"BASE TABLE\"", "\"Customers\"", "\"CASCADE\"")))));
    google.onSql("INFORMATION_SCHEMA.COLUMNS", r -> json(200, resultSet(List.of(field("COLUMN_NAME", "STRING"),
        field("SPANNER_TYPE", "STRING"), field("IS_NULLABLE", "STRING"), field("D", "STRING"), field("G", "STRING")),
        List.of(List.of("\"CustomerId\"", "\"INT64\"", "\"NO\"", "null", "null"),
            List.of("\"OrderId\"", "\"INT64\"", "\"NO\"", "null", "null"),
            List.of("\"Note\"", "\"STRING(MAX)\"", "\"YES\"", "\"'none'\"", "null")))));
    google.onSql("INFORMATION_SCHEMA.INDEXES", r -> json(200, resultSet(List.of(field("INDEX_NAME", "STRING"),
        field("INDEX_TYPE", "STRING"), field("IS_UNIQUE", "BOOL"), field("IS_NULL_FILTERED", "BOOL"),
        field("COLUMN_NAME", "STRING"), field("ORDINAL_POSITION", "INT64"), field("COLUMN_ORDERING", "STRING")),
        List.of(List.of("\"OrdersByNote\"", "\"INDEX\"", "true", "false", "\"Note\"", "\"1\"", "\"DESC\""),
            List.of("\"OrdersByNote\"", "\"INDEX\"", "true", "false", "\"OrderId\"", "null", "null"),
            List.of("\"PRIMARY_KEY\"", "\"PRIMARY_KEY\"", "true", "false", "\"CustomerId\"", "\"1\"", "\"ASC\""),
            List.of("\"PRIMARY_KEY\"", "\"PRIMARY_KEY\"", "true", "false", "\"OrderId\"", "\"2\"", "\"ASC\"")))));
    google.on("GET /ddl", "{\"statements\":[\"CREATE TABLE Customers (\\n  CustomerId INT64 NOT NULL,\\n) PRIMARY "
        + "KEY(CustomerId)\",\"CREATE TABLE Orders (\\n  CustomerId INT64 NOT NULL,\\n  OrderId INT64 NOT NULL,\\n  "
        + "Note STRING(MAX) DEFAULT ('none'),\\n) PRIMARY KEY(CustomerId, OrderId),\\n  INTERLEAVE IN PARENT "
        + "Customers ON DELETE CASCADE\",\"CREATE UNIQUE INDEX OrdersByNote ON Orders(Note DESC) STORING (OrderId)\","
        + "\"CREATE TABLE OrdersArchive (\\n  Id INT64,\\n) PRIMARY KEY(Id)\"]}");
    ToolResult r = spanner.execute(call("spanner_describe_table", "{\"table\": \"Orders\"}"), config(), secrets,
        TestCtx.of());
    JsonNode out = r.structuredContent();
    assertThat(out.path("parent").asString()).isEqualTo("Customers");
    assertThat(out.path("onDelete").asString()).isEqualTo("CASCADE");
    assertThat(out.path("columns").get(2).path("default").asString()).isEqualTo("'none'");
    assertThat(out.path("primaryKey").toString()).isEqualTo("[\"CustomerId\",\"OrderId\"]");
    assertThat(out.at("/indexes/0/columns").toString()).isEqualTo("[\"Note DESC\"]");
    assertThat(out.at("/indexes/0/storing").toString()).isEqualTo("[\"OrderId\"]");
    assertThat(out.path("ddl")).hasSize(2);
    assertThat(r.content().getFirst().text()).startsWith("Orders (table, interleaved in Customers): CustomerId INT64 "
        + "NOT NULL").contains("primary key (CustomerId, OrderId)").endsWith("1 index");
  }

  @Test
  void aQueryRunsReadOnlyAndPagesAtTheFirstPagesSnapshot() throws Exception {
    google.onSql("FROM Orders", r -> {
      boolean later = body(r).at("/transaction/singleUse/readOnly/readTimestamp").isString();
      return later ? stream(first(ORDER_FIELDS, "\"1\",\"a\""), more("\"2\",\"b\",\"3\",\"c\"", false))
          : stream(first(ORDER_FIELDS, "\"1\",\"a\""), more("\"2\",\"b\"", false), more("\"3\",\"c\"", false));
    });
    ToolResult page = spanner.execute(call("spanner_query", "{\"sql\": \"SELECT id, note FROM Orders ORDER BY id\", "
        + "\"limit\": 2}"), config(), secrets, TestCtx.of());
    assertThat(page.table().rows().toString()).isEqualTo("[[1,\"a\"],[2,\"b\"]]");
    assertThat(page.table().columns()).extracting(ToolResult.Column::type).containsExactly("INT64", "STRING");
    String cursor = page.table().nextCursor();
    assertThat(cursor).startsWith("sp1.");
    JsonNode firstRequest = google.statements().getFirst();
    assertThat(firstRequest.at("/transaction/singleUse/readOnly/strong").asBoolean()).isTrue();
    assertThat(firstRequest.at("/transaction/singleUse/readOnly/returnReadTimestamp").asBoolean()).isTrue();

    ToolResult next = spanner.execute(call("spanner_query", "{\"sql\": \"SELECT id, note FROM Orders ORDER BY id\", "
        + "\"limit\": 2, \"cursor\": \"" + cursor + "\"}"), config(), secrets, TestCtx.of());
    assertThat(next.table().rows().toString()).isEqualTo("[[3,\"c\"]]");
    assertThat(next.table().nextCursor()).isNull();
    assertThat(google.statements().get(1).at("/transaction/singleUse/readOnly/readTimestamp").asString())
        .isEqualTo("2026-11-11T10:00:00.000001Z");
    // The cursor belongs to its statement.
    assertThatThrownBy(() -> spanner.execute(call("spanner_query", "{\"sql\": \"SELECT 1 FROM Orders\", "
        + "\"cursor\": \"" + cursor + "\"}"), config(), secrets, TestCtx.of()))
        .hasMessageContaining("another connection or request");
  }

  @Test
  void joinsValuesThatAGatewayStreamSplitAcrossMessages() throws Exception {
    google.onSql("FROM Notes", r -> gatewayStream(
        first(List.of(field("note", "STRING"), "{\"name\":\"tags\",\"type\":{\"code\":\"ARRAY\",\"arrayElementType\":"
            + "{\"code\":\"STRING\"}}}"), "\"hel\"", true),
        more("\"lo\",[\"a\",\"b\"]", true),
        more("[\"c\",\"d\"],\"x\",[]", false)));
    ToolResult r = spanner.execute(call("spanner_query", sql("SELECT note, tags FROM Notes")), config(), secrets,
        TestCtx.of());
    assertThat(r.table().rows().toString()).isEqualTo("[[\"hello\",[\"a\",\"bc\",\"d\"]],[\"x\",[]]]");
  }

  @Test
  void theQueryToolRefusesAChangeBeforeSpannerSeesIt() {
    assertThatThrownBy(() -> spanner.execute(call("spanner_query", sql("INSERT INTO Orders (id) VALUES (1)")),
        config(), secrets, TestCtx.of())).isInstanceOf(ConnectorException.class)
        .hasMessageContaining("only runs one statement the gateway reads as a read");
    assertThat(google.statements()).isEmpty();
  }

  // ── Plans ───────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * A plan in the shape of Spanner's QueryPlan: relational operators in pre-order from the root (the root's index left
   * out, as proto3's JSON does), scalar nodes for the variables and the seek condition, and an index advice.
   */
  private static final String INDEX_PLAN = "{\"planNodes\":["
      + "{\"kind\":\"RELATIONAL\",\"displayName\":\"Distributed Union\",\"childLinks\":[{\"childIndex\":1},"
      + "{\"childIndex\":7,\"type\":\"Split Range\"}],\"metadata\":{\"subquery_cluster_node\":\"1\","
      + "\"distribution_table\":\"OrdersByNote\",\"split_ranges_aligned\":\"false\"}},"
      + "{\"index\":1,\"kind\":\"RELATIONAL\",\"displayName\":\"Distributed Union\",\"childLinks\":[{\"childIndex\":2}],"
      + "\"metadata\":{\"call_type\":\"Local\",\"subquery_cluster_node\":\"2\"}},"
      + "{\"index\":2,\"kind\":\"RELATIONAL\",\"displayName\":\"Serialize Result\",\"childLinks\":[{\"childIndex\":3},"
      + "{\"childIndex\":5},{\"childIndex\":6}]},"
      + "{\"index\":3,\"kind\":\"RELATIONAL\",\"displayName\":\"Scan\",\"childLinks\":[{\"childIndex\":4,\"type\":"
      + "\"Seek Condition\"}],\"metadata\":{\"scan_type\":\"IndexScan\",\"scan_target\":\"OrdersByNote\","
      + "\"scan_method\":\"Automatic\",\"Full scan\":\"false\",\"execution_method\":\"Row\"}},"
      + "{\"index\":4,\"kind\":\"SCALAR\",\"displayName\":\"Function\",\"shortRepresentation\":{\"description\":"
      + "\"($Note = @note)\"}},"
      + "{\"index\":5,\"kind\":\"SCALAR\",\"displayName\":\"Reference\",\"shortRepresentation\":{\"description\":"
      + "\"$OrderId\"}},"
      + "{\"index\":6,\"kind\":\"SCALAR\",\"displayName\":\"Reference\",\"shortRepresentation\":{\"description\":"
      + "\"$Note\"}},"
      + "{\"index\":7,\"kind\":\"SCALAR\",\"displayName\":\"Function\",\"shortRepresentation\":{\"description\":"
      + "\"($Note = @note)\"}}],"
      + "\"queryAdvice\":{\"indexAdvice\":[{\"ddl\":[\"CREATE INDEX OrdersByNoteTotal ON Orders(Note) STORING "
      + "(Total)\"],\"improvementFactor\":5}]}}";

  /** A profiled plan: a full table scan with its execution statistics, and an estimate. */
  private static final String PROFILED_PLAN = "{\"planNodes\":["
      + "{\"kind\":\"RELATIONAL\",\"displayName\":\"Distributed Union\",\"childLinks\":[{\"childIndex\":1}],"
      + "\"metadata\":{\"subquery_cluster_node\":\"1\"},\"executionStats\":{\"rows\":{\"total\":\"3\",\"unit\":"
      + "\"rows\"},\"latency\":{\"total\":\"0.48\",\"unit\":\"msecs\"},\"execution_summary\":{\"num_executions\":"
      + "\"1\"}}},"
      + "{\"index\":1,\"kind\":\"RELATIONAL\",\"displayName\":\"Scan\",\"childLinks\":[{\"childIndex\":2,"
      + "\"variable\":\"Note\"}],\"metadata\":{\"scan_type\":\"TableScan\",\"scan_target\":\"Orders\",\"Full scan\":"
      + "\"true\",\"estimated_rows\":\"3\"},\"executionStats\":{\"rows\":{\"total\":\"3\",\"unit\":\"rows\"},"
      + "\"scanned_rows\":{\"total\":\"3\",\"unit\":\"rows\"},\"cpu_time\":{\"total\":\"0.21\",\"unit\":\"msecs\"},"
      + "\"execution_summary\":{\"num_executions\":\"1\"}}},"
      + "{\"index\":2,\"kind\":\"SCALAR\",\"displayName\":\"Reference\",\"shortRepresentation\":{\"description\":"
      + "\"Note\"}}]}";

  private static RecordedRequest sent(FakeSpanner fake, String rpc, String sqlPart) {
    return fake.requests.stream().filter(r -> r.getUrl().encodedPath().endsWith(rpc)
        && body(r).path("sql").asString("").contains(sqlPart)).findFirst().orElseThrow();
  }

  @Test
  void aPlanRunsNothingAndSumsUpTheOperatorTree() throws Exception {
    google.onSql("FROM Orders WHERE Note", r -> json(200, "{\"metadata\":{\"rowType\":{\"fields\":["
        + String.join(",", ORDER_FIELDS) + "]}},\"stats\":{\"queryPlan\":" + INDEX_PLAN + "}}"));
    ToolCall c = call("spanner_explain", "{\"sql\": \"SELECT id, note FROM Orders WHERE Note = @note\", "
        + "\"parameters\": [{\"name\": \"note\", \"type\": \"STRING\", \"value\": \"new\"}]}");
    assertThat(spanner.classify(c, config(), policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.READ);
    ToolResult r = OutputSchemas.json("spanner_explain", spanner.execute(c, config(Env.DEV, "agent_reader"),
        secrets, TestCtx.of()));

    JsonNode request = body(sent(google, ":executeSql", "FROM Orders WHERE Note"));
    assertThat(request.path("queryMode").asString()).isEqualTo("PLAN");
    assertThat(request.at("/transaction/singleUse/readOnly/strong").asBoolean()).isTrue();
    assertThat(request.at("/params/note").asString()).isEqualTo("new");
    assertThat(request.at("/paramTypes/note/code").asString()).isEqualTo("STRING");
    assertThat(request.at("/requestOptions/requestTag").asString()).isEqualTo("gaterook-plan");
    assertThat(google.requests).noneMatch(q -> q.getUrl().encodedPath().endsWith(":executeStreamingSql"));
    assertThat(body(google.to("POST /sessions").getFirst()).at("/session/creatorRole").asString())
        .isEqualTo("agent_reader");
    assertThat(google.to("DELETE /sessions/s-1")).hasSize(1);

    JsonNode out = r.structuredContent();
    assertThat(out.path("mode").asString()).isEqualTo("plan");
    assertThat(out.path("dialect").asString()).isEqualTo("GoogleSQL");
    assertThat(out.path("columns").toString()).isEqualTo("[{\"name\":\"id\",\"type\":\"INT64\"},{\"name\":\"note\","
        + "\"type\":\"STRING\"}]");
    assertThat(out.path("nodes").asInt()).isEqualTo(8);
    assertThat(out.path("operators")).extracting(o -> o.path("operator").asString()).containsExactly(
        "Distributed Union", "Local Distributed Union", "Serialize Result", "Index Scan");
    assertThat(out.path("operators")).extracting(o -> o.path("children").toString()).containsExactly("[1]", "[2]",
        "[3]", "[]");
    assertThat(out.at("/operators/0/index").asInt()).isZero();
    assertThat(out.at("/operators/0/properties").toString()).isEqualTo("{\"distribution_table\":\"OrdersByNote\","
        + "\"split_ranges_aligned\":\"false\"}");
    assertThat(out.at("/operators/3/scan").toString()).isEqualTo("{\"type\":\"IndexScan\",\"target\":"
        + "\"OrdersByNote\",\"fullScan\":false}");
    assertThat(out.at("/operators/3/properties").toString()).isEqualTo("{\"scan_method\":\"Automatic\","
        + "\"execution_method\":\"Row\"}");
    assertThat(out.path("operatorCounts").toString()).isEqualTo("{\"Distributed Union\":1,\"Local Distributed "
        + "Union\":1,\"Serialize Result\":1,\"Index Scan\":1}");
    assertThat(out.path("scans")).hasSize(1);
    assertThat(out.path("distributedUnions").asInt()).isEqualTo(2);
    assertThat(out.at("/indexAdvice/0/ddl/0").asString()).isEqualTo("CREATE INDEX OrdersByNoteTotal ON Orders(Note) "
        + "STORING (Total)");
    assertThat(out.path("plan")).isEqualTo(JSON.readTree(INDEX_PLAN));
    assertThat(out.has("stats")).isFalse();
    assertThat(out.path("truncated").asBoolean()).isFalse();
    assertThat(r.content().getFirst().text()).isEqualTo("Plan of the query (GoogleSQL): nothing ran and no row was "
        + "read.\nOperators: Distributed Union, Local Distributed Union, Serialize Result, Index Scan.\nScans: "
        + "IndexScan of OrdersByNote.\nDistributed unions: 2.\nSpanner advises: CREATE INDEX OrdersByNoteTotal ON "
        + "Orders(Note) STORING (Total) (about 5.0× faster).");
  }

  @Test
  void aProfileRunsTheQueryReadOnlyAndReturnsItsStatisticsNotItsRows() throws Exception {
    google.onSql("FROM Orders ORDER BY", r -> stream(first(ORDER_FIELDS, "\"1\",\"secret-note-1\""),
        more("\"2\",\"secret-note-2\",\"3\",\"secret-note-3\"", false),
        "{\"values\":[],\"stats\":{\"queryPlan\":" + PROFILED_PLAN + ",\"queryStats\":{\"rows_returned\":\"3\","
            + "\"elapsed_time\":\"1.22 msecs\",\"cpu_time\":\"0.9 msecs\",\"rows_scanned\":\"3\",\"query_text\":"
            + "\"SELECT id, note FROM Orders ORDER BY id\"}}}"));
    ToolCall c = call("spanner_explain", "{\"sql\": \"SELECT id, note FROM Orders ORDER BY id\", \"mode\": "
        + "\"profile\"}");
    ToolResult r = OutputSchemas.json("spanner_explain", spanner.execute(c, config(), secrets,
        TestCtx.of().with(new com.gaterook.connector.api.Limits(2, 1_000, 512 * 1024, 256 * 1024, 256 * 1024,
            64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(5), java.time.Duration.ofSeconds(30),
            java.time.Duration.ofSeconds(10), null))));

    JsonNode request = body(sent(google, ":executeStreamingSql", "FROM Orders ORDER BY"));
    assertThat(request.path("queryMode").asString()).isEqualTo("PROFILE");
    assertThat(request.at("/transaction/singleUse/readOnly/strong").asBoolean()).isTrue();
    assertThat(request.at("/transaction/singleUse/readOnly/returnReadTimestamp").asBoolean()).isTrue();
    assertThat(request.at("/requestOptions/requestTag").asString()).isEqualTo("gaterook-profile");

    JsonNode out = r.structuredContent();
    // All three rows were read and counted, past the endpoint's row limit of two, and none is shown.
    assertThat(out.path("rowsReturned").asLong()).isEqualTo(3);
    assertThat(out.toString()).doesNotContain("secret-note");
    assertThat(r.content().getFirst().text()).doesNotContain("secret-note");
    assertThat(out.path("readTimestamp").asString()).isEqualTo("2026-11-11T10:00:00.000001Z");
    assertThat(out.path("stats").toString()).isEqualTo("{\"rows_returned\":\"3\",\"elapsed_time\":\"1.22 msecs\","
        + "\"cpu_time\":\"0.9 msecs\",\"rows_scanned\":\"3\"}");
    JsonNode scan = out.path("operators").get(1);
    assertThat(scan.path("operator").asString()).isEqualTo("Table Scan");
    assertThat(scan.path("scan").path("fullScan").asBoolean()).isTrue();
    assertThat(scan.path("rows").asLong()).isEqualTo(3);
    assertThat(scan.path("scannedRows").asLong()).isEqualTo(3);
    assertThat(scan.path("executions").asLong()).isEqualTo(1);
    assertThat(scan.path("cpuTime").asString()).isEqualTo("0.21 msecs");
    assertThat(scan.path("estimatedRows").asDouble()).isEqualTo(3.0);
    assertThat(scan.has("properties")).isFalse();
    assertThat(out.at("/operators/0/latency").asString()).isEqualTo("0.48 msecs");
    assertThat(out.path("distributedUnions").asInt()).isEqualTo(1);
    assertThat(r.content().getFirst().text()).startsWith("Profile of the query (GoogleSQL): it ran to its end in a "
        + "read-only transaction at 2026-11-11T10:00:00.000001Z and returned 3 rows, not shown.\nStatistics: rows "
        + "returned 3, elapsed time 1.22 msecs, cpu time 0.9 msecs, rows scanned 3.").contains("Scans: TableScan of "
        + "Orders (full scan).");
  }

  /** The emulator analyzes and profiles a query but sends no real plan: the answer says so and still keeps shape. */
  @Test
  void anAnswerWithoutARealPlanStillSumsUp() throws Exception {
    google.onSql("FROM Notes", r -> "PLAN".equals(body(r).path("queryMode").asString())
        ? json(200, "{\"metadata\":{\"rowType\":{\"fields\":[" + field("note", "STRING") + "]}},\"stats\":"
            + "{\"queryPlan\":{\"planNodes\":[{\"displayName\":\"No query plan\"}]}}}")
        : gatewayStream(first(List.of(field("note", "STRING")), "\"x\""), "{\"values\":[],\"stats\":{\"queryStats\":"
            + "{\"elapsed_time\":\"281us\",\"rows_returned\":\"1\"}}}"));
    ToolResult plan = OutputSchemas.json("spanner_explain", spanner.execute(call("spanner_explain",
        sql("SELECT note FROM Notes")), config(), secrets, TestCtx.of()));
    assertThat(plan.structuredContent().path("operators").toString()).isEqualTo("[{\"index\":0,\"operator\":\"No "
        + "query plan\",\"children\":[]}]");
    ToolResult profile = OutputSchemas.json("spanner_explain", spanner.execute(call("spanner_explain",
        "{\"sql\": \"SELECT note FROM Notes\", \"mode\": \"profile\"}"), config(), secrets, TestCtx.of()));
    assertThat(profile.structuredContent().path("nodes").asInt()).isZero();
    assertThat(profile.structuredContent().path("plan").isNull()).isTrue();
    assertThat(profile.structuredContent().path("truncated").asBoolean()).isFalse();
    assertThat(profile.structuredContent().path("rowsReturned").asLong()).isEqualTo(1);
    assertThat(profile.content().getFirst().text()).endsWith("Spanner sent no query plan.");
  }

  @Test
  void theExplainTakesTheQuerysStatementChecks() {
    Map<String, String> refused = new java.util.LinkedHashMap<>();
    refused.put("DELETE FROM Orders WHERE true", "query-writes");
    refused.put("CREATE INDEX OrdersByNote ON Orders(note)", "query-writes");
    refused.put("SELECT 1; SELECT 2", "forbidden");
    refused.put("CALL cancel_query('1')", "forbidden");
    refused.put("SELECT * FROM ML.PREDICT(MODEL m, (SELECT 1))", "forbidden");
    refused.put("SELECT 'open", "unparsed");
    refused.put("SELECT \"a\\\"b\"", "unparsed");
    refused.forEach((text, rule) -> assertThat(classify("spanner_explain", sql(text)).ruleId()).as(text)
        .isEqualTo("dev.spanner." + rule));
    assertThat(classify("spanner_explain", sql("DELETE FROM Orders WHERE true")).reason())
        .isEqualTo("spanner_explain plans only queries; this is DELETE.");
    for (String text : List.of("SELECT * FROM Orders", "FROM Orders |> WHERE id > 3",
        "GRAPH FinGraph MATCH (n) RETURN n.id")) {
      assertThat(classify("spanner_explain", sql(text)).kind()).as(text).isEqualTo(Classification.Kind.READ);
    }
    assertThat(classify("spanner_explain", "{\"sql\": \"SELECT 1\", \"mode\": \"run\"}").ruleId())
        .isEqualTo("dev.spanner.bad-argument");
    assertThat(classify("spanner_explain", "{\"sql\": \"SELECT @n\", \"parameters\": [{\"name\": \"n\", \"type\": "
        + "\"INT64\", \"value\": \"x\"}]}").ruleId()).isEqualTo("dev.spanner.bad-argument");
    assertThatThrownBy(() -> spanner.execute(call("spanner_explain", sql("DELETE FROM Orders WHERE true")), config(),
        secrets, TestCtx.of())).hasMessageContaining("only plans one statement the gateway reads as a query");
    assertThat(google.requests).isEmpty();
  }

  @Test
  void aProfileThatOutlivesTheCallSaysToAskForThePlanAlone() {
    google.onSql("FROM Orders", r -> new mockwebserver3.MockResponse.Builder().code(200)
        .addHeader("Content-Type", "application/json").body("[" + first(ORDER_FIELDS, "\"1\",\"a\"") + "]")
        .bodyDelay(3, java.util.concurrent.TimeUnit.SECONDS).build());
    assertThatThrownBy(() -> spanner.execute(call("spanner_explain", "{\"sql\": \"SELECT id, note FROM Orders\", "
        + "\"mode\": \"profile\"}"), config(), secrets, TestCtx.of().timeout(java.time.Duration.ofMillis(1_200))))
        .isInstanceOf(ConnectorException.class)
        .hasMessageContaining("ask for its plan alone (mode plan)")
        .satisfies(e -> assertThat(((ConnectorException) e).kind()).isEqualTo(ConnectorException.Kind.TIMEOUT));
  }

  @Test
  void aLargePlanKeepsABoundedSummaryAndLeavesItselfOut() throws Exception {
    StringBuilder nodes = new StringBuilder();
    for (int i = 0; i < 300; i++) {
      nodes.append(i == 0 ? "" : ",").append("{\"index\":").append(i).append(",\"kind\":\"RELATIONAL\","
          + "\"displayName\":\"Filter\",\"childLinks\":[{\"childIndex\":").append(i + 1).append("}],\"metadata\":"
          + "{\"note\":\"").append("n".repeat(400)).append("\"}}");
    }
    String plan = "{\"planNodes\":[" + nodes + "]}";
    google.onSql("FROM Orders", r -> json(200, "{\"metadata\":{\"rowType\":{\"fields\":[]}},\"stats\":{\"queryPlan\":"
        + plan + "}}"));
    // A 128 KiB response: the summary and the plan get half of it, and the plan (about 140 KB) doesn't fit.
    TestCtx small = TestCtx.of().with(new com.gaterook.connector.api.Limits(1_000, 1_000, 128 * 1024, 256 * 1024,
        256 * 1024, 64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(5), java.time.Duration.ofSeconds(30),
        java.time.Duration.ofSeconds(10), null));
    ToolResult r = OutputSchemas.json("spanner_explain", spanner.execute(call("spanner_explain",
        sql("SELECT * FROM Orders")), config(), secrets, small));
    JsonNode out = r.structuredContent();
    assertThat(out.path("operators")).hasSize(200);
    assertThat(out.path("moreOperators").asInt()).isEqualTo(100);
    assertThat(out.path("operatorCounts").path("Filter").asInt()).isEqualTo(300);
    assertThat(out.at("/operators/0/properties/note").asString()).isEqualTo("n".repeat(300) + "…‹400 characters›");
    assertThat(out.at("/operators/199/children").toString()).isEqualTo("[200]");
    assertThat(out.path("plan").isNull()).isTrue();
    assertThat(out.path("truncated").asBoolean()).isTrue();
    assertThat(r.content().getFirst().text()).contains("Operators: Filter ×300.", "The plan itself is larger than "
        + "the size limit and is left out");
  }

  @Test
  void anExplainInApprovalShowsTheQueryAndWhatRuns() {
    ActionPreview plan = spanner.describeAction(call("spanner_explain", sql("SELECT 1")), config());
    assertThat(plan.kind()).isEqualTo(ActionPreview.Kind.SQL);
    assertThat(plan.text()).isEqualTo("SELECT 1");
    assertThat(plan.impact()).extracting(ActionPreview.Field::value).containsExactly("Nothing: Spanner's plan of the "
        + "query");
    ActionPreview profile = spanner.describeAction(call("spanner_explain", "{\"sql\": \"SELECT 1\", \"mode\": "
        + "\"profile\"}"), config());
    assertThat(profile.impact()).extracting(ActionPreview.Field::value).containsExactly("Runs the query to its end in "
        + "a read-only transaction; statistics, no rows, no change");
    assertThat(profile.payload().at("/arguments/mode").asString()).isEqualTo("profile");
  }

  // ── Changes ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static ObjectNode approved(String sql) {
    return JsonNodeFactory.instance.objectNode().put("sql", sql);
  }

  @Test
  void anApprovedDmlStatementCommitsOnceInItsOwnReadWriteTransaction() throws Exception {
    google.on("POST /sessions/s-1:beginTransaction", "{\"id\":\"dHgx\"}");
    google.onSql("UPDATE Orders", r -> json(200, "{\"metadata\":{\"rowType\":{\"fields\":[]}},\"stats\":"
        + "{\"rowCountExact\":\"3\"}}"));
    google.on("POST /sessions/s-1:commit", "{\"commitTimestamp\":\"2026-11-11T10:01:00Z\",\"commitStats\":"
        + "{\"mutationCount\":\"6\"}}");
    String text = "UPDATE Orders SET note = 'shipped' WHERE id < 4";
    ToolResult r = spanner.execute(call("spanner_execute", sql(text)), config(), secrets,
        TestCtx.of().approved(approved(text)));
    assertThat(r.content().getFirst().text()).isEqualTo("3 rows affected by UPDATE, committed at "
        + "2026-11-11T10:01:00Z.");
    assertThat(r.structuredContent().path("mutations").asLong()).isEqualTo(6);
    assertThat(body(google.to("POST /sessions/s-1:beginTransaction").getFirst()).at("/options/readWrite").isObject())
        .isTrue();
    JsonNode dml = google.statements().getFirst();
    assertThat(dml.at("/transaction/id").asString()).isEqualTo("dHgx");
    assertThat(dml.path("seqno").asString()).isEqualTo("1");
    assertThat(body(google.to("POST /sessions/s-1:commit").getFirst()).path("transactionId").asString())
        .isEqualTo("dHgx");
  }

  @Test
  void emulatorRunsWithoutReadingOrSendingGoogleCredentialsAndRejectsRemoteEndpoints() throws Exception {
    ConnectionConfig cfg = config();
    ((ObjectNode) cfg.config()).remove("credentials");
    String fakeBase = google.cloud.endpoints().service("gcp.spanner").resolve("/").toString();
    ObjectNode advanced = ((ObjectNode) cfg.config()).putObject("advanced").put("emulator", fakeBase);
    assertThat(spanner.health(cfg, secrets, TestCtx.of()).state().name()).isIn("HEALTHY", "DEGRADED");
    assertThat(google.requests).allMatch(r -> r.getHeaders().get("Authorization") == null);
    assertThat(google.requests).noneMatch(r -> r.getUrl().encodedPath().equals("/token"));
    ConnectionConfig prod = new ConnectionConfig(cfg.id(), cfg.name(), cfg.type(), Env.PROD, cfg.version(),
        cfg.config(), cfg.secretFields(), null);
    assertThatThrownBy(() -> SpannerSettings.of(prod)).hasMessageContaining("dev connections");
    advanced.put("emulator", "http://service.example:9020");
    assertThatThrownBy(() -> SpannerSettings.of(cfg)).hasMessageContaining("loopback");
  }

  @Test
  void batchRejectsDdlAndRequiresApprovalBeforeContactingSpanner() {
    ToolCall ddl = call(SpannerTools.BATCH, "{\"statements\":[{\"sql\":\"DROP TABLE Orders\"}]}");
    ToolCall batch = call(SpannerTools.BATCH, "{\"statements\":[{\"sql\":\"UPDATE Orders SET status='new' WHERE true\"}]}");
    var payload = TestCtx.JSON.createObjectNode().put("operation", SpannerTools.BATCH).put("connection", config().id())
        .put("version", config().version()).set("statements", batch.arguments().path("statements"));
    assertThatThrownBy(() -> spanner.execute(batch, config(), secrets, TestCtx.of().approved(payload, null)))
        .hasMessageContaining("approval");
    assertThat(spanner.classify(ddl, config(), policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.DENY);
    assertThatThrownBy(() -> spanner.execute(ddl, config(), secrets, TestCtx.of())).hasMessageContaining("approval");
    assertThat(google.requests).isEmpty();
  }

  @Test
  void aChangeWithoutApprovalNeverReachesSpanner() {
    assertThatThrownBy(() -> spanner.execute(call("spanner_execute", sql("DELETE FROM Orders WHERE true")), config(),
        secrets, TestCtx.of())).hasMessageStartingWith("Not approved");
    assertThat(google.requests).isEmpty();
  }

  @Test
  void anAbortedCommitChangedNothingAndAFailedStatementRollsBack() {
    google.on("POST /sessions/s-1:beginTransaction", "{\"id\":\"dHgx\"}");
    google.onSql("UPDATE Orders", r -> json(200, "{\"stats\":{\"rowCountExact\":\"1\"}}"));
    google.on("POST /sessions/s-1:commit", r -> json(409, "{\"error\":{\"code\":409,\"message\":\"Transaction was "
        + "aborted.\",\"status\":\"ABORTED\"}}"));
    String text = "UPDATE Orders SET note = 'x' WHERE id = 1";
    assertThatThrownBy(() -> spanner.execute(call("spanner_execute", sql(text)), config(), secrets,
        TestCtx.of().approved(approved(text)))).hasMessageContaining("nothing changed. Run it again.");

    google.onSql("DELETE FROM Orders", r -> json(400, "{\"error\":{\"code\":400,\"message\":\"Table not found: "
        + "Orders\",\"status\":\"INVALID_ARGUMENT\"}}"));
    String delete = "DELETE FROM Orders WHERE id = 2";
    assertThatThrownBy(() -> spanner.execute(call("spanner_execute", sql(delete)), config(), secrets,
        TestCtx.of().approved(approved(delete)))).hasMessageContaining("Table not found");
    assertThat(google.to("POST /sessions/s-1:rollback")).hasSize(1);
  }

  @Test
  void aSchemaChangeHasTheApprovalsOperationIdAndIsFollowedUntilDone() throws Exception {
    String id = SpannerConnector.operationId(TestCtx.of().approved(approved("x")));
    assertThat(id).matches("gaterook_[0-9a-f]{32}");
    google.on("PATCH /ddl", r -> json(200, "{\"name\":\"" + FakeSpanner.DATABASE + "/operations/" + id
        + "\",\"done\":false}"));
    google.on("GET /operations/" + id, "{\"name\":\"" + FakeSpanner.DATABASE + "/operations/" + id
        + "\",\"done\":true}");
    String text = "CREATE INDEX OrdersByNote ON Orders(Note)";
    ToolResult r = spanner.execute(call("spanner_execute", sql(text)), config(), secrets,
        TestCtx.of().approved(approved(text)));
    assertThat(r.content().getFirst().text()).isEqualTo("CREATE on Orders applied.");
    JsonNode patch = body(google.to("PATCH /ddl").getFirst());
    assertThat(patch.path("operationId").asString()).isEqualTo(id);
    assertThat(patch.path("statements").get(0).asString()).isEqualTo(text);

    // The same approval sent again finds its first operation instead of applying the statement twice.
    google.on("PATCH /ddl", r2 -> json(409, "{\"error\":{\"code\":409,\"message\":\"Operation already exists\","
        + "\"status\":\"ALREADY_EXISTS\"}}"));
    ToolResult again = spanner.execute(call("spanner_execute", sql(text)), config(), secrets,
        TestCtx.of().approved(approved(text)));
    assertThat(again.structuredContent().path("applied").asBoolean()).isTrue();
  }

  @Test
  void aRefusedSchemaChangeSaysNothingChanged() {
    google.on("PATCH /ddl", r -> json(200, "{\"name\":\"" + FakeSpanner.DATABASE + "/operations/op_1\",\"done\":true,"
        + "\"error\":{\"code\":9,\"message\":\"Duplicate name in schema: OrdersByNote.\"}}"));
    String text = "CREATE INDEX OrdersByNote ON Orders(Note)";
    assertThatThrownBy(() -> spanner.execute(call("spanner_execute", sql(text)), config(), secrets,
        TestCtx.of().approved(approved(text)))).hasMessage("Spanner refused the schema change: Duplicate name in "
        + "schema: OrdersByNote. Nothing changed.");
  }

  // ── PostgreSQL dialect ──────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aPostgresDatabaseGetsItsCatalogItsParametersAndItsTypeNames() throws Exception {
    google.postgres = true;
    google.onSql("information_schema.tables", r -> json(200, resultSet(List.of(field("table_schema", "STRING"),
        field("table_name", "STRING"), field("table_type", "STRING"), field("parent_table_name", "STRING")),
        List.of(List.of("\"public\"", "\"orders\"", "\"BASE TABLE\"", "null")))));
    ToolResult tables = spanner.execute(call("spanner_list_tables", "{\"schema\": \"public\"}"), config(), secrets,
        TestCtx.of());
    assertThat(tables.content().getFirst().text()).isEqualTo("1 table: orders");
    JsonNode list = google.statements().getFirst();
    assertThat(list.path("sql").asString()).contains("table_schema = $1");
    assertThat(list.at("/params/p1").asString()).isEqualTo("public");

    google.onSql("FROM orders WHERE", r -> stream(first(List.of(field("id", "INT64"),
        "{\"name\":\"amount\",\"type\":{\"code\":\"NUMERIC\",\"typeAnnotation\":\"PG_NUMERIC\"}}"),
        "\"1\",\"12.50\"")));
    ToolResult q = spanner.execute(call("spanner_query", "{\"sql\": \"SELECT id, amount FROM orders WHERE amount > "
        + "$1\", \"parameters\": [{\"name\": \"p1\", \"type\": \"NUMERIC\", \"value\": \"10\"}]}"), config(), secrets,
        TestCtx.of());
    assertThat(q.table().columns()).extracting(ToolResult.Column::type).containsExactly("bigint", "numeric");
    JsonNode request = google.statements().get(1);
    assertThat(request.at("/paramTypes/p1/typeAnnotation").asString()).isEqualTo("PG_NUMERIC");
    assertThat(request.at("/params/p1").asString()).isEqualTo("10");
  }

  // ── Test connection ─────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void testConnectionOpensASessionReadsAndCountsTheTables() {
    google.onSql("INFORMATION_SCHEMA.TABLES", r -> json(200, resultSet(List.of(field("TABLE_SCHEMA", "STRING"),
        field("TABLE_NAME", "STRING")), List.of(List.of("\"\"", "\"Orders\"")))));
    TestResult t = spanner.test(config(Env.PROD, null), secrets, TestCtx.of().env(Env.PROD));
    assertThat(t.ok()).isTrue();
    assertThat(t.checks()).extracting(TestResult.Check::name).containsExactly("session", "read", "tables");
    assertThat(t.hints()).extracting(TestResult.Hint::code).contains("spanner.personal-credentials",
        "spanner.read-only-boundary");
  }

  @Test
  void aTurnedOffApiSaysHowToTurnItOn() {
    google.on("POST /sessions", r -> json(403, "{\"error\":{\"code\":403,\"message\":\"Cloud Spanner API has not "
        + "been used in project acme-prod before or it is disabled.\",\"status\":\"PERMISSION_DENIED\",\"details\":"
        + "[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"SERVICE_DISABLED\"}]}}"));
    TestResult t = spanner.test(config(), secrets, TestCtx.of());
    assertThat(t.ok()).isFalse();
    assertThat(t.error().message()).contains("gcloud services enable spanner.googleapis.com --project=acme-prod");
  }

  @Test
  void sessionNamesOutsideTheDatabaseAreRefused() {
    google.on("POST /sessions", "{\"name\":\"projects/other/instances/x/databases/y/sessions/s-9\"}");
    assertThatThrownBy(() -> spanner.execute(call("spanner_list_tables", "{}"), config(), secrets, TestCtx.of()))
        .hasMessageContaining("outside orders-prod/orders");
    assertThat(google.statements()).isEmpty();
    assertThat(SESSION).startsWith(FakeSpanner.DATABASE);
  }
}
