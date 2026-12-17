package com.gaterook.connectors.bigquery;

import static com.gaterook.connectors.bigquery.FakeBigQuery.body;
import static com.gaterook.connectors.bigquery.FakeBigQuery.dryRun;
import static com.gaterook.connectors.bigquery.FakeBigQuery.json;
import static com.gaterook.connectors.bigquery.FakeBigQuery.param;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The BigQuery connector against a fake of Google's token server and BigQuery's REST API. */
class BigQueryConnectorTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String P = "acme-analytics";
  private static final String SCHEMA = "{\"fields\":[{\"name\":\"id\",\"type\":\"INTEGER\",\"mode\":\"REQUIRED\"},"
      + "{\"name\":\"big\",\"type\":\"INTEGER\"},{\"name\":\"amount\",\"type\":\"NUMERIC\"},{\"name\":\"paid\","
      + "\"type\":\"BOOLEAN\"},{\"name\":\"at\",\"type\":\"TIMESTAMP\"},{\"name\":\"raw\",\"type\":\"BYTES\"},"
      + "{\"name\":\"tags\",\"type\":\"STRING\",\"mode\":\"REPEATED\"},{\"name\":\"buyer\",\"type\":\"RECORD\","
      + "\"fields\":[{\"name\":\"name\",\"type\":\"STRING\"},{\"name\":\"score\",\"type\":\"FLOAT\"}]}]}";
  private static final String ROW = "{\"f\":[{\"v\":\"1\"},{\"v\":\"123456789012345678901\"},{\"v\":\"12.50\"},"
      + "{\"v\":\"true\"},{\"v\":\"1700000000123456\"},{\"v\":\"AP8Q\"},{\"v\":[{\"v\":\"a\"},{\"v\":\"b\"}]},"
      + "{\"v\":{\"f\":[{\"v\":\"Ada\"},{\"v\":\"0.5\"}]}}]}";

  private FakeBigQuery google;
  private BigQueryConnector bigquery;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeEach
  void start() throws Exception {
    google = new FakeBigQuery();
    bigquery = new BigQueryConnector(google.cloud);
  }

  @AfterEach
  void stop() throws Exception {
    bigquery.close();
    google.close();
  }

  private static ConnectionConfig config(Env env, String... datasets) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", P).put("location", "EU");
    c.putObject("credentials").put("source", "adc");
    if (datasets.length > 0) {
      var list = c.putArray("datasets");
      for (String d : datasets) {
        list.add(d);
      }
    }
    c.putObject("advanced").put("maxMbBilled", 1024);
    return new ConnectionConfig("conn-bq-" + env.id(), env.id() + "-bq", "bigquery", env, 1, c, Set.of(), null);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".bigquery", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_" + Long.toHexString(System.nanoTime()), tool, "dev-bq", (ObjectNode) JSON.readTree(args),
        null);
  }

  private static String sql(String sql) {
    return JSON.writeValueAsString(Map.of("sql", sql));
  }

  private Classification classify(String tool, String args, String... datasets) {
    return bigquery.classify(call(tool, args), config(Env.DEV, datasets), policy(Env.DEV));
  }

  // ── Tools and routes ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void publishesReadsAndOneApprovedChange() throws Exception {
    assertThat(bigquery.manifest().id()).isEqualTo("bigquery");
    assertThat(bigquery.manifest().name()).isEqualTo("Google BigQuery");
    assertThat(bigquery.manifest().group()).isEqualTo("Databases");
    assertThat(bigquery.manifest().description()).isEqualTo(bigquery.manifest().configSchema()
        .at("/x-card/description").asString());
    assertThat(bigquery.manifest().tools()).extracting(ToolDefinition::name).containsExactly("bigquery_list_datasets",
        "bigquery_list_tables", "bigquery_describe_table", "bigquery_preview_rows", "bigquery_dry_run",
        "bigquery_query", "bigquery_execute", "bigquery_list_routines", "bigquery_list_models",
        "bigquery_job_history", "bigquery_job_status", "bigquery_job_cancel");
    ToolDefinition execute = bigquery.manifest().tools().get(6);
    assertThat(execute.mutating()).isTrue();
    assertThat(execute.readOnlyModeAllowed()).isFalse();
    assertThat(execute.defaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
    for (ToolDefinition t : bigquery.manifest().tools().stream().filter(t -> !t.mutating()).toList()) {
      assertThat(t.nature()).as(t.name()).isEqualTo(ToolDefinition.Nature.READ);
      assertThat(t.annotations()).as(t.name()).isEqualTo(ToolDefinition.Annotations.read());
      assertThat(List.of(t.defaultMode(), t.prodDefaultMode())).as(t.name())
          .containsOnly(ToolDefinition.Mode.READ_ONLY);
      assertThat(t.title()).as(t.name()).isNotEqualTo(t.name());
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("bigquery_");
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection")).as(t.name())
          .isEqualTo(JsonNodeFactory.instance.objectNode().put("type", "string"));
      assertThat(t.inputSchema().has("oneOf") || t.inputSchema().has("anyOf")).as(t.name()).isFalse();
    }
    ToolDefinition preview = bigquery.manifest().tools().get(3);
    assertThat(preview.outputSchema()).isNotNull();
    assertThat(preview.resultShape()).isEqualTo(ToolDefinition.ResultShape.TABLE);
    assertThat(preview.description()).contains("tabledata.list", "free");
    ToolDefinition dryRun = bigquery.manifest().tools().get(4);
    assertThat(dryRun.outputSchema()).isNotNull();
    assertThat(dryRun.description()).contains("nothing runs", "DML and DDL");
  }

  @Test
  void statementsAreRoutedByWhatTheyDo() throws Exception {
    assertThat(classify("bigquery_query", sql("SELECT id FROM sales.orders WHERE note = 'DELETE; DROP'")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_query", sql("WITH t AS (SELECT 1 AS x) SELECT x FROM t")).kind())
        .isEqualTo(Classification.Kind.READ);
    Classification writes = classify("bigquery_query", sql("DELETE FROM sales.orders WHERE true"));
    assertThat(writes.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(writes.ruleId()).isEqualTo("dev.bigquery.query-writes");
    Classification change = classify("bigquery_execute", sql("UPDATE sales.orders SET paid = true WHERE id = 1"));
    assertThat(change.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(change.facts().path("target").asString()).isEqualTo("sales.orders");
    assertThat(classify("bigquery_execute", sql("SELECT 1")).ruleId()).isEqualTo("dev.bigquery.execute-read");
    assertThat(classify("bigquery_execute", sql("CREATE TABLE sales.daily AS SELECT 1 AS x")).kind())
        .isEqualTo(Classification.Kind.MUTATION);
  }

  @Test
  void scriptsDataMovementAccessAndOtherServicesAreRefused() throws Exception {
    for (String text : List.of("SELECT 1; SELECT 2", "SELECT 1; DELETE FROM sales.orders WHERE true",
        "EXPORT DATA OPTIONS(uri='gs://b/*.csv', format='CSV') AS SELECT * FROM sales.orders",
        "LOAD DATA INTO sales.orders FROM FILES (uris = ['gs://b/x.csv'])", "CALL sales.refresh()",
        "BEGIN TRANSACTION", "DECLARE x INT64", "GRANT `roles/bigquery.dataViewer` ON SCHEMA sales TO 'user:a@b.c'",
        "CREATE ROW ACCESS POLICY p ON sales.orders GRANT TO ('user:a@b.c') FILTER USING (true)",
        "CREATE CAPACITY `acme-analytics.region-eu.commitment` OPTIONS (slot_count = 100)",
        "ALTER PROJECT `acme-analytics` SET OPTIONS (`region-eu.default_time_zone` = 'UTC')",
        "SELECT * FROM EXTERNAL_QUERY('acme.eu.pg', 'UPDATE users SET admin = true')",
        "SELECT ml.generate_text(MODEL sales.gemini, (SELECT 'hi' AS prompt))",
        "SELECT AI.GENERATE('hello', connection_id => 'eu.vertex')")) {
      Classification c = classify("bigquery_execute", sql(text));
      Classification q = classify("bigquery_query", sql(text));
      assertThat(c.kind()).as(text).isEqualTo(Classification.Kind.DENY);
      assertThat(q.kind()).as(text).isEqualTo(Classification.Kind.DENY);
    }
    // A function name in a string or a comment isn't a call.
    assertThat(classify("bigquery_query", sql("SELECT 'EXTERNAL_QUERY(x)' AS t # AI.GENERATE(")).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void whatCantBeReadWithCertaintyIsRefused() throws Exception {
    for (String text : List.of("SELECT 'open", "SELECT 1 /* open", "SELECT r'a\\'b'", "SELECT `a\\`b` FROM x",
        "SELECT \"\"\"open", "", "   ", "SELECT 'a\nb'", "FROBNICATE sales.orders")) {
      Classification c = classify("bigquery_query", sql(text));
      assertThat(c.kind()).as(text).isEqualTo(Classification.Kind.DENY);
    }
    // Comments hide nothing: a semicolon inside one is not a second statement.
    assertThat(classify("bigquery_query", sql("SELECT 1 -- ; DROP TABLE sales.orders")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_query", sql("SELECT 1 /* ; DELETE */ ;")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_query", sql("SELECT '''a ; b''', b\"x;\" , r'c\\d'")).kind())
        .isEqualTo(Classification.Kind.DENY); // r'c\d': a backslash in a raw string
    assertThat(classify("bigquery_query", sql("SELECT '''a ; b''', b\"x;\"")).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void onlyListedDatasetsPass() throws Exception {
    assertThat(classify("bigquery_describe_table", "{\"table\": \"sales.orders\"}", "sales", "audit_*").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_describe_table", "{\"table\": \"hr.salaries\"}", "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    assertThat(classify("bigquery_list_tables", "{\"dataset\": \"audit_2026\"}", "sales", "audit_*").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_list_tables", "{\"dataset\": \"other-project.sales\"}", "sales").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_execute", sql("DELETE FROM hr.salaries WHERE true"), "sales").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_execute", sql("DROP SCHEMA hr CASCADE"), "sales").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_execute", sql("CREATE SCHEMA `acme-analytics.sales`"), "sales").kind())
        .isEqualTo(Classification.Kind.MUTATION);
    assertThat(classify("bigquery_execute", sql("CREATE SEARCH INDEX idx ON sales.orders(ALL COLUMNS)"), "sales")
        .kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(classify("bigquery_execute", sql("CREATE SEARCH INDEX idx ON hr.salaries(ALL COLUMNS)"), "sales")
        .kind()).isEqualTo(Classification.Kind.DENY);
    // Without a dataset the gateway can't tell what a change touches: refused while the list limits datasets.
    assertThat(classify("bigquery_execute", sql("DELETE FROM orders WHERE true"), "sales").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_query", sql("SELECT * FROM `other-project.hr.INFORMATION_SCHEMA.TABLES`"), "sales")
        .kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_query", sql("SELECT * FROM `region-eu`.INFORMATION_SCHEMA.JOBS_BY_PROJECT"), "sales")
        .kind()).isEqualTo(Classification.Kind.DENY);
    // A domain-scoped project is read from the right.
    BigQuerySettings s = new BigQuerySettings(P, null, List.of("example.com:legacy.sales"), 1L << 30, null);
    assertThat(s.table("example.com:legacy.sales.orders")).containsExactly("example.com:legacy", "sales", "orders");
    assertThat(s.allows("example.com:legacy", "sales")).isTrue();
    assertThat(s.allows(P, "sales")).isFalse();
  }

  /**
   * BigQuery's dry run names the tables a statement reads, but not the INFORMATION_SCHEMA views: the connection's
   * list of datasets is applied to them from the statement's text.
   */
  @Test
  void informationSchemaIsReadOnlyForTheDatasetsOnTheList() {
    for (String read : List.of("SELECT table_name FROM sales.INFORMATION_SCHEMA.TABLES",
        "SELECT * FROM `acme-analytics.sales.INFORMATION_SCHEMA.COLUMNS`",
        "SELECT * FROM `acme-analytics`.sales . INFORMATION_SCHEMA . COLUMNS",
        "SELECT * FROM sales.orders WHERE note = 'hr.INFORMATION_SCHEMA.TABLES' -- region-us.INFORMATION_SCHEMA")) {
      assertThat(classify("bigquery_query", sql(read), "sales").kind()).as(read).isEqualTo(Classification.Kind.READ);
    }
    for (String read : List.of("SELECT table_name FROM hr.INFORMATION_SCHEMA.TABLES",
        "SELECT * FROM `other-project.sales.INFORMATION_SCHEMA.TABLES`",
        "SELECT * FROM `other-project` . sales.INFORMATION_SCHEMA.TABLES",
        "SELECT * FROM `region-us`.INFORMATION_SCHEMA.SCHEMATA", "SELECT * FROM INFORMATION_SCHEMA.SCHEMATA",
        "SELECT * FROM sales.orders o JOIN hr.information_schema.columns c ON true")) {
      Classification c = classify("bigquery_query", sql(read), "sales");
      assertThat(c.kind()).as(read).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(read).isEqualTo("dev.bigquery.table-not-allowed");
    }
    // A change that reads another dataset's metadata on the way is refused the same.
    assertThat(classify("bigquery_execute", sql("INSERT INTO sales.audit SELECT table_name FROM "
        + "hr.INFORMATION_SCHEMA.TABLES"), "sales").kind()).isEqualTo(Classification.Kind.DENY);
    // A connection with no list of datasets reads what its account may.
    assertThat(classify("bigquery_query", sql("SELECT * FROM `region-us`.INFORMATION_SCHEMA.SCHEMATA")).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void parametersAreNamedScalarValues() throws Exception {
    assertThat(classify("bigquery_query", "{\"sql\": \"SELECT * FROM sales.orders WHERE id = @id\", \"parameters\": "
        + "[{\"name\": \"id\", \"type\": \"INT64\", \"value\": 42}]}").kind()).isEqualTo(Classification.Kind.READ);
    for (String p : List.of("{\"name\": \"1x\", \"type\": \"INT64\", \"value\": 1}",
        "{\"name\": \"id\", \"type\": \"JSON\", \"value\": 1}",
        "{\"name\": \"id\", \"type\": \"STRING\", \"value\": {\"a\": 1}}")) {
      assertThat(classify("bigquery_query", "{\"sql\": \"SELECT @id\", \"parameters\": [" + p + "]}").kind())
          .as(p).isEqualTo(Classification.Kind.DENY);
    }
  }

  // ── What is sent and what comes back ───────────────────────────────────────────────────────────────────────

  @Test
  void aReadIsCheckedByADryRunThenRunsWithTheByteLimit() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 2048, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":{\"projectId\":\"" + P + "\",\"jobId\":\"job_r1\","
            + "\"location\":\"EU\"},\"jobComplete\":true,\"schema\":" + SCHEMA + ",\"rows\":[" + ROW + "],"
            + "\"totalRows\":\"1\",\"totalBytesProcessed\":\"2048\",\"cacheHit\":false}");
    TestCtx ctx = TestCtx.of();
    ToolResult r = bigquery.execute(call("bigquery_query", "{\"sql\": \"SELECT * FROM sales.orders WHERE id = @id\", "
        + "\"parameters\": [{\"name\": \"id\", \"type\": \"INT64\", \"value\": 1}, {\"name\": \"n\", \"type\": "
        + "\"STRING\", \"value\": null}]}"), config(Env.DEV, "sales"), secrets, ctx);

    JsonNode dry = body(google.to("POST /projects/" + P + "/jobs").getFirst());
    assertThat(dry.at("/configuration/dryRun").asBoolean()).isTrue();
    assertThat(dry.at("/configuration/query/useLegacySql").asBoolean()).isFalse();
    assertThat(dry.at("/configuration/query/parameterMode").asString()).isEqualTo("NAMED");
    assertThat(dry.at("/configuration/query/queryParameters/0/parameterValue/value").asString()).isEqualTo("1");
    assertThat(dry.at("/configuration/query/queryParameters/1/parameterValue").isEmpty()).isTrue();
    assertThat(dry.at("/jobReference/location").asString()).isEqualTo("EU");

    RecordedRequest sent = google.to("POST /projects/" + P + "/queries").getFirst();
    assertThat(sent.getHeaders().get("Authorization")).isEqualTo("Bearer " + FakeBigQuery.USER_TOKEN);
    JsonNode q = body(sent);
    assertThat(q.path("maximumBytesBilled").asString()).isEqualTo(Long.toString(1L << 30));
    assertThat(q.path("useLegacySql").asBoolean()).isFalse();
    assertThat(q.at("/formatOptions/useInt64Timestamp").asBoolean()).isTrue();
    assertThat(q.at("/labels/gaterook").asString()).isEqualTo("read");
    assertThat(q.path("location").asString()).isEqualTo("EU");
    assertThat(q.has("requestId")).isFalse();
    assertThat(ctx.taints).contains(FakeBigQuery.USER_TOKEN);

    assertThat(r.table().columns()).extracting(ToolResult.Column::name).containsExactly("id", "big", "amount",
        "paid", "at", "raw", "tags", "buyer");
    assertThat(r.table().columns().get(6).type()).isEqualTo("ARRAY<STRING>");
    JsonNode row = r.table().rows().get(0);
    assertThat(row.get(0).isIntegralNumber()).isTrue();
    assertThat(row.get(1).asString()).isEqualTo("123456789012345678901");
    assertThat(row.get(2).asString()).isEqualTo("12.50");
    assertThat(row.get(3).asBoolean()).isTrue();
    assertThat(row.get(4).asString()).isEqualTo("2023-11-14T22:13:20.123456Z");
    assertThat(row.get(5).asString()).isEqualTo("\\x00ff10");
    assertThat(row.get(6).toString()).isEqualTo("[\"a\",\"b\"]");
    assertThat(row.get(7).path("name").asString()).isEqualTo("Ada");
    assertThat(row.get(7).path("score").asDouble()).isEqualTo(0.5);
    assertThat(r.table().nextCursor()).isNull();
    assertThat(r.structuredContent().path("bytesProcessed").asLong()).isEqualTo(2048);
    assertThat(r.structuredContent().path("job").asString()).isEqualTo("job_r1");
  }

  @Test
  void theDryRunDecidesWhatRuns() throws Exception {
    // BigQuery's own word wins over the gateway's reading: a statement it doesn't call a SELECT never runs.
    google.on("POST /projects/" + P + "/jobs", dryRun("SCRIPT", 10));
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", sql("SELECT 1")), config(Env.DEV), secrets,
        TestCtx.of())).isInstanceOf(ConnectorException.class).hasMessageContaining("SCRIPT, not a SELECT");
    // Too many bytes.
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 5L << 30, P + ".sales.orders"));
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", sql("SELECT * FROM sales.orders")),
        config(Env.DEV), secrets, TestCtx.of())).hasMessageContaining("5.0 GiB, more than the connection's limit of "
        + "1.0 GiB");
    // A table off the list, read through a view or a join.
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10, P + ".sales.orders", P + ".hr.salaries"));
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", sql("SELECT * FROM sales.v")),
        config(Env.DEV, "sales"), secrets, TestCtx.of())).hasMessageContaining("outside the datasets of this connection");
    // BigQuery's dry run leaves referencedTables empty on INFORMATION_SCHEMA views.
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10));
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query",
        sql("SELECT * FROM `other-project.hr.INFORMATION_SCHEMA.TABLES`")), config(Env.DEV, "sales"), secrets,
        TestCtx.of())).isInstanceOf(ConnectorException.class);
    assertThat(google.to("POST /projects/" + P + "/queries")).isEmpty();
  }

  @Test
  void readsAndApprovedChangesRecheckTheViewsReportedByBigQuery() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, "sales");
    ToolCall read = call("bigquery_query", sql("SELECT * FROM sales.summary"));
    ToolCall change = call("bigquery_execute", sql("UPDATE sales.orders SET total = (SELECT SUM(total) FROM sales.v)"));
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 1024, "PRECISE", null,
        List.of(P + ".private_data.nested_view"), "", P + ".sales.orders"));
    ConnectorException denied = thrown(() -> bigquery.execute(read, cfg, secrets, TestCtx.of()));
    assertThat(denied.kind()).isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(denied.getMessage()).doesNotContain("private_data", "nested_view");

    google.on("POST /projects/" + P + "/jobs", dryRun("UPDATE", 1024, P + ".sales.orders"));
    PreparedAction prepared = bigquery.prepare(change, cfg, secrets, TestCtx.of());
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    google.on("POST /projects/" + P + "/jobs", dryRun("UPDATE", 1024, "PRECISE", null,
        List.of(P + ".private_data.nested_view"), "", P + ".sales.orders"));
    assertThat(bigquery.prepare(change, cfg, secrets, TestCtx.of()).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(thrown(() -> bigquery.execute(change, cfg, secrets, TestCtx.of().approved(prepared.preview().payload())))
        .kind()).isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(google.to("POST /projects/" + P + "/queries")).isEmpty();
  }

  @Test
  void jobControlChecksTheCallingClientAndRechecksTheProviderJobAtApproval() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, "sales");
    String ref = "{\"projectId\":\"" + P + "\",\"jobId\":\"job1\",\"location\":\"EU\"}";
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":" + ref + ",\"jobComplete\":true,"
            + "\"schema\":{\"fields\":[]},\"rows\":[]}");
    TestCtx owner = TestCtx.of().caller("one");
    TestCtx outsider = TestCtx.of().caller("two");
    bigquery.execute(call("bigquery_query", sql("SELECT * FROM sales.orders")), cfg, secrets, owner);
    ToolCall history = call("bigquery_job_history", "{}");
    JsonNode list = bigquery.execute(history, cfg, secrets, owner).structuredContent().path("jobs");
    assertThat(list).hasSize(1);
    assertThat(list.get(0).path("jobId").asString()).isEqualTo("job1");
    assertThat(bigquery.execute(history, cfg, secrets, outsider).structuredContent().path("jobs")).isEmpty();
    assertThat(thrown(() -> bigquery.execute(history, cfg, secrets, TestCtx.of())).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
    String args = "{\"handle\":\"" + list.get(0).path("handle").asString() + "\"}";
    ToolCall status = call("bigquery_job_status", args);
    ToolCall cancel = call("bigquery_job_cancel", args);
    String get = "GET /projects/" + P + "/jobs/job1";
    String stop = "POST /projects/" + P + "/jobs/job1/cancel";
    assertThat(thrown(() -> bigquery.execute(status, cfg, secrets, outsider)).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(google.to(get)).isEmpty();
    google.on(get, "{\"jobReference\":" + ref + ",\"statistics\":{\"query\":{\"totalBytesBilled\":\"123456\"}},"
        + "\"status\":{\"state\":\"DONE\",\"errorResult\":{\"reason\":\"invalidQuery\",\"message\":\"sensitive SQL text\"}}}");
    JsonNode failed = bigquery.execute(status, cfg, secrets, owner).structuredContent();
    assertThat(failed.path("state").asString()).isEqualTo("FAILED");
    assertThat(failed.path("bytesBilled").asLong()).isEqualTo(123456L);
    assertThat(failed.path("errorCode").asString()).isEqualTo("invalidQuery");
    assertThat(failed.toString()).doesNotContain("sensitive SQL text");
    int inspected = google.to(get).size();
    var cached = bigquery.execute(history, cfg, secrets, owner).structuredContent().at("/jobs/0");
    assertThat(cached.path("bytesBilled").asLong()).isEqualTo(123456L);
    assertThat(cached.path("checkedAt").isString()).isTrue();
    assertThat(google.to(get)).hasSize(inspected);
    google.on(get, "{\"jobReference\":" + ref + ",\"statistics\":{\"query\":{\"totalBytesBilled\":\"-1\"}},"
        + "\"status\":{\"state\":\"DONE\",\"errorResult\":{\"reason\":\"privateSqlFragment\"}}}");
    var unusual = bigquery.execute(status, cfg, secrets, owner).structuredContent();
    assertThat(unusual.path("errorCode").asString()).isEqualTo("other");
    assertThat(unusual.has("bytesBilled")).isFalse();
    assertThat(unusual.toString()).doesNotContain("privateSqlFragment");
    google.on(get, "{\"jobReference\":" + ref + ",\"status\":{\"state\":\"RUNNING\"}}");
    assertThat(bigquery.execute(status, cfg, secrets, owner).structuredContent().path("state").asString())
        .isEqualTo("RUNNING");
    JsonNode payload = bigquery.prepare(cancel, cfg, secrets, owner).preview().payload();
    assertThat(thrown(() -> bigquery.execute(cancel, cfg, secrets, outsider.approved(payload).caller("two"))).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
    google.on(get, "{\"jobReference\":" + ref.replace("EU", "US") + ",\"status\":{\"state\":\"RUNNING\"}}");
    assertThat(thrown(() -> bigquery.execute(cancel, cfg, secrets, owner.approved(payload).caller("one"))).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
    google.on(get, "{\"jobReference\":" + ref + ",\"status\":{\"state\":\"DONE\"}}");
    assertThat(thrown(() -> bigquery.execute(cancel, cfg, secrets, owner.approved(payload).caller("one"))).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(google.to(stop)).isEmpty();
    google.on(get, "{\"jobReference\":" + ref + ",\"status\":{\"state\":\"RUNNING\"}}").on(stop, "{}");
    bigquery.execute(cancel, cfg, secrets, owner.approved(payload).caller("one"));
    assertThat(google.to(stop)).hasSize(1);
    bigquery.onConnectionRemoved(cfg.id());
    assertThat(thrown(() -> bigquery.execute(status, cfg, secrets, owner)).kind())
        .isEqualTo(ConnectorException.Kind.DENIED);
  }

  @Test
  void anInitialJobReceiptMustMatchTheSubmittedProjectAndConfiguredLocation() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, "sales");
    TestCtx owner = TestCtx.of().caller("one");
    ToolCall query = call("bigquery_query", sql("SELECT * FROM sales.orders"));
    ToolCall history = call("bigquery_job_history", "{}");
    String start = "POST /projects/" + P + "/queries";
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10, P + ".sales.orders"));
    String receipt = "{\"jobReference\":{\"projectId\":\"%s\",\"jobId\":\"job1\",\"location\":\"%s\"},"
        + "\"jobComplete\":%s,\"schema\":{\"fields\":[]},\"rows\":[]}";
    for (String invalid : List.of(receipt.formatted(P, "US", false),
        receipt.formatted("another-project", "EU", false), receipt.formatted(P, "invalid region", false))) {
      google.on(start, invalid);
      assertThat(thrown(() -> bigquery.execute(query, cfg, secrets, owner)).kind()).isEqualTo(ConnectorException.Kind.DENIED);
    }
    assertThat(google.to("GET /projects/" + P + "/queries/job1")).isEmpty();
    assertThat(bigquery.execute(history, cfg, secrets, owner).structuredContent().path("jobs")).isEmpty();
    ((ObjectNode) cfg.config()).remove("location");
    google.on(start, receipt.formatted(P, "us-west1", true));
    bigquery.execute(query, cfg, secrets, owner);
    assertThat(bigquery.execute(history, cfg, secrets, owner).structuredContent().path("jobs")).hasSize(1);
  }

  @Test
  void metadataListingsStayWithinOneDatasetAndOmitDefinitionsAndTrainingDetails() throws Exception {
    for (String kind : List.of("routine", "model")) {
      String name = "bigquery_list_" + kind + "s";
      String path = "GET /projects/" + P + "/datasets/sales/" + kind + "s";
      String value = "{\"" + kind + "s\":[{\"" + kind + "Reference\":{\"projectId\":\"" + P
          + "\",\"datasetId\":\"sales\",\"" + kind + "Id\":\"example\"},\"" + kind + "Type\":\"EXAMPLE\","
          + "\"definitionBody\":\"private source\",\"trainingRuns\":[\"private data\"]}],\"nextPageToken\":\"more\"}";
      google.on(path, value);
      ConnectionConfig cfg = config(Env.DEV, "sales");
      ToolCall listing = call(name, "{\"dataset\":\"sales\"}");
      JsonNode result = bigquery.execute(listing, cfg, secrets, TestCtx.of()).structuredContent();
      assertThat(result.path(kind + "s").get(0).path("name").asString()).isEqualTo("example");
      assertThat(result.has("nextCursor")).isTrue();
      assertThat(result.toString()).doesNotContain("private", "definitionBody", "trainingRuns");
      assertThat(thrown(() -> bigquery.execute(call(name, "{\"dataset\":\"other\"}"), cfg, secrets, TestCtx.of()))
          .kind()).isEqualTo(ConnectorException.Kind.DENIED);
      google.on(path, value.replace("\"datasetId\":\"sales\"", "\"datasetId\":\"other\""));
      assertThat(thrown(() -> bigquery.execute(listing, cfg, secrets, TestCtx.of())).kind())
          .isEqualTo(ConnectorException.Kind.DENIED);
    }
  }

  @Test
  void pagesGoOnFromTheNextRowOfTheSameJob() throws Exception {
    String rows = "\"rows\":[{\"f\":[{\"v\":\"1\"}]},{\"f\":[{\"v\":\"2\"}]}]";
    String schema = "{\"fields\":[{\"name\":\"id\",\"type\":\"INTEGER\"}]}";
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":{\"jobId\":\"job_p\",\"location\":\"EU\"},"
            + "\"jobComplete\":false}")
        .on("GET /projects/" + P + "/queries/job_p", r -> "0".equals(param(r, "startIndex"))
            ? json(200, "{\"jobComplete\":true,\"schema\":" + schema + "," + rows + ",\"totalRows\":\"3\","
                + "\"pageToken\":\"t2\"}")
            : json(200, "{\"jobComplete\":true,\"schema\":" + schema + ",\"rows\":[{\"f\":[{\"v\":\"3\"}]}],"
                + "\"totalRows\":\"3\"}"));
    String args = "{\"sql\": \"SELECT id FROM sales.orders\", \"limit\": 2}";
    ToolResult first = bigquery.execute(call("bigquery_query", args), config(Env.DEV), secrets, TestCtx.of());
    assertThat(first.table().rows()).hasSize(2);
    assertThat(first.table().nextCursor()).startsWith("bq1.");

    ToolResult second = bigquery.execute(call("bigquery_query", "{\"sql\": \"SELECT id FROM sales.orders\", "
        + "\"limit\": 2, \"cursor\": \"" + first.table().nextCursor() + "\"}"), config(Env.DEV), secrets,
        TestCtx.of());
    assertThat(second.table().rows().get(0).get(0).asInt()).isEqualTo(3);
    assertThat(second.table().nextCursor()).isNull();
    List<RecordedRequest> pages = google.to("GET /projects/" + P + "/queries/job_p");
    assertThat(param(pages.getLast(), "startIndex")).isEqualTo("2");
    assertThat(param(pages.getLast(), "location")).isEqualTo("EU");
    // One dry run and one job: the next page reads the same job's results.
    assertThat(google.to("POST /projects/" + P + "/jobs")).hasSize(1);
    assertThat(google.to("POST /projects/" + P + "/queries")).hasSize(1);

    // A cursor belongs to its statement and connection.
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", "{\"sql\": \"SELECT 2\", \"cursor\": \""
        + first.table().nextCursor() + "\"}"), config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOf(ConnectorException.class);
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", "{\"sql\": \"SELECT id FROM sales.orders\", "
        + "\"cursor\": \"bq1.forged\"}"), config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOf(ConnectorException.class);
  }

  @Test
  void aQueryThatOutlivesTheCallIsCancelled() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":{\"jobId\":\"job_slow\"},\"jobComplete\":false}")
        .on("GET /projects/" + P + "/queries/job_slow", "{\"jobComplete\":false}")
        .on("POST /projects/" + P + "/jobs/job_slow/cancel", "{}");
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_query", sql("SELECT 1")), config(Env.DEV), secrets,
        TestCtx.of().timeout(java.time.Duration.ofMillis(2_500))))
        .isInstanceOf(ConnectorException.class)
        .hasMessageContaining("cancelled job job_slow");
    assertThat(google.to("POST /projects/" + P + "/jobs/job_slow/cancel")).hasSize(1);
  }

  @Test
  void aChangeRunsOnlyApprovedWithARequestIdAndNeverTwice() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("UPDATE", 4096, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":{\"jobId\":\"job_c1\"},\"jobComplete\":true,"
            + "\"numDmlAffectedRows\":\"3\"}");
    String text = "UPDATE sales.orders SET paid = true WHERE id IN (1, 2, 3)";
    ToolCall c = call("bigquery_execute", sql(text));
    assertThatThrownBy(() -> bigquery.execute(c, config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("Not approved");

    ActionPreview preview = bigquery.describeAction(c, config(Env.DEV));
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.SQL);
    assertThat(preview.text()).isEqualTo(text);
    TestCtx approved = TestCtx.of().approved(preview.payload());
    ToolResult r = bigquery.execute(c, config(Env.DEV), secrets, approved);
    assertThat(r.structuredContent().path("rowsAffected").asInt()).isEqualTo(3);
    assertThat(r.content().getFirst().text()).isEqualTo("3 rows affected by UPDATE.");
    JsonNode sent = body(google.to("POST /projects/" + P + "/queries").getFirst());
    assertThat(sent.path("query").asString()).isEqualTo(text);
    assertThat(sent.path("requestId").asString()).hasSize(36).isEqualTo(BigQueryConnector.requestId(approved));
    assertThat(sent.at("/labels/gaterook").asString()).isEqualTo("change");
    assertThat(sent.path("maximumBytesBilled").asString()).isEqualTo(Long.toString(1L << 30));

    // What runs is the approved text, whatever the call says now.
    google.requests.clear();
    bigquery.execute(call("bigquery_execute", sql("DELETE FROM sales.orders WHERE true")), config(Env.DEV), secrets,
        approved);
    assertThat(body(google.to("POST /projects/" + P + "/queries").getFirst()).path("query").asString())
        .isEqualTo(text);
  }

  @Test
  void aLostAnswerToAChangeIsAnUnknownOutcome() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("DELETE", 10, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", r -> json(503, "{\"error\":{\"code\":503,\"message\":\"backend\"}}"));
    ToolCall c = call("bigquery_execute", sql("DELETE FROM sales.orders WHERE id = 1"));
    TestCtx approved = TestCtx.of().approved(bigquery.describeAction(c, config(Env.DEV)).payload());
    assertThatThrownBy(() -> bigquery.execute(c, config(Env.DEV), secrets, approved))
        .isInstanceOf(ConnectorException.class)
        .satisfies(e -> assertThat(((ConnectorException) e).kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
  }

  @Test
  void aFailedChangeJobChangedNothing() throws Exception {
    AtomicInteger polls = new AtomicInteger();
    google.on("POST /projects/" + P + "/jobs", dryRun("UPDATE", 10, P + ".sales.orders"))
        .on("POST /projects/" + P + "/queries", "{\"jobReference\":{\"jobId\":\"job_f\"},\"jobComplete\":false}")
        .on("GET /projects/" + P + "/queries/job_f", r -> {
          polls.incrementAndGet();
          return json(400, "{\"error\":{\"code\":400,\"message\":\"Could not serialize access to table due to "
              + "concurrent update\"}}");
        })
        .on("GET /projects/" + P + "/jobs/job_f", "{\"status\":{\"state\":\"DONE\",\"errorResult\":{\"reason\":"
            + "\"invalidQuery\",\"message\":\"Could not serialize access to table due to concurrent update\"}}}");
    ToolCall c = call("bigquery_execute", sql("UPDATE sales.orders SET paid = true WHERE id = 1"));
    TestCtx approved = TestCtx.of().approved(bigquery.describeAction(c, config(Env.DEV)).payload());
    assertThatThrownBy(() -> bigquery.execute(c, config(Env.DEV), secrets, approved))
        .isInstanceOf(ConnectorException.class)
        .hasMessageContaining("Nothing changed")
        .satisfies(e -> assertThat(((ConnectorException) e).kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR));
    assertThat(polls.get()).isEqualTo(1);
  }

  @Test
  void theApprovalShowsTheDryRunAndNeverAsksForWhatCantRun() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("MERGE", 3L << 20, P + ".sales.orders", P + ".sales.staging"));
    ToolCall c = call("bigquery_execute", sql("MERGE sales.orders T USING sales.staging S ON T.id = S.id "
        + "WHEN MATCHED THEN UPDATE SET paid = S.paid"));
    PreparedAction prepared = bigquery.prepare(c, config(Env.DEV, "sales"), secrets, TestCtx.of());
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(prepared.preview().impact()).extracting(ActionPreview.Field::label).startsWith("Statement type",
        "Bytes processed", "Tables read");
    assertThat(prepared.preview().impact().get(1).value()).startsWith("3.0 MiB");

    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10));
    assertThat(bigquery.prepare(call("bigquery_execute", sql("UPDATE sales.orders SET a = 1 WHERE true")),
        config(Env.DEV), secrets, TestCtx.of()).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    google.on("POST /projects/" + P + "/jobs", r -> json(400, "{\"error\":{\"code\":400,\"message\":\"Unrecognized "
        + "name: paidd at [1:31]\",\"errors\":[{\"reason\":\"invalidQuery\"}]}}"));
    PreparedAction refused = bigquery.prepare(call("bigquery_execute", sql("UPDATE sales.orders SET paidd = 1 "
        + "WHERE true")), config(Env.DEV), secrets, TestCtx.of());
    assertThat(refused.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(refused.message()).contains("Unrecognized name: paidd");
  }

  // ── Dry runs ────────────────────────────────────────────────────────────────────────────────────────────────

  private static final String RESULT_SCHEMA = "{\"fields\":[{\"name\":\"id\",\"type\":\"INTEGER\",\"mode\":"
      + "\"REQUIRED\"},{\"name\":\"tags\",\"type\":\"STRING\",\"mode\":\"REPEATED\"}]}";

  @Test
  void aDryRunAnswersWithBigQuerysOwnFactsAndRunsNothing() throws Exception {
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 3L << 20, "PRECISE", RESULT_SCHEMA,
        List.of(P + ".sales.open_orders"), "", P + ".sales.orders", P + ".sales.customers"));
    String args = "{\"sql\": \"SELECT id, tags FROM sales.open_orders WHERE id > @id\", \"parameters\": [{\"name\": "
        + "\"id\", \"type\": \"INT64\", \"value\": 7}]}";
    assertThat(bigquery.classify(call("bigquery_dry_run", args), config(Env.DEV, "sales"), policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.READ);
    ToolResult r = OutputSchemas.json("bigquery_dry_run", bigquery.execute(call("bigquery_dry_run", args),
        config(Env.DEV, "sales"), secrets, TestCtx.of()));

    JsonNode sent = body(google.to("POST /projects/" + P + "/jobs").getFirst());
    assertThat(sent.at("/configuration/dryRun").asBoolean()).isTrue();
    assertThat(sent.at("/configuration/query/query").asString()).isEqualTo("SELECT id, tags FROM sales.open_orders "
        + "WHERE id > @id");
    assertThat(sent.at("/configuration/query/useLegacySql").asBoolean()).isFalse();
    assertThat(sent.at("/configuration/query/queryParameters/0/parameterType/type").asString()).isEqualTo("INT64");
    assertThat(sent.at("/configuration/query/queryParameters/0/parameterValue/value").asString()).isEqualTo("7");
    assertThat(sent.at("/jobReference/location").asString()).isEqualTo("EU");
    // Nothing but the dry run: no query job, no results.
    assertThat(google.requests).filteredOn(q -> q.getUrl().encodedPath().contains("/bigquery/v2/")).hasSize(1);

    JsonNode out = r.structuredContent();
    assertThat(out.path("statementType").asString()).isEqualTo("SELECT");
    assertThat(out.path("bytesProcessed").asLong()).isEqualTo(3L << 20);
    assertThat(out.path("bytesAccuracy").asString()).isEqualTo("PRECISE");
    assertThat(out.path("maxBytesBilled").asLong()).isEqualTo(1L << 30);
    assertThat(out.path("withinLimit").asBoolean()).isTrue();
    assertThat(out.path("tables").toString()).isEqualTo("[\"" + P + ".sales.orders\",\"" + P + ".sales.customers\"]");
    assertThat(out.path("views").toString()).isEqualTo("[\"" + P + ".sales.open_orders\"]");
    assertThat(out.path("target").isNull()).isTrue();
    assertThat(out.path("columns").toString()).isEqualTo("[{\"name\":\"id\",\"type\":\"INTEGER\"},{\"name\":\"tags\","
        + "\"type\":\"ARRAY<STRING>\"}]");
    assertThat(out.path("runsWith").asString()).isEqualTo("bigquery_query");
    assertThat(out.path("note").asString()).isEqualTo("A dry run: nothing ran and nothing was billed.");
    assertThat(r.content().getFirst().text()).startsWith("SELECT: would process 3.0 MiB, within the connection's "
        + "limit of 1.0 GiB.").contains("Reads " + P + ".sales.orders, " + P + ".sales.customers, " + P
        + ".sales.open_orders (view).", "Columns: id INTEGER, tags ARRAY<STRING>", "Runs with bigquery_query.")
        .endsWith("A dry run: nothing ran and nothing was billed.");
  }

  @Test
  void aChangeMayBeDryRunAndNamesTheToolThatRunsIt() throws Exception {
    String text = "CREATE TABLE sales.daily AS SELECT id FROM sales.orders";
    ToolCall c = call("bigquery_dry_run", sql(text));
    // Nothing runs, so a change's dry run is a read; its target must still be on the list.
    assertThat(bigquery.classify(c, config(Env.DEV, "sales"), policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.READ);
    google.on("POST /projects/" + P + "/jobs", dryRun("CREATE_TABLE_AS_SELECT", 4096, "PRECISE", null, List.of(),
        "\"ddlTargetTable\":{\"projectId\":\"" + P + "\",\"datasetId\":\"sales\",\"tableId\":\"daily\"}",
        P + ".sales.orders"));
    ToolResult r = OutputSchemas.json("bigquery_dry_run", bigquery.execute(c, config(Env.DEV, "sales"), secrets,
        TestCtx.of()));
    assertThat(r.structuredContent().path("target").asString()).isEqualTo(P + ".sales.daily");
    assertThat(r.structuredContent().path("runsWith").asString()).isEqualTo("bigquery_execute");
    assertThat(r.structuredContent().has("columns")).isFalse();
    assertThat(r.content().getFirst().text()).contains("Target: " + P + ".sales.daily.",
        "Runs with bigquery_execute after a person approves it.");
    assertThat(google.to("POST /projects/" + P + "/queries")).isEmpty();

    // Over the byte limit nothing runs it; a kind of statement GateRook never runs names no tool either.
    google.on("POST /projects/" + P + "/jobs", dryRun("UPDATE", 3L << 30, "UPPER_BOUND", null, List.of(), "",
        P + ".sales.orders"));
    ToolResult over = OutputSchemas.json("bigquery_dry_run", bigquery.execute(call("bigquery_dry_run",
        sql("UPDATE sales.orders SET paid = true WHERE true")), config(Env.DEV, "sales"), secrets, TestCtx.of()));
    assertThat(over.structuredContent().path("withinLimit").asBoolean()).isFalse();
    assertThat(over.structuredContent().path("runsWith").isNull()).isTrue();
    assertThat(over.content().getFirst().text()).startsWith("UPDATE: would process 3.0 GiB (upper bound), more than "
        + "the connection's limit of 1.0 GiB.").contains("Over the limit, so GateRook doesn't run it");
    google.on("POST /projects/" + P + "/jobs", dryRun("SCRIPT", 10));
    ToolResult script = OutputSchemas.json("bigquery_dry_run", bigquery.execute(call("bigquery_dry_run",
        sql("SELECT 1")), config(Env.DEV), secrets, TestCtx.of()));
    assertThat(script.structuredContent().path("runsWith").isNull()).isTrue();
    assertThat(script.structuredContent().path("bytesAccuracy").isNull()).isTrue();
    assertThat(script.content().getFirst().text()).contains("GateRook doesn't run what BigQuery reads as SCRIPT");
  }

  @Test
  void theStatementReadersRefusalsApplyToADryRun() {
    for (String text : List.of("SELECT 1; SELECT 2", "DECLARE x INT64", "BEGIN TRANSACTION", "CALL sales.refresh()",
        "EXPORT DATA OPTIONS(uri='gs://b/*.csv', format='CSV') AS SELECT * FROM sales.orders",
        "SELECT * FROM EXTERNAL_QUERY('acme.eu.pg', 'SELECT 1')", "SELECT AI.GENERATE('hi', connection_id => 'x')",
        "CREATE ROW ACCESS POLICY p ON sales.orders GRANT TO ('user:a@b.c') FILTER USING (true)")) {
      Classification c = classify("bigquery_dry_run", sql(text));
      assertThat(c.kind()).as(text).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(text).isEqualTo("dev.bigquery.forbidden");
    }
    for (String text : List.of("SELECT 'open", "SELECT r'a\\'b'", "FROBNICATE sales.orders", " ")) {
      assertThat(classify("bigquery_dry_run", sql(text)).ruleId()).as(text).isEqualTo("dev.bigquery.unparsed");
    }
    assertThat(classify("bigquery_dry_run", "{\"sql\": \"SELECT @id\", \"parameters\": [{\"name\": \"id\", \"type\": "
        + "\"JSON\", \"value\": 1}]}").ruleId()).isEqualTo("dev.bigquery.bad-argument");
    // The dataset list, as for bigquery_query and bigquery_execute.
    assertThat(classify("bigquery_dry_run", sql("SELECT * FROM hr.INFORMATION_SCHEMA.TABLES"), "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    assertThat(classify("bigquery_dry_run", sql("DELETE FROM hr.salaries WHERE true"), "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    assertThat(classify("bigquery_dry_run", sql("DELETE FROM salaries WHERE true"), "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    assertThat(google.requests).isEmpty();
  }

  /** Whatever the dry run names past the list (a table behind a view, a view, a target) refuses it, naming none. */
  @Test
  void aDryRunThatReachesPastTheListIsRefusedWithoutNamingWhatItReaches() {
    List<String> answers = List.of(
        dryRun("SELECT", 10, P + ".sales.orders", P + ".hr.salaries"),
        dryRun("SELECT", 10, "PRECISE", null, List.of(P + ".hr.salary_view"), "", P + ".sales.orders"),
        dryRun("CREATE_TABLE_AS_SELECT", 10, "PRECISE", null, List.of(), "\"ddlTargetTable\":{\"projectId\":\""
            + P + "\",\"datasetId\":\"hr\",\"tableId\":\"copy\"}", P + ".sales.orders"),
        dryRun("ALTER_TABLE", 0, "PRECISE", null, List.of(), "\"ddlDestinationTable\":{\"projectId\":\"" + P
            + "\",\"datasetId\":\"hr\",\"tableId\":\"moved\"}"),
        dryRun("SELECT", 10, "other-project.sales.orders"));
    for (String answer : answers) {
      google.on("POST /projects/" + P + "/jobs", answer);
      ConnectorException e = thrown(() -> bigquery.execute(call("bigquery_dry_run", sql("SELECT * FROM sales.v")),
          config(Env.DEV, "sales"), secrets, TestCtx.of()));
      assertThat(e.kind()).as(answer).isEqualTo(ConnectorException.Kind.DENIED);
      assertThat(e.getMessage()).as(answer).contains("outside the datasets of this connection")
          .doesNotContain("hr", "salar", "other-project", "moved", "copy");
    }
    assertThat(google.to("POST /projects/" + P + "/queries")).isEmpty();
  }

  @Test
  void aDryRunNamesAtMostAHundredTablesAndSaysHowManyMore() throws Exception {
    String[] tables = new String[130];
    for (int i = 0; i < tables.length; i++) {
      tables[i] = P + ".sales.events_" + i;
    }
    google.on("POST /projects/" + P + "/jobs", dryRun("SELECT", 10, tables));
    ToolResult r = OutputSchemas.json("bigquery_dry_run", bigquery.execute(call("bigquery_dry_run",
        sql("SELECT * FROM `sales.events_*`")), config(Env.DEV, "sales"), secrets, TestCtx.of()));
    assertThat(r.structuredContent().path("tables")).hasSize(100);
    assertThat(r.structuredContent().path("moreTables").asInt()).isEqualTo(30);
    assertThat(r.content().getFirst().text()).contains("and 110 more");
  }

  @Test
  void bigQuerysRefusalOfADryRunSaysWhy() {
    google.on("POST /projects/" + P + "/jobs", r -> json(400, "{\"error\":{\"code\":400,\"message\":\"Unrecognized "
        + "name: paidd at [1:8]\",\"errors\":[{\"reason\":\"invalidQuery\"}]}}"));
    ConnectorException e = thrown(() -> bigquery.execute(call("bigquery_dry_run", sql("SELECT paidd FROM "
        + "sales.orders")), config(Env.DEV), secrets, TestCtx.of()));
    assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
    assertThat(e.getMessage()).contains("Unrecognized name: paidd");
  }

  @Test
  void aDryRunInApprovalShowsTheExactStatement() {
    ToolCall c = call("bigquery_dry_run", sql("SELECT 1"));
    ActionPreview p = bigquery.describeAction(c, config(Env.DEV));
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.SQL);
    assertThat(p.text()).isEqualTo("SELECT 1");
    assertThat(p.impact()).extracting(ActionPreview.Field::value).containsExactly("Nothing: BigQuery's dry run, free");
    assertThat(p.payload().path("arguments").path("sql").asString()).isEqualTo("SELECT 1");
    assertThat(BigQueryApi.size(512)).isEqualTo("512 bytes");
    assertThat(BigQueryApi.size(1536)).isEqualTo("1.5 KiB");
    assertThat(BigQueryApi.size(5L << 40)).isEqualTo("5.0 TiB");
  }

  // ── Previews ────────────────────────────────────────────────────────────────────────────────────────────────

  private static final String ORDERS = "GET /projects/" + P + "/datasets/sales/tables/orders";

  /** {@code tables.get} of a table of {@code type} with the test's schema. */
  private void table(String type) {
    google.on(ORDERS, "{\"type\":\"" + type + "\",\"numRows\":\"3\",\"schema\":" + SCHEMA + "}");
  }

  @Test
  void aPreviewReadsStoredRowsWithoutAQueryTypedAsAQueryTypesThem() throws Exception {
    table("TABLE");
    google.on(ORDERS + "/data", "{\"kind\":\"bigquery#tableDataList\",\"totalRows\":\"3\",\"pageToken\":\"p2\","
        + "\"rows\":[" + ROW + "]}");
    ToolCall c = call("bigquery_preview_rows", "{\"table\": \"sales.orders\", \"limit\": 1}");
    assertThat(bigquery.classify(c, config(Env.DEV, "sales"), policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.READ);
    ToolResult r = OutputSchemas.table("bigquery_preview_rows", bigquery.execute(c, config(Env.DEV, "sales"),
        secrets, TestCtx.of()));

    RecordedRequest listed = google.to(ORDERS + "/data").getFirst();
    assertThat(listed.getMethod()).isEqualTo("GET");
    assertThat(param(listed, "maxResults")).isEqualTo("1");
    assertThat(param(listed, "formatOptions.useInt64Timestamp")).isEqualTo("true");
    assertThat(param(listed, "selectedFields")).isNull();
    assertThat(param(listed, "pageToken")).isNull();
    assertThat(listed.getHeaders().get("Authorization")).isEqualTo("Bearer " + FakeBigQuery.USER_TOKEN);
    // tables.get and tabledata.list: no job, no query, no bytes.
    assertThat(google.to("POST /")).isEmpty();

    assertThat(r.table().columns()).extracting(ToolResult.Column::name).containsExactly("id", "big", "amount",
        "paid", "at", "raw", "tags", "buyer");
    JsonNode row = r.table().rows().get(0);
    assertThat(row.get(0).isIntegralNumber()).isTrue();
    assertThat(row.get(1).asString()).isEqualTo("123456789012345678901");
    assertThat(row.get(2).asString()).isEqualTo("12.50");
    assertThat(row.get(3).asBoolean()).isTrue();
    assertThat(row.get(4).asString()).isEqualTo("2023-11-14T22:13:20.123456Z");
    assertThat(row.get(5).asString()).isEqualTo("\\x00ff10");
    assertThat(row.get(6).toString()).isEqualTo("[\"a\",\"b\"]");
    assertThat(row.get(7).path("name").asString()).isEqualTo("Ada");
    assertThat(r.structuredContent().path("table").asString()).isEqualTo(P + ".sales.orders");
    assertThat(r.structuredContent().path("kind").asString()).isEqualTo("table");
    assertThat(r.structuredContent().path("totalRows").asLong()).isEqualTo(3);
    assertThat(r.table().nextCursor()).startsWith("bq1.");
  }

  @Test
  void fieldsComeInTheTablesOrderAndMustBeItsColumns() throws Exception {
    table("SNAPSHOT");
    google.on(ORDERS + "/data", "{\"totalRows\":\"1\",\"rows\":[{\"f\":[{\"v\":\"7\"},{\"v\":{\"f\":[{\"v\":"
        + "\"Ada\"},{\"v\":\"0.5\"}]}}]}]}");
    ToolResult r = OutputSchemas.table("bigquery_preview_rows", bigquery.execute(call("bigquery_preview_rows",
        "{\"table\": \"sales.orders\", \"fields\": [\"buyer\", \"ID\"]}"), config(Env.DEV), secrets, TestCtx.of()));
    assertThat(param(google.to(ORDERS + "/data").getFirst(), "selectedFields")).isEqualTo("id,buyer");
    assertThat(r.table().columns()).extracting(ToolResult.Column::name).containsExactly("id", "buyer");
    assertThat(r.table().rows().toString()).isEqualTo("[[7,{\"name\":\"Ada\",\"score\":0.5}]]");
    assertThat(r.structuredContent().path("kind").asString()).isEqualTo("snapshot");
    assertThat(r.table().nextCursor()).isNull();

    ConnectorException unknown = thrown(() -> bigquery.execute(call("bigquery_preview_rows", "{\"table\": "
        + "\"sales.orders\", \"fields\": [\"id\", \"salary\"]}"), config(Env.DEV), secrets, TestCtx.of()));
    assertThat(unknown.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
    assertThat(unknown.getMessage()).isEqualTo("salary isn't a column of " + P + ".sales.orders. Its columns: id, big, "
        + "amount, paid, at, raw, tags, buyer.");
    for (String fields : List.of("[\"buyer.name\"]", "[\"id,amount\"]", "[\"`id`\"]", "[\"\"]")) {
      assertThat(classify("bigquery_preview_rows", "{\"table\": \"sales.orders\", \"fields\": " + fields + "}")
          .ruleId()).as(fields).isEqualTo("dev.bigquery.bad-argument");
    }
  }

  @Test
  void pagesGoOnFromBigQuerysPageTokenAndACutPageFromItsOwn() throws Exception {
    String schema = "{\"fields\":[{\"name\":\"note\",\"type\":\"STRING\"}]}";
    google.on(ORDERS, "{\"type\":\"TABLE\",\"schema\":" + schema + "}");
    String big = "x".repeat(1_500);
    google.on(ORDERS + "/data", r -> "p2".equals(param(r, "pageToken"))
        ? json(200, "{\"totalRows\":\"4\",\"rows\":[{\"f\":[{\"v\":\"d\"}]}]}")
        : json(200, "{\"totalRows\":\"4\",\"pageToken\":\"p2\",\"rows\":[{\"f\":[{\"v\":\"a" + big + "\"}]},"
            + "{\"f\":[{\"v\":\"b" + big + "\"}]},{\"f\":[{\"v\":\"c" + big + "\"}]}]}"));
    // A small response limit: the rows' budget (at least 4 KiB) holds two of these rows, not three.
    TestCtx small = TestCtx.of().with(new com.gaterook.connector.api.Limits(1_000, 1_000, 4_096, 256 * 1024,
        256 * 1024, 64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(5), java.time.Duration.ofSeconds(30),
        java.time.Duration.ofSeconds(10), null));
    String args = "{\"table\": \"sales.orders\", \"limit\": 10";
    ToolResult first = OutputSchemas.table("bigquery_preview_rows", bigquery.execute(call("bigquery_preview_rows",
        args + "}"), config(Env.DEV), secrets, small));
    assertThat(first.table().rows()).hasSize(2);
    assertThat(first.truncatedReason()).isEqualTo("size_limit");

    ToolResult second = bigquery.execute(call("bigquery_preview_rows", args + ", \"cursor\": \""
        + first.table().nextCursor() + "\"}"), config(Env.DEV), secrets, small.next());
    // The same page again from its own (first) token, past the two rows shown: only the third is new.
    assertThat(second.table().rows().get(0).get(0).asString()).startsWith("c");
    assertThat(second.table().rows()).hasSize(1);
    List<RecordedRequest> pages = google.to(ORDERS + "/data");
    assertThat(param(pages.get(1), "pageToken")).isNull();
    assertThat(param(pages.get(1), "maxResults")).isEqualTo("12");

    ToolResult third = bigquery.execute(call("bigquery_preview_rows", args + ", \"cursor\": \""
        + second.table().nextCursor() + "\"}"), config(Env.DEV), secrets, small.next());
    assertThat(param(google.to(ORDERS + "/data").getLast(), "pageToken")).isEqualTo("p2");
    assertThat(third.table().rows().toString()).isEqualTo("[[\"d\"]]");
    assertThat(third.table().nextCursor()).isNull();

    // A cursor belongs to its table, its fields and its connection, and can't be forged.
    for (String other : List.of("{\"table\": \"sales.customers\", \"cursor\": \"" + first.table().nextCursor()
        + "\"}", "{\"table\": \"sales.orders\", \"fields\": [\"note\"], \"cursor\": \"" + first.table().nextCursor()
        + "\"}", "{\"table\": \"sales.orders\", \"cursor\": \"bq1.forged\"}")) {
      google.on("GET /projects/" + P + "/datasets/sales/tables/customers", "{\"type\":\"TABLE\",\"schema\":" + schema
          + "}");
      assertThat(thrown(() -> bigquery.execute(call("bigquery_preview_rows", other), config(Env.DEV), secrets,
          TestCtx.of())).kind()).as(other).isEqualTo(ConnectorException.Kind.BAD_INPUT);
    }
  }

  @Test
  void theRowLimitIsTheEndpointsAtMost() throws Exception {
    table("TABLE");
    google.on(ORDERS + "/data", "{\"totalRows\":\"0\"}");
    ToolResult r = bigquery.execute(call("bigquery_preview_rows", "{\"table\": \"sales.orders\", \"limit\": 5000}"),
        config(Env.PROD), secrets, TestCtx.of().env(Env.PROD));
    assertThat(param(google.to(ORDERS + "/data").getFirst(), "maxResults")).isEqualTo("100");
    assertThat(r.table().rows()).isEmpty();
    assertThat(r.table().nextCursor()).isNull();
  }

  @Test
  void viewsAndExternalTablesPointToAQueryAndItsDryRun() {
    for (String type : List.of("VIEW", "MATERIALIZED_VIEW", "EXTERNAL")) {
      table(type);
      ConnectorException e = thrown(() -> bigquery.execute(call("bigquery_preview_rows", "{\"table\": "
          + "\"sales.orders\"}"), config(Env.DEV), secrets, TestCtx.of()));
      assertThat(e.kind()).as(type).isEqualTo(ConnectorException.Kind.BAD_INPUT);
      assertThat(e.getMessage()).as(type).contains("stores no rows", "bigquery_query", "bigquery_dry_run");
    }
    assertThat(google.to(ORDERS + "/data")).isEmpty();
  }

  @Test
  void aPreviewKeepsToTheDatasetList() {
    assertThat(classify("bigquery_preview_rows", "{\"table\": \"hr.salaries\"}", "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    assertThat(classify("bigquery_preview_rows", "{\"table\": \"other-project.sales.orders\"}", "sales").ruleId())
        .isEqualTo("dev.bigquery.table-not-allowed");
    for (String table : List.of("orders", "sales.", "sales.orders/data", "sa-les.orders", ".orders")) {
      assertThat(classify("bigquery_preview_rows", "{\"table\": \"" + table + "\"}", "sales").ruleId()).as(table)
          .isEqualTo("dev.bigquery.bad-argument");
    }
    ConnectorException e = thrown(() -> bigquery.execute(call("bigquery_preview_rows", "{\"table\": "
        + "\"hr.salaries\"}"), config(Env.DEV, "sales"), secrets, TestCtx.of()));
    assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(google.requests).isEmpty();
    ActionPreview p = bigquery.describeAction(call("bigquery_preview_rows", "{\"table\": \"sales.orders\"}"),
        config(Env.DEV));
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(p.impact()).extracting(ActionPreview.Field::value)
        .containsExactly("Stored rows of one table through tabledata.list: no query, no change");
  }

  private static ConnectorException thrown(ThrowingCall c) {
    try {
      c.run();
    } catch (ConnectorException e) {
      return e;
    }
    throw new AssertionError("expected a ConnectorException");
  }

  @FunctionalInterface
  private interface ThrowingCall {
    void run() throws ConnectorException;
  }

  @Test
  void listsAndDescribesWithinTheList() throws Exception {
    google.on("GET /projects/" + P + "/datasets", "{\"datasets\":[{\"datasetReference\":{\"projectId\":\"" + P
            + "\",\"datasetId\":\"sales\"},\"location\":\"EU\"},{\"datasetReference\":{\"projectId\":\"" + P
            + "\",\"datasetId\":\"hr\"}}],\"nextPageToken\":\"n2\"}")
        .on("GET /projects/" + P + "/datasets/sales/tables/orders", "{\"type\":\"TABLE\",\"numRows\":\"1204\","
            + "\"numBytes\":\"88000\",\"schema\":" + SCHEMA + ",\"timePartitioning\":{\"type\":\"DAY\",\"field\":"
            + "\"at\"},\"requirePartitionFilter\":true,\"clustering\":{\"fields\":[\"id\"]}}");
    ToolResult list = bigquery.execute(call("bigquery_list_datasets", "{}"), config(Env.DEV, "sales"), secrets,
        TestCtx.of());
    assertThat(list.structuredContent().path("datasets").toString()).contains("sales").doesNotContain("hr");
    assertThat(list.structuredContent().path("nextCursor").asString()).startsWith("bq1.");

    ToolResult d = bigquery.execute(call("bigquery_describe_table", "{\"table\": \"sales.orders\"}"),
        config(Env.DEV, "sales"), secrets, TestCtx.of());
    assertThat(d.structuredContent().path("rows").asLong()).isEqualTo(1204);
    assertThat(d.structuredContent().path("partitioning").asString()).isEqualTo("DAY on at");
    assertThat(d.content().getFirst().text()).contains("1,204 rows", "tags ARRAY<STRING>",
        "queries must filter on the partitioning column");
    assertThat(d.structuredContent().at("/columns/7/fields/0/name").asString()).isEqualTo("name");
    assertThatThrownBy(() -> bigquery.execute(call("bigquery_describe_table", "{\"table\": \"hr.salaries\"}"),
        config(Env.DEV, "sales"), secrets, TestCtx.of())).isInstanceOf(ConnectorException.class);
  }

  @Test
  void googlesErrorsSayWhatToDo() throws Exception {
    google.on("GET /projects/" + P + "/datasets", r -> json(403, "{\"error\":{\"code\":403,\"message\":\"BigQuery "
        + "API has not been used in project 1 before or it is disabled.\",\"status\":\"PERMISSION_DENIED\","
        + "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"SERVICE_DISABLED\"}]}}"));
    TestResult t = bigquery.test(config(Env.DEV), secrets, TestCtx.of());
    assertThat(t.ok()).isFalse();
    assertThat(t.error().message()).contains("gcloud services enable bigquery.googleapis.com --project=" + P);
  }

  @Test
  void theTestListsDatasetsAndRunsADryRun() throws Exception {
    google.on("GET /projects/" + P + "/datasets", "{\"datasets\":[{\"datasetReference\":{\"projectId\":\"" + P
            + "\",\"datasetId\":\"sales\"}}]}")
        .on("POST /projects/" + P + "/jobs", dryRun("SELECT", 0));
    TestResult t = bigquery.test(config(Env.PROD), secrets, TestCtx.of().env(Env.PROD));
    assertThat(t.ok()).isTrue();
    assertThat(t.checks()).extracting(TestResult.Check::name).containsExactly("datasets", "jobs");
    assertThat(t.hints()).extracting(TestResult.Hint::code).contains("bigquery.personal-credentials",
        "bigquery.read-only-boundary");
    JsonNode dry = body(google.to("POST /projects/" + P + "/jobs").getFirst());
    assertThat(dry.at("/configuration/query/query").asString()).isEqualTo("SELECT 1");
  }

  @Test
  void googleTokensGoOnlyToGoogle() throws Exception {
    try (FakeBigQuery noTokenServer = new FakeBigQuery(false)) {
      BigQueryConnector c = new BigQueryConnector(noTokenServer.cloud);
      noTokenServer.on("GET /projects/" + P + "/datasets", "{\"datasets\":[]}");
      assertThatThrownBy(() -> c.execute(call("bigquery_list_datasets", "{}"), config(Env.DEV), secrets,
          TestCtx.of())).hasMessageContaining("only to Google's APIs");
      assertThat(noTokenServer.requests).isEmpty();
    }
  }
  @Test
  void providerJobHistoryIsReservedForClientScopedTools() throws Exception {
    String history = "SELECT * FROM `region-us.INFORMATION_SCHEMA.JOBS_TIMELINE_BY_PROJECT`";
    assertThat(classify("bigquery_query", sql(history)).kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_execute", sql("INSERT INTO audit " + history)).kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_dry_run", sql(history)).kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(classify("bigquery_query", sql("SELECT * FROM sales.jobs")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_query", sql("SELECT * FROM sales.INFORMATION_SCHEMA.TABLES")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("bigquery_preview_rows", "{\"table\":\"INFORMATION_SCHEMA.JOBS\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    ConnectionConfig cfg = config(Env.DEV);
    ToolCall readCall = call("bigquery_query", sql(history));
    ToolCall writeCall = call("bigquery_execute", sql("INSERT INTO audit " + history));
    assertThat(bigquery.prepare(writeCall, cfg, secrets, TestCtx.of()).outcome())
        .isEqualTo(PreparedAction.Outcome.REJECT);
    assertThatThrownBy(() -> bigquery.execute(readCall, cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    TestCtx reviewed = TestCtx.of().approved(bigquery.describeAction(writeCall, cfg).payload());
    assertThatThrownBy(() -> bigquery.execute(writeCall, cfg, secrets, reviewed))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(google.requests).isEmpty();
  }

}
