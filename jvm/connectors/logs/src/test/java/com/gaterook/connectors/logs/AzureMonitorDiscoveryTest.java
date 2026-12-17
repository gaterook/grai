package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code logs_fields} and {@code logs_field_values} on Azure Monitor Logs against a fake Entra ID and Log Analytics
 * query API: the KQL exactly as written, table and column bracket-quoted, the connection's workspaces in one request
 * and each component with its own time column, answers merged, and the tenant pin before any query.
 */
class AzureMonitorDiscoveryTest {

  private static final String TENANT = "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
  private static final String CLIENT = "0a1b2c3d-1111-4222-8333-444455556666";
  private static final String W1 = "5b2f8c1e-0a3d-4e6f-9b7a-1c2d3e4f5a6b";
  private static final String W2 = "7c3a9d2f-1b4e-4f7a-8c9b-2d3e4f5a6b7c";
  private static final String COMPONENT = "/subscriptions/0b1f6471-1bf0-4dda-aec3-111122223333/resourceGroups/"
      + "stage-app/providers/Microsoft.Insights/components/stage-api";

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  private final AtomicReference<Function<RecordedRequest, MockResponse>> query = new AtomicReference<>();
  private volatile String tokenTenant = TENANT;
  private CloudCredentials cloud;
  private BackendConnector connector;

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        if (request.getUrl().encodedPath().endsWith("/oauth2/v2.0/token")) {
          return json(200, "{\"expires_in\":3599,\"access_token\":\"" + token() + "\"}");
        }
        return query.get().apply(request);
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    URI base = server.url("/").uri();
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, null, null, null,
        Map.of("azure.login", base, "azure.logs", base)), Clock.systemUTC());
    connector = new BackendConnector("azure-monitor", cloud, Clock.systemUTC());
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  private String token() {
    ObjectNode c = TestCtx.JSON.createObjectNode().put("tid", tokenTenant).put("appid", CLIENT).put("idtyp", "app")
        .put("exp", Instant.now().plusSeconds(3600).getEpochSecond());
    Base64.Encoder e = Base64.getUrlEncoder().withoutPadding();
    return e.encodeToString("{}".getBytes(StandardCharsets.UTF_8)) + "." + e.encodeToString(
        TestCtx.JSON.writeValueAsBytes(c)) + ".c2ln";
  }

  private static ConnectionConfig config(String sources) {
    return new ConnectionConfig("c-azlogs", "stage-azure-logs", "azure-monitor", Env.STAGE, 1, TestCtx.JSON.readTree(
        "{\"backend\":\"azure-monitor\",\"tenantId\":\"" + TENANT + "\",\"credentials\":{\"source\":\"clientSecret\","
            + "\"clientId\":\"" + CLIENT + "\"}," + sources + "}"), Set.of("/credentials/clientSecret"), null);
  }

  private ToolResult run(ConnectionConfig cfg, String tool, String args) throws ConnectorException {
    ToolCall call = new ToolCall("tc_az_" + System.nanoTime(), tool, cfg.name(),
        (ObjectNode) TestCtx.JSON.readTree(args), null);
    Classification c = connector.classify(call, cfg, Configs.policy(Env.STAGE, TestCtx.dev()));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.READ);
    // Every answer matches the schema this type publishes for the tool, its backend a constant.
    return OutputSchema.of(connector.manifest(), tool, connector.execute(call, cfg, new TestSecrets()
        .with("/credentials/clientSecret", "cnry-logs-secret"), TestCtx.of()));
  }

  private static String table(String columns, String rows) {
    return "{\"tables\":[{\"name\":\"PrimaryResult\",\"columns\":[" + columns + "],\"rows\":[" + rows + "]}]}";
  }

  private List<JsonNode> queries() {
    return requests.stream().filter(q -> q.getUrl().encodedPath().endsWith("/query"))
        .map(q -> TestCtx.JSON.readTree(q.getBody().utf8())).toList();
  }

  @Test
  void tablesWithRowsInTheRangeAreCountedOverEveryWorkspaceInOneRequest() throws Exception {
    query.set(r -> json(200, table("{\"name\":\"GateRookTable\",\"type\":\"string\"},{\"name\":\"count_\","
        + "\"type\":\"long\"}", "[\"AppTraces\",1200],[\"AppRequests\",340],[\"Heartbeat\",60]")));

    ToolResult r = run(config("\"workspaces\":[\"" + W1 + "\",\"" + W2 + "\"]"), "azure_logs_fields",
        "{\"from\":\"2026-11-22T11:00:00Z\",\"to\":\"2026-11-22T12:00:00Z\",\"limit\":2}");

    List<RecordedRequest> sent = requests.stream().filter(q -> q.getUrl().encodedPath().endsWith("/query")).toList();
    assertThat(sent).hasSize(1);
    assertThat(sent.getFirst().getUrl().encodedPath()).isEqualTo("/v1/workspaces/" + W1 + "/query");
    JsonNode body = queries().getFirst();
    assertThat(body.path("workspaces").toString()).isEqualTo("[\"" + W2 + "\"]");
    assertThat(body.path("query").asString()).isEqualTo("union withsource=GateRookTable *\n| where TimeGenerated "
        + "between (datetime(2026-11-22T11:00:00.0000000Z) .. datetime(2026-11-22T12:00:00.0000000Z))\n| summarize "
        + "count_ = count() by GateRookTable\n| top 3 by count_ desc");
    JsonNode s = r.structuredContent();
    assertThat(s.path("names").toString()).isEqualTo("[{\"name\":\"AppTraces\",\"kind\":\"table\",\"count\":1200},"
        + "{\"name\":\"AppRequests\",\"kind\":\"table\",\"count\":340}]");
    assertThat(s.path("truncatedReason").asString()).isEqualTo("limit");
    assertThat(r.content().getFirst().text()).contains("AppTraces · 1,200 rows");
  }

  @Test
  void aTablesColumnsComeFromItsSchemaWithTheTableQuoted() throws Exception {
    query.set(r -> json(200, table("{\"name\":\"ColumnName\",\"type\":\"string\"},{\"name\":\"ColumnType\","
        + "\"type\":\"string\"}", "[\"TimeGenerated\",\"datetime\"],[\"Message\",\"string\"],[\"SeverityLevel\","
        + "\"int\"]")));

    JsonNode s = run(config("\"workspaces\":[\"" + W1 + "\"]"), "azure_logs_fields", "{\"table\":\"AppTraces\"}")
        .structuredContent();

    assertThat(queries().getFirst().path("query").asString()).isEqualTo("['AppTraces']\n| getschema\n| project "
        + "ColumnName, ColumnType");
    assertThat(s.path("names").toString()).isEqualTo("[{\"name\":\"TimeGenerated\",\"kind\":\"column\",\"type\":"
        + "\"datetime\"},{\"name\":\"Message\",\"kind\":\"column\",\"type\":\"string\"},{\"name\":\"SeverityLevel\","
        + "\"kind\":\"column\",\"type\":\"int\"}]");
    assertThat(s.has("from")).as("a schema isn't read from a range").isFalse();
  }

  @Test
  void valuesOfAWorkspaceAndAComponentAreMergedEachWithItsTimeColumn() throws Exception {
    query.set(r -> json(200, r.getUrl().encodedPath().startsWith("/v1/workspaces/")
        ? table("{\"name\":\"Value\",\"type\":\"string\"},{\"name\":\"count_\",\"type\":\"long\"}",
            "[\"3\",40],[\"2\",10]")
        : table("{\"name\":\"Value\",\"type\":\"string\"},{\"name\":\"count_\",\"type\":\"long\"}", "[\"2\",50]")));

    ToolResult r = run(config("\"workspaces\":[\"" + W1 + "\"],\"applicationInsights\":[\"" + COMPONENT + "\"]"),
        "azure_logs_field_values", "{\"table\":\"AppTraces\",\"field\":\"SeverityLevel\",\"from\":"
        + "\"2026-11-22T11:00:00Z\",\"to\":\"2026-11-22T12:00:00Z\"}");

    List<JsonNode> sent = queries();
    assertThat(sent).hasSize(2);
    assertThat(sent.get(0).path("query").asString()).isEqualTo("['AppTraces']\n| where TimeGenerated between "
        + "(datetime(2026-11-22T11:00:00.0000000Z) .. datetime(2026-11-22T12:00:00.0000000Z))\n| summarize count_ = "
        + "count() by Value = tostring(['SeverityLevel'])\n| top 21 by count_ desc");
    assertThat(sent.get(1).path("query").asString()).contains("| where timestamp between");
    JsonNode s = r.structuredContent();
    assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"2\",\"count\":60},{\"value\":\"3\","
        + "\"count\":40}]");
    assertThat(s.path("counted").asBoolean()).isTrue();
  }

  @Test
  void aKeyInsideADynamicColumnIsQuotedPartByPart() throws Exception {
    query.set(r -> json(200, table("{\"name\":\"Value\",\"type\":\"string\"},{\"name\":\"count_\","
        + "\"type\":\"long\"}", "[\"westeurope\",7]")));

    run(config("\"workspaces\":[\"" + W1 + "\"]"), "azure_logs_field_values", "{\"table\":\"AppRequests\","
        + "\"field\":\"Properties.Region\"}");

    assertThat(queries().getFirst().path("query").asString()).contains("by Value = tostring(['Properties']"
        + "['Region'])");
  }

  @Test
  void aSourceOutsideTheConnectionIsDeniedAndATokenOfAnotherTenantSendsNoQuery() {
    ConnectionConfig cfg = config("\"workspaces\":[\"" + W1 + "\"]");
    ToolCall other = new ToolCall("tc_1", "azure_logs_fields", cfg.name(), (ObjectNode) TestCtx.JSON.readTree(
        "{\"source\":\"" + W2 + "\"}"), null);
    assertThat(connector.classify(other, cfg, Configs.policy(Env.STAGE, TestCtx.dev())).ruleId())
        .isEqualTo("stage.logs.source_not_allowed");

    tokenTenant = "11111111-2222-4333-8444-555555555555";
    query.set(r -> json(200, table("", "")));
    assertThatThrownBy(() -> run(cfg, "azure_logs_fields", "{}")).isInstanceOfSatisfying(ConnectorException.class,
        e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(requests).noneMatch(q -> q.getUrl().encodedPath().endsWith("/query"));
  }

  @Test
  void logAnalyticsRefusalsReachTheAgent() {
    query.set(r -> json(400, "{\"error\":{\"code\":\"BadArgumentError\",\"message\":\"The request had some invalid "
        + "properties\",\"innererror\":{\"message\":\"'where' operator: Failed to resolve table expression named "
        + "'Nope'\"}}}"));

    assertThatThrownBy(() -> run(config("\"workspaces\":[\"" + W1 + "\"]"), "azure_logs_field_values",
        "{\"table\":\"Nope\",\"field\":\"Level\"}")).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).contains("Failed to resolve table expression named 'Nope'");
        });
  }

  private static MockResponse json(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").body(body).build();
  }
}
