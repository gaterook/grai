package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import tools.jackson.databind.JsonNode;

/**
 * {@code logs_fields} and {@code logs_field_values} on CloudWatch Logs against a fake of its JSON 1.1 protocol: the
 * connection's log groups without a request, {@code GetLogGroupFields} of one of them, the values query exactly as
 * written with its field quoted, the query stopped at the deadline, and no Insights at all on a connection that
 * searches with filter patterns.
 */
class CloudWatchDiscoveryTest {

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  private final Map<String, Function<JsonNode, MockResponse>> answers = new ConcurrentHashMap<>();
  private final TestSecrets secrets = new TestSecrets().with("/credentials/secretAccessKey", "cnry-cw-secret");
  private CloudCredentials cloud;
  private LogsConnector connector;

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        String target = request.getHeaders().get("X-Amz-Target");
        String operation = target == null ? "" : target.substring(target.indexOf('.') + 1);
        Function<JsonNode, MockResponse> answer = answers.get(operation);
        String body = request.getBody() == null ? "" : request.getBody().utf8();
        return answer == null ? error("UnknownOperationException", operation)
            : answer.apply(TestCtx.JSON.readTree(body.isEmpty() ? "{}" : body));
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    URI base = server.url("/").uri();
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, base, null, null, Map.of("aws.logs", base)),
        Clock.systemUTC());
    connector = new LogsConnector(cloud, Clock.systemUTC());
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  private ToolResult run(ConnectionConfig cfg, String tool, String arguments, TestCtx ctx) throws ConnectorException {
    var call = Configs.call(tool, arguments);
    Classification c = connector.classify(call, cfg, Configs.policy(Env.DEV, TestCtx.dev()));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.READ);
    return connector.execute(call, cfg, secrets, ctx);
  }

  @Test
  void withoutASourceTheConnectionsLogGroupsAreListedWithoutARequest() throws Exception {
    ToolResult r = OutputSchema.fields(run(Configs.cloudWatch(true), "logs_fields", "{\"match\":\"WORK\"}",
        TestCtx.of()));

    assertThat(requests).as("the settings name the groups; the account's others stay unnamed").isEmpty();
    JsonNode s = r.structuredContent();
    assertThat(s.path("names").toString()).isEqualTo("[{\"name\":\"/aws/ecs/worker\",\"kind\":\"logGroup\"}]");
    assertThat(s.has("from")).as("no range was read").isFalse();
    assertThat(r.content().getFirst().text()).startsWith("1 log group on aws-logs (AWS CloudWatch)\n/aws/ecs/worker");
  }

  @Test
  void aLogGroupsFieldsComeFromGetLogGroupFieldsMostCommonFirst() throws Exception {
    answers.put("GetLogGroupFields", b -> json("{\"logGroupFields\":[{\"name\":\"level\",\"percent\":40},"
        + "{\"name\":\"@message\",\"percent\":100},{\"name\":\"request id\",\"percent\":40}]}"));
    TestCtx ctx = TestCtx.of();

    ToolResult r = OutputSchema.fields(run(Configs.cloudWatch(false), "logs_fields",
        "{\"source\":\"/aws/ecs/worker\"}", ctx));

    JsonNode sent = TestCtx.JSON.readTree(find("GetLogGroupFields").getBody().utf8());
    assertThat(sent.path("logGroupName").asString()).isEqualTo("/aws/ecs/worker");
    assertThat(find("GetLogGroupFields").getHeaders().get("Authorization")).contains("AKIAIOSFODNN7EXAMPLE/");
    assertThat(ctx.quotaKeys).containsExactly("aws:key-akiaiosfodnn7example:eu-central-1:getloggroupfields@60");
    JsonNode s = r.structuredContent();
    assertThat(s.path("names").findValuesAsString("name")).containsExactly("@message", "level", "request id");
    assertThat(s.at("/names/0/percent").asDouble()).isEqualTo(100.0);
    assertThat(r.content().getFirst().text()).contains("@message · 100%", "level · 40%");
  }

  @Test
  void anotherAccountsGroupIsAskedByItsArn() throws Exception {
    answers.put("GetLogGroupFields", b -> json("{\"logGroupFields\":[]}"));
    String arn = "arn:aws:logs:eu-central-1:210987654321:log-group:/shared/app:*";
    ConnectionConfig cfg = Configs.of("aws-logs", Env.DEV, """
        {"backend":"cloudwatch","region":"eu-central-1","searchApi":"insights","logGroups":["%s"],
         "credentials":{"source":"accessKey","accessKeyId":"AKIAIOSFODNN7EXAMPLE"}}""".formatted(arn),
        "/credentials/secretAccessKey");

    run(cfg, "logs_fields", "{\"source\":\"" + arn + "\"}", TestCtx.of());

    JsonNode sent = TestCtx.JSON.readTree(find("GetLogGroupFields").getBody().utf8());
    assertThat(sent.path("logGroupIdentifier").asString())
        .isEqualTo("arn:aws:logs:eu-central-1:210987654321:log-group:/shared/app");
    assertThat(sent.has("logGroupName")).isFalse();
  }

  @Test
  void valuesAreCountedByALogsInsightsQueryOverTheRangeWithTheFieldQuoted() throws Exception {
    answers.put("StartQuery", b -> json("{\"queryId\":\"q-v\"}"));
    answers.put("GetQueryResults", b -> json("{\"status\":\"Complete\",\"statistics\":{\"bytesScanned\":2048.0},"
        + "\"results\":[" + row("error", 12) + "," + row("warn", 3) + "," + row("info", 1) + "]}"));

    ToolResult r = OutputSchema.values(run(Configs.cloudWatch(true), "logs_field_values", "{\"field\":\"level\","
        + "\"source\":\"/aws/ecs/api\",\"from\":\"2026-11-22T11:45:00Z\",\"to\":\"2026-11-22T12:00:00Z\","
        + "\"limit\":2}", TestCtx.of()));

    JsonNode start = TestCtx.JSON.readTree(find("StartQuery").getBody().utf8());
    assertThat(start.path("queryString").asString()).isEqualTo("filter ispresent(`level`)\n| stats count(*) as events "
        + "by `level`\n| sort events desc\n| limit 3");
    assertThat(start.path("logGroupNames").toString()).isEqualTo("[\"/aws/ecs/api\"]");
    assertThat(start.path("queryLanguage").asString()).isEqualTo("CWLI");
    assertThat(start.path("startTime").asLong()).isEqualTo(1795347900L);
    assertThat(start.path("endTime").asLong()).isEqualTo(1795348800L);
    assertThat(start.path("limit").asInt()).isEqualTo(3);
    JsonNode s = r.structuredContent();
    assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"error\",\"count\":12},{\"value\":\"warn\","
        + "\"count\":3}]");
    assertThat(s.path("counted").asBoolean()).isTrue();
    assertThat(s.path("truncatedReason").asString()).as("a third row says there are more").isEqualTo("limit");
    assertThat(s.at("/stats/bytesScanned").asLong()).isEqualTo(2048);
    assertThat(s.path("notes").toString()).contains("AWS bills by the data it scans: 2,048 bytes scanned");
  }

  @Test
  void aValuesQueryCutByTheDeadlineIsStoppedAndAnsweredAsPartial() throws Exception {
    answers.put("StartQuery", b -> json("{\"queryId\":\"q-late\"}"));
    answers.put("GetQueryResults", b -> json("{\"status\":\"Running\",\"results\":[" + row("error", 2) + "]}"));
    answers.put("StopQuery", b -> json("{\"success\":true}"));

    JsonNode s = OutputSchema.values(run(Configs.cloudWatch(true), "logs_field_values", "{\"field\":\"level\"}",
        TestCtx.of().timeout(Duration.ofMillis(1_800)))).structuredContent();

    assertThat(find("StopQuery").getBody().utf8()).contains("q-late");
    assertThat(s.path("truncatedReason").asString()).isEqualTo("partial");
    assertThat(s.at("/values/0/value").asString()).isEqualTo("error");
  }

  @Test
  void aConnectionThatSearchesWithFilterPatternsRunsNoInsightsQuery() throws Exception {
    ToolResult r = OutputSchema.values(run(Configs.cloudWatch(false), "logs_field_values", "{\"field\":\"level\"}",
        TestCtx.of()));

    assertThat(requests).isEmpty();
    JsonNode s = r.structuredContent();
    assertThat(s.path("supported").asBoolean()).isFalse();
    assertThat(s.path("reason").asString()).contains("filter patterns");
    assertThat(r.isError()).isFalse();
    assertThat(r.content().getFirst().text()).startsWith("Not supported by AWS CloudWatch on aws-logs:");
  }

  @Test
  void aDeniedGetLogGroupFieldsSaysWhichPermissionToAllow() {
    answers.put("GetLogGroupFields", b -> new MockResponse.Builder().code(400)
        .addHeader("Content-Type", "application/x-amz-json-1.1").addHeader("x-amzn-ErrorType", "AccessDeniedException")
        .body("{\"__type\":\"AccessDeniedException\",\"message\":\"not authorized\"}").build());

    assertThatThrownBy(() -> run(Configs.cloudWatch(true), "logs_fields", "{\"source\":\"/aws/ecs/api\"}",
        TestCtx.of())).hasMessageContaining("logs:GetLogGroupFields");
  }

  @Test
  void anAnswerWithoutAnErrorCodeIsToldByItsStatus() {
    // moto 5.2.4 answers GetLogGroupFields, which it doesn't implement, like this: no error type, an HTML page.
    answers.put("GetLogGroupFields", b -> new MockResponse.Builder().code(500).addHeader("Content-Type", "text/html")
        .body("<!doctype html><title>500 Internal Server Error</title>").build());

    assertThatThrownBy(() -> run(Configs.cloudWatch(true), "logs_fields", "{\"source\":\"/aws/ecs/api\"}",
        TestCtx.of().timeout(Duration.ofSeconds(20)))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE);
          assertThat(e.getMessage()).startsWith("CloudWatch Logs GetLogGroupFields failed: ");
        });
  }

  @Test
  void theCloudWatchTypeSendsTheSameRequestsUnderItsOwnNames() throws Exception {
    answers.put("GetLogGroupFields", b -> json("{\"logGroupFields\":[{\"name\":\"level\",\"percent\":40}]}"));
    answers.put("StartQuery", b -> json("{\"queryId\":\"q-typed\"}"));
    answers.put("GetQueryResults", b -> json("{\"status\":\"Complete\",\"results\":[" + row("error", 2) + "]}"));
    try (var cw = new BackendConnector("cloudwatch", cloud)) {
      ConnectionConfig cfg = Configs.cloudWatch(true);
      ConnectionConfig typed = new ConnectionConfig(cfg.id(), cfg.name(), "cloudwatch", cfg.env(), cfg.version(),
          cfg.config(), cfg.secretFields(), cfg.metadata());

      ToolResult fields = OutputSchema.of(cw.manifest(), "cloudwatch_logs_fields", cw.execute(Configs.call(
          "cloudwatch_logs_fields", "{\"source\":\"/aws/ecs/api\"}"), typed, secrets, TestCtx.of()));
      assertThat(TestCtx.JSON.readTree(find("GetLogGroupFields").getBody().utf8()).path("logGroupName").asString())
          .isEqualTo("/aws/ecs/api");
      assertThat(fields.content().getFirst().text()).contains("List the values of one with "
          + "cloudwatch_logs_field_values; use them in the queries of cloudwatch_logs_search.");

      ToolResult values = OutputSchema.of(cw.manifest(), "cloudwatch_logs_field_values", cw.execute(Configs.call(
          "cloudwatch_logs_field_values", "{\"field\":\"level\"}"), typed, secrets, TestCtx.of()));
      assertThat(TestCtx.JSON.readTree(find("StartQuery").getBody().utf8()).path("queryString").asString())
          .startsWith("filter ispresent(`level`)\n| stats count(*) as events by `level`");
      assertThat(values.structuredContent().path("values").toString()).isEqualTo("[{\"value\":\"error\","
          + "\"count\":2}]");
    }
  }

  @Test
  void theReadOnlyClientAndSessionPolicyAllowGetLogGroupFieldsAndStillRefuseChanges() {
    assertThat(CloudWatchBackend.SESSION_POLICY).contains("logs:GetLogGroupFields").contains("logs:Unmask");
    try (Clients clients = new Clients()) {
      CloudWatchLogsClient cw = clients.cloudWatch(Configs.cloudWatch(true), "eu-central-1", server.url("/").uri());
      assertThatThrownBy(() -> cw.deleteLogGroup(r -> r.logGroupName("/aws/ecs/api")))
          .isInstanceOf(SecurityException.class);
      assertThat(Clients.CLOUDWATCH_OPERATIONS).contains("GetLogGroupFields");
      assertThat(requests).isEmpty();
    }
  }

  private RecordedRequest find(String operation) {
    return requests.stream().filter(r -> ("Logs_20140328." + operation).equals(r.getHeaders().get("X-Amz-Target")))
        .findFirst().orElseThrow(() -> new AssertionError("no " + operation + " in " + requests));
  }

  private static String row(String level, int events) {
    return "[{\"field\":\"level\",\"value\":\"" + level + "\"},{\"field\":\"events\",\"value\":\"" + events + "\"}]";
  }

  private static MockResponse json(String body) {
    return new MockResponse.Builder().code(200).addHeader("Content-Type", "application/x-amz-json-1.1").body(body)
        .build();
  }

  private static MockResponse error(String type, String message) {
    return new MockResponse.Builder().code(400).addHeader("Content-Type", "application/x-amz-json-1.1")
        .addHeader("x-amzn-ErrorType", type).body("{\"__type\":\"" + type + "\",\"message\":\"" + message + "\"}")
        .build();
  }
}
