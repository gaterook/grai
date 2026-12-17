package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;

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
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * {@code logs_fields} and {@code logs_field_values} on Cloud Logging against fakes of Google's token server, IAM and
 * the Logging API: {@code logs.list} only without a scope filter, the names the API doesn't list read from a sample
 * of entries with the connection's scope filter, values counted in a sample with the field quoted in a presence test,
 * and the project's shared quota spent once per sample.
 */
class GcpLoggingDiscoveryTest {

  private static final String ENTRIES = """
      {"entries":[
        {"insertId":"a1","logName":"projects/acme-prod/logs/stdout","timestamp":"2026-11-22T11:59:00Z",
         "severity":"ERROR","resource":{"type":"k8s_container","labels":{"namespace_name":"app","pod_name":"api-1"}},
         "labels":{"k8s-pod/app":"api"},"jsonPayload":{"message":"payment failed","level":"error"}},
        {"insertId":"a2","logName":"projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
         "timestamp":"2026-11-22T11:58:00Z","severity":"NOTICE","resource":{"type":"gce_instance","labels":{}},
         "protoPayload":{"methodName":"v1.compute.instances.stop"}},
        {"insertId":"a3","logName":"projects/acme-prod/logs/stdout","timestamp":"2026-11-22T11:57:00Z",
         "severity":"INFO","resource":{"type":"k8s_container","labels":{"namespace_name":"app"}},
         "labels":{"k8s-pod/app":"web"},"jsonPayload":{"level":"\\u001b[1minfo"}}]}""";

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  private final Map<String, String> logging = new ConcurrentHashMap<>();
  private CloudCredentials cloud;
  private LogsConnector connector;

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        String path = request.getUrl().encodedPath();
        if (path.equals("/token")) {
          return json(200, "{\"access_token\":\"ya29.user\",\"expires_in\":3600,\"token_type\":\"Bearer\"}");
        }
        if (path.endsWith(":generateAccessToken")) {
          return json(200, "{\"accessToken\":\"ya29.impersonated-cnry\",\"expireTime\":\""
              + Instant.now().plusSeconds(900) + "\"}");
        }
        String body = logging.get(path);
        return body == null ? json(404, "{\"error\":{\"code\":404,\"message\":\"not found\"}}")
            : body.startsWith("403") ? json(403, body.substring(3)) : json(200, body);
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    Path dir = Files.createTempDirectory(Path.of("target").toAbsolutePath(), "gcp-discovery-");
    Path adc = Files.writeString(dir.resolve("adc.json"), "{\"type\":\"authorized_user\",\"client_id\":\"c.apps"
        + ".googleusercontent.com\",\"client_secret\":\"d-cnry\",\"refresh_token\":\"1//cnry-refresh\"}");
    String base = server.url("/").toString();
    cloud = new CloudCredentials(new CloudEndpoints(server.url("/token").uri(),
        base + "v1/projects/-/serviceAccounts/%s:generateAccessToken", adc, null, null, null,
        Map.of("gcp.logging", URI.create(base), "gcp.cloudresourcemanager", URI.create(base))), Clock.systemUTC());
    connector = new LogsConnector(cloud, Clock.systemUTC());
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  private static ConnectionConfig unscoped() {
    return Configs.of("dev-logs", Env.DEV, """
        {"backend":"gcp-logging","resourceNames":["projects/acme-prod","projects/acme-dev"],
         "credentials":{"source":"adc","impersonate":"gw-reader@acme-prod.iam.gserviceaccount.com"}}""");
  }

  private ToolResult run(ConnectionConfig cfg, String tool, String arguments, TestCtx ctx) throws ConnectorException {
    var call = Configs.call(tool, arguments);
    Classification c = connector.classify(call, cfg, Configs.policy(cfg.env(), TestCtx.dev()));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.READ);
    return connector.execute(call, cfg, new TestSecrets(), ctx);
  }

  private List<RecordedRequest> logging(String path) {
    return requests.stream().filter(r -> r.getUrl().encodedPath().equals(path)).toList();
  }

  @Test
  void withoutAScopeFilterLogNamesAreListedAndTheOtherNamesSampled() throws Exception {
    logging.put("/v2/projects/acme-prod/logs", "{\"logNames\":[\"projects/acme-prod/logs/stdout\","
        + "\"projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity\"]}");
    logging.put("/v2/projects/acme-dev/logs", "{\"logNames\":[\"projects/acme-dev/logs/stdout\"],"
        + "\"nextPageToken\":\"more\"}");
    logging.put("/v2/entries:list", ENTRIES);
    TestCtx ctx = TestCtx.of();

    ToolResult r = OutputSchema.fields(run(unscoped(), "logs_fields", "{\"from\":\"2026-11-22T11:00:00Z\","
        + "\"to\":\"2026-11-22T12:00:00Z\"}", ctx));

    assertThat(logging("/v2/projects/acme-prod/logs").getFirst().getUrl().queryParameter("pageSize"))
        .isEqualTo("1000");
    assertThat(logging("/v2/projects/acme-prod/logs").getFirst().getHeaders().get("Authorization"))
        .isEqualTo("Bearer ya29.impersonated-cnry");
    JsonNode list = TestCtx.JSON.readTree(logging("/v2/entries:list").getFirst().getBody().utf8());
    assertThat(list.path("resourceNames").toString()).isEqualTo("[\"projects/acme-prod\",\"projects/acme-dev\"]");
    assertThat(list.path("filter").asString()).isEqualTo("timestamp>=\"2026-11-22T11:00:00Z\"\nAND "
        + "timestamp<=\"2026-11-22T12:00:00Z\"");
    assertThat(list.path("pageSize").asInt()).isEqualTo(GcpLoggingBackend.SAMPLE_NAMES);
    assertThat(ctx.quotaKeys).as("one entries.list: one unit of the project's shared quota")
        .containsExactly("gcp:projects/acme-prod@30");
    JsonNode s = r.structuredContent();
    assertThat(s.path("names").findValuesAsString("name")).containsExactly("stdout",
        "cloudaudit.googleapis.com/activity", "k8s_container", "gce_instance", "labels.\"k8s-pod/app\"",
        "resource.labels.namespace_name", "resource.labels.pod_name", "severity", "jsonPayload.level",
        "jsonPayload.message", "protoPayload.methodName");
    assertThat(s.at("/names/0").toString()).as("listed, not sampled").isEqualTo("{\"name\":\"stdout\",\"kind\":"
        + "\"log\"}");
    assertThat(s.at("/names/2").toString()).isEqualTo("{\"name\":\"k8s_container\",\"kind\":\"resourceType\","
        + "\"count\":2}");
    assertThat(s.path("sampledEntries").asInt()).isEqualTo(3);
    assertThat(s.path("truncatedReason").asString()).as("a project had more log names").isEqualTo("limit");
    assertThat(s.path("notes").toString()).contains("doesn't list label or payload keys");
    assertThat(r.content().getFirst().text()).contains("Logs (log_id): stdout, cloudaudit.googleapis.com/activity",
        "Resource types (resource.type): k8s_container (2), gce_instance (1)");
  }

  @Test
  void aScopeFilterKeepsTheProjectsWholeLogListOutOfReach() throws Exception {
    logging.put("/v2/entries:list", ENTRIES);

    JsonNode s = OutputSchema.fields(run(Configs.gcp(), "logs_fields", "{\"match\":\"stdout\"}", TestCtx.of()
        .env(Env.PROD))).structuredContent();

    assertThat(requests).noneMatch(r -> r.getUrl().encodedPath().endsWith("/logs"));
    JsonNode list = TestCtx.JSON.readTree(logging("/v2/entries:list").getFirst().getBody().utf8());
    assertThat(list.path("filter").asString()).as("the sample is the connection's scope")
        .startsWith("(resource.type=\"k8s_container\")\nAND timestamp>=");
    assertThat(s.path("names").toString()).isEqualTo("[{\"name\":\"stdout\",\"kind\":\"log\",\"count\":2}]");
    assertThat(s.path("notes").toString()).contains("scope filter keeps the whole list out of reach");
  }

  @Test
  void aRefusedLogListFallsBackToTheSample() throws Exception {
    logging.put("/v2/projects/acme-prod/logs", "403{\"error\":{\"code\":403,\"message\":\"denied\"}}");
    logging.put("/v2/entries:list", ENTRIES);

    JsonNode s = OutputSchema.fields(run(unscoped(), "logs_fields", "{\"source\":\"projects/acme-prod\"}",
        TestCtx.of())).structuredContent();

    assertThat(s.at("/names/0").toString()).isEqualTo("{\"name\":\"stdout\",\"kind\":\"log\",\"count\":2}");
    assertThat(s.path("notes").toString()).contains("Listing log names was refused");
  }

  @Test
  void valuesAreCountedInASampleOfTheEntriesThatHaveTheQuotedField() throws Exception {
    logging.put("/v2/entries:list", ENTRIES);

    ToolResult r = OutputSchema.values(run(Configs.gcp(), "logs_field_values", "{\"field\":"
        + "\"labels.\\\"k8s-pod/app\\\"\",\"source\":\"projects/acme-prod\",\"from\":\"2026-11-22T11:00:00Z\","
        + "\"to\":\"2026-11-22T12:00:00Z\"}", TestCtx.of().env(Env.PROD)));

    JsonNode list = TestCtx.JSON.readTree(logging("/v2/entries:list").getFirst().getBody().utf8());
    assertThat(list.path("filter").asString()).isEqualTo("(resource.type=\"k8s_container\")\nAND "
        + "(labels.\"k8s-pod/app\":*)\nAND timestamp>=\"2026-11-22T11:00:00Z\"\nAND "
        + "timestamp<=\"2026-11-22T12:00:00Z\"");
    assertThat(list.path("pageSize").asInt()).isEqualTo(GcpLoggingBackend.SAMPLE_VALUES);
    assertThat(list.path("resourceNames").toString()).isEqualTo("[\"projects/acme-prod\"]");
    JsonNode s = r.structuredContent();
    assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"api\",\"count\":1},{\"value\":\"web\","
        + "\"count\":1}]");
    assertThat(s.path("sampledEntries").asInt()).isEqualTo(3);
    assertThat(s.path("notes").toString()).contains("a sample, not the whole range");
  }

  @Test
  void valuesOfAFieldThatNamesASecretAreMaskedLikeSearchResults() throws Exception {
    logging.put("/v2/entries:list", """
        {"entries":[
          {"insertId":"b1","logName":"projects/acme-prod/logs/stdout","timestamp":"2026-11-22T11:59:00Z",
           "resource":{"type":"k8s_container","labels":{}},"jsonPayload":{"password":"hunter2-clear","level":"info"}},
          {"insertId":"b2","logName":"projects/acme-prod/logs/stdout","timestamp":"2026-11-22T11:58:00Z",
           "resource":{"type":"k8s_container","labels":{}},"jsonPayload":{"password":"swordfish-clear","level":"warn"}}
        ]}""");
    String window = "\"source\":\"projects/acme-prod\",\"from\":\"2026-11-22T11:00:00Z\","
        + "\"to\":\"2026-11-22T12:00:00Z\"";

    ToolResult all = OutputSchema.values(run(Configs.gcp(), "logs_field_values",
        "{\"field\":\"jsonPayload.password\"," + window + "}", TestCtx.of()));
    ToolResult level = OutputSchema.values(run(Configs.gcp(), "logs_field_values",
        "{\"field\":\"jsonPayload.level\"," + window + "}", TestCtx.of()));

    assertThat(all.structuredContent().toString() + all.content().getFirst().text()).doesNotContain("hunter2", "swordfish");
    assertThat(all.structuredContent().path("values").toString()).contains("‹masked›");
    assertThat(level.structuredContent().path("values").toString()).isEqualTo("[{\"value\":\"info\",\"count\":1},"
        + "{\"value\":\"warn\",\"count\":1}]");
  }

  @Test
  void aFieldEveryEntryHasNeedsNoPresenceTestAndValuesAreSanitized() throws Exception {
    logging.put("/v2/entries:list", ENTRIES);

    JsonNode severity = OutputSchema.values(run(unscoped(), "logs_field_values", "{\"field\":\"severity\"}",
        TestCtx.of())).structuredContent();
    assertThat(TestCtx.JSON.readTree(logging("/v2/entries:list").getFirst().getBody().utf8()).path("filter")
        .asString()).startsWith("timestamp>=");
    assertThat(severity.path("values").findValuesAsString("value")).containsExactly("ERROR", "INFO", "NOTICE");

    JsonNode level = OutputSchema.values(run(unscoped(), "logs_field_values", "{\"field\":\"jsonPayload.level\"}",
        TestCtx.of())).structuredContent();
    assertThat(level.path("values").findValuesAsString("value")).hasSize(2)
        .noneMatch(v -> v.contains("\u001b")).anyMatch(v -> v.contains("info"));
  }

  @Test
  void theCloudLoggingTypeSendsTheSameRequestsUnderItsOwnNames() throws Exception {
    logging.put("/v2/entries:list", ENTRIES);
    try (var gcp = new BackendConnector("gcp-logging", cloud)) {
      ConnectionConfig cfg = Configs.gcp();
      ConnectionConfig typed = new ConnectionConfig(cfg.id(), cfg.name(), "gcp-logging", cfg.env(), cfg.version(),
          cfg.config(), cfg.secretFields(), cfg.metadata());

      ToolResult names = OutputSchema.of(gcp.manifest(), "gcp_logging_fields", gcp.execute(Configs.call(
          "gcp_logging_fields", "{}"), typed, new TestSecrets(), TestCtx.of().env(Env.PROD)));
      assertThat(names.structuredContent().path("backend").asString()).isEqualTo("gcp-logging");
      assertThat(names.content().getFirst().text()).contains("List the values of one with gcp_logging_field_values; "
          + "use them in the queries of gcp_logging_search.");

      ToolResult values = OutputSchema.of(gcp.manifest(), "gcp_logging_field_values", gcp.execute(Configs.call(
          "gcp_logging_field_values", "{\"field\":\"resource.type\"}"), typed, new TestSecrets(),
          TestCtx.of().env(Env.PROD)));
      JsonNode last = TestCtx.JSON.readTree(logging("/v2/entries:list").getLast().getBody().utf8());
      assertThat(last.path("filter").asString()).as("every entry has a resource type: no presence test")
          .startsWith("(resource.type=\"k8s_container\")\nAND timestamp>=");
      assertThat(values.structuredContent().path("values").toString()).isEqualTo("[{\"value\":\"k8s_container\","
          + "\"count\":2},{\"value\":\"gce_instance\",\"count\":1}]");
    }
  }

  private static MockResponse json(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").body(body).build();
  }
}
