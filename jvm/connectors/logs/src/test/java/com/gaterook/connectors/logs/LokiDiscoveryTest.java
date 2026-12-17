package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.IOException;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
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
import tools.jackson.databind.node.ArrayNode;

/**
 * {@code logs_fields} and {@code logs_field_values} on Loki against a fake of its label APIs: the exact requests
 * (path, range, selector, tenant), a label name only ever in the path as a label name, and the answer sanitized and
 * cut to the call's limits.
 */
class LokiDiscoveryTest {

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  private final Map<String, String> answers = new ConcurrentHashMap<>();
  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());
  private final LogsConnector connector = new LogsConnector(cloud, Clock.systemUTC());
  private final TestSecrets secrets = new TestSecrets().with("/auth/secret", "loki-token-cnry");
  private ConnectionConfig cfg;

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        String body = answers.get(request.getUrl().encodedPath());
        if (body == null) {
          return new MockResponse.Builder().code(404).body("404 page not found\n").build();
        }
        if (body.startsWith("!")) {
          return new MockResponse.Builder().code(400).body(body.substring(1)).build();
        }
        return new MockResponse.Builder().code(200).addHeader("Content-Type", "application/json").body(body).build();
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    cfg = Configs.loki(server.url("/").toString());
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  private ToolResult run(String tool, String arguments, TestCtx ctx) throws ConnectorException {
    var call = Configs.call(tool, arguments);
    Classification c = connector.classify(call, cfg, Configs.policy(Env.DEV, ctx.limits()));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.READ);
    return connector.execute(call, cfg, secrets, ctx);
  }

  private static String data(List<String> values) {
    ArrayNode a = TestCtx.JSON.createArrayNode();
    values.forEach(a::add);
    return "{\"status\":\"success\",\"data\":" + a + "}";
  }

  @Test
  void labelNamesAreTheTenantsInTheRangeNarrowedByTheSelector() throws Exception {
    answers.put("/loki/api/v1/labels", data(List.of("app", "pod", "service_name")));

    ToolResult r = OutputSchema.fields(run("logs_fields", "{\"query\":\" {app=\\\"api\\\"} \",\"from\":"
        + "\"2026-11-22T11:00:00Z\",\"to\":\"2026-11-22T12:00:00Z\"}", TestCtx.of()));

    RecordedRequest sent = requests.getFirst();
    assertThat(sent.getUrl().encodedPath()).isEqualTo("/loki/api/v1/labels");
    assertThat(sent.getUrl().queryParameter("start")).isEqualTo("1795345200000000000");
    assertThat(sent.getUrl().queryParameter("end")).isEqualTo("1795348800000000000");
    assertThat(sent.getUrl().queryParameter("query")).isEqualTo("{app=\"api\"}");
    assertThat(sent.getHeaders().get("X-Scope-OrgID")).as("the connection's tenant, never the agent's")
        .isEqualTo("team-a");
    assertThat(sent.getHeaders().get("Authorization")).isEqualTo("Bearer loki-token-cnry");
    JsonNode s = r.structuredContent();
    assertThat(s.path("backend").asString()).isEqualTo("loki");
    assertThat(s.path("supported").asBoolean()).isTrue();
    assertThat(s.path("names").toString()).isEqualTo("[{\"name\":\"app\",\"kind\":\"label\"},{\"name\":\"pod\","
        + "\"kind\":\"label\"},{\"name\":\"service_name\",\"kind\":\"label\"}]");
    assertThat(s.path("from").asString()).isEqualTo("2026-11-22T11:00:00Z");
    assertThat(s.path("truncated").asBoolean()).isFalse();
    assertThat(r.content().getFirst().text()).startsWith("3 label names on app-logs (Loki) · 2026-11-22T11:00:00Z → "
        + "2026-11-22T12:00:00Z\napp, pod, service_name\nList the values of one with logs_field_values; use them "
        + "in the queries of logs_search.");
  }

  @Test
  void matchKeepsTheNamesThatContainItIgnoringCase() throws Exception {
    answers.put("/loki/api/v1/labels", data(List.of("app", "k8s_pod_name", "POD", "service_name")));

    JsonNode s = OutputSchema.fields(run("logs_fields", "{\"match\":\"pod\"}", TestCtx.of())).structuredContent();

    assertThat(s.path("names").findValuesAsString("name")).containsExactly("k8s_pod_name", "POD");
    assertThat(requests.getFirst().getUrl().queryParameter("query")).as("match never reaches Loki").isNull();
  }

  @Test
  void aLabelsValuesComeFromItsPathAndArentCounted() throws Exception {
    answers.put("/loki/api/v1/label/pod/values", data(List.of("api-1", "api-2")));

    ToolResult r = OutputSchema.values(run("logs_field_values", "{\"field\":\"pod\",\"query\":\"{app=\\\"api\\\"}\"}",
        TestCtx.of()));

    assertThat(requests.getFirst().getUrl().encodedPath()).isEqualTo("/loki/api/v1/label/pod/values");
    assertThat(requests.getFirst().getUrl().queryParameter("query")).isEqualTo("{app=\"api\"}");
    JsonNode s = r.structuredContent();
    assertThat(s.path("field").asString()).isEqualTo("pod");
    assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"api-1\"},{\"value\":\"api-2\"}]");
    assertThat(s.path("counted").asBoolean()).isFalse();
    assertThat(s.path("notes").toString()).contains("doesn't count label values");
  }

  @Test
  void aNameThatIsntALabelNeverReachesLoki() {
    var call = Configs.call("logs_field_values", "{\"field\":\"x/../../../ready\"}");
    assertThat(connector.classify(call, cfg, Configs.policy(Env.DEV, TestCtx.dev())).ruleId())
        .isEqualTo("dev.logs.discovery_name");
    assertThatThrownBy(() -> connector.execute(call, cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThat(requests).isEmpty();
  }

  @Test
  void valuesAreLogContentSanitizedAndCutToTheLimits() throws Exception {
    answers.put("/loki/api/v1/label/msg/values", data(List.of("\u001b[31mred\u001b[0m", "x".repeat(9_000), "a",
        "b", "c", "d")));

    ToolResult r = OutputSchema.values(run("logs_field_values", "{\"field\":\"msg\",\"limit\":4}", TestCtx.of()));

    JsonNode s = r.structuredContent();
    List<String> values = s.path("values").findValuesAsString("value");
    assertThat(values).hasSize(4);
    assertThat(values.getFirst()).doesNotContain("\u001b").contains("red");
    assertThat(values.get(1)).hasSize(8 * 1024).endsWith("…");
    assertThat(s.path("truncatedReason").asString()).isEqualTo("limit");
    assertThat(r.truncated()).isTrue();
    assertThat(r.truncatedReason()).isEqualTo("row_limit");
    assertThat(r.content().getFirst().text()).contains("More values exist than these 4.");
  }

  @Test
  void theResponseSizeCutsWholeValuesAndSaysSo() throws Exception {
    List<String> long300 = java.util.stream.IntStream.range(0, 30).mapToObj(i -> i + "-" + "v".repeat(300)).toList();
    answers.put("/loki/api/v1/label/msg/values", data(long300));
    Limits small = new Limits(1_000, 1_000, 8 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, 8 * 1024,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);

    ToolResult r = OutputSchema.values(run("logs_field_values", "{\"field\":\"msg\",\"limit\":30}",
        TestCtx.of().with(small)));

    JsonNode s = r.structuredContent();
    assertThat(s.path("count").asInt()).isBetween(1, 10);
    assertThat(s.path("truncatedReason").asString()).isEqualTo("size");
    assertThat(r.truncatedReason()).isEqualTo("size_limit");
    assertThat(r.content().getFirst().text()).contains("The answer's size limit cut the list after");
  }

  @Test
  void theLokiTypeSendsTheSameRequestsUnderItsOwnNames() throws Exception {
    answers.put("/loki/api/v1/labels", data(List.of("app", "pod")));
    answers.put("/loki/api/v1/label/pod/values", data(List.of("api-1")));
    try (var loki = new BackendConnector("loki", cloud)) {
      ConnectionConfig typed = new ConnectionConfig(cfg.id(), cfg.name(), "loki", cfg.env(), cfg.version(),
          cfg.config(), cfg.secretFields(), cfg.metadata());
      var labelsCall = Configs.call("loki_labels", "{\"query\":\"{app=\\\"api\\\"}\"}");
      assertThat(loki.classify(labelsCall, typed, Configs.policy(Env.DEV, TestCtx.dev())).kind())
          .isEqualTo(Classification.Kind.READ);
      ToolResult labels = OutputSchema.of(loki.manifest(), "loki_labels", loki.execute(labelsCall, typed, secrets,
          TestCtx.of()));
      assertThat(requests.getFirst().getUrl().encodedPath()).isEqualTo("/loki/api/v1/labels");
      assertThat(requests.getFirst().getUrl().queryParameter("query")).isEqualTo("{app=\"api\"}");
      assertThat(labels.content().getFirst().text()).contains("List the values of one with loki_label_values; use "
          + "them in the queries of loki_search.");

      ToolResult values = OutputSchema.of(loki.manifest(), "loki_label_values", loki.execute(Configs.call(
          "loki_label_values", "{\"field\":\"pod\"}"), typed, secrets, TestCtx.of()));
      assertThat(requests.get(1).getUrl().encodedPath()).isEqualTo("/loki/api/v1/label/pod/values");
      assertThat(values.structuredContent().path("values").toString()).isEqualTo("[{\"value\":\"api-1\"}]");
      assertThat(values.structuredContent().path("backend").asString()).isEqualTo("loki");
    }
  }

  @Test
  void lokisOwnWordsReachTheAgent() {
    answers.put("/loki/api/v1/labels", "!parse error at line 1, col 2: syntax error: unexpected IDENTIFIER");

    assertThatThrownBy(() -> run("logs_fields", "{\"query\":\"{app}\"}", TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).startsWith("Loki refused reading label names: parse error");
        });
  }
}
