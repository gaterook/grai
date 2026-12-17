package com.gaterook.connectors.prometheus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The Alertmanager connector against a real Alertmanager of the test services (profile {@code prometheus}: start it
 * with {@code scripts/test-services.sh up prometheus}, then use {@code -Pservices,prometheus-it}). Its configuration
 * (test-services/alertmanager) has two receivers with fixture webhooks and secrets and an inhibition rule. The IT posts
 * its own alerts, labelled with this run, makes and expires its own silences through the connector, and resolves and
 * expires what is left when it ends. Every tool runs as an agent calls it: classified first, then executed, a change
 * only with the payload and state its prepare gave, as after a person's approval.
 */
@Tag("prometheus-it")
class AlertmanagerIT {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final TestSecrets NO_SECRETS = new TestSecrets();
  private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  /** The label of this run's alerts and silences: runs, and other users of the server, don't meet. */
  private static final String RUN = "am-it-" + Long.toHexString(System.nanoTime());
  private static final String MINE = "gw_it_run=\\\"" + RUN + "\\\"";
  /** The fixture secrets and receiver settings of test-services/alertmanager/alertmanager.yml. */
  private static final List<String> SETTINGS = List.of("gw-alertmanager-smtp-fixture-0001",
      "gw-alertmanager-webhook-fixture-0001", "gw-alertmanager-bearer-fixture-0001", "127.0.0.1:9", "/never",
      "<secret>", "smtp", "webhook_configs", "http_config", "credentials");
  private static AlertmanagerConnector connector;
  private static ConnectionConfig cfg;
  private static URI base;

  @BeforeAll
  static void server() throws Exception {
    assumeTrue(TestServices.enabled(), "Alertmanager runs in the Compose services: scripts/test-services.sh up "
        + "prometheus, then -Pservices,prometheus-it");
    base = URI.create("http://127.0.0.1:" + TestServices.port("GW_ALERTMANAGER_PORT"));
    connector = new AlertmanagerConnector(Clock.systemUTC());
    cfg = new ConnectionConfig("conn-am-it", "it-am", "alertmanager", Env.DEV, 1,
        JSON.readTree("{\"url\": \"" + base + "\"}"), Set.of(), null);
    postAlerts(Instant.now().plus(Duration.ofHours(1)));
    // The inhibitor learns of the source alert on its own goroutine: wait until the target reads as inhibited.
    Instant until = Instant.now().plusSeconds(30);
    String last = "";
    while (Instant.now().isBefore(until)) {
      HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(base.resolve("/api/v2/alerts?filter="
          + URLEncoder.encode("gw_it_target=\"true\"", StandardCharsets.UTF_8) + "&filter="
          + URLEncoder.encode("gw_it_run=\"" + RUN + "\"", StandardCharsets.UTF_8))).build(),
          HttpResponse.BodyHandlers.ofString());
      last = r.body();
      JsonNode alerts = JSON.readTree(r.body());
      if (r.statusCode() == 200 && alerts.size() == 1 && !alerts.get(0).at("/status/inhibitedBy").isEmpty()) {
        return;
      }
      Thread.sleep(250);
    }
    throw new IllegalStateException("Alertmanager didn't show the inhibited alert within 30 s: " + last);
  }

  @AfterAll
  static void close() throws Exception {
    if (base == null) {
      return;
    }
    try {
      // Resolve this run's alerts and expire whatever silence of it is left. Alertmanager keeps the later of two
      // explicit ends unless the new one has passed by its own clock, so the end is a minute ago.
      postAlerts(Instant.now().minus(Duration.ofMinutes(1)));
      HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(base.resolve("/api/v2/silences?filter="
          + URLEncoder.encode("gw_it_run=\"" + RUN + "\"", StandardCharsets.UTF_8))).build(),
          HttpResponse.BodyHandlers.ofString());
      for (JsonNode s : JSON.readTree(r.body())) {
        if (!s.at("/status/state").asString().equals("expired")) {
          HTTP.send(HttpRequest.newBuilder(base.resolve("/api/v2/silence/" + s.path("id").asString())).DELETE()
              .build(), HttpResponse.BodyHandlers.discarding());
        }
      }
    } finally {
      connector.close();
    }
  }

  /** This run's four alerts, straight to the API: two pages, and an alert that inhibits another. */
  private static void postAlerts(Instant endsAt) throws Exception {
    ArrayNode alerts = F.arrayNode();
    alert(alerts, endsAt, "alertname", "GwItHighLatency", "severity", "page", "instance", "api-1");
    alert(alerts, endsAt, "alertname", "GwItHighLatency", "severity", "page", "instance", "api-2");
    alert(alerts, endsAt, "alertname", "GwItSource", "gw_it_source", "true");
    alert(alerts, endsAt, "alertname", "GwItTarget", "gw_it_target", "true");
    HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(base.resolve("/api/v2/alerts"))
        .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(alerts.toString()))
        .build(), HttpResponse.BodyHandlers.ofString());
    if (r.statusCode() != 200) {
      throw new IllegalStateException("Alertmanager refused the IT's alerts: " + r.statusCode() + " " + r.body());
    }
  }

  private static void alert(ArrayNode alerts, Instant endsAt, String... labels) {
    ObjectNode a = alerts.addObject();
    ObjectNode l = a.putObject("labels").put("gw_it_run", RUN);
    for (int i = 0; i + 1 < labels.length; i += 2) {
      l.put(labels[i], labels[i + 1]);
    }
    a.putObject("annotations").put("summary", "AlertmanagerIT " + labels[1]);
    a.put("startsAt", Instant.now().minus(Duration.ofMinutes(5)).toString());
    a.put("endsAt", endsAt.toString());
    a.put("generatorURL", "http://prometheus.invalid/graph?g0.expr=up");
  }

  private static PolicyView policy() {
    return new PolicyView(Env.DEV, "dev.alertmanager", F.objectNode(), TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_am_it", tool, "it-am", (ObjectNode) JSON.readTree(args), null);
  }

  private static ToolResult read(String tool, String args) throws ConnectorException {
    ToolCall c = call(tool, args);
    Classification cl = connector.classify(c, cfg, policy());
    assertThat(cl.kind()).as(cl.reason()).isEqualTo(Classification.Kind.READ);
    return connector.execute(c, cfg, NO_SECRETS, TestCtx.of());
  }

  /** {@code tool} prepared, then run with what its prepare gave, as the core runs it after an approval. */
  private static ToolResult change(String tool, String args, PreparedAction prepared) throws ConnectorException {
    return connector.execute(call(tool, args), cfg, NO_SECRETS, TestCtx.of().approved(prepared.preview().payload(),
        prepared.preparedState()));
  }

  private static PreparedAction prepare(String tool, String args) throws ConnectorException {
    ToolCall c = call(tool, args);
    Classification cl = connector.classify(c, cfg, policy());
    assertThat(cl.kind()).as(cl.reason()).isEqualTo(Classification.Kind.MUTATION);
    return connector.prepare(c, cfg, NO_SECRETS, TestCtx.of());
  }

  private static String text(ToolResult r) {
    return r.content().getFirst().text();
  }

  @Test
  void testConnectionAndHealthSeeTheRealServer() {
    TestResult t = connector.test(cfg, NO_SECRETS, TestCtx.of());
    assertThat(t.ok()).as(String.valueOf(t.error())).isTrue();
    assertThat(t.serverVersion()).isEqualTo("Alertmanager 0.35.0");
    assertThat(t.checks()).extracting(TestResult.Check::name).containsExactly("server", "receivers");
    assertThat(t.checks()).allSatisfy(c -> assertThat(c.ok()).as(c.detail()).isTrue());
    assertThat(t.checks().getFirst().detail()).isEqualTo("Alertmanager 0.35.0 · cluster disabled");
    assertThat(t.checks().get(1).detail()).isEqualTo("2 receivers");
    assertThat(connector.health(cfg, NO_SECRETS, TestCtx.of()).state()).isEqualTo(HealthResult.State.HEALTHY);
  }

  @Test
  void alertsAndGroupsAreTheServersWithTheirReceiversAndInhibitions() throws Exception {
    ToolResult r = read("alertmanager_alerts", "{\"filter\": [\"" + MINE + "\"]}");
    JsonNode alerts = r.structuredContent().path("alerts");
    assertThat(alerts).hasSize(4);
    for (JsonNode a : alerts) {
      assertThat(a.path("labels").path("gw_it_run").asString()).isEqualTo(RUN);
      assertThat(a.path("fingerprint").asString()).isNotEmpty();
      assertThat(a.path("generatorURL").asString()).isEqualTo("http://prometheus.invalid/graph?g0.expr=up");
      String name = a.path("labels").path("alertname").asString();
      assertThat(a.path("receivers")).hasToString(name.equals("GwItHighLatency") ? "[\"gw-it-pager\"]"
          : "[\"gw-it-webhook\"]");
      if (name.equals("GwItTarget")) {
        assertThat(a.path("state").asString()).isEqualTo("suppressed");
        assertThat(a.path("inhibitedBy")).hasSize(1);
      } else {
        assertThat(a.path("state").asString()).isEqualTo("active");
      }
    }
    assertThat(text(r)).contains("AlertmanagerIT GwItHighLatency", "inhibited by ");

    ToolResult notInhibited = read("alertmanager_alerts", "{\"filter\": [\"" + MINE + "\"], \"inhibited\": false, "
        + "\"receiver\": \"gw-it-.*\"}");
    assertThat(notInhibited.structuredContent().path("count").asInt()).isEqualTo(3);
    ToolResult pages = read("alertmanager_alerts", "{\"filter\": [\"" + MINE + "\", \"severity=~\\\"page|"
        + "critical\\\"\"], \"limit\": 1}");
    assertThat(pages.structuredContent().path("count").asInt()).isEqualTo(1);
    assertThat(pages.structuredContent().path("more").asBoolean()).isTrue();

    ToolResult groups = read("alertmanager_alert_groups", "{\"filter\": [\"" + MINE + "\"]}");
    JsonNode g = groups.structuredContent().path("groups");
    assertThat(g).extracting(n -> n.path("labels").path("alertname").asString())
        .containsExactlyInAnyOrder("GwItHighLatency", "GwItSource", "GwItTarget");
    for (JsonNode group : g) {
      if (group.path("labels").path("alertname").asString().equals("GwItHighLatency")) {
        assertThat(group.path("receiver").asString()).isEqualTo("gw-it-pager");
        assertThat(group.path("alerts")).hasSize(2);
      }
    }
  }

  @Test
  void theStatusAndTheReceiversCarryNoSettingOfAReceiver() throws Exception {
    ToolResult r = read("alertmanager_status", "{}");
    JsonNode s = r.structuredContent();
    assertThat(s.path("version").asString()).isEqualTo("0.35.0");
    assertThat(s.path("cluster").path("status").asString()).isEqualTo("disabled");
    assertThat(s.path("receivers")).hasToString("[\"gw-it-webhook\",\"gw-it-pager\"]");
    assertThat(Instant.parse(s.path("uptime").asString())).isBefore(Instant.now());
    String everything = text(r) + s;
    for (String setting : SETTINGS) {
      assertThat(everything).doesNotContain(setting);
    }
    // The server's own status does hold the configuration: the connector is what leaves it out.
    HttpResponse<String> raw = HTTP.send(HttpRequest.newBuilder(base.resolve("/api/v2/status")).build(),
        HttpResponse.BodyHandlers.ofString());
    assertThat(JSON.readTree(raw.body()).at("/config/original").asString()).contains("webhook_configs",
        "smtp_auth_password");
  }

  @Test
  void silencesThatCouldHideEveryAlertAreRefusedBeforeAnythingIsSent() throws Exception {
    for (String matchers : List.of("[{\"name\": \"alertname\", \"value\": \".+\", \"isRegex\": true}]",
        "[{\"name\": \"alertname\", \"value\": \".*\", \"isRegex\": true}]",
        "[{\"name\": \"gw_it_run\", \"value\": \"another-run\", \"isEqual\": false}]",
        "[{\"name\": \"gw_it_run\", \"value\": \"" + RUN + "\"}, {\"name\": \"team\", \"value\": \"\"}]")) {
      Classification cl = connector.classify(call("alertmanager_create_silence", "{\"matchers\": " + matchers
          + ", \"duration\": \"1h\", \"comment\": \"AlertmanagerIT\"}"), cfg, policy());
      assertThat(cl.kind()).as(matchers).isEqualTo(Classification.Kind.DENY);
      assertThat(cl.ruleId()).as(matchers).isEqualTo("dev.alertmanager.silence-matches-everything");
    }
    // The one refused silence a test of this run could otherwise have made: none was.
    ToolResult none = read("alertmanager_silences", "{\"filter\": [\"" + MINE + "\", \"team=\\\"\\\"\"]}");
    assertThat(none.structuredContent().path("count").asInt()).isZero();
  }

  @Test
  void aSilenceIsMadeAndExpiredOnlyAsAPersonApprovedIt() throws Exception {
    String args = "{\"matchers\": [{\"name\": \"alertname\", \"value\": \"GwItHighLatency\"}, {\"name\": "
        + "\"gw_it_run\", \"value\": \"" + RUN + "\"}], \"duration\": \"30m\", \"comment\": \"AlertmanagerIT " + RUN
        + "\", \"note\": \"Testing\"}";
    PreparedAction p = prepare("alertmanager_create_silence", args);
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().impact().getFirst().value()).isEqualTo("2: 2 active");
    assertThat(p.preview().payload().at("/body/createdBy").asString()).isEqualTo("GateRook (it-am)");

    // A payload that isn't the approved one makes nothing.
    ObjectNode tampered = ((ObjectNode) p.preview().payload()).deepCopy();
    ((ObjectNode) tampered.get("body")).put("endsAt", Instant.now().plus(Duration.ofDays(6)).toString());
    assertThatThrownBy(() -> connector.execute(call("alertmanager_create_silence", args), cfg, NO_SECRETS,
        TestCtx.of().approved(tampered, p.preparedState()))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(read("alertmanager_silences", "{\"filter\": [\"" + MINE + "\"]}").structuredContent()
        .path("count").asInt()).isZero();

    ToolResult made = change("alertmanager_create_silence", args, p);
    String id = made.structuredContent().path("silenceID").asString();
    assertThat(id).matches(AlertmanagerRead.UUID.pattern());
    // How an unknown outcome is checked: the silences with the same matchers.
    JsonNode found = read("alertmanager_silences", "{\"filter\": [\"alertname=\\\"GwItHighLatency\\\"\", \"" + MINE
        + "\"], \"state\": \"active\"}").structuredContent().path("silences");
    assertThat(found).hasSize(1);
    assertThat(found.get(0).path("id").asString()).isEqualTo(id);
    assertThat(found.get(0).path("createdBy").asString()).isEqualTo("GateRook (it-am)");
    assertThat(found.get(0).path("comment").asString()).isEqualTo("AlertmanagerIT " + RUN);
    JsonNode silenced = read("alertmanager_alerts", "{\"filter\": [\"alertname=\\\"GwItHighLatency\\\"\", \"" + MINE
        + "\"]}").structuredContent().path("alerts");
    assertThat(silenced).hasSize(2).allSatisfy(a -> {
      assertThat(a.path("state").asString()).isEqualTo("suppressed");
      assertThat(a.path("silencedBy")).hasToString("[\"" + id + "\"]");
    });

    String expire = "{\"id\": \"" + id + "\", \"note\": \"Done testing\"}";
    PreparedAction e = prepare("alertmanager_expire_silence", expire);
    assertThat(e.outcome()).as(e.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(e.preview().impact()).contains(new com.gaterook.connector.api.ActionPreview.Field(
        "Alerts it silences now", "2"));
    assertThat(e.preparedState().path("state").asString()).isEqualTo("active");
    ToolResult expired = change("alertmanager_expire_silence", expire, e);
    assertThat(expired.structuredContent().path("expired").asBoolean()).isTrue();
    JsonNode after = read("alertmanager_silences", "{\"id\": \"" + id + "\"}").structuredContent().path("silences");
    assertThat(after.get(0).path("state").asString()).isEqualTo("expired");
    assertThat(read("alertmanager_alerts", "{\"filter\": [\"alertname=\\\"GwItHighLatency\\\"\", \"" + MINE
        + "\"]}").structuredContent().path("alerts")).allSatisfy(a -> assertThat(a.path("state").asString())
        .isEqualTo("active"));
    // Expired once, it is refused before an approval is asked.
    PreparedAction again = prepare("alertmanager_expire_silence", expire);
    assertThat(again.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(again.message()).contains("already expired");
    // The approval of the expiry, used once more, runs nothing: the silence it pinned changed.
    assertThatThrownBy(() -> change("alertmanager_expire_silence", expire, e)).hasMessageContaining(
        "changed after the approval");
  }
}
