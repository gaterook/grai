package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;

/**
 * {@code logs_fields} and {@code logs_field_values} checked without I/O ({@link Discovery}): the connection's sources
 * only, every name validated for its backend's language, the ranges and counts bounded, and the approval preview and
 * payload. A refusal is a DENY with its rule, as for a search.
 */
class DiscoveryTest {

  private static final Instant NOW = Instant.parse("2026-11-22T12:00:00Z");
  private static final String W1 = "5b2f8c1e-0a3d-4e6f-9b7a-1c2d3e4f5a6b";
  private static final String W2 = "7c3a9d2f-1b4e-4f7a-8c9b-2d3e4f5a6b7c";
  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());
  private final LogsConnector connector = new LogsConnector(cloud, Clock.fixed(NOW, ZoneOffset.UTC));

  @AfterEach
  void close() {
    connector.close();
    cloud.close();
  }

  private static ConnectionConfig azure() {
    return new ConnectionConfig("c-az", "az-logs", "logs", Env.DEV, 1, TestCtx.JSON.readTree("""
        {"backend":"azure-monitor","tenantId":"6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
         "credentials":{"source":"clientSecret","clientId":"0a1b2c3d-1111-4222-8333-444455556666"},
         "workspaces":["%s"]}""".formatted(W1)), Set.of("/credentials/clientSecret"), null);
  }

  private static ConnectionConfig fullSearch() {
    return Configs.of("search", Env.DEV, """
        {"backend":"opensearch","url":"http://127.0.0.1:9200","auth":{"mode":"none"}}""");
  }

  private static ConnectionConfig backend(String name) {
    return switch (name) {
      case "loki" -> Configs.loki("http://127.0.0.1:3100");
      case "gcp" -> Configs.gcp();
      case "cloudwatch" -> Configs.cloudWatch(true);
      case "opensearch" -> Configs.openSearch("http://127.0.0.1:9200");
      case "fullsearch" -> fullSearch();
      default -> azure();
    };
  }

  private Classification classify(ConnectionConfig cfg, String tool, String arguments) {
    return classify(cfg, tool, arguments, TestCtx.dev());
  }

  private Classification classify(ConnectionConfig cfg, String tool, String arguments, Limits limits) {
    return connector.classify(Configs.call(tool, arguments), cfg, Configs.policy(cfg.env(), limits));
  }

  @ParameterizedTest(name = "{0} {1} {2} → {3}")
  @CsvSource(delimiter = ';', quoteCharacter = '~', textBlock = """
      loki       ; logs_fields       ; {}                                                       ; READ
      loki       ; logs_fields       ; {"query":"{app=\\"api\\"}","match":"pod"}                ; READ
      loki       ; logs_field_values ; {"field":"pod","query":"{app=\\"api\\"}"}                ; READ
      loki       ; logs_fields       ; {"source":"anything"}                                    ; source_not_allowed
      loki       ; logs_fields       ; {"query":"app=api"}                                      ; discovery_argument
      loki       ; logs_fields       ; {"table":"AppTraces"}                                    ; discovery_argument
      loki       ; logs_field_values ; {"field":"app/../../ready"}                              ; discovery_name
      loki       ; logs_field_values ; {"field":"9lives"}                                       ; discovery_name
      loki       ; logs_field_values ; {}                                                       ; discovery_name
      cloudwatch ; logs_fields       ; {}                                                       ; READ
      cloudwatch ; logs_fields       ; {"source":"/aws/ecs/worker"}                             ; READ
      cloudwatch ; logs_fields       ; {"source":"/aws/rds/billing"}                            ; source_not_allowed
      cloudwatch ; logs_fields       ; {"query":"{app=\\"api\\"}"}                              ; discovery_argument
      cloudwatch ; logs_field_values ; {"field":"@logStream"}                                   ; READ
      cloudwatch ; logs_field_values ; {"field":"kubernetes.pod_name","source":"/aws/ecs/api"}  ; READ
      cloudwatch ; logs_field_values ; {"field":"level` | source '/aws/rds/billing"}            ; discovery_name
      cloudwatch ; logs_field_values ; {"field":"x | SOURCE '/aws/rds/billing'"}                ; discovery_name
      cloudwatch ; logs_field_values ; {"field":"unmask"}                                       ; discovery_name
      cloudwatch ; logs_field_values ; {"field":"line\\nbreak"}                                 ; discovery_name
      gcp        ; logs_fields       ; {"source":"projects/acme-prod"}                          ; READ
      gcp        ; logs_fields       ; {"source":"projects/acme-billing"}                       ; source_not_allowed
      gcp        ; logs_field_values ; {"field":"resource.labels.namespace_name"}               ; READ
      gcp        ; logs_field_values ; {"field":"labels.\\"k8s-pod/app\\""}                     ; READ
      gcp        ; logs_field_values ; {"field":"labels.k8s-pod/app"}                           ; discovery_name
      gcp        ; logs_field_values ; {"field":"secrets.value"}                                ; discovery_name
      gcp        ; logs_field_values ; {"field":"jsonPayload.\\"unclosed"}                      ; discovery_name
      azure      ; logs_fields       ; {}                                                       ; READ
      azure      ; logs_fields       ; {"table":"AppTraces","source":"%W1%"}                    ; READ
      azure      ; logs_fields       ; {"source":"%W2%"}                                        ; source_not_allowed
      azure      ; logs_fields       ; {"table":"AppTraces | union workspace('x').T"}           ; discovery_name
      azure      ; logs_field_values ; {"table":"AppTraces","field":"SeverityLevel"}            ; READ
      azure      ; logs_field_values ; {"table":"AppTraces","field":"customDimensions.Region"}  ; READ
      azure      ; logs_field_values ; {"table":"AppTraces","field":"x') | union app('y"}       ; discovery_name
      azure      ; logs_field_values ; {"field":"SeverityLevel"}                                ; discovery_argument
      opensearch ; logs_fields       ; {"source":"logs-app-*"}                                  ; READ
      opensearch ; logs_fields       ; {"source":"secrets-db"}                                  ; source_not_allowed
      opensearch ; logs_field_values ; {"field":"log.level"}                                    ; READ
      opensearch ; logs_field_values ; {"field":"log.*"}                                        ; discovery_name
      fullsearch ; logs_fields       ; {"source":"products,orders-2026.*"}                      ; READ
      fullsearch ; logs_fields       ; {"source":"../_cluster/settings?x"}                      ; source_not_allowed
      fullsearch ; logs_fields       ; {"source":"-logs"}                                       ; source_not_allowed
      """)
  void callsAreCheckedAgainstTheConnectionAndTheLanguage(String backend, String tool, String arguments,
      String expected) {
    ConnectionConfig cfg = backend(backend);
    Classification c = classify(cfg, tool, arguments.replace("%W1%", W1).replace("%W2%", W2));
    if (expected.equals("READ")) {
      assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.READ);
    } else {
      assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(c.reason()).isEqualTo(cfg.env().id() + ".logs." + expected);
      assertThat(c.reason()).isNotBlank();
    }
  }

  @Test
  void rangesAndCountsAreBoundedAndTheAnswerSaysSo() throws Exception {
    ConnectionConfig loki = backend("loki");
    assertThat(classify(loki, "logs_fields", "{\"from\":\"-8d\"}").ruleId()).isEqualTo("dev.logs.range");
    assertThat(classify(loki, "logs_fields", "{\"from\":\"-7d\"}").kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify(loki, "logs_field_values", "{\"field\":\"app\",\"from\":\"-25h\"}").reason())
        .contains("at most 24 h");
    assertThat(classify(loki, "logs_fields", "{\"from\":\"-2h\"}", TestCtx.withRange(TestCtx.dev(),
        Duration.ofHours(1))).ruleId()).as("the environment's range applies too").isEqualTo("dev.logs.range");
    assertThat(classify(loki, "logs_fields", "{\"from\":\"now\",\"to\":\"-1h\"}").ruleId()).isEqualTo("dev.logs.range");
    assertThat(classify(loki, "logs_fields", "{\"from\":\"1761136200\"}").ruleId()).isEqualTo("dev.logs.range");

    Discovery names = Discovery.of(Configs.call("logs_fields", "{\"limit\":5000}"), Settings.parse(loki), "logs",
        Env.DEV, TestCtx.dev(), NOW);
    assertThat(names.limit()).isEqualTo(Discovery.MAX_NAMES);
    assertThat(names.notes()).containsExactly("limit lowered to 1000, the most logs_fields returns");
    assertThat(names.from()).as("the last hour by default").isEqualTo(NOW.minus(Duration.ofHours(1)));
    Discovery prod = Discovery.of(Configs.call("logs_fields", "{\"limit\":500}"), Settings.parse(loki), "logs",
        Env.PROD, TestCtx.prod(), NOW);
    assertThat(prod.limit()).isEqualTo(200);
    assertThat(prod.notes()).containsExactly("limit lowered to 200 by the prod policy");
    Discovery values = Discovery.of(Configs.call("logs_field_values", "{\"field\":\"app\"}"), Settings.parse(loki),
        "logs", Env.DEV, TestCtx.dev(), NOW);
    assertThat(values.limit()).isEqualTo(Discovery.DEFAULT_VALUES);

    Discovery insights = Discovery.of(Configs.call("logs_field_values", "{\"field\":\"level\"}"),
        Settings.parse(backend("cloudwatch")), "logs", Env.DEV, TestCtx.dev(), NOW);
    assertThat(insights.from()).as("a billed Logs Insights query reads 15 minutes by default")
        .isEqualTo(NOW.minus(Duration.ofMinutes(15)));
  }

  /** A dedicated type's refusals, hints and notes name its own tools, never the Logs connector's. */
  @Test
  void aDedicatedTypesMessagesNameItsOwnTools() throws Exception {
    try (var loki = new BackendConnector("loki", cloud, Clock.fixed(NOW, ZoneOffset.UTC));
        var azure = new BackendConnector("azure-monitor", cloud, Clock.fixed(NOW, ZoneOffset.UTC))) {
      ConnectionConfig lokiCfg = typed("loki", backend("loki"));
      Classification range = loki.classify(Configs.call("loki_labels", "{\"from\":\"-8d\"}"), lokiCfg,
          Configs.policy(Env.DEV, TestCtx.dev()));
      assertThat(range.reason()).startsWith("loki_labels reads at most 7 days at once");
      Classification name = loki.classify(Configs.call("loki_label_values", "{\"field\":\"a/b\"}"), lokiCfg,
          Configs.policy(Env.DEV, TestCtx.dev()));
      assertThat(name.ruleId()).isEqualTo("dev.logs.discovery_name");
      assertThat(name.hint()).isEqualTo("loki_labels lists the names this connection has.");
      Discovery many = Discovery.of(Configs.call("logs_field_values", "{\"field\":\"app\",\"limit\":500}"),
          Settings.parse(lokiCfg), "loki", Env.DEV, TestCtx.dev(), NOW);
      assertThat(many.notes()).containsExactly("limit lowered to 100, the most loki_label_values returns");

      ConnectionConfig azureCfg = typed("azure-monitor", azure());
      Classification table = azure.classify(Configs.call("azure_logs_field_values", "{\"field\":\"Level\"}"),
          azureCfg, Configs.policy(Env.DEV, TestCtx.dev()));
      assertThat(table.hint()).isEqualTo("azure_logs_fields without table lists the tables.");
      assertThat(azure.describeAction(Configs.call("azure_logs_fields", "{}"), azureCfg).text())
          .startsWith("azure_logs_fields · az-logs (Azure Monitor Logs");
    }
  }

  private static ConnectionConfig typed(String type, ConnectionConfig cfg) {
    return new ConnectionConfig(cfg.id(), cfg.name(), type, cfg.env(), cfg.version(), cfg.config(),
        cfg.secretFields(), cfg.metadata());
  }

  @Test
  void theApprovalPreviewShowsTheRequestAsItRunsAndThePayloadRunsOnlyItsOwnTool() throws Exception {
    ConnectionConfig cw = backend("cloudwatch");
    ActionPreview preview = connector.describeAction(Configs.call("logs_field_values",
        "{\"field\":\"level\",\"from\":\"-30m\",\"limit\":5}"), cw);
    assertThat(preview.text()).contains("log groups: /aws/ecs/api, /aws/ecs/worker")
        .contains("filter ispresent(`level`)\n| stats count(*) as events by `level`\n| sort events desc\n| limit 6")
        .contains("range: 2026-11-22T11:30:00Z → 2026-11-22T12:00:00Z (30 min) · limit 5");
    JsonNode payload = preview.payload();
    assertThat(payload.path("tool").asString()).isEqualTo("logs_field_values");
    assertThat(payload.at("/arguments/from").asString()).as("absolute times").isEqualTo("2026-11-22T11:30:00Z");
    assertThat(payload.at("/arguments/field").asString()).isEqualTo("level");

    ActionPreview kql = connector.describeAction(Configs.call("logs_field_values",
        "{\"table\":\"by\",\"field\":\"customDimensions.Region\",\"from\":\"-1h\"}"), azure());
    assertThat(kql.text()).contains("query: ['by']\n| where TimeGenerated between (datetime(2026-11-22T11:00:00"
        + ".0000000Z) .. datetime(2026-11-22T12:00:00.0000000Z))\n| summarize count_ = count() by Value = tostring("
        + "['customDimensions']['Region'])\n| top 21 by count_ desc");

    // An approval of one discovery tool can't run the other.
    assertThatThrownBy(() -> connector.execute(Configs.call("logs_fields", "{}"), cw, new TestSecrets(),
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
  }

  @Test
  void namesAreQuotedForEachLanguage() {
    assertThat(LogQl.label("service_name")).isEqualTo("service_name");
    assertThatThrownBy(() -> LogQl.label("a/b")).isInstanceOf(IllegalArgumentException.class);
    assertThat(LogQl.selector(" {app=\"api\"} ")).isEqualTo("{app=\"api\"}");
    assertThatThrownBy(() -> LogQl.selector("{app=\"api\"}\n| line_format \"x\"")).isInstanceOf(
        IllegalArgumentException.class);

    assertThat(InsightsQuery.field("@logStream")).isEqualTo("`@logStream`");
    assertThat(InsightsQuery.field("request id")).isEqualTo("`request id`");
    assertThatThrownBy(() -> InsightsQuery.field("a`b")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> InsightsQuery.field("a​b")).as("invisible").isInstanceOf(
        IllegalArgumentException.class);

    assertThat(KqlQuery.entity("by")).isEqualTo("['by']");
    assertThat(KqlQuery.column("customDimensions.Region")).isEqualTo("['customDimensions']['Region']");
    assertThat(KqlQuery.quote("it's\\")).isEqualTo("['it\\'s\\\\']");
    assertThatThrownBy(() -> KqlQuery.entity("App Traces")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> KqlQuery.column("customDimensions.a'b")).isInstanceOf(IllegalArgumentException.class);

    GcpLoggingFilter.FieldPath path = GcpLoggingFilter.path("labels.\"k8s-pod/app\"");
    assertThat(path.segments()).containsExactly("labels", "k8s-pod/app");
    assertThat(path.filter()).isEqualTo("labels.\"k8s-pod/app\"");
    assertThat(GcpLoggingFilter.path("jsonPayload.\"say \\\"hi\\\"\"").filter())
        .isEqualTo("jsonPayload.\"say \\\"hi\\\"\"");
    assertThat(GcpLoggingBackend.presence(GcpLoggingFilter.path("severity"))).as("every entry has it").isEmpty();
    assertThat(GcpLoggingBackend.presence(path)).isEqualTo("labels.\"k8s-pod/app\":*");
    assertThatThrownBy(() -> GcpLoggingFilter.path("labels.\"a\"b")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> GcpLoggingFilter.path("jsonPayload.")).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void theConnectorRefusesAToolItDoesntHave() {
    assertThatThrownBy(() -> connector.execute(Configs.call("logs_field_names", "{}"), backend("loki"),
        new TestSecrets(), TestCtx.of())).hasMessageContaining("has no tool logs_field_names");
    assertThat(Discovery.Tool.of("logs_fields")).isEqualTo(Discovery.Tool.FIELDS);
    assertThat(Discovery.Tool.of("logs_field_values")).isEqualTo(Discovery.Tool.VALUES);
  }
}
