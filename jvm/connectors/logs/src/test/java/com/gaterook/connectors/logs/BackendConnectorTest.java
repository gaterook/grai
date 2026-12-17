package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

class BackendConnectorTest {

  @Test
  void eachServicePublishesItsOwnToolsAndOpenSearchIsADatabase() {
    try (var cloud = cloud(); var legacy = new LogsConnector(cloud)) {
      Map<String, List<String>> names = Map.of(
          "gcp-logging", List.of("gcp_logging_search", "gcp_logging_tail", "gcp_logging_fields",
              "gcp_logging_field_values", "gcp_logging_context"),
          "loki", List.of("loki_search", "loki_tail", "loki_labels", "loki_label_values", "loki_context", "loki_patterns"),
          "cloudwatch", List.of("cloudwatch_logs_search", "cloudwatch_logs_tail", "cloudwatch_logs_fields",
              "cloudwatch_logs_field_values", "cloudwatch_logs_context", "cloudwatch_logs_patterns"),
          "opensearch", List.of("opensearch_indices", "opensearch_query", "opensearch_request", "opensearch_fields",
              "opensearch_field_values"));
      for (var entry : names.entrySet()) {
        try (var connector = new BackendConnector(entry.getKey(), cloud)) {
          var manifest = connector.manifest();
          assertThat(manifest.id()).isEqualTo(entry.getKey());
          assertThat(manifest.tools()).extracting(ToolDefinition::name).containsExactlyElementsOf(entry.getValue());
          assertThat(manifest.configSchema().path("x-variants").isMissingNode()).isTrue();
          assertThat(manifest.configSchema().path("x-legacy").isMissingNode()).isTrue();
          assertThat(manifest.configSchema().at("/properties/backend/const").asString()).isEqualTo(entry.getKey());
          assertThat(manifest.configSchema().path("x-project-selection").isMissingNode())
              .isEqualTo(!entry.getKey().equals("gcp-logging"));
          if (entry.getKey().equals("opensearch")) {
            assertThat(manifest.group()).isEqualTo("Databases");
            assertThat(manifest.policySchema()).isNull();
            assertThat(manifest.configSchema().path("properties").propertyNames())
                .doesNotContain("resourceNames", "indices", "scopeQuery", "advanced", "timestampField");
            for (ToolDefinition tool : manifest.tools()) {
              if (!tool.name().endsWith("_fields") && !tool.name().endsWith("_field_values")) {
                // The REST tools are the Logs connector's own; the discovery tools are OpenSearch's adaptation.
                assertThat(legacy.manifest().tools().stream().filter(t -> t.name().equals(tool.name())).findFirst())
                    .contains(tool);
              }
              assertThat(tool.description()).doesNotContain("log-only", "Log-only", "scopeQuery", "log configuration");
              assertThat(tool.inputSchema().toString()).doesNotContain("log-only", "logs_search", "logs_tail");
            }
          } else {
            assertThat(manifest.group()).isEqualTo("Logs");
            assertThat(manifest.policySchema().path("x-policy-section").asString()).isEqualTo("logs");
          }
        }
      }
      assertThat(legacy.manifest().configSchema().path("x-legacy").asBoolean()).isTrue();
    }
  }

  @Test
  void searchToolsRemainAvailableWithAStoredUsernameReference() {
    try (var cloud = cloud()) {
      for (String type : List.of("opensearch", "elasticsearch")) {
        try (var connector = new BackendConnector(type, cloud)) {
          ConnectionConfig cfg = typed(type, Configs.of("search", Env.DEV, """
              {"backend":"%s","url":"https://search.example.test","apiAccess":"full",
               "auth":{"mode":"basic","username":{"$secret":"sec_search_user"},
                       "secret":{"$secret":"sec_search_password"}}}""".formatted(type),
              "/auth/username", "/auth/secret"));
          assertThat(connector.previewTools(cfg)).extracting(ToolDefinition::name)
              .containsExactly(type + "_indices", type + "_query", type + "_request", type + "_fields",
                  type + "_field_values");
          for (ToolDefinition tool : connector.manifest().tools()) {
            assertThat(connector.supportsTool(tool.name(), cfg)).as(tool.name()).isTrue();
          }
          // Credentials are resolved only for calls; availability must not weaken runtime validation.
          assertThat(connector.classify(Configs.call(type + "_query", "{\"path\":\"/\"}"), cfg,
              Configs.policy(Env.DEV, TestCtx.dev())).kind()).isEqualTo(Classification.Kind.DENY);
        }
      }
    }
  }

  @Test
  void openSearchDescriptionContainsOnlyDatabaseCapabilities() throws Exception {
    try (var cloud = cloud(); var connector = new BackendConnector("opensearch", cloud)) {
      ConnectionConfig cfg = typed("opensearch", Configs.of("search", Env.DEV, """
          {"backend":"opensearch","url":"https://search.example.test","auth":{"mode":"none"}}"""));
      JsonNode details = connector.describe(cfg, new TestSecrets(), TestCtx.of(), null).orElseThrow();
      assertThat(details.path("language").asString()).isEqualTo("OpenSearch REST / JSON Query DSL");
      assertThat(details.toString()).contains("opensearch_indices", "opensearch_query", "opensearch_request")
          .doesNotContain("logs_search", "logs_tail", "scopeQuery", "timestampField", "tailWaitsUpToSeconds", "sources");
    }
  }

  @Test
  void schemaRequiresOnlyItsServiceCredentialsAndRejectsBackendChanges() {
    try (var cloud = cloud()) {
      Map<String, String> configurations = Map.of(
          "gcp-logging", """
              {"backend":"gcp-logging","credentials":{"source":"adc"},"resourceNames":["projects/example-prod"]}""",
          "loki", """
              {"backend":"loki","url":"https://logs.example.test","auth":{"mode":"none"}}""",
          "cloudwatch", """
              {"backend":"cloudwatch","region":"eu-central-1","logGroups":["/app/api"],"credentials":{"source":"profile","profile":"example-dev"}}""",
          "opensearch", """
              {"backend":"opensearch","url":"https://search.example.test","auth":{"mode":"basic","username":"reader","secret":"test-secret"}}""");
      for (var entry : configurations.entrySet()) {
        try (var connector = new BackendConnector(entry.getKey(), cloud)) {
          var validator = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
              .getSchema(connector.manifest().configSchema());
          ObjectNode config = (ObjectNode) TestCtx.JSON.readTree(entry.getValue());
          assertThat(validator.validate(config)).as(entry.getKey()).isEmpty();
          config.put("backend", "another-backend");
          assertThat(validator.validate(config)).isNotEmpty();
        }
      }
      try (var connector = new BackendConnector("gcp-logging", cloud)) {
        var validator = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
            .getSchema(connector.manifest().configSchema());
        ObjectNode config = (ObjectNode) TestCtx.JSON.readTree(configurations.get("gcp-logging"));
        ((ObjectNode) config.path("credentials")).put("source", "serviceAccountKey");
        assertThat(validator.validate(config)).isNotEmpty();
      }
    }
  }

  @Test
  void descriptionsAndLegacyPreviewsAreSpecificToTheSelectedService() {
    try (var cloud = cloud(); var legacy = new LogsConnector(cloud)) {
      var preview = legacy.previewTools(Configs.gcp());
      assertThat(preview).extracting(ToolDefinition::name).containsExactly("logs_search", "logs_tail", "logs_fields",
          "logs_field_values", "logs_context");
      for (ToolDefinition tool : preview) {
        assertThat(tool.description()).contains("Google Cloud Logging").doesNotContain("OpenSearch", "Loki", "CloudWatch");
        assertThat(tool.inputSchema().toString()).doesNotContain("OpenSearch", "Loki", "CloudWatch");
        assertThat(tool.outputSchema().at("/properties/backend/const").asString()).isEqualTo("gcp-logging");
      }
      // The GCP connector's own preview is built from the legacy search and tail: it has no discovery tool to name.
      for (ToolDefinition tool : preview.subList(0, 2)) {
        assertThat(tool.description()).doesNotContain("logs_fields", "gcp_logging_fields");
      }
      for (String type : List.of("gcp-logging", "loki", "cloudwatch")) {
        try (var connector = new BackendConnector(type, cloud)) {
          for (ToolDefinition tool : connector.manifest().tools()) {
            assertThat(tool.outputSchema().at("/properties/backend/const").asString()).isEqualTo(type);
            if (tool.name().equals(LogsTools.searchName(type)) || tool.name().equals(LogsTools.tailName(type))) {
              assertThat(tool.description()).contains(DiscoveryTools.fieldsName(type) + " and "
                  + DiscoveryTools.valuesName(type));
              assertThat(tool.description()).contains(tool.name())
                  .doesNotContain("opensearch", "call logs_search again", "to logs_tail");
            }
          }
        }
      }
    }
  }

  /** Each dedicated type's family prefix (reserved by the catalog) and the words that name its product. */
  private static final Map<String, String> PREFIX = Map.of("gcp-logging", "gcp_logging_", "loki", "loki_",
      "cloudwatch", "cloudwatch_logs_", "azure-monitor", "azure_logs_", "opensearch", "opensearch_",
      "elasticsearch", "elasticsearch_");
  private static final Map<String, List<String>> PRODUCT = Map.of(
      "gcp-logging", List.of("Google", "Cloud Logging", "GCP", "Logs Explorer"),
      "loki", List.of("Loki", "LogQL"),
      "cloudwatch", List.of("CloudWatch", "Logs Insights", "AWS"),
      "azure-monitor", List.of("Azure", "Log Analytics", "Application Insights", "KQL"),
      "opensearch", List.of("OpenSearch"),
      "elasticsearch", List.of("Elasticsearch"));

  /**
   * Categories supply no shared tool set: each dedicated type publishes the discovery operations under its own family's
   * names, every tool of it starts with that family's prefix, and no text or schema description of its discovery tools
   * names another product or the Logs connector's tools. The Logs connector keeps its own names and generic text, and
   * its setup previews show only the chosen backend.
   */
  @Test
  void eachTypePublishesItsOwnDiscoveryToolsUnderItsPrefixAboutItsOwnProduct() {
    Map<String, List<String>> discovery = Map.of(
        "gcp-logging", List.of("gcp_logging_fields", "gcp_logging_field_values"),
        "loki", List.of("loki_labels", "loki_label_values"),
        "cloudwatch", List.of("cloudwatch_logs_fields", "cloudwatch_logs_field_values"),
        "azure-monitor", List.of("azure_logs_fields", "azure_logs_field_values"),
        "opensearch", List.of("opensearch_fields", "opensearch_field_values"),
        "elasticsearch", List.of("elasticsearch_fields", "elasticsearch_field_values"));
    try (var cloud = cloud(); var legacy = new LogsConnector(cloud)) {
      for (var entry : discovery.entrySet()) {
        String type = entry.getKey();
        try (var connector = new BackendConnector(type, cloud)) {
          List<ToolDefinition> tools = connector.manifest().tools();
          assertThat(tools).extracting(ToolDefinition::name).allSatisfy(name -> assertThat(name).as(type)
              .matches("^[a-z][a-z0-9_]{0,63}$").startsWith(PREFIX.get(type)));
          List<ToolDefinition> own = tools.stream().filter(t -> entry.getValue().contains(t.name())).toList();
          assertThat(own).extracting(ToolDefinition::name).containsExactlyElementsOf(entry.getValue());
          for (ToolDefinition tool : own) {
            assertDiscoveryTool(tool, type);
            // The Logs connector's own names as whole words: cloudwatch_logs_fields holds "logs_fields".
            assertThat(text(tool)).as(tool.name()).contains(PRODUCT.get(type).getFirst())
                .doesNotContainPattern("(?<![a-z_])logs_(fields|field_values|search|tail)(?![a-z_])");
          }
          assertThat(own.get(0).inputSchema().at("/properties/table").isMissingNode())
              .as("table is Azure Monitor's alone").isEqualTo(!type.equals("azure-monitor"));
          assertThat(own.get(0).inputSchema().at("/properties/query").isMissingNode())
              .as("the stream selector is Loki's alone").isEqualTo(!type.equals("loki"));
        }
      }
      for (ToolDefinition tool : legacy.manifest().tools()) {
        if (Discovery.isTool(tool.name())) {
          assertThat(tool.description()).contains("Loki", "CloudWatch", "Cloud Logging", "Azure Monitor", "OpenSearch");
          assertThat(tool.outputSchema().at("/properties/backend/enum").size()).isEqualTo(5);
        }
      }
      for (String backend : List.of("gcp-logging", "loki", "cloudwatch", "azure-monitor", "opensearch")) {
        List<ToolDefinition> preview = legacy.previewTools(Configs.of("draft", Env.DEV, "{\"backend\":\"" + backend
            + "\"}")).stream().filter(t -> Discovery.isTool(t.name())).toList();
        assertThat(preview).extracting(ToolDefinition::name).containsExactly("logs_fields", "logs_field_values");
        preview.forEach(tool -> assertDiscoveryTool(tool, backend));
      }
      // The GCP and Azure connectors ask for their own log tools with their own type: they don't publish these.
      assertThat(legacy.previewTools(typed("gcp", Configs.gcp()))).extracting(ToolDefinition::name)
          .containsExactly("logs_search", "logs_tail");
    }
  }

  /** A discovery tool's contract, and no word of another product in its texts and schema descriptions. */
  private static void assertDiscoveryTool(ToolDefinition tool, String type) {
    assertThat(tool.title()).isNotEqualTo(tool.name());
    assertThat(tool.nature()).isEqualTo(ToolDefinition.Nature.READ);
    assertThat(tool.annotations()).isEqualTo(ToolDefinition.Annotations.read());
    assertThat(tool.defaultMode()).isEqualTo(ToolDefinition.Mode.READ_ONLY);
    assertThat(tool.prodDefaultMode()).isEqualTo(ToolDefinition.Mode.READ_ONLY);
    assertThat(tool.risk().untrustedContent()).isTrue();
    assertThat(tool.inputSchema().path("additionalProperties").asBoolean(true)).isFalse();
    assertThat(tool.inputSchema().at("/properties/connection").toString()).isEqualTo("{\"type\":\"string\"}");
    assertThat(tool.outputSchema().at("/properties/backend/const").asString()).as(tool.name()).isEqualTo(type);
    String text = text(tool);
    for (var other : PRODUCT.entrySet()) {
      if (!other.getKey().equals(type)) {
        assertThat(text).as(tool.name() + " of " + type + " names " + other.getKey())
            .doesNotContain(other.getValue().toArray(String[]::new));
      }
    }
  }

  /** The title, the description and every description of the tool's schemas. */
  private static String text(ToolDefinition tool) {
    StringBuilder out = new StringBuilder(tool.title()).append('\n').append(tool.description());
    descriptions(tool.inputSchema(), out);
    descriptions(tool.outputSchema(), out);
    return out.toString();
  }

  private static void descriptions(JsonNode schema, StringBuilder out) {
    if (schema.isObject()) {
      if (schema.path("description").isString()) {
        out.append('\n').append(schema.path("description").asString());
      }
      schema.forEach(child -> descriptions(child, out));
    } else if (schema.isArray()) {
      schema.forEach(child -> descriptions(child, out));
    }
  }

  /** A type's own name runs its operation; another type's name is refused there like any unknown tool. */
  @Test
  void aDiscoveryNameRunsOnlyOnItsOwnType() {
    try (var cloud = cloud(); var cw = new BackendConnector("cloudwatch", cloud);
        var legacy = new LogsConnector(cloud)) {
      ConnectionConfig cfg = typed("cloudwatch", Configs.cloudWatch(true));
      assertThat(cw.supportsTool("cloudwatch_logs_fields", cfg)).isTrue();
      assertThat(cw.classify(Configs.call("cloudwatch_logs_fields", "{}"), cfg, Configs.policy(Env.DEV, TestCtx.dev()))
          .kind()).isEqualTo(Classification.Kind.READ);
      for (String foreign : List.of("loki_labels", "gcp_logging_fields", "opensearch_field_values", "logs_fields",
          "logs_field_values")) {
        assertThat(cw.supportsTool(foreign, cfg)).as(foreign).isFalse();
        Classification c = cw.classify(Configs.call(foreign, "{}"), cfg, Configs.policy(Env.DEV, TestCtx.dev()));
        assertThat(c.kind()).as(foreign).isEqualTo(Classification.Kind.DENY);
        assertThat(c.ruleId()).isEqualTo("dev.logs.unsupported_tool");
        assertThatThrownBy(() -> cw.execute(Configs.call(foreign, "{}"), cfg, new TestSecrets(), TestCtx.of()))
            .isInstanceOf(ConnectorException.class).hasMessage("AWS CloudWatch has no tool " + foreign + ".");
      }
      ConnectionConfig logs = Configs.loki("http://127.0.0.1:1");
      assertThat(legacy.classify(Configs.call("loki_labels", "{}"), logs, Configs.policy(Env.DEV, TestCtx.dev()))
          .kind()).isEqualTo(Classification.Kind.DENY);
      assertThatThrownBy(() -> legacy.execute(Configs.call("loki_labels", "{}"), logs, new TestSecrets(),
          TestCtx.of())).hasMessage("The Logs connector has no tool loki_labels.");
    }
  }

  @Test
  void aliasesExecuteTheirBackendAndOnlyGeneratedContinuationGuidanceChanges() throws Exception {
    try (var server = new MockWebServer(); var cloud = cloud(); var connector = new BackendConnector("loki", cloud)) {
      server.start();
      server.enqueue(json("""
          {"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"api"},"values":[
          ["1792672198000000000","literal logs_search data"],["1792672190000000000","older"]]}]}}"""));
      ConnectionConfig cfg = typed("loki", Configs.loki(server.url("/").toString()));
      var call = Configs.call("loki_search", """
          {"query":"{app=\\"api\\"}","from":"2026-10-22T12:00:00Z","to":"2026-10-22T13:00:00Z","limit":1}""");
      assertThat(connector.classify(call, cfg, Configs.policy(Env.DEV, TestCtx.dev())).kind())
          .isEqualTo(Classification.Kind.READ);
      var result = connector.execute(call, cfg, new TestSecrets().with("/auth/secret", "example-token"), TestCtx.of());
      assertThat(server.takeRequest(1, TimeUnit.SECONDS).getUrl().encodedPath()).isEqualTo("/loki/api/v1/query_range");
      assertThat(result.structuredContent().at("/entries/0/message").asString()).isEqualTo("literal logs_search data");
      assertThat(result.content().getFirst().text()).contains("literal logs_search data", "call loki_search again");
      assertThat(SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
          .getSchema(connector.manifest().tools().getFirst().outputSchema()).validate(result.structuredContent())).isEmpty();
    }
  }

  @Test
  void approvalKeepsThePreparedTimeRangeAndRejectsAnotherOperation() throws Exception {
    Clock clock = Clock.fixed(Instant.parse("2026-10-22T12:30:00Z"), ZoneOffset.UTC);
    try (var server = new MockWebServer(); var cloud = cloud(); var connector = new BackendConnector("loki", cloud, clock)) {
      server.start();
      ConnectionConfig cfg = typed("loki", Configs.loki(server.url("/").toString()));
      var call = Configs.call("loki_search", "{\"query\":\"{app=\\\"api\\\"}\",\"from\":\"-1h\"}");
      var action = connector.describeAction(call, cfg);
      assertThat(action.text()).startsWith("loki_search · ");
      assertThat(action.payload().path("tool").asString()).isEqualTo("logs_search");
      assertThatThrownBy(() -> connector.execute(Configs.call("loki_tail", "{\"query\":\"{app=\\\"api\\\"}\"}"),
          cfg, new TestSecrets(), TestCtx.of().approved(action.payload())))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("does not match");
      assertThat(server.getRequestCount()).isZero();
      server.enqueue(json("{\"status\":\"success\",\"data\":{\"resultType\":\"streams\",\"result\":[]}}"));
      connector.execute(call, cfg, new TestSecrets().with("/auth/secret", "example-token"),
          TestCtx.of().approved(action.payload()));
      assertThat(FakeLoki.query(server.takeRequest(1, TimeUnit.SECONDS).getUrl().encodedQuery()))
          .containsEntry("start", "1792668600000000000");
    }
  }

  @Test
  void serviceCannotBeChangedToAnotherBackendOrCallItsTools() {
    try (var cloud = cloud(); var connector = new BackendConnector("gcp-logging", cloud)) {
      ConnectionConfig gcp = typed("gcp-logging", Configs.gcp());
      assertThat(connector.supportsTool("opensearch_request", gcp)).isFalse();
      assertThat(connector.supportsTool("logs_search", gcp)).isFalse();
      assertThat(connector.classify(Configs.call("opensearch_request", "{}"), gcp,
          Configs.policy(Env.DEV, TestCtx.dev())).kind()).isEqualTo(Classification.Kind.DENY);
      ConnectionConfig wrongBackend = typed("gcp-logging", Configs.openSearch("https://search.example.test"));
      assertThat(connector.supportsTool("gcp_logging_search", wrongBackend)).isFalse();
      assertThatThrownBy(() -> connector.execute(Configs.call("gcp_logging_search", "{}"), wrongBackend,
          new TestSecrets(), TestCtx.of())).isInstanceOf(ConnectorException.class).hasMessageContaining("GCP Cloud Logging");
    }
  }

  private static CloudCredentials cloud() {
    return new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());
  }

  private static ConnectionConfig typed(String type, ConnectionConfig cfg) {
    return new ConnectionConfig(cfg.id(), cfg.name(), type, cfg.env(), cfg.version(), cfg.config(), cfg.secretFields(), cfg.metadata());
  }

  private static MockResponse json(String body) {
    return new MockResponse.Builder().code(200).addHeader("Content-Type", "application/json").body(body).build();
  }
}
