package com.gaterook.connectors.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.TemplateKind;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;

class HttpConnectorTest {

  private final HttpConnector connector = new HttpConnector();

  @Test
  void manifestIsTheCatalogCard() {
    ConnectorManifest m = connector.manifest();

    assertThat(m.id()).isEqualTo("http");
    assertThat(m.kind()).isEqualTo(ConnectorManifest.Kind.BUILT_IN);
    assertThat(m.name()).isEqualTo("HTTP API");
    assertThat(m.group()).isEqualTo("HTTP and MCP");
    assertThat(m.icon()).isEqualTo("globe");
    assertThat(m.configSchema().path("type").asString()).isEqualTo("object");
    assertThat(m.policySchema()).isNotNull();
    // 1 MB in every environment; Limits › Max response size still caps it (prod 256 KB by default).
    assertThat(m.policySchema().at("/properties/maxResponseKb/default").asInt()).isEqualTo(1_024);
    assertThat(m.policySchema().at("/properties/maxResponseKb/x-env-default").isMissingNode()).isTrue();
  }

  @Test
  void publishesTheToolsOfTheKit() {
    List<ToolDefinition> tools = connector.manifest().tools();

    assertThat(tools).extracting(ToolDefinition::name)
        .containsExactly("http_get", "http_request", "http_graphql", "http_graphql_mutation", "http_graphql_schema");
    assertTool(tools.get(0), "http_get", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertTool(tools.get(1), "http_request", Nature.MIXED, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(2), "http_graphql", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertTool(tools.get(3), "http_graphql_mutation", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(4), "http_graphql_schema", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
  }

  /**
   * The GraphQL tools follow the module's rules: titles that aren't their names, explicit annotations, the risk of
   * {@code http_get} for the reads and of {@code http_request} for the mutation, closed inputs with the connection
   * placeholder, a note on the tool that waits for approval and nowhere else, and names of the family.
   */
  @Test
  void theGraphqlToolsKeepTheModulesRules() {
    List<ToolDefinition> tools = connector.manifest().tools();
    ToolDefinition get = tools.get(0);
    ToolDefinition request = tools.get(1);
    for (ToolDefinition t : tools.subList(2, 5)) {
      assertThat(t.name()).matches("^http_[a-z0-9_]{1,59}$");
      assertThat(t.title()).as(t.name()).isNotBlank().isNotEqualTo(t.name());
      assertThat(t.description()).as(t.name()).isNotBlank();
      assertThat(t.annotations().readOnlyHint()).as(t.name()).isNotNull();
      assertThat(t.annotations().destructiveHint()).as(t.name()).isNotNull();
      assertThat(t.annotations().idempotentHint()).as(t.name()).isNotNull();
      assertThat(t.annotations().openWorldHint()).as(t.name()).isTrue();
      assertThat(t.risk()).as(t.name()).isEqualTo(t.mutating() ? request.risk() : get.risk());
      assertThat(t.inputSchema().path("type").asString()).isEqualTo("object");
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection"))
          .isEqualTo(JsonNodeFactory.instance.objectNode().put("type", "string"));
      assertThat(t.inputSchema().has("oneOf") || t.inputSchema().has("anyOf")).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/note").isMissingNode()).as(t.name()).isEqualTo(!t.mutating());
    }
    ToolDefinition mutation = tools.get(3);
    assertThat(mutation.annotations().destructiveHint()).isTrue();
    assertThat(mutation.readOnlyModeAllowed()).isFalse();
    assertThat(mutation.inputSchema().at("/properties/note").toString()).isEqualTo("{\"type\":\"string\","
        + "\"maxLength\":500,\"description\":\"Why you need this change. Shown to the approver as unverified.\"}");
    assertThat(tools.get(2).annotations()).isEqualTo(get.annotations());
    assertThat(tools.get(4).annotations()).isEqualTo(get.annotations());
    assertThat(request.description()).contains("http_graphql reads queries without approval");
  }

  private static void assertTool(ToolDefinition t, String name, Nature nature, Mode dev, Mode prod, boolean output) {
    assertThat(t.name()).isEqualTo(name);
    assertThat(t.nature()).as(name).isEqualTo(nature);
    assertThat(t.defaultMode()).as(name + " dev/stage mode").isEqualTo(dev);
    assertThat(t.prodDefaultMode()).as(name + " prod mode").isEqualTo(prod);
    assertThat(t.outputSchema() != null).as(name + " outputSchema").isEqualTo(output);
    assertThat(t.inputSchema().at("/properties/connection/type").asString()).as(name).isEqualTo("string");
    assertThat(t.inputSchema().at("/required").toString()).as(name).contains("\"connection\"");
    assertThat(t.annotations().readOnlyHint()).as(name + " readOnlyHint").isEqualTo(nature == Nature.READ);
  }

  @Test
  void anUnusableConfigurationIsDeniedAndNeverSent() {
    ToolCall call = new ToolCall("tc_1", "http_get", "billing-api", JsonNodeFactory.instance.objectNode(), null);
    ConnectionConfig cfg = new ConnectionConfig("c1", "billing-api", "http", Env.DEV, 1,
        JsonNodeFactory.instance.objectNode(), Set.of(), null);

    Classification c = connector.classify(call, cfg, new PolicyView(Env.DEV, "dev.http", null, null));

    assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).isEqualTo("dev.http.invalid-config");
    assertThatThrownBy(() -> connector.execute(call, cfg, null, null))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThat(connector.test(cfg, null, null).ok()).isFalse();
  }

  @Test
  void offersTheOpenApiTemplateKindForItsOwnConnections() {
    assertThat(connector.templateKinds()).extracting(TemplateKind::kind).containsExactly("openapi");
    assertThat(connector.templateKinds().getFirst().connectionTypes()).containsExactly("http");
    assertThat(connector.openApiImporter().kind()).isEqualTo("openapi");
  }

  @Test
  void describesWhereRequestsMayGoWithoutASecret() throws Exception {
    ConnectionConfig cfg = Fixtures.cfg("billing-api", Env.STAGE, """
        {"baseUrls":["https://billing.stage.acme.dev/v1"],"auth":{"type":"bearer"},
         "allowedPaths":["/invoices/**"],"mutatingGetPaths":["/export/run"]}""");

    var d = connector.describe(cfg, null, null, null).orElseThrow();

    assertThat(d.path("baseUrls").toString()).isEqualTo("[\"https://billing.stage.acme.dev/v1\"]");
    assertThat(d.path("allowedPaths").toString()).isEqualTo("[\"/invoices/**\"]");
    assertThat(d.path("mutatingGetPaths").toString()).isEqualTo("[\"/export/run\"]");
    assertThat(d.path("graphqlPaths").toString()).isEqualTo("[]");
    assertThat(d.path("auth").asString()).isEqualTo("bearer");
    assertThat(d.path("followRedirects").asString()).isEqualTo("off");
    assertThat(d.path("note").asString()).contains("none is declared, a person adds them");

    ConnectionConfig graphql = Fixtures.cfg("billing-api", Env.STAGE, """
        {"baseUrls":["https://billing.stage.acme.dev/v1"],"auth":{"type":"bearer"},"graphqlPaths":["/graphql"]}""");
    var g = connector.describe(graphql, null, null, null).orElseThrow();
    assertThat(g.path("graphqlPaths").toString()).isEqualTo("[\"/graphql\"]");
    assertThat(g.path("note").asString()).contains("http_graphql reads a query").doesNotContain("none is declared");
  }
}
