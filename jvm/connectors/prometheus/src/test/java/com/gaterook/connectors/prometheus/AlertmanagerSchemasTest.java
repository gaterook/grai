package com.gaterook.connectors.prometheus;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connectors.support.PersonOnly;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Alertmanager's form, its policy section and the tools' inputs take what the connector reads, and refuse the rest. */
class AlertmanagerSchemasTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
  private static final SchemaResources SCHEMAS = SchemaResources.of(AlertmanagerConnector.class, "alertmanager");

  private static boolean valid(Schema schema, String json) {
    return schema.validate(JSON.readTree(json)).isEmpty();
  }

  @Test
  void theFormTakesTheUrlOneTenantEachSignInAndItsLimits() {
    Schema config = REGISTRY.getSchema(SCHEMAS.load("config"));
    for (String ok : List.of(
        "{\"url\": \"https://alertmanager.example.com\"}",
        "{\"url\": \"https://mimir.example.com/alertmanager\", \"tenant\": \"team-a\", \"auth\": {\"mode\": \"basic\", "
            + "\"username\": \"reader\", \"secret\": \"stored\"}}",
        "{\"url\": \"http://127.0.0.1:9093\", \"auth\": {\"mode\": \"bearer\", \"secret\": \"stored\"}, "
            + "\"advanced\": {\"maxAlerts\": 200, \"maxResponseMb\": 8}}",
        "{\"url\": \"https://alertmanager.example.com\", \"caCertificate\": \"-----BEGIN CERTIFICATE-----\"}")) {
      assertThat(config.validate(JSON.readTree(ok))).as(ok).isEmpty();
    }
    for (String bad : List.of("{}",
        "{\"url\": \"https://alertmanager.example.com/?x=1\"}",
        "{\"url\": \"https://reader:pw@alertmanager.example.com\"}",
        "{\"url\": \"https://alertmanager.example.com\", \"tenant\": \"team-a|team-b\"}",
        "{\"url\": \"https://alertmanager.example.com\", \"auth\": {\"mode\": \"bearer\"}}",
        "{\"url\": \"https://alertmanager.example.com\", \"advanced\": {\"maxSeries\": 10}}",
        "{\"url\": \"https://alertmanager.example.com\", \"advanced\": {\"maxAlerts\": 0}}",
        "{\"url\": \"https://alertmanager.example.com\", \"createdBy\": \"me\"}")) {
      assertThat(config.validate(JSON.readTree(bad))).as(bad).isNotEmpty();
    }
    JsonNode schema = SCHEMAS.load("config");
    for (JsonNode branch : schema.at("/properties/auth/allOf")) {
      assertThat(branch.at("/then/properties/secret/writeOnly").asBoolean()).isTrue();
      assertThat(branch.at("/then/properties/secret/x-gateway-secret").asString()).isEqualTo("value");
    }
    assertThat(PersonOnly.templates(schema)).isEmpty();
    assertThat(schema.path("x-card").path("description").asString()).isEqualTo(AlertmanagerConnector.DESCRIPTION);
  }

  @Test
  void thePolicyBoundsSilencesAndOnlyEverGetsStricter() {
    JsonNode policy = SCHEMAS.load("policy");
    assertThat(policy.path("x-policy-section").asString()).isEqualTo("alertmanager");
    assertThat(policy.at("/properties/maxSilenceHours/default").asInt()).isEqualTo(24);
    assertThat(policy.at("/properties/maxSilenceHours/maximum").asInt()).isEqualTo(168);
    assertThat(policy.at("/properties/maxSilenceHours/x-stricter").asString()).isEqualTo("min");
    assertThat(policy.at("/properties/requiredMatchers/default")).isEmpty();
    assertThat(policy.at("/properties/requiredMatchers/x-stricter").asString()).isEqualTo("union");
    Schema schema = REGISTRY.getSchema(policy);
    for (String ok : List.of("{}", "{\"maxSilenceHours\": 1}", "{\"maxSilenceHours\": 168}",
        "{\"requiredMatchers\": [\"env=\\\"dev\\\"\", \"team=~\\\"a|b\\\"\", \"msg!=\\\"say \\\\\\\"hi\\\\\\\"\\\"\"]}",
        "{\"requiredMatchers\": []}")) {
      assertThat(schema.validate(JSON.readTree(ok))).as(ok).isEmpty();
    }
    for (String bad : List.of("{\"maxSilenceHours\": 0}", "{\"maxSilenceHours\": 169}",
        "{\"requiredMatchers\": [\"env=dev\"]}", "{\"requiredMatchers\": [\"service.name=\\\"x\\\"\"]}",
        "{\"requiredMatchers\": [\"env=\\\"dev\\\"\", \"env=\\\"dev\\\"\"]}", "{\"maxSilences\": 3}")) {
      assertThat(schema.validate(JSON.readTree(bad))).as(bad).isNotEmpty();
    }
    // What the schema takes, GateRook reads as the same matcher.
    assertThat(Matchers.parse("msg!=\"say \\\"hi\\\"\"")).isEqualTo(new Matchers.Matcher("msg", "say \"hi\"", false,
        false));
  }

  @Test
  void theToolsTakeTheirDocumentedArgumentsAndNothingElse() {
    Map<String, String> ok = Map.of(
        "alertmanager_alerts", "{\"connection\": \"a\", \"filter\": [\"alertname=\\\"X\\\"\"], \"receiver\": \"t.*\", "
            + "\"active\": true, \"silenced\": false, \"inhibited\": true, \"unprocessed\": false, \"limit\": 10}",
        "alertmanager_alert_groups", "{\"connection\": \"a\", \"filter\": [\"alertname=\\\"X\\\"\"], "
            + "\"receiver\": \"t.*\", \"active\": true, \"silenced\": false, \"inhibited\": true, \"limit\": 10}",
        "alertmanager_silences", "{\"connection\": \"a\", \"filter\": [\"alertname=\\\"X\\\"\"], \"state\": "
            + "\"active\", \"limit\": 5}",
        "alertmanager_status", "{\"connection\": \"a\"}",
        "alertmanager_create_silence", "{\"connection\": \"a\", \"matchers\": [{\"name\": \"alertname\", \"value\": "
            + "\"X\", \"isRegex\": false, \"isEqual\": true}], \"duration\": \"2h\", \"startsAt\": "
            + "\"2026-11-22T10:00:00Z\", \"comment\": \"c\", \"note\": \"why\"}",
        "alertmanager_expire_silence", "{\"connection\": \"a\", \"id\": \"5f3c7a1e-2b4d-4c6e-8f10-9a2b3c4d5e6f\", "
            + "\"note\": \"why\"}");
    try (AlertmanagerConnector connector = new AlertmanagerConnector(Clock.systemUTC())) {
      for (ToolDefinition t : connector.manifest().tools()) {
        Schema input = REGISTRY.getSchema(t.inputSchema());
        assertThat(valid(input, ok.get(t.name()))).as(t.name()).isTrue();
        String extra = ok.get(t.name()).replaceFirst("\\{", "{\"createdBy\": \"x\", ");
        assertThat(valid(input, extra)).as(t.name() + " with an unknown argument").isFalse();
      }
    }
    Schema create = REGISTRY.getSchema(SCHEMAS.load("alertmanager_create_silence.input"));
    for (String bad : List.of("{\"connection\": \"a\", \"matchers\": [], \"duration\": \"1h\", \"comment\": \"c\"}",
        "{\"connection\": \"a\", \"matchers\": [{\"name\": \"a\", \"value\": \"b\"}], \"duration\": \"1h\"}",
        "{\"connection\": \"a\", \"matchers\": [{\"value\": \"b\"}], \"duration\": \"1h\", \"comment\": \"c\"}",
        "{\"connection\": \"a\", \"matchers\": [{\"name\": \"a.b\", \"value\": \"b\"}], \"comment\": \"c\"}",
        "{\"connection\": \"a\", \"matchers\": [{\"name\": \"a\", \"value\": \"b\", \"createdBy\": \"x\"}], "
            + "\"comment\": \"c\"}",
        "{\"connection\": \"a\", \"matchers\": [{\"name\": \"a\", \"value\": \"b\"}], \"comment\": \"c\", \"note\": \""
            + "n".repeat(501) + "\"}")) {
      assertThat(valid(create, bad)).as(bad).isFalse();
    }
    Schema expire = REGISTRY.getSchema(SCHEMAS.load("alertmanager_expire_silence.input"));
    assertThat(valid(expire, "{\"connection\": \"a\", \"id\": \"../status\"}")).isFalse();
    assertThat(valid(expire, "{\"connection\": \"a\"}")).isFalse();
  }
}
