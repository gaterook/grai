package com.gaterook.connectors.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.support.PersonOnly;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class HttpConfigSchemaTest {
  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
  private static final SchemaResources SCHEMAS = SchemaResources.of(HttpConnector.class, "http");
  private static final Schema SCHEMA = REGISTRY.getSchema(SCHEMAS.load("config"));

  @Test
  void eachAuthenticationMethodRequiresOnlyItsOwnSecret() {
    for (String auth : new String[] {
        "{\"type\":\"none\"}",
        "{\"type\":\"bearer\",\"token\":\"stored-token\"}",
        "{\"type\":\"apiKeyHeader\",\"apiKey\":\"stored-key\"}",
        "{\"type\":\"apiKeyQuery\",\"apiKey\":\"stored-key\"}",
        "{\"type\":\"basic\",\"password\":\"stored-password\"}"}) {
      assertThat(SCHEMA.validate(config(auth))).as(auth).isEmpty();
    }
    for (String type : new String[] {"bearer", "apiKeyHeader", "apiKeyQuery", "basic"}) {
      assertThat(SCHEMA.validate(config("{\"type\":\"" + type + "\"}"))).as(type).isNotEmpty();
    }
  }

  @Test
  void inactiveSavedFieldsDoNotBlockAnotherAuthenticationMethod() {
    assertThat(SCHEMA.validate(config("""
        {"type":"bearer","token":"stored-token","headerName":"not a header","queryName":"old query name",
         "username":"old-user","password":"old-password","apiKey":"old-key"}"""))).isEmpty();
    assertThat(SCHEMA.validate(config("""
        {"type":"apiKeyHeader","apiKey":"stored-key","headerName":"not a header"}"""))).isNotEmpty();
    assertThat(SCHEMA.validate(config("{\"type\":\"none\",\"unknownCredential\":true}"))).isNotEmpty();
  }

  @Test
  void everySchemaIsValidJsonSchema2020() {
    Schema meta = REGISTRY.getSchema(SchemaLocation.of("https://json-schema.org/draft/2020-12/schema"));
    for (String name : List.of("config", "policy", "http_get.input", "http_get.output", "http_request.input",
        "http_graphql.input", "http_graphql.output", "http_graphql_mutation.input", "http_graphql_schema.input",
        "http_graphql_schema.output")) {
      JsonNode schema = SCHEMAS.load(name);
      assertThat(meta.validate(schema)).as(name).isEmpty();
      REGISTRY.getSchema(SchemaLocation.of("urn:http:test:" + name), schema).initializeValidators();
    }
  }

  /**
   * GraphQL paths turn POSTs into reads, so they are a decision only the person makes: an AI import can't propose
   * them and an endpoint share doesn't carry them. Agents see them, as they see the allowed paths.
   */
  @Test
  void theGraphqlPathsAreASettingOnlyThePersonMakes() {
    JsonNode schema = SCHEMAS.load("config");
    JsonNode paths = schema.at("/properties/graphqlPaths");
    assertThat(paths.path("title").asString()).isEqualTo("GraphQL paths");
    assertThat(paths.path("x-person-only").asBoolean()).isTrue();
    assertThat(paths.path("x-agent-visible").asBoolean()).isTrue();
    // No default, as the TLS pins have none: an import or a share that carries an empty list would still hold the
    // setting, and an AI that copied the default into a proposal would see it refused.
    assertThat(paths.has("default")).isFalse();
    assertThat(paths.path("x-forbidden-env").isMissingNode()).as("allowed on every environment").isTrue();
    assertThat(paths.path("description").asString()).contains("http_graphql").contains("Only you set it");
    assertThat(PersonOnly.covers(schema, "/graphqlPaths")).isTrue();
    assertThat(PersonOnly.covers(schema, "/graphqlPaths/0")).isTrue();
    assertThat(PersonOnly.templates(schema)).contains("/graphqlPaths", "/tls/caCertificates", "/tls/pins");
    assertThat(PersonOnly.covers(schema, "/allowedPaths")).as("an agent may still propose the allowed paths")
        .isFalse();
    assertThat(SCHEMA.validate(JSON.readTree("{\"baseUrls\":[\"https://api.example.test\"],\"auth\":{\"type\":"
        + "\"none\"},\"graphqlPaths\":[\"/graphql\",\"/v2/*/graphql\"]}"))).isEmpty();
  }

  @Test
  void aGraphqlPathIsAGlobUnderTheBasePath() throws Exception {
    HttpSettings s = HttpSettings.of(Fixtures.cfg("api", Env.DEV, """
        {"baseUrls":["https://api.example.test"],"auth":{"type":"none"},"graphqlPaths":["/graphql","/v2/**"]}"""));
    assertThat(s.graphqlPaths()).containsExactly("/graphql", "/v2/**");
    assertThat(HttpSettings.of(Fixtures.cfg("api", Env.DEV, """
        {"baseUrls":["https://api.example.test"],"auth":{"type":"none"}}""")).graphqlPaths()).isEmpty();
    assertThatThrownBy(() -> HttpSettings.of(Fixtures.cfg("api", Env.DEV, """
        {"baseUrls":["https://api.example.test"],"auth":{"type":"none"},"graphqlPaths":["graphql"]}""")))
        .isInstanceOf(ConnectorException.class).hasMessage("GraphQL paths: graphql must start with / and have no "
            + "control characters.");
  }

  private static JsonNode config(String auth) {
    return JSON.readTree("{\"baseUrls\":[\"https://api.example.test\"],\"auth\":" + auth + "}");
  }
}
