package com.gaterook.connectors.dynamodb;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The connection form and the tool schemas: valid JSON Schema 2020-12, and what they accept is what the code accepts. */
class ConfigSchemaTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
  private static final SchemaResources SCHEMAS = SchemaResources.of(DynamoDbConnector.class, "dynamodb");

  @Test
  void everySchemaIsValidJsonSchema2020() {
    Schema meta = REGISTRY.getSchema(SchemaLocation.of("https://json-schema.org/draft/2020-12/schema"));
    for (String name : List.of("config", "dynamodb_list_tables.input", "dynamodb_describe_table.input",
        "dynamodb_query.input", "dynamodb_scan.input", "dynamodb_partiql.input", "dynamodb_execute.input",
        "dynamodb_batch_write.input")) {
      JsonNode schema = SCHEMAS.load(name);
      assertThat(meta.validate(schema)).as(name).isEmpty();
      REGISTRY.getSchema(SchemaLocation.of("urn:dynamodb:test:" + name), schema).initializeValidators();
    }
  }

  @Test
  void theLocalEndpointIsOnlyForDevAndOnlyThePersonSetsIt() {
    JsonNode endpoint = SCHEMAS.load("config").at("/properties/advanced/properties/endpoint");
    assertThat(endpoint.path("title").asString()).isEqualTo("Local endpoint");
    assertThat(endpoint.path("x-person-only").asBoolean()).isTrue();
    assertThat(endpoint.path("x-forbidden-env").toString()).isEqualTo("[\"stage\",\"prod\"]");
    assertThat(endpoint.has("default")).as("no value is allowed on stage or prod").isFalse();
  }

  @Test
  void theEndpointPatternAcceptsWhatTheConnectionAccepts() {
    Schema config = REGISTRY.getSchema(SCHEMAS.load("config"));
    for (String endpoint : List.of("http://localhost:8000", "http://localhost:8000/", "https://localhost:4566",
        "http://127.0.0.1:1", "http://127.0.0.1:65535", "http://[::1]:8000", "http://localhost", "http://localhost:0",
        "http://localhost:65536", "http://localhost:99999", "http://127.0.0.2:8000", "http://10.0.0.5:8000",
        "http://localhost.:8000", "http://dynamodb-local:8000", "http://localhost:8000/x", "http://localhost:8000?x",
        "http://user@localhost:8000", "ftp://localhost:8000", "https://dynamodb.eu-central-1.amazonaws.com")) {
      boolean schema = config.validate(JSON.readTree("{\"region\": \"eu-central-1\", \"credentials\": {\"source\": "
          + "\"accessKey\", \"accessKeyId\": \"AKIAIOSFODNN7EXAMPLE\", \"secretAccessKey\": \"k\"}, \"advanced\": "
          + "{\"endpoint\": \"" + endpoint + "\"}}")).isEmpty();
      boolean code;
      try {
        code = DynamoSettings.localEndpoint(endpoint, Env.DEV) != null;
      } catch (ConnectorException e) {
        code = false;
      }
      assertThat(schema).as(endpoint).isEqualTo(code);
    }
  }
}
