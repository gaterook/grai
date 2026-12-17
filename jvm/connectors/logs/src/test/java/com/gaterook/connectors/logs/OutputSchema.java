package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import tools.jackson.databind.JsonNode;

/** Every answer the tests see must match the {@code outputSchema} the tools publish (report 07 §3.3, §8). */
final class OutputSchema {

  private static final Schema SCHEMA = schema("logs.output");
  private static final Schema FIELDS = schema("logs_fields.output");
  private static final Schema VALUES = schema("logs_field_values.output");

  private OutputSchema() {}

  static ToolResult valid(ToolResult r) {
    valid(r.structuredContent());
    assertThat(r.content()).as("the same answer as text").isNotEmpty();
    return r;
  }

  static JsonNode valid(JsonNode structured) {
    assertThat(SCHEMA.validate(structured)).as(structured.toString()).isEmpty();
    return structured;
  }

  /** An answer of {@code logs_fields}. */
  static ToolResult fields(ToolResult r) {
    assertThat(FIELDS.validate(r.structuredContent())).as(r.structuredContent().toString()).isEmpty();
    assertThat(r.content()).as("the same answer as text").isNotEmpty();
    return r;
  }

  /** An answer of {@code logs_field_values}. */
  static ToolResult values(ToolResult r) {
    assertThat(VALUES.validate(r.structuredContent())).as(r.structuredContent().toString()).isEmpty();
    assertThat(r.content()).as("the same answer as text").isNotEmpty();
    return r;
  }

  /** An answer of {@code tool} as its connector type publishes it: that tool's own, narrower outputSchema. */
  static ToolResult of(ConnectorManifest manifest, String tool, ToolResult r) {
    JsonNode schema = manifest.tools().stream().filter(t -> t.name().equals(tool)).findFirst()
        .orElseThrow(() -> new AssertionError(manifest.id() + " has no tool " + tool)).outputSchema();
    assertThat(SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12).getSchema(schema)
        .validate(r.structuredContent())).as(tool + ": " + r.structuredContent()).isEmpty();
    assertThat(r.content()).as("the same answer as text").isNotEmpty();
    return r;
  }

  private static Schema schema(String name) {
    return SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
        .getSchema(SchemaLocation.of("urn:mcp-gateway:" + name), SchemaResources.of(LogsConnector.class, "logs")
            .load(name));
  }
}
