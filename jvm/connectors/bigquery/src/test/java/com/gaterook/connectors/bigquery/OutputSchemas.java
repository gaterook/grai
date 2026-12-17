package com.gaterook.connectors.bigquery;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Every answer of a read tool the tests see must match the {@code outputSchema} the tool publishes. */
final class OutputSchemas {

  private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
  private static final SchemaResources SCHEMAS = SchemaResources.of(BigQueryConnector.class, "bigquery");

  private OutputSchemas() {}

  private static Schema schema(String tool) {
    return REGISTRY.getSchema(SchemaLocation.of("urn:mcp-gateway:" + tool + ".output"),
        SCHEMAS.load(tool + ".output"));
  }

  /** A JSON answer: its structured content keeps to the schema, and it says the same as text. */
  static ToolResult json(String tool, ToolResult r) {
    JsonNode s = r.structuredContent();
    assertThat(s).as("structuredContent").isNotNull();
    assertThat(schema(tool).validate(s)).as(s.toString()).isEmpty();
    assertThat(r.content()).as("the same answer as text").isNotEmpty();
    assertThat(r.isError()).isFalse();
    return r;
  }

  /**
   * A table answer: the structured content the core makes of it keeps to the schema. The core (ResultLimiter) keeps
   * the connector's facts and adds the columns, their types, the rows, their count, whether they were cut and why,
   * the time, what was masked and the next cursor; this builds the same here.
   */
  static ToolResult table(String tool, ToolResult r) {
    assertThat(r.table()).as("a table").isNotNull();
    ObjectNode s = JsonNodeFactory.instance.objectNode();
    if (r.structuredContent() instanceof ObjectNode facts) {
      s.setAll(facts.deepCopy());
    }
    ArrayNode columns = s.putArray("columns");
    ArrayNode types = s.putArray("types");
    for (ToolResult.Column c : r.table().columns()) {
      columns.add(c.name());
      types.add(c.type() == null ? "" : c.type());
    }
    s.set("rows", r.table().rows().deepCopy());
    s.put("rowCount", r.table().rows().size());
    s.put("truncated", r.truncated());
    if (r.truncated()) {
      s.put("truncatedReason", r.truncatedReason());
    }
    s.put("elapsedMs", 12);
    s.putArray("masked");
    if (r.table().nextCursor() != null) {
      s.put("nextCursor", r.table().nextCursor());
    }
    assertThat(schema(tool).validate(s)).as(s.toString()).isEmpty();
    assertThat(r.isError()).isFalse();
    return r;
  }
}
