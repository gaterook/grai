package com.gaterook.connectors.neo4j;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/** The tools of the Neo4j connector (docs/neo4j.md). */
final class Neo4jTools {

  static final String SCHEMA = "neo4j_schema";
  static final String QUERY = "neo4j_query";
  static final String EXPLAIN = "neo4j_explain";
  static final String ROUTINES = "neo4j_list_routines";
  static final String EXECUTE = "neo4j_execute";

  private Neo4jTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, SCHEMA, "Show the graph's schema", "Labels, relationship types, property keys, indexes and "
            + "constraints of the connection's database; optionally which labels connect through which types.",
            ResultShape.JSON, false),
        read(schemas, QUERY, "Run a Cypher read", "One Cypher read with $parameters, run in a READ transaction after "
            + "Neo4j's EXPLAIN calls it read only. Nodes, relationships, paths, temporal and spatial values come back "
            + "as JSON.", ResultShape.TABLE, false),
        read(schemas, EXPLAIN, "Explain a Cypher statement", "Neo4j's plan of one Cypher statement with "
            + "$parameters, from EXPLAIN in a READ transaction: nothing runs, so a write's plan shows too. The "
            + "operators with estimated rows, the indexes, labels and relationship types the plan uses, Neo4j's "
            + "notifications and totals. profile runs a read that neo4j_query would run, with PROFILE in a READ "
            + "transaction, and adds rows, db hits and page cache hits per operator; its rows are discarded.",
            ResultShape.JSON, true),
        read(schemas, ROUTINES, "List executable procedures or functions",
            "List procedure names and modes, or function names and categories, visible to the current database user.",
            ResultShape.TABLE, false),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(EXECUTE)
            .title("Change the graph (needs approval)")
            .description("One Cypher write with $parameters. You approve the exact statement with Neo4j's plan of it; "
                + "it runs once, in one transaction, and reports what it changed.")
            .inputSchema(schemas.load(EXECUTE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build());
  }

  /** @param output whether the tool publishes {@code <name>.output.schema.json} */
  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description,
      ResultShape shape, boolean output) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .outputSchema(output ? schemas.load(name + ".output") : null)
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(shape)
        .build();
  }
}
