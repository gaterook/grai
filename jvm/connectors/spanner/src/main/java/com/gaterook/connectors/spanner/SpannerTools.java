package com.gaterook.connectors.spanner;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/** The tools of the Spanner connector (docs/spanner.md). */
final class SpannerTools {

  static final String LIST_TABLES = "spanner_list_tables";
  static final String DESCRIBE_TABLE = "spanner_describe_table";
  static final String EXPLAIN = "spanner_explain";
  static final String QUERY = "spanner_query";
  static final String EXECUTE = "spanner_execute";

  static final String BATCH = "spanner_batch_dml";

  private SpannerTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, LIST_TABLES, "List Spanner tables", "Tables and views of the database, with their schema, kind "
            + "and the parent an interleaved table belongs to.", ResultShape.JSON, false),
        read(schemas, DESCRIBE_TABLE, "Describe a Spanner table", "Columns with their types, the primary key, "
            + "indexes, the interleaving parent and, where the credentials may read it, the table's DDL.",
            ResultShape.JSON, false),
        read(schemas, EXPLAIN, "Explain a Spanner query", "The plan of one query, as spanner_query takes it: its "
            + "operators, table and index scans, distributed unions and rows, with the plan itself. mode plan (the "
            + "default) runs nothing; mode profile runs the query in a read-only transaction and returns its "
            + "statistics, not its rows.", ResultShape.JSON, true),
        read(schemas, QUERY, "Run a Spanner query", "One GoogleSQL or PostgreSQL-dialect query, run in a read-only "
            + "transaction in which Spanner refuses every change. Pages with nextCursor at the first page's snapshot; "
            + "add ORDER BY for stable pages.", ResultShape.TABLE, false),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(EXECUTE)
            .title("Change data or schema (needs approval)")
            .description("One INSERT, UPDATE or DELETE, committed in its own transaction, or one schema change "
                + "(CREATE, ALTER, DROP). You approve the exact text.")
            .inputSchema(schemas.load(EXECUTE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(BATCH).title("Execute a DML batch").description("Run up to 100 DML statements in one "
            + "Spanner transaction after approving the exact ordered statements and parameters.")
            .inputSchema(schemas.load(BATCH + ".input")).annotations(Annotations.write(true)).nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL).resultShape(ResultShape.JSON).build());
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
