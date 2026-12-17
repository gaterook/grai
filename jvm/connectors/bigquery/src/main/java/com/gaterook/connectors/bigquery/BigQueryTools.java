package com.gaterook.connectors.bigquery;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/** The tools of the BigQuery connector (docs/bigquery.md). */
final class BigQueryTools {

  static final String LIST_DATASETS = "bigquery_list_datasets";
  static final String LIST_ROUTINES = "bigquery_list_routines";
  static final String LIST_MODELS = "bigquery_list_models";
  static final String LIST_TABLES = "bigquery_list_tables";
  static final String DESCRIBE_TABLE = "bigquery_describe_table";
  static final String PREVIEW_ROWS = "bigquery_preview_rows";
  static final String DRY_RUN = "bigquery_dry_run";
  static final String QUERY = "bigquery_query";
  static final String EXECUTE = "bigquery_execute";

  private BigQueryTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, LIST_DATASETS, "List BigQuery datasets", "Datasets agents may use in the connection's project.",
            ResultShape.JSON, false),
        read(schemas, LIST_TABLES, "List tables of a dataset", "Tables, views and their kinds in one dataset.",
            ResultShape.JSON, false),
        read(schemas, DESCRIBE_TABLE, "Describe a BigQuery table",
            "Columns with nested fields, partitioning, clustering, row count, size and a view's query.",
            ResultShape.JSON, false),
        read(schemas, PREVIEW_ROWS, "Preview rows of a BigQuery table",
            "Stored rows of one table or table snapshot through tabledata.list: free, no query and no bytes billed, "
                + "typed as bigquery_query types them. Views and external tables store no rows: query them instead. "
                + "Pages with nextCursor.", ResultShape.TABLE, true),
        read(schemas, DRY_RUN, "Dry-run a GoogleSQL statement",
            "BigQuery's dry run of one statement: its type, the bytes it would process against the connection's "
                + "limit, the tables it reads and a SELECT's columns. Free: nothing runs and nothing is billed, so "
                + "DML and DDL may be dry-run too.", ResultShape.JSON, true),
        read(schemas, QUERY, "Run a GoogleSQL query",
            "One SELECT, checked by a free dry run before it runs: BigQuery must call it a SELECT of allowed tables "
                + "within the connection's byte limit. Pages with nextCursor.", ResultShape.TABLE, false),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(EXECUTE)
            .title("Change data or schema (needs approval)")
            .description("One DML or DDL statement. You approve the exact text with the bytes it processes.")
            .inputSchema(schemas.load(EXECUTE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        read(schemas, LIST_ROUTINES, "List BigQuery routines", "Names, types and languages of routines in one allowed "
            + "dataset. No routine bodies are returned.", ResultShape.JSON, true),
        read(schemas, LIST_MODELS, "List BigQuery models", "Names and types of models in one allowed dataset.",
            ResultShape.JSON, true));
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
