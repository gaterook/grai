package com.gaterook.connectors.sql;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/**
 * Shared SQL tools, including client-scoped activity on each supported dialect. The connectors share names and
 * schemas on purpose: the core merges same-named tools of different types on one endpoint when the schemas are
 * equal up to the {@code connection} enum (ARCHITECTURE.md §5 step 4), and a dialect delivered as a module keeps the
 * compiled-in definition (docs/connector-delivery.md), so no text here names one dialect's behavior alone.
 */
final class SqlTools {

  static final String LIST_SCHEMAS = "sql_list_schemas";
  static final String DESCRIBE_TABLE = "sql_describe_table";
  static final String QUERY = "sql_query";
  static final String EXECUTE = "sql_execute";
  static final String EXPLAIN = "sql_explain";
  static final String LIST_OBJECTS = "sql_list_objects";
  static final String DESCRIBE_OBJECT = "sql_describe_object";

  static final String ACTIVITY = "sql_activity";
  static final String TOP_QUERIES = "sql_top_queries";
  static final String CANCEL = "sql_cancel_query";

  private SqlTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        ToolDefinition.builder(LIST_SCHEMAS)
            .title("List schemas and tables")
            .description("List the schemas the connection user can see.")
            .inputSchema(schemas.load(LIST_SCHEMAS + ".input"))
            .outputSchema(schemas.load(LIST_SCHEMAS + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(DESCRIBE_TABLE)
            .title("Describe a table")
            .description("Columns, types, indexes and foreign keys of one table.")
            .inputSchema(schemas.load(DESCRIBE_TABLE + ".input"))
            .outputSchema(schemas.load(DESCRIBE_TABLE + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(QUERY)
            .title("Run a read-only SQL query")
            .description("Run one validated read query and roll back its transaction. SQL Server accepts SELECT with known built-in functions. PII columns come back masked.")
            .inputSchema(schemas.load(QUERY + ".input"))
            .outputSchema(schemas.load(QUERY + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.TABLE)
            .build(),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(EXECUTE)
            .title("Change data (needs approval)")
            .description("INSERT, UPDATE or DELETE. You approve the exact statement.")
            .inputSchema(schemas.load(EXECUTE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(EXPLAIN)
            .title("Explain a read query")
            .description("Show the plan of one read query, checked as sql_query checks it: its operators, full table "
                + "scans, indexes used, estimated rows and cost, then the database's own plan. analyze runs the "
                + "query as sql_query would and rolls it back, adding actual rows and time; SQLite and Oracle plan "
                + "without running it and refuse analyze.")
            .inputSchema(schemas.load(EXPLAIN + ".input"))
            .outputSchema(schemas.load(EXPLAIN + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(LIST_OBJECTS)
            .title("List views, routines and other objects")
            .description("Views, materialized views, functions, procedures, triggers, sequences and types the "
                + "connection user can see, with routine signatures and trigger tables. A kind the database doesn't "
                + "have is skipped and named. With a table allowlist, only the schemas it names are listed, views "
                + "only where it allows them and triggers only where it allows their table.")
            .inputSchema(schemas.load(LIST_OBJECTS + ".input"))
            .outputSchema(schemas.load(LIST_OBJECTS + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(DESCRIBE_OBJECT)
            .title("Describe a view, routine or other object")
            .description("The definition of one object: a view's query, a routine's signature and source, a "
                + "trigger's definition and table, a sequence's parameters, a type's structure. Source text is data, "
                + "cut to the call's limits. With a table allowlist, objects outside the schemas it names are "
                + "refused, and a view it doesn't allow, or a trigger whose table it doesn't allow, isn't found.")
            .inputSchema(schemas.load(DESCRIBE_OBJECT + ".input"))
            .outputSchema(schemas.load(DESCRIBE_OBJECT + ".output"))
            .annotations(Annotations.read())
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(ACTIVITY)
            .title("Show my active SQL reads")
            .description("List your running GateRook SQL reads on this connection and database, with elapsed times "
                + "and query handles. Query text and parameter values are private.")
            .inputSchema(schemas.load(ACTIVITY + ".input")).outputSchema(schemas.load(ACTIVITY + ".output"))
            .annotations(Annotations.read()).nature(Nature.READ).defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON).build(),
        ToolDefinition.builder(TOP_QUERIES)
            .title("Show my slowest recent SQL reads")
            .description("Find your longest completed GateRook SQL reads on this connection and database in the last "
                + "15 minutes. Match call IDs to Activity. The gateway keeps timings in memory and omits SQL text.")
            .inputSchema(schemas.load(TOP_QUERIES + ".input")).outputSchema(schemas.load(TOP_QUERIES + ".output"))
            .annotations(Annotations.read()).nature(Nature.READ).defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON).build(),
        ToolDefinition.builder(CANCEL)
            .title("Stop one of my active SQL reads")
            .description("Request cancellation of one running read listed by sql_activity on this connection and "
                + "database. The single-use query handle expires when that read ends.")
            .inputSchema(schemas.load(CANCEL + ".input")).annotations(Annotations.write(false))
            .nature(Nature.MUTATION).defaultMode(Mode.APPROVAL, Mode.APPROVAL).resultShape(ResultShape.JSON).build());
  }
}
