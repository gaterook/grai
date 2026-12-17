package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/**
 * The tools of the DynamoDB connector (docs/dynamodb.md). Reads are Read only by default. A change is one PartiQL
 * statement ({@code dynamodb_execute}) or one batch of puts and deletes of one table ({@code dynamodb_batch_write}),
 * and a person approves the exact request.
 */
final class DynamoTools {

  static final String LIST_TABLES = "dynamodb_list_tables";
  static final String DESCRIBE_TABLE = "dynamodb_describe_table";
  static final String QUERY = "dynamodb_query";
  static final String SCAN = "dynamodb_scan";
  static final String PARTIQL = "dynamodb_partiql";
  static final String EXECUTE = "dynamodb_execute";
  static final String BATCH_WRITE = "dynamodb_batch_write";

  static final String STREAMS = "dynamodb_stream_records";
  static final String CREATE = "dynamodb_create_table";
  static final String DELETE = "dynamodb_delete_table";
  static final String TTL = "dynamodb_update_ttl";

  private DynamoTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, LIST_TABLES, "List DynamoDB tables",
            "Names of the tables agents may use in the connection's region."),
        read(schemas, DESCRIBE_TABLE, "Describe a DynamoDB table",
            "Key schema, secondary indexes, item count, size, billing mode, stream and TTL of one table."),
        read(schemas, QUERY, "Query items by key",
            "Items of one partition key value, optionally narrowed by sort key, filter and projection; a table or "
                + "a secondary index. Pages with nextCursor."),
        read(schemas, SCAN, "Scan a table",
            "Reads items of a whole table or index with an optional filter: it uses read capacity for every item "
                + "it reads. Prefer dynamodb_query when you know the key."),
        read(schemas, PARTIQL, "Run a PartiQL SELECT",
            "One PartiQL SELECT with ? parameters. Without a key condition DynamoDB scans the table."),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(EXECUTE)
            .title("Change items (needs approval)")
            .description("One PartiQL INSERT, UPDATE or DELETE. You approve the exact statement.")
            .inputSchema(schemas.load(EXECUTE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(BATCH_WRITE)
            .title("Write several items (needs approval)")
            .description("Puts and deletes of items of one table in one request: up to 25 in one BatchWriteItem, where "
                + "DynamoDB may leave some unprocessed, or with mode transaction up to 100 in one TransactWriteItems, "
                + "all or nothing, with optional conditions. You approve the exact request.")
            .inputSchema(schemas.load(BATCH_WRITE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        write(schemas, CREATE, "Create a test table", "Create an on-demand DynamoDB test table with one partition key."),
        write(schemas, DELETE, "Delete a test table", "Permanently delete an explicitly configured test table and its data."),
        write(schemas, TTL, "Change table TTL", "Enable or disable expiration of items using a timestamp attribute."),
        read(schemas, STREAMS, "Read DynamoDB stream records", "List the shards of a visible table, or read records from one shard."));
  }

  private static ToolDefinition write(SchemaResources schemas, String name, String title, String description) {
    return ToolDefinition.builder(name).title(title).description(description).inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.write(true)).nature(Nature.MUTATION).defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON).build();
  }

  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(ResultShape.JSON)
        .build();
  }
}
