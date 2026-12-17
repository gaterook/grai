package com.gaterook.connectors.search;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/**
 * The vector_* tools (docs/vector-databases.md): four reads, and four changes a person approves: an upsert, a delete of
 * records by id or by filter, and the creation and deletion of a whole collection.
 */
final class VectorTools {

  static final String LIST = "vector_list_collections";
  static final String DESCRIBE = "vector_describe_collection";
  static final String GET = "vector_get";
  static final String QUERY = "vector_query";
  static final String UPSERT = "vector_upsert";
  static final String METADATA = "vector_update_metadata";
  static final String DELETE = "vector_delete";
  static final String CREATE = "vector_create_collection";
  static final String DROP = "vector_delete_collection";

  private VectorTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas, VectorBackend backend) {
    var tools = new java.util.ArrayList<>(List.of(
        read(schemas, LIST, "List vector collections",
            "Collections agents may use (indexes on Pinecone, classes on Weaviate), with their dimension, metric and "
                + "size where the store says them cheaply."),
        read(schemas, DESCRIBE, "Describe a vector collection",
            "One collection: its vectors (dimension, metric, named vectors), its fields or indexed metadata, its "
                + "namespaces or tenants, and how many records it holds."),
        read(schemas, GET, "Get records",
            "Records by id, or a page of the records a metadata filter matches (all of them without a filter). "
                + "Vectors only when asked for."),
        read(schemas, QUERY, "Search nearest records",
            "The records nearest to a vector, to a stored record (id), or to a text where the store embeds or "
                + "matches it itself. A metadata filter narrows them; topK caps them."),
        // No outputSchema: the answer may be an approval handle (report 01).
        change(schemas, UPSERT, "Upsert records (needs approval)",
            "Writes up to 100 records to one collection; a record with an existing id replaces it. You approve the "
                + "exact records. Never retried.", false),
        change(schemas, DELETE, "Delete records (needs approval)",
            "Deletes records of one collection: up to 1,000 by id, or every record a metadata filter matches. You "
                + "approve the exact ids or filter, with how many records match where the store counts them; "
                + "nothing else is deleted. Never retried.", true),
        change(schemas, CREATE, "Create a vector collection (needs approval)",
            "Creates an empty collection (an index on Pinecone, a class on Weaviate) with a dimension and a metric, "
                + "for a test or a new set of records. Pinecone needs cloud and region; Weaviate and Chroma take the "
                + "dimension from the first records. You approve the exact request. Never retried.", false),
        change(schemas, DROP, "Delete a vector collection (needs approval)",
            "Deletes one collection with every record it holds. You approve the exact request after seeing how many "
                + "records go with it; this can't be undone. Never retried.", true)));
    if (backend.updatesMetadata()) {
      tools.add(change(schemas, METADATA, "Update record metadata (needs approval)",
          "Merge named metadata fields of one existing id. The request contains only those fields and the id. "
              + "See the exact request before approval.", false));
    }
    return List.copyOf(tools);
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

  private static ToolDefinition change(SchemaResources schemas, String name, String title, String description,
      boolean destructive) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.write(destructive))
        .nature(Nature.MUTATION)
        .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON)
        .build();
  }
}
