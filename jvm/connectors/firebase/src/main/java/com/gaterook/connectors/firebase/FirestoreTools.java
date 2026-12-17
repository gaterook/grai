package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * The tools of the Firestore connector (docs/firestore.md). Reads are Read only by default: every Firestore query is
 * served by an index and bounded by its limit, and a count by where it stops. A change is one write, or one batch of
 * writes in one commit, that a person approves.
 */
final class FirestoreTools {

  static final String LIST_COLLECTIONS = "firestore_list_collections";
  static final String GET_DOCUMENT = "firestore_get_document";
  static final String QUERY = "firestore_query";
  static final String COUNT = "firestore_count";
  static final String WRITE = "firestore_write";
  static final String BATCH_WRITE = "firestore_batch_write";

  static final String LIST_INDEXES = "firestore_list_indexes";
  static final String CREATE_INDEX = "firestore_create_index";
  static final String DELETE_INDEX = "firestore_delete_index";
  static final String RULES_READ = "firestore_read_rules";
  static final String RULES_CHECK = "firestore_check_rules";

  private FirestoreTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, LIST_COLLECTIONS, "List Firestore collections",
            "Collection IDs at the root of the database or under one document, as far as agents may use them. Pages "
                + "with nextCursor.", null),
        read(schemas, GET_DOCUMENT, "Read a Firestore document",
            "One document by its path, such as users/alice: its fields as plain JSON and its create and update "
                + "times.", null),
        read(schemas, QUERY, "Query a Firestore collection",
            "Documents of one collection, or of every collection with one ID, with where filters, orderBy and a "
                + "limit. Pages with nextCursor.", null),
        read(schemas, COUNT, "Count Firestore documents",
            "Counts the documents of one collection, or of every collection with one ID, that match where filters, "
                + "without reading them; or sums or averages a numeric field over them. A count stops at upTo, at "
                + "most " + FirestoreCount.MAX_COUNT + "; one that reaches it means at least that many.",
            schemas.load(COUNT + ".output")),
        // No outputSchema: the answer may be an approval handle (report 01).
        ToolDefinition.builder(WRITE)
            .title("Change a Firestore document (needs approval)")
            .description("Creates, sets, updates or deletes one document. You approve the exact write.")
            .inputSchema(schemas.load(WRITE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        ToolDefinition.builder(BATCH_WRITE)
            .title("Change Firestore documents in one batch (needs approval)")
            .description("Creates, sets, updates or deletes up to " + FirestoreBatch.MAX_WRITES + " documents in "
                + "one atomic commit: all of the writes apply, or none. You approve the exact batch.")
            .inputSchema(schemas.load(BATCH_WRITE + ".input"))
            .annotations(Annotations.write(true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .build(),
        read(schemas, LIST_INDEXES, "List composite indexes", "Read composite indexes of one permitted collection group.", null),
        change(schemas, CREATE_INDEX, "Create a composite index", "Start building a composite index with approved fields and query scope."),
        change(schemas, DELETE_INDEX, "Delete a composite index", "Delete the approved index ID of one permitted collection group."),
        read(schemas, RULES_READ, "Read deployed Firestore rules", "Get the rule source deployed for this database.", null),
        read(schemas, RULES_CHECK, "Check Firestore rules syntax", "Compile proposed rules source. No test cases run or documents are read.", null));
  }

  private static ToolDefinition change(SchemaResources schemas, String name, String title, String description) {
    return ToolDefinition.builder(name).title(title).description(description).inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.write(true)).nature(Nature.MUTATION).defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON).build();
  }

  /** @param output the tool's outputSchema, or {@code null} */
  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description,
      JsonNode output) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .outputSchema(output)
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(ResultShape.JSON)
        .build();
  }
}
