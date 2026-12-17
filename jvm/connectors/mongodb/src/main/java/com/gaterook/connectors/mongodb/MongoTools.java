package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.text.NumberFormat;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * MongoDB read and change tools. Only reads publish an outputSchema; changes may return an approval request.
 * Endpoint descriptions distinguish returned-document limits from the time limits of changes, and name the request
 * size limit of an insert.
 */
final class MongoTools {

  static final String FIND = "mongo_find";
  static final String AGGREGATE = "mongo_aggregate";
  static final String COUNT = "mongo_count";
  static final String EXPLAIN = "mongo_explain";
  static final String INSERT = "mongo_insert";
  static final String UPDATE = "mongo_update";
  static final String UPDATE_MANY = "mongo_update_many";
  static final String DELETE = "mongo_delete";
  static final String DELETE_MANY = "mongo_delete_many";
  static final String CREATE_INDEX = "mongo_create_index";
  static final String DROP_INDEX = "mongo_drop_index";
  static final String CREATE_COLLECTION = "mongo_create_collection";
  static final String RENAME_COLLECTION = "mongo_rename_collection";
  static final String COLLECTION_STATS = "mongo_collection_stats";
  static final String DATABASE_STATS = "mongo_database_stats";
  static final String DROP_COLLECTION = "mongo_drop_collection";

  /** The tools that change documents, indexes or collections. */
  static final Set<String> CHANGES = Set.of(INSERT, UPDATE, UPDATE_MANY, DELETE, DELETE_MANY, CREATE_INDEX,
      DROP_INDEX, DROP_COLLECTION, CREATE_COLLECTION, RENAME_COLLECTION);

  private MongoTools() {}

  static boolean changes(String tool) {
    return CHANGES.contains(tool);
  }

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, FIND, "Find documents", "Find documents with a filter and a projection."),
        read(schemas, AGGREGATE, "Run an aggregation pipeline",
            "Run an aggregation pipeline. $out and $merge are refused."),
        read(schemas, COUNT, "Count documents", "Count the documents matching a filter, or estimate the whole "
            + "collection's count from its metadata with estimate."),
        read(schemas, EXPLAIN, "Explain a query", "Show MongoDB's query plan for a find (filter, projection, sort, "
            + "skip, limit) or an aggregation (pipeline), as mongo_find and mongo_aggregate would run it, with the "
            + "same checks. verbosity queryPlanner, the default, only plans and runs nothing; executionStats runs "
            + "the query within the time limit and reports the documents and keys it examined."),
        change(schemas, INSERT, "mongo_insert.input", "Insert documents", "Insert 1 to 1,000 documents in one "
            + "ordered request. Requires approval by default. Documents without _id get a new ObjectId; a duplicate "
            + "key or a validation error stops the insert at that document.", false),
        update(schemas, UPDATE, "Update one document", "Update the first document matching a filter."),
        update(schemas, UPDATE_MANY, "Update matching documents",
            "Update all documents matching a filter. The read document limit does not cap updates."),
        change(schemas, DELETE, "mongo_delete.input", "Delete one document", "Delete the first document "
            + "matching a filter. Requires approval by default.", true),
        change(schemas, DELETE_MANY, "mongo_delete.input", "Delete matching documents", "Delete every document "
            + "matching a filter; the filter {} deletes all documents of the collection. Requires approval by "
            + "default. The read document limit does not cap deletes.", true),
        // Destructive: a TTL index (expireAfterSeconds) makes MongoDB delete documents by itself.
        change(schemas, CREATE_INDEX, "mongo_create_index.input", "Create an index", "Create an index from keys "
            + "(1, -1, \"text\", \"hashed\" or \"2dsphere\" per field) with an optional name, unique, sparse, "
            + "expireAfterSeconds and partialFilterExpression. Requires approval by default. Building an index on a "
            + "large collection takes time and server resources.", true),
        change(schemas, DROP_INDEX, "mongo_drop_index.input", "Drop an index", "Drop one index of a collection by "
            + "its name; the _id index can't be dropped. Requires approval by default.", true),
        read(schemas, COLLECTION_STATS, "Inspect collection storage", "Document count, storage bytes and index bytes "
            + "for one permitted collection."),
        read(schemas, DATABASE_STATS, "Inspect database storage", "Sum document counts and storage and index bytes "
            + "over visible permitted collections in this database, within the call's deadline and limits."),
        change(schemas, CREATE_COLLECTION, CREATE_COLLECTION + ".input", "Create a collection",
            "Create a normal collection with an optional JSON Schema validator, or a time-series collection. Requires approval by default.", false),
        change(schemas, RENAME_COLLECTION, RENAME_COLLECTION + ".input", "Rename a collection",
            "Rename the exact reviewed collection within its database. The destination must be allowed and unused. Requires approval by default.", true),
        change(schemas, DROP_COLLECTION, "mongo_drop_collection.input", "Drop a collection", "Drop a collection "
            + "with all its documents and indexes; system collections are refused. Requires approval by default.",
            true));
  }

  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .outputSchema(schemas.load(name + ".output"))
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(ResultShape.JSON)
        .build();
  }

  private static ToolDefinition update(SchemaResources schemas, String name, String title, String description) {
    return change(schemas, name, "mongo_update.input", title, description
        + " Supports update operators or an update pipeline; upsert is optional.", true);
  }

  private static ToolDefinition change(SchemaResources schemas, String name, String schema, String title,
      String description, boolean destructive) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(schema))
        .annotations(Annotations.write(destructive))
        .nature(Nature.MUTATION)
        .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON)
        .build();
  }

  /**
   * The same tools with the limits of an endpoint's connections in their descriptions.
   *
   * @param maxRequestBytes the largest request an insert may send, {@code 0} when unknown
   */
  static List<ToolDefinition> withLimits(List<ToolDefinition> tools, int maxDocuments, Duration timeLimit,
      long maxRequestBytes) {
    String documents = NumberFormat.getIntegerInstance(Locale.US).format(maxDocuments);
    String time = seconds(timeLimit);
    List<ToolDefinition> out = new ArrayList<>();
    for (ToolDefinition t : tools) {
      String suffix = switch (t.name()) {
        case FIND, AGGREGATE -> " Max " + documents + " documents, " + time + ".";
        case EXPLAIN -> " Max " + documents + " documents per explained query, " + time + ".";
        case INSERT -> (maxRequestBytes > 0 ? " Max " + size(maxRequestBytes) + " of documents per request." : "")
            + " Time limit " + time + ".";
        default -> t.mutating() || COUNT.equals(t.name()) ? " Time limit " + time + "."
            : " Max " + documents + " documents, " + time + ".";
      };
      out.add(new ToolDefinition(t.name(), t.title(), t.description() + suffix, t.inputSchema(), t.outputSchema(),
          t.annotations(), t.nature(), t.defaultMode(), t.prodDefaultMode(), t.resultShape(), t.risk()));
    }
    return List.copyOf(out);
  }

  /** {@code 5 s}, {@code 2.5 s}. */
  static String seconds(Duration d) {
    long ms = d.toMillis();
    if (ms % 1_000 == 0) {
      return (ms / 1_000) + " s";
    }
    return String.format(Locale.US, "%.1f s", ms / 1_000.0);
  }

  /** {@code 256 KB}, {@code 1 MB}, {@code 1.5 MB}, {@code 900 bytes}. */
  static String size(long bytes) {
    if (bytes >= 1024 * 1024) {
      double mb = bytes / (1024.0 * 1024.0);
      return mb == Math.rint(mb) ? (long) mb + " MB" : String.format(Locale.US, "%.1f MB", mb);
    }
    if (bytes >= 1024) {
      return NumberFormat.getIntegerInstance(Locale.US).format(Math.round(bytes / 1024.0)) + " KB";
    }
    return bytes + (bytes == 1 ? " byte" : " bytes");
  }
}
