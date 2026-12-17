package com.gaterook.connectors.mongodb;

import com.gaterook.connectors.mongodb.Ejson.BadArgument;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.bson.BsonArray;
import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonNumber;
import org.bson.BsonString;
import org.bson.BsonValue;
import org.bson.RawBsonDocument;
import org.bson.codecs.BsonDocumentCodec;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The arguments of one call, parsed once into the documents the validator checks and the driver sends (report 05
 * §3.1, §3.2). The same text always parses to the same documents, so {@code classify} and {@code execute} — separate
 * calls of the core — see one meaning.
 */
sealed interface MongoArgs {

  int MAX_PIPELINE = 50;
  int MAX_LIMIT = 1_000;
  int MAX_SKIP = 100_000;
  /** Documents of one {@code mongo_insert}. */
  int MAX_INSERT = 1_000;
  /** Fields of one index: MongoDB's limit for a compound index. */
  int MAX_INDEX_KEYS = 32;
  /** Characters of an index name, given or generated. */
  int MAX_INDEX_NAME = 1_024;

  /** The values an index key may have besides 1 and -1. */
  Set<String> INDEX_TYPES = Set.of("text", "hashed", "2dsphere");

  String database();

  String collection();

  int limit();

  /** The arguments in canonical form: what an approved call runs again ({@code ActionPreview.payload}). */
  ObjectNode canonical();

  /** A query that {@code mongo_find} or {@code mongo_aggregate} runs and {@code mongo_explain} explains. */
  sealed interface Query extends MongoArgs {}

  /**
   * A change of documents, indexes or collections: classified as MUTATION, run only with a payload authorized by
   * approval or Bypass, on the primary.
   */
  sealed interface Change extends MongoArgs {

    /** Read pagination does not apply to changes. */
    @Override
    default int limit() {
      return 1;
    }
  }

  /** {@code mongo_find}. */
  record Find(String database, String collection, BsonDocument filter, BsonDocument projection, BsonDocument sort,
      int limit, int skip) implements Query {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.put("filter", Ejson.canonical(filter));
      if (projection != null) {
        n.put("projection", Ejson.canonical(projection));
      }
      if (sort != null) {
        n.put("sort", Ejson.canonical(sort));
      }
      n.put("limit", limit);
      n.put("skip", skip);
      return n;
    }
  }

  /** {@code mongo_aggregate}. */
  record Aggregate(String database, String collection, BsonArray pipeline, int limit) implements Query {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.set("pipeline", Ejson.JSON.readTree(Ejson.canonical(pipeline)));
      n.put("limit", limit);
      return n;
    }
  }

  /** {@code mongo_count}: the matching documents, or with {@code estimate} the collection's metadata count. */
  record Count(String database, String collection, BsonDocument filter, boolean estimate) implements MongoArgs {

    /** A count returns one number. */
    @Override
    public int limit() {
      return 1;
    }

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.put("filter", Ejson.canonical(filter));
      n.put("estimate", estimate);
      return n;
    }
  }

  /**
   * {@code mongo_explain}: the find or aggregation that {@code mongo_find} or {@code mongo_aggregate} would send, with
   * the same validation and limits; {@code executionStats} runs it, {@code queryPlanner} only plans it.
   */
  record Explain(Query query, String verbosity) implements MongoArgs {

    static final String QUERY_PLANNER = "queryPlanner";
    static final String EXECUTION_STATS = "executionStats";

    @Override
    public String database() {
      return query.database();
    }

    @Override
    public String collection() {
      return query.collection();
    }

    @Override
    public int limit() {
      return query.limit();
    }

    /** Whether the server runs the query to report what it examined. */
    boolean executes() {
      return EXECUTION_STATS.equals(verbosity);
    }

    @Override
    public ObjectNode canonical() {
      ObjectNode n = query.canonical();
      n.put("verbosity", verbosity);
      return n;
    }
  }

  /** A single-document or multi-document update; {@code many} is bound to the tool in approved payloads. */
  record Update(String database, String collection, BsonDocument filter, BsonValue update, boolean many,
      boolean upsert, BsonArray arrayFilters) implements Change {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.put("filter", Ejson.canonical(filter));
      if (update.isArray()) {
        n.set("update", Ejson.JSON.readTree(Ejson.canonical(update)));
      } else {
        n.put("update", Ejson.canonical(update));
      }
      n.put("many", many);
      n.put("upsert", upsert);
      if (arrayFilters != null) {
        n.set("arrayFilters", Ejson.JSON.readTree(Ejson.canonical(arrayFilters)));
      }
      return n;
    }
  }

  /** {@code mongo_insert}: one ordered {@code insertMany} of these documents, in this order. */
  record Insert(String database, String collection, List<BsonDocument> documents) implements Change {

    /** Copies for one run: the driver gives a document without {@code _id} a new ObjectId as it sends it. */
    List<BsonDocument> copies() {
      return documents.stream().map(BsonDocument::clone).toList();
    }

    /** How many documents get their {@code _id} from the driver. */
    int withoutId() {
      return (int) documents.stream().filter(d -> !d.containsKey("_id")).count();
    }

    /** The documents' BSON: what the request carries. */
    long bytes() {
      BsonDocumentCodec codec = new BsonDocumentCodec();
      long total = 0;
      for (BsonDocument d : documents) {
        total += new RawBsonDocument(d, codec).getByteBuffer().remaining();
      }
      return total;
    }

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.set("documents", Ejson.JSON.readTree(Ejson.canonical(new BsonArray(documents))));
      return n;
    }
  }

  /** {@code mongo_delete} and {@code mongo_delete_many}; {@code many} is bound to the tool in approved payloads. */
  record Delete(String database, String collection, BsonDocument filter, boolean many) implements Change {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.put("filter", Ejson.canonical(filter));
      n.put("many", many);
      return n;
    }
  }

  /**
   * {@code mongo_create_index}: keys in their given order, 1 and -1 as Int32; {@code name} is the given one or the
   * driver's default ({@code status_1_created_at_-1}), so the approved payload names the index it builds.
   */
  record CreateIndex(String database, String collection, BsonDocument keys, String name, boolean unique,
      boolean sparse, Integer expireAfterSeconds, BsonDocument partialFilterExpression) implements Change {

    /** The index as {@code createIndexes} gets it. */
    BsonDocument spec() {
      BsonDocument index = new BsonDocument("key", keys).append("name", new BsonString(name));
      if (unique) {
        index.append("unique", BsonBoolean.TRUE);
      }
      if (sparse) {
        index.append("sparse", BsonBoolean.TRUE);
      }
      if (expireAfterSeconds != null) {
        index.append("expireAfterSeconds", new BsonInt32(expireAfterSeconds));
      }
      if (partialFilterExpression != null) {
        index.append("partialFilterExpression", partialFilterExpression);
      }
      return index;
    }

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.set("keys", Ejson.JSON.readTree(Ejson.canonical(keys)));
      n.put("name", name);
      if (unique) {
        n.put("unique", true);
      }
      if (sparse) {
        n.put("sparse", true);
      }
      if (expireAfterSeconds != null) {
        n.put("expireAfterSeconds", expireAfterSeconds);
      }
      if (partialFilterExpression != null) {
        n.put("partialFilterExpression", Ejson.canonical(partialFilterExpression));
      }
      return n;
    }
  }

  /** {@code mongo_drop_index}: one index by its name. */
  record DropIndex(String database, String collection, String name) implements Change {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      n.put("name", name);
      return n;
    }
  }

  /** {@code mongo_drop_collection}. */
  record DropCollection(String database, String collection) implements Change {

    @Override
    public ObjectNode canonical() {
      ObjectNode n = JsonNodeFactory.instance.objectNode();
      n.put("database", database);
      n.put("collection", collection);
      return n;
    }
  }

  record Stats(String database, String collection) implements MongoArgs {
    @Override public int limit() { return 1; }
    @Override public ObjectNode canonical() {
      ObjectNode n = Ejson.JSON.createObjectNode().put("database", database);
      if (collection != null) n.put("collection", collection);
      return n;
    }
  }

  record CollectionChange(String database, String collection, String destination, BsonDocument validator,
      BsonDocument timeSeries, org.bson.BsonBinary uuid) implements Change {
    boolean rename() { return destination != null; }

    @Override public ObjectNode canonical() {
      ObjectNode n = Ejson.JSON.createObjectNode().put("database", database).put("collection", collection);
      if (destination != null) n.put("destination", destination);
      if (validator != null) n.set("validator", Ejson.JSON.readTree(Ejson.canonical(validator)));
      if (timeSeries != null) n.set("timeSeries", Ejson.JSON.readTree(Ejson.canonical(timeSeries)));
      if (uuid != null) n.put("sourceUuid", java.util.Base64.getEncoder().encodeToString(uuid.getData()));
      return n;
    }

    CollectionChange pinned(org.bson.BsonBinary source) {
      return new CollectionChange(database, collection, destination, validator, timeSeries, source);
    }
  }

  /**
   * Parses the arguments of {@code tool}. {@code defaultDatabase} is the connection string's; without one the
   * argument is required.
   */
  static MongoArgs parse(String tool, JsonNode args, String defaultDatabase) {
    if (args == null || !args.isObject()) {
      throw new BadArgument("arguments", "Arguments must be an object.");
    }
    String database = text(args, "database");
    if (database == null || database.isBlank()) {
      database = defaultDatabase;
    }
    if (database == null || database.isBlank()) {
      throw new BadArgument("database", "Name the database: this connection has no single default database.");
    }
    checkDatabase(database);
    if (MongoTools.DATABASE_STATS.equals(tool)) return new Stats(database, null);
    String collection = text(args, "collection");
    if (collection == null || collection.isEmpty()) {
      throw new BadArgument("collection", "Name the collection.");
    }
    checkCollection(collection);
    return switch (tool) {
      case MongoTools.COLLECTION_STATS -> new Stats(database, collection);
      case MongoTools.CREATE_COLLECTION, MongoTools.RENAME_COLLECTION ->
          MongoCollections.change(tool, database, collection, args);
      case MongoTools.FIND -> find(args, database, collection);
      case MongoTools.AGGREGATE -> aggregate(args, database, collection);
      case MongoTools.COUNT -> {
        BsonDocument filter = Ejson.document(args.get("filter"), "filter");
        boolean estimate = bool(args, "estimate", false);
        if (estimate && !filter.isEmpty()) {
          throw new BadArgument("estimate", "estimate counts the whole collection from its metadata: leave out "
              + "filter, or set estimate to false to count the matching documents.");
        }
        yield new Count(database, collection, filter, estimate);
      }
      case MongoTools.EXPLAIN -> {
        String verbosity = text(args, "verbosity");
        if (verbosity == null) {
          verbosity = Explain.QUERY_PLANNER;
        }
        if (!verbosity.equals(Explain.QUERY_PLANNER) && !verbosity.equals(Explain.EXECUTION_STATS)) {
          throw new BadArgument("verbosity", "verbosity is queryPlanner or executionStats.");
        }
        if (args.hasNonNull("pipeline")) {
          // A client that fills in defaults sends an empty filter and skip 0: they say nothing about a find.
          Find find = find(args, database, collection);
          for (String field : List.of("filter", "projection", "sort", "skip")) {
            boolean given = switch (field) {
              case "filter" -> !find.filter().isEmpty();
              case "projection" -> find.projection() != null;
              case "sort" -> find.sort() != null;
              default -> find.skip() != 0;
            };
            if (given) {
              throw new BadArgument(field, field + " belongs to a find: explain a pipeline with $match, $project, "
                  + "$sort and $skip stages, or leave out pipeline to explain a find.");
            }
          }
          yield new Explain(aggregate(args, database, collection), verbosity);
        }
        yield new Explain(find(args, database, collection), verbosity);
      }
      case MongoTools.UPDATE, MongoTools.UPDATE_MANY -> update(tool, args, database, collection);
      case MongoTools.INSERT -> insert(args, database, collection);
      case MongoTools.DELETE, MongoTools.DELETE_MANY -> {
        if (!args.hasNonNull("filter")) {
          throw new BadArgument("filter", "Provide a filter explicitly. Use {} to match every document.");
        }
        BsonDocument filter = Ejson.document(args.get("filter"), "filter");
        boolean many = MongoTools.DELETE_MANY.equals(tool);
        if (args.has("many") && bool(args, "many", many) != many) {
          throw new BadArgument("many", "The approved delete operation doesn't match " + tool + ".");
        }
        yield new Delete(database, collection, filter, many);
      }
      case MongoTools.CREATE_INDEX -> createIndex(args, database, collection);
      case MongoTools.DROP_INDEX -> {
        String name = text(args, "name");
        if (name == null || name.isEmpty()) {
          throw new BadArgument("name", "Name the index to drop: describe_connection lists a collection's indexes.");
        }
        checkIndexName(name);
        yield new DropIndex(database, collection, name);
      }
      case MongoTools.DROP_COLLECTION -> new DropCollection(database, collection);
      default -> throw new BadArgument("tool", "Unknown tool " + tool + ".");
    };
  }

  private static Find find(JsonNode args, String database, String collection) {
    int limit = integer(args, "limit", 50, 1, MAX_LIMIT);
    BsonDocument filter = Ejson.document(args.get("filter"), "filter");
    BsonDocument projection = args.hasNonNull("projection") ? Ejson.document(args.get("projection"),
        "projection") : null;
    BsonDocument sort = args.hasNonNull("sort") ? Ejson.document(args.get("sort"), "sort") : null;
    int skip = integer(args, "skip", 0, 0, MAX_SKIP);
    return new Find(database, collection, filter, projection, sort, limit, skip);
  }

  private static Aggregate aggregate(JsonNode args, String database, String collection) {
    int limit = integer(args, "limit", 50, 1, MAX_LIMIT);
    BsonArray pipeline = Ejson.array(args.get("pipeline"), "pipeline");
    if (pipeline.isEmpty() || pipeline.size() > MAX_PIPELINE) {
      throw new BadArgument("pipeline", "A pipeline has 1 to " + MAX_PIPELINE + " stages.");
    }
    return new Aggregate(database, collection, pipeline, limit);
  }

  private static Update update(String tool, JsonNode args, String database, String collection) {
    for (String field : List.of("limit", "skip", "projection", "sort")) {
      if (args.has(field)) {
        throw new BadArgument(field, field + " isn't supported by updates. "
            + "mongo_update changes at most one document; mongo_update_many changes every matching document.");
      }
    }
    if (!args.hasNonNull("filter")) {
      throw new BadArgument("filter", "Provide a filter explicitly. Use {} to match every document.");
    }
    if (!args.hasNonNull("update")) {
      throw new BadArgument("update", "Provide an update document or an update pipeline.");
    }
    BsonDocument filter = Ejson.document(args.get("filter"), "filter");
    BsonValue update;
    if (args.get("update").isArray()) {
      BsonArray stages = Ejson.array(args.get("update"), "update");
      if (stages.isEmpty() || stages.size() > MAX_PIPELINE) {
        throw new BadArgument("update", "An update pipeline has 1 to " + MAX_PIPELINE + " stages.");
      }
      update = stages;
    } else {
      BsonDocument document = Ejson.document(args.get("update"), "update");
      if (document.isEmpty()) {
        throw new BadArgument("update", "An update document must contain at least one update operator.");
      }
      update = document;
    }
    boolean many = MongoTools.UPDATE_MANY.equals(tool);
    if (args.has("many") && bool(args, "many", many) != many) {
      throw new BadArgument("many", "The approved update operation doesn't match " + tool + ".");
    }
    boolean upsert = bool(args, "upsert", false);
    BsonArray arrayFilters = null;
    if (args.has("arrayFilters")) {
      arrayFilters = Ejson.array(args.get("arrayFilters"), "arrayFilters");
      if (update.isArray()) {
        throw new BadArgument("arrayFilters", "arrayFilters can't be used with an update pipeline.");
      }
      for (BsonValue filterValue : arrayFilters) {
        if (!filterValue.isDocument()) {
          throw new BadArgument("arrayFilters", "Each array filter must be an object.");
        }
      }
    }
    return new Update(database, collection, filter, update, many, upsert, arrayFilters);
  }

  private static Insert insert(JsonNode args, String database, String collection) {
    JsonNode documents = args.get("documents");
    if (documents == null || !documents.isArray() || documents.isEmpty() || documents.size() > MAX_INSERT) {
      throw new BadArgument("documents", "documents is an array of 1 to 1,000 documents.");
    }
    List<BsonDocument> out = new ArrayList<>(documents.size());
    for (int i = 0; i < documents.size(); i++) {
      JsonNode d = documents.get(i);
      String field = "documents[" + i + "]";
      if (!d.isObject() && !d.isString()) {
        throw new BadArgument("documents", field + " must be an object or a string in Extended JSON.");
      }
      // The request size limit bounds the documents; the length check here only keeps one text in proportion.
      out.add(Ejson.document(d, field, Ejson.MAX_DOCUMENT_CHARS));
    }
    return new Insert(database, collection, List.copyOf(out));
  }

  private static CreateIndex createIndex(JsonNode args, String database, String collection) {
    JsonNode keyNode = args.get("keys");
    if (keyNode == null || !keyNode.isObject()) {
      throw new BadArgument("keys", "keys is an object that maps each field to 1, -1, \"text\", \"hashed\" or "
          + "\"2dsphere\", in the index's order: {\"status\": 1, \"created_at\": -1}.");
    }
    BsonDocument given = Ejson.document(keyNode, "keys");
    if (given.isEmpty() || given.size() > MAX_INDEX_KEYS) {
      throw new BadArgument("keys", "An index has 1 to " + MAX_INDEX_KEYS + " keys.");
    }
    BsonDocument keys = new BsonDocument();
    for (Map.Entry<String, BsonValue> e : given.entrySet()) {
      String field = e.getKey();
      for (String part : field.split("\\.", -1)) {
        if (part.isEmpty() || part.startsWith("$") || part.indexOf('\0') >= 0) {
          throw new BadArgument("keys", "Index key " + PipelineValidator.clip(field) + " isn't a field path: "
              + "name fields, like status or customer.id, without $.");
        }
      }
      BsonValue v = e.getValue();
      if (v instanceof BsonNumber number && Math.abs(number.doubleValue()) == 1.0) {
        keys.append(field, new BsonInt32(number.doubleValue() > 0 ? 1 : -1));
      } else if (v.isString() && INDEX_TYPES.contains(v.asString().getValue())) {
        keys.append(field, v);
      } else {
        throw new BadArgument("keys", "Index key " + PipelineValidator.clip(field) + " must be 1, -1, \"text\", "
            + "\"hashed\" or \"2dsphere\".");
      }
    }
    String name = text(args, "name");
    if (name == null) {
      name = defaultIndexName(keys);
      if (name.length() > MAX_INDEX_NAME) {
        throw new BadArgument("name", "The index's generated name is longer than "
            + String.format(Locale.US, "%,d", MAX_INDEX_NAME) + " characters: name the index.");
      }
    }
    checkIndexName(name);
    if (name.equals("*")) {
      throw new BadArgument("name", "* isn't an index name: MongoDB reads it as every index.");
    }
    boolean unique = bool(args, "unique", false);
    boolean sparse = bool(args, "sparse", false);
    Integer expireAfterSeconds = args.hasNonNull("expireAfterSeconds")
        ? integer(args, "expireAfterSeconds", 0, 0, Integer.MAX_VALUE) : null;
    BsonDocument partial = null;
    if (args.hasNonNull("partialFilterExpression")) {
      partial = Ejson.document(args.get("partialFilterExpression"), "partialFilterExpression");
      if (partial.isEmpty()) {
        throw new BadArgument("partialFilterExpression", "An empty partialFilterExpression matches every document: "
            + "leave it out.");
      }
    }
    if (sparse && partial != null) {
      throw new BadArgument("sparse", "sparse and partialFilterExpression can't be combined in one index.");
    }
    return new CreateIndex(database, collection, keys, name, unique, sparse, expireAfterSeconds, partial);
  }

  /** The driver's name for an index without one: {@code status_1_created_at_-1}, {@code title_text}. */
  static String defaultIndexName(BsonDocument keys) {
    StringBuilder name = new StringBuilder();
    for (Map.Entry<String, BsonValue> e : keys.entrySet()) {
      if (!name.isEmpty()) {
        name.append('_');
      }
      name.append(e.getKey()).append('_');
      if (e.getValue() instanceof BsonNumber n) {
        name.append(n.intValue());
      } else if (e.getValue() instanceof BsonString s) {
        name.append(s.getValue().replace(' ', '_'));
      }
    }
    return name.toString();
  }

  private static boolean bool(JsonNode args, String field, boolean dflt) {
    JsonNode n = args.get(field);
    if (n == null) {
      return dflt;
    }
    if (!n.isBoolean()) {
      throw new BadArgument(field, field + " must be a boolean.");
    }
    return n.asBoolean();
  }

  private static String text(JsonNode args, String field) {
    JsonNode n = args.get(field);
    if (n == null || n.isNull()) {
      return null;
    }
    if (!n.isString()) {
      throw new BadArgument(field, field + " must be a string.");
    }
    return n.asString();
  }

  private static int integer(JsonNode args, String field, int dflt, int min, int max) {
    JsonNode n = args.get(field);
    if (n == null || n.isNull()) {
      return dflt;
    }
    if (!n.isIntegralNumber() || !n.canConvertToInt() || n.asInt() < min || n.asInt() > max) {
      throw new BadArgument(field, field + " must be an integer from " + min + " to " + max + ".");
    }
    return n.asInt();
  }

  /** The server's rules for database names, before anything is sent. */
  static void checkDatabase(String name) {
    if (name.length() > 64 || name.chars().anyMatch(c -> "/\\. \"$\0".indexOf(c) >= 0)) {
      throw new BadArgument("database", "Database names have at most 64 characters and none of / \\ . space \" $.");
    }
  }

  static void checkCollection(String name) {
    if (name.length() > 255 || name.indexOf('$') >= 0 || name.indexOf('\0') >= 0 || name.startsWith(".")
        || name.endsWith(".")) {
      throw new BadArgument("collection", "Collection names have at most 255 characters, no $, and don't start or "
          + "end with a dot.");
    }
  }

  static void checkIndexName(String name) {
    if (name.isEmpty() || name.length() > MAX_INDEX_NAME || name.indexOf('\0') >= 0) {
      throw new BadArgument("name", "Index names have 1 to " + String.format(Locale.US, "%,d", MAX_INDEX_NAME)
          + " characters and no NUL character.");
    }
  }
}
