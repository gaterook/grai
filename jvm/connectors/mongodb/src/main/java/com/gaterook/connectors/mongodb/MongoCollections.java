package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.mongodb.Ejson.BadArgument;
import com.mongodb.ReadPreference;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoDatabase;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.bson.BsonArray;
import org.bson.BsonBinary;
import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonRegularExpression;
import org.bson.BsonString;
import org.bson.BsonValue;
import tools.jackson.databind.JsonNode;

final class MongoCollections {
  private MongoCollections() {}

  static MongoArgs.CollectionChange change(String tool, String database, String source, JsonNode args) {
    if (MongoTools.RENAME_COLLECTION.equals(tool)) {
      String name = args.path("destination").asString("");
      MongoArgs.checkCollection(name);
      if (name.isEmpty() || name.equals(source)) throw new BadArgument("destination", "Choose a different collection name.");
      return new MongoArgs.CollectionChange(database, source, name, null, null, null);
    }
    BsonDocument validator = null;
    if (args.has("validator")) {
      validator = Ejson.document(args.get("validator"), "validator");
      if (validator.size() != 1 || !(validator.get("$jsonSchema") instanceof BsonDocument schema)) {
        throw new BadArgument("validator", "Use a declarative $jsonSchema validator.");
      }
      validateSchema(schema, 0);
    }
    BsonDocument series = null;
    if (args.has("timeSeries")) {
      series = Ejson.document(args.get("timeSeries"), "timeSeries");
      if (validator != null || !Set.of("timeField", "metaField", "granularity").containsAll(series.keySet())
          || !field(series.get("timeField")) || series.containsKey("metaField") && !field(series.get("metaField"))
          || series.get("timeField").equals(series.get("metaField"))
          || series.containsKey("granularity") && (!(series.get("granularity") instanceof BsonString g)
              || !Set.of("seconds", "minutes", "hours").contains(g.getValue()))) {
        throw new BadArgument("timeSeries", "Use a time field, a distinct optional metadata field and a supported "
            + "granularity. MongoDB time-series collections do not accept a separate validator.");
      }
    }
    return new MongoArgs.CollectionChange(database, source, null, validator, series, null);
  }

  private static boolean field(BsonValue v) {
    return v instanceof BsonString s && s.getValue().matches("[A-Za-z_][A-Za-z0-9_]{0,127}");
  }

  private static void validateSchema(BsonDocument schema, int depth) {
    if (depth > 12 || !Set.of("bsonType", "required", "properties", "items", "additionalProperties")
        .containsAll(schema.keySet())) throw invalidSchema();
    if (schema.containsKey("bsonType") && (!(schema.get("bsonType") instanceof BsonString s)
        || !Set.of("object", "array", "string", "int", "long", "double", "decimal", "bool", "date", "objectId",
            "null", "binData", "timestamp").contains(s.getValue()))) throw invalidSchema();
    if (schema.containsKey("additionalProperties") && !schema.get("additionalProperties").isBoolean()) throw invalidSchema();
    if (schema.containsKey("required") && (!(schema.get("required") instanceof BsonArray a) || a.size() > 128
        || !a.stream().allMatch(MongoCollections::field))) throw invalidSchema();
    if (schema.containsKey("properties")) {
      if (!(schema.get("properties") instanceof BsonDocument props) || props.size() > 128) throw invalidSchema();
      for (var pair : props.entrySet()) {
        if (!field(new BsonString(pair.getKey())) || !(pair.getValue() instanceof BsonDocument child)) throw invalidSchema();
        validateSchema(child, depth + 1);
      }
    }
    if (schema.containsKey("items")) {
      if (!(schema.get("items") instanceof BsonDocument items)) throw invalidSchema();
      validateSchema(items, depth + 1);
    }
  }

  private static BadArgument invalidSchema() {
    return new BadArgument("validator", "Use bsonType, required, properties, items or boolean additionalProperties "
        + "in the JSON Schema validator.");
  }

  static BsonBinary currentUuid(MongoClient client, MongoArgs.CollectionChange change, long ms) throws ConnectorException {
    var db = client.getDatabase(change.database()).withReadPreference(ReadPreference.primary())
        .withTimeout(ms, TimeUnit.MILLISECONDS);
    BsonDocument item = db.listCollections(BsonDocument.class)
        .filter(new BsonDocument("name", new BsonString(change.collection()))).first();
    if (item != null && item.get("info") instanceof BsonDocument info && info.get("uuid") instanceof BsonBinary id
        && id.getType() == 4 && id.getData().length == 16 && new BsonString("collection").equals(item.get("type"))) return id;
    throw ConnectorException.denied("The source must be an ordinary collection with a verifiable UUID.");
  }

  static BsonBinary approvedUuid(JsonNode value) throws ConnectorException {
    try {
      byte[] bytes = java.util.Base64.getDecoder().decode(value.asString(""));
      if (bytes.length == 16) return new BsonBinary((byte) 4, bytes);
    } catch (IllegalArgumentException ignored) {
      // Refuse below without sending the command.
    }
    throw ConnectorException.denied("Approve the current source collection UUID before renaming it.");
  }

  static BsonDocument command(MongoArgs.CollectionChange c) {
    if (c.rename()) {
      var command = new BsonDocument("renameCollection", new BsonString(c.database() + "." + c.collection()))
          .append("to", new BsonString(c.database() + "." + c.destination())).append("dropTarget", BsonBoolean.FALSE);
      if (c.uuid() != null) command.append("collectionUUID", c.uuid());
      return command;
    }
    var command = new BsonDocument("create", new BsonString(c.collection()));
    if (c.validator() != null) command.append("validator", c.validator());
    if (c.timeSeries() != null) command.append("timeseries", c.timeSeries());
    return command;
  }

  private static List<BsonDocument> stages() {
    return List.of(new BsonDocument("$collStats", new BsonDocument("storageStats", new BsonDocument())),
        new BsonDocument("$group", BsonDocument.parse("""
            {"_id":null,"documents":{"$sum":"$storageStats.count"},"storageBytes":{"$sum":"$storageStats.storageSize"},
             "indexBytes":{"$sum":"$storageStats.totalIndexSize"}}
            """)));
  }

  private static BsonDocument collectionTypes() {
    return new BsonDocument("type", new BsonDocument("$in",
        new BsonArray(List.of(new BsonString("collection"), new BsonString("timeseries")))));
  }

  private static BsonDocument visibleCollections(String database, Namespaces scope) {
    var filter = collectionTypes();
    var names = scope.allowlist().stream().filter(entry -> entry.startsWith(database + "."))
        .map(entry -> entry.substring(database.length() + 1)).toList();
    if (names.isEmpty() || names.contains("*")) {
      return filter.append("name", new BsonDocument("$not", new BsonRegularExpression("^system\\.")));
    }
    return filter.append("name", new BsonDocument("$in", new BsonArray(names.stream()
        .filter(name -> !name.startsWith("system.")).map(BsonString::new).toList())));
  }

  static BsonDocument statsCommand(MongoArgs.Stats stats) {
    if (stats.collection() == null) {
      return new BsonDocument("listCollections", new BsonInt32(1)).append("nameOnly", BsonBoolean.TRUE)
          .append("authorizedCollections", BsonBoolean.TRUE);
    }
    return new BsonDocument("aggregate", new BsonString(stats.collection()))
        .append("pipeline", new BsonArray(stages())).append("cursor", new BsonDocument());
  }

  static ToolResult stats(MongoClient client, MongoArgs.Stats stats, MongoSettings settings, ExecContext ctx,
      int timeMs, String comment) throws ConnectorException {
    var db = client.getDatabase(stats.database()).withTimeout(timeMs, TimeUnit.MILLISECONDS);
    var scope = new Namespaces(settings.namespaceAllowlist(), settings.databases());
    long[] totals = new long[3];
    int collections = 0;
    boolean truncated = false;
    long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeMs);
    if (stats.collection() != null) {
      add(db, stats.collection(), totals, comment);
      collections = 1;
    } else {
      int max = Math.min(100, Math.max(1, ctx.limits().maxRows()));
      try (var cursor = db.listCollectionNames().authorizedCollections(true)
          .filter(visibleCollections(stats.database(), scope)).batchSize(32).iterator()) {
        int scanned = 0;
        while (cursor.hasNext()) {
          if (++scanned > 1000 || collections == max) { truncated = true; break; }
          var name = cursor.next();
          if (name.startsWith("system.") || !scope.allowed(stats.database(), name)) continue;
          long left = Math.min(ctx.remaining().toMillis(), TimeUnit.NANOSECONDS.toMillis(until - System.nanoTime()));
          if (left <= 0 || ctx.cancelled()) throw ConnectorException.timeout("The database statistics deadline expired.");
          add(db.withTimeout(left, TimeUnit.MILLISECONDS), name, totals, comment);
          collections++;
        }
      }
    }
    var out = Ejson.JSON.createObjectNode().put("database", stats.database()).put("collections", collections)
        .put("documents", totals[0]).put("storageBytes", totals[1]).put("indexBytes", totals[2]).put("truncated", truncated);
    if (stats.collection() != null) out.put("collection", stats.collection());
    return ToolResult.json(out, collections + " collection(s), " + totals[0] + " document(s), " + totals[1]
        + " storage bytes and " + totals[2] + " index bytes." + (truncated ? " Partial totals." : ""));
  }

  private static void add(MongoDatabase db, String name, long[] totals, String comment) {
    BsonDocument result = db.getCollection(name, BsonDocument.class).aggregate(stages()).comment(comment).first();
    if (result == null) return;
    int i = 0;
    for (String field : List.of("documents", "storageBytes", "indexBytes")) {
      totals[i] = Math.addExact(totals[i], result.getNumber(field).longValue());
      i++;
    }
  }
}
