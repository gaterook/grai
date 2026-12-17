package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.SshTunnels;
import com.mongodb.MongoBulkWriteException;
import com.mongodb.MongoCommandException;
import com.mongodb.MongoException;
import com.mongodb.ReadPreference;
import com.mongodb.WriteConcern;
import com.mongodb.bulk.BulkWriteError;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.MongoDatabase;
import com.mongodb.client.model.CountOptions;
import com.mongodb.client.model.DeleteOptions;
import com.mongodb.client.model.EstimatedDocumentCountOptions;
import com.mongodb.client.model.InsertManyOptions;
import com.mongodb.client.result.DeleteResult;
import java.text.NumberFormat;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.bson.BsonArray;
import org.bson.BsonBoolean;
import org.bson.BsonDateTime;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonNull;
import org.bson.BsonNumber;
import org.bson.BsonString;
import org.bson.BsonValue;
import org.bson.RawBsonDocument;
import org.bson.codecs.BsonDocumentCodec;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The changes besides updates (report 05 §1): {@code mongo_insert}, {@code mongo_delete},
 * {@code mongo_delete_many}, {@code mongo_create_index}, {@code mongo_drop_index} and
 * {@code mongo_drop_collection}. Each is one command: the person approves it as it is sent ({@link #preview}), sees
 * what it would touch now when that can be read within {@code prepare}'s budget ({@link #impact}), and it runs on the
 * primary with acknowledged writes (the server's default write concern), the call's time limit and no retry
 * ({@link #execute}). Inserts and deletes go through the driver's {@code insertMany}, {@code deleteOne} and
 * {@code deleteMany}; the index and collection commands are sent as shown, so their answer says what changed.
 */
final class MongoChanges {

  /** Matching documents are counted up to this many; past it the impact says "more than 100,000". */
  static final int COUNT_CAP = 100_000;
  /** Index names an impact line lists. */
  static final int NAMES = 10;
  /** What {@code prepare} spends on the impact at most, and what it leaves of its deadline. */
  static final long IMPACT_MS = 2_000;
  static final long IMPACT_MARGIN_MS = 1_500;
  /** Less than this left of the impact budget: the next read is skipped. */
  private static final long MIN_MS = 50;
  /** The write concern of every write, as approvals name it: {@code WriteConcern.ACKNOWLEDGED} sends none. */
  static final String ACKNOWLEDGED = "acknowledged (the server's default)";
  private static final BsonDocumentCodec CODEC = new BsonDocumentCodec();

  private MongoChanges() {}

  /** What the approver learns from reading the server: fields, warnings, or why there is nothing to approve. */
  record Impact(List<Field> fields, List<String> warnings, String reject) {

    static final Impact NONE = new Impact(List.of(), List.of(), null);
  }

  /** The operation as {@code mongo.command} names it and the summary starts with it. */
  static String command(MongoArgs.Change c) {
    return switch (c) {
      case MongoArgs.Update u -> u.many() ? "updateMany" : "update";
      case MongoArgs.Insert i -> "insert";
      case MongoArgs.Delete d -> d.many() ? "deleteMany" : "delete";
      case MongoArgs.CreateIndex i -> "createIndexes";
      case MongoArgs.DropIndex d -> "dropIndexes";
      case MongoArgs.CollectionChange x -> x.rename() ? "renameCollection" : "create";
      case MongoArgs.DropCollection d -> "drop";
    };
  }

  /** The words its outcome is told in. */
  static MongoErrors.Change kind(MongoArgs.Change c) {
    return switch (c) {
      case MongoArgs.Update u -> u.many() ? MongoErrors.Change.UPDATE_MANY : MongoErrors.Change.UPDATE;
      case MongoArgs.Insert i -> MongoErrors.Change.INSERT;
      case MongoArgs.Delete d -> d.many() ? MongoErrors.Change.DELETE_MANY : MongoErrors.Change.DELETE;
      case MongoArgs.CreateIndex i -> MongoErrors.Change.CREATE_INDEX;
      case MongoArgs.DropIndex d -> MongoErrors.Change.DROP_INDEX;
      case MongoArgs.CollectionChange x -> x.rename() ? MongoErrors.Change.RENAME_COLLECTION : MongoErrors.Change.CREATE_COLLECTION;
      case MongoArgs.DropCollection d -> MongoErrors.Change.DROP_COLLECTION;
    };
  }

  /** The one line of the classification. */
  static String reason(MongoArgs.Change c) {
    String ns = c.database() + "." + c.collection();
    return switch (c) {
      case MongoArgs.Update u -> "Update " + (u.many() ? "all matching documents" : "one matching document") + " in "
          + ns + ".";
      case MongoArgs.Insert i -> "Insert " + count(i.documents().size(), "document") + " into " + ns + ".";
      case MongoArgs.Delete d -> !d.many() ? "Delete one matching document from " + ns + "."
          : d.filter().isEmpty() ? "Delete every document of " + ns + "." : "Delete all matching documents from "
              + ns + ".";
      case MongoArgs.CreateIndex i -> "Create index " + PipelineValidator.clip(i.name()) + " on " + ns + ".";
      case MongoArgs.DropIndex d -> "Drop index " + PipelineValidator.clip(d.name()) + " of " + ns + ".";
      case MongoArgs.CollectionChange x -> x.rename() ? "Rename " + ns + " to " + x.destination() + "." : "Create " + ns + ".";
      case MongoArgs.DropCollection d -> "Drop collection " + ns + " with its documents and indexes.";
    };
  }

  /** Why an execution without an approved payload is refused. */
  static String unapproved(MongoArgs.Change c) {
    String what = switch (c) {
      case MongoArgs.Update u -> "updates";
      case MongoArgs.Insert i -> "inserts";
      case MongoArgs.Delete d -> "deletes";
      case MongoArgs.CreateIndex i -> "index changes";
      case MongoArgs.DropIndex d -> "index changes";
      case MongoArgs.CollectionChange x -> "collection changes";
      case MongoArgs.DropCollection d -> "collection drops";
    };
    return "MongoDB " + what + " require a prepared payload authorized by approval or Bypass.";
  }

  /**
   * Why an insert is larger than the call may send, or {@code null}: its documents' BSON against
   * {@code maxRequestBytes} ({@code 0} or no limits: not checked here). The whole insert is refused, never a part.
   */
  static String tooLarge(MongoArgs args, Limits limits) {
    if (!(args instanceof MongoArgs.Insert insert) || limits == null || limits.maxRequestBytes() <= 0) {
      return null;
    }
    long bytes = insert.bytes();
    if (bytes <= limits.maxRequestBytes()) {
      return null;
    }
    return "The " + count(insert.documents().size(), "document") + " take " + count(bytes, "byte") + " of BSON; a "
        + "request on this endpoint carries at most " + count(limits.maxRequestBytes(), "byte") + " ("
        + MongoTools.size(limits.maxRequestBytes()) + "). Insert fewer or smaller documents per call; nothing was "
        + "inserted.";
  }

  /** Whether {@code prepare} reads the server to show what the change would touch now. */
  static boolean measures(MongoArgs.Change c) {
    return !(c instanceof MongoArgs.Update) && !(c instanceof MongoArgs.CollectionChange);
  }

  // ── preview ───────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The exact command, as {@link MongoConnector#wireCommand} sends it, with its fields and warnings; no I/O. The
   * driver adds the call id as {@code comment}, and may send a lower {@code maxTimeMS} when less time is left.
   */
  static ActionPreview preview(ConnectionConfig cfg, MongoSettings s, MongoArgs.Change c, int maxTimeMs) {
    String verb = command(c);
    String ns = c.database() + "." + c.collection();
    ObjectNode payload = c.canonical();
    payload.put("maxTimeMS", maxTimeMs);
    String target = (s.parsed() == null ? "?" : String.join(",", s.parsed().hosts()) + "/" + c.database())
        + " · primary";
    List<Field> fields = new ArrayList<>(List.of(new Field("Database", c.database()),
        new Field("Collection", c.collection())));
    List<String> warnings = new ArrayList<>();
    NumberFormat numbers = NumberFormat.getIntegerInstance(Locale.US);
    switch (c) {
      case MongoArgs.Insert i -> {
        int without = i.withoutId();
        int all = i.documents().size();
        fields.add(new Field("Documents", numbers.format(all)));
        fields.add(new Field("Size", MongoTools.size(i.bytes()) + " of BSON"));
        fields.add(new Field("Ids", without == 0 ? "given in every document" : without == all
            ? (all == 1 ? "a new ObjectId for the document" : "a new ObjectId for each document") : without == 1
                ? "a new ObjectId for the one document without _id" : "a new ObjectId for each of the "
                    + numbers.format(without) + " documents without _id"));
        fields.add(new Field("Order", "ordered: an error stops the insert at that document; the documents before it "
            + "stay inserted"));
        fields.add(new Field("Write concern", ACKNOWLEDGED));
      }
      case MongoArgs.Delete d -> {
        fields.add(new Field("Documents affected", !d.many() ? "at most one" : d.filter().isEmpty()
            ? "every document of the collection" : "all matching documents"));
        fields.add(new Field("Write concern", ACKNOWLEDGED));
        if (d.filter().isEmpty()) {
          warnings.add(d.many() ? "The filter {} matches every document: this deletes every document of " + ns + "."
              : "The filter {} matches every document: MongoDB deletes the first one it finds.");
        }
      }
      case MongoArgs.CreateIndex i -> {
        fields.add(new Field("Index", i.name()));
        fields.add(new Field("Keys", Ejson.relaxed(i.keys())));
        fields.add(new Field("Options", options(i)));
        warnings.add("Building an index reads every document of " + ns + ": on a large collection it takes time, "
            + "memory and I/O on the server. MongoDB stops a build that runs past the time limit.");
        if (i.unique()) {
          warnings.add("A unique index fails to build when documents already repeat the indexed values.");
        }
        if (i.expireAfterSeconds() != null) {
          warnings.add("A TTL index deletes documents on its own: MongoDB removes each document "
              + numbers.format(i.expireAfterSeconds()) + " s after the date in its " + i.keys().getFirstKey()
              + " field.");
        }
      }
      case MongoArgs.DropIndex d -> {
        fields.add(new Field("Index", d.name()));
        warnings.add("Queries that use " + d.name() + " fall back to another index or a collection scan until it is "
            + "built again.");
      }
      case MongoArgs.CollectionChange x -> {
        if (x.rename()) fields.add(new Field("Destination", x.database() + "." + x.destination()));
        if (x.uuid() != null) fields.add(new Field("Source UUID", x.uuid().asUuid().toString()));
      }
      case MongoArgs.DropCollection d -> {
        fields.add(new Field("Removes", "the collection, all its documents and all its indexes"));
        warnings.add("Drops " + ns + ": the collection, all its documents and all its indexes are removed. This "
            + "can't be undone.");
      }
      case MongoArgs.Update u -> throw new IllegalArgumentException("Updates have a preview of their own.");
    }
    fields.add(new Field("Time limit", maxTimeMs > 0 ? MongoTools.seconds(Duration.ofMillis(maxTimeMs))
        : "the environment's"));
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", Ejson.relaxed(MongoConnector.wireCommand(c, 1,
            maxTimeMs)), cfg.name() + " · " + target + SshTunnels.via(cfg), verb + " " + ns + " · " + cfg.name()
            + " (" + cfg.env().id() + ")")
        .withFields(fields)
        .withWarnings(warnings)
        .withFacets(Map.of("mongo.namespace", ns, "mongo.command", verb))
        .withPayload(payload);
  }

  private static String options(MongoArgs.CreateIndex i) {
    List<String> out = new ArrayList<>();
    if (i.unique()) {
      out.add("unique");
    }
    if (i.sparse()) {
      out.add("sparse");
    }
    if (i.expireAfterSeconds() != null) {
      out.add("TTL: documents expire " + NumberFormat.getIntegerInstance(Locale.US).format(i.expireAfterSeconds())
          + " s after their date");
    }
    if (i.partialFilterExpression() != null) {
      out.add("partial: " + Ejson.relaxed(i.partialFilterExpression()));
    }
    return out.isEmpty() ? "none" : String.join(", ", out);
  }

  // ── impact (prepare) ──────────────────────────────────────────────────────────────────────────────────────────

  /**
   * What the change would touch now, read on the primary until {@code untilNanos}: the matching documents of a
   * delete (counted up to {@link #COUNT_CAP}, estimated for {@code {}}), the documents and indexes of a collection to
   * drop or index, the documents a TTL index would expire at once ({@code nowMillis}: the gateway's clock), an
   * index's definition. A read that fails or runs out of time leaves its line out; only a definite answer that there
   * is nothing to drop rejects the request.
   */
  static Impact impact(MongoClient client, MongoArgs.Change c, long untilNanos, long nowMillis, String comment) {
    MongoDatabase db = client.getDatabase(c.database()).withReadPreference(ReadPreference.primary());
    String ns = c.database() + "." + c.collection();
    List<Field> fields = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    NumberFormat numbers = NumberFormat.getIntegerInstance(Locale.US);
    switch (c) {
      case MongoArgs.Insert i -> {
        if ("".equals(type(db, i.collection(), untilNanos))) {
          warnings.add(ns + " doesn't exist: the insert creates it.");
        }
      }
      case MongoArgs.Delete d -> {
        String matching;
        if (d.filter().isEmpty()) {
          Long n = estimated(db, d.collection(), untilNanos, comment);
          matching = n == null ? null : n == 0 ? "none" : "every document: about " + numbers.format(n)
              + " (estimated)";
        } else {
          Long n = matching(db, d.collection(), d.filter(), untilNanos, comment);
          matching = n == null ? null : n == 0 ? "none" : n > COUNT_CAP ? "more than " + numbers.format(COUNT_CAP)
              : numbers.format(n);
        }
        if (matching != null) {
          fields.add(new Field("Matching documents now", matching));
        }
      }
      case MongoArgs.CreateIndex i -> {
        String type = type(db, i.collection(), untilNanos);
        if ("".equals(type)) {
          warnings.add(ns + " doesn't exist: MongoDB creates it with this index.");
          break;
        }
        documents(db, i.collection(), untilNanos, comment, fields);
        if (i.expireAfterSeconds() != null) {
          // MongoDB's TTL monitor deletes a document once the earliest date in the field is this old; $lt matches
          // dates only, as the monitor does.
          String field = i.keys().getFirstKey();
          Long expired = matching(db, i.collection(), new BsonDocument(field, new BsonDocument("$lt",
              new BsonDateTime(nowMillis - i.expireAfterSeconds() * 1_000L))), untilNanos, comment);
          if (expired != null) {
            String n = expired > COUNT_CAP ? "more than " + numbers.format(COUNT_CAP) : numbers.format(expired);
            fields.add(new Field("Expired at once", expired == 0 ? "none" : n));
            if (expired > 0) {
              warnings.add(n + (expired == 1 ? " document is" : " documents are") + " already older than the TTL: "
                  + "MongoDB deletes " + (expired == 1 ? "it" : "them") + " within about a minute of the build.");
            }
          }
        }
        Indexes indexes = indexes(db, i.collection(), untilNanos);
        if (indexes != null && indexes.specs() != null) {
          fields.add(new Field("Existing indexes", names(indexes.specs())));
          if (indexes.specs().stream().anyMatch(spec -> i.name().equals(name(spec)))) {
            warnings.add("An index named " + i.name() + " already exists: MongoDB builds nothing when its keys and "
                + "options are the same, and refuses the request otherwise.");
          }
        }
      }
      case MongoArgs.DropIndex d -> {
        Indexes indexes = indexes(db, d.collection(), untilNanos);
        if (indexes != null && indexes.missingCollection()) {
          return new Impact(List.of(), List.of(), ns + " doesn't exist: it has no index to drop. describe_connection "
              + "lists the collections.");
        }
        if (indexes != null && indexes.specs() != null) {
          BsonDocument spec = indexes.specs().stream().filter(x -> d.name().equals(name(x))).findFirst()
              .orElse(null);
          if (spec == null) {
            return new Impact(List.of(), List.of(), ns + " has no index " + PipelineValidator.clip(d.name())
                + ". Its indexes: " + names(indexes.specs()) + ".");
          }
          BsonDocument shown = spec.clone();
          shown.remove("v");
          shown.remove("ns");
          fields.add(new Field("Definition", Ejson.relaxed(shown)));
        }
        documents(db, d.collection(), untilNanos, comment, fields);
      }
      case MongoArgs.DropCollection d -> {
        String type = type(db, d.collection(), untilNanos);
        if ("".equals(type)) {
          return new Impact(List.of(), List.of(), ns + " doesn't exist: there is nothing to drop. "
              + "describe_connection lists the collections.");
        }
        if (type != null && !type.equals("collection")) {
          fields.add(new Field("Type", type));
        }
        if (!"view".equals(type)) {
          documents(db, d.collection(), untilNanos, comment, fields);
          Indexes indexes = indexes(db, d.collection(), untilNanos);
          if (indexes != null && indexes.specs() != null) {
            fields.add(new Field("Indexes", numbers.format(indexes.specs().size()) + ": " + names(indexes.specs())));
          }
        }
      }
      case MongoArgs.CollectionChange x -> { }
      case MongoArgs.Update u -> {
        // Updates don't read the server before approval.
      }
    }
    return new Impact(List.copyOf(fields), List.copyOf(warnings), null);
  }

  private static long left(long untilNanos) {
    return (untilNanos - System.nanoTime()) / 1_000_000;
  }

  /** The collection's type ({@code collection}, {@code view}, {@code timeseries}), "" when it doesn't exist. */
  private static String type(MongoDatabase db, String collection, long untilNanos) {
    long ms = left(untilNanos);
    if (ms < MIN_MS) {
      return null;
    }
    try {
      BsonDocument r = db.withTimeout(ms, TimeUnit.MILLISECONDS).runCommand(new BsonDocument("listCollections",
          new BsonInt32(1)).append("filter", new BsonDocument("name", new BsonString(collection)))
          .append("nameOnly", BsonBoolean.TRUE).append("authorizedCollections", BsonBoolean.TRUE),
          ReadPreference.primary(), BsonDocument.class);
      BsonArray batch = r.getDocument("cursor", new BsonDocument()).getArray("firstBatch", new BsonArray());
      if (batch.isEmpty()) {
        return "";
      }
      return batch.get(0) instanceof BsonDocument d ? d.getString("type", new BsonString("collection")).getValue()
          : "collection";
    } catch (MongoException e) {
      return null;
    }
  }

  private static void documents(MongoDatabase db, String collection, long untilNanos, String comment,
      List<Field> fields) {
    Long n = estimated(db, collection, untilNanos, comment);
    if (n != null) {
      fields.add(new Field("Documents", "about " + NumberFormat.getIntegerInstance(Locale.US).format(n)
          + " (estimated)"));
    }
  }

  private static Long estimated(MongoDatabase db, String collection, long untilNanos, String comment) {
    long ms = left(untilNanos);
    if (ms < MIN_MS) {
      return null;
    }
    try {
      return db.getCollection(collection, RawBsonDocument.class).withTimeout(ms, TimeUnit.MILLISECONDS)
          .estimatedDocumentCount(new EstimatedDocumentCountOptions().comment(comment));
    } catch (MongoException e) {
      return null;
    }
  }

  private static Long matching(MongoDatabase db, String collection, BsonDocument filter, long untilNanos,
      String comment) {
    long ms = left(untilNanos);
    if (ms < MIN_MS) {
      return null;
    }
    try {
      return db.getCollection(collection, RawBsonDocument.class).withTimeout(ms, TimeUnit.MILLISECONDS)
          .countDocuments(filter, new CountOptions().limit(COUNT_CAP + 1).comment(comment));
    } catch (MongoException e) {
      return null;
    }
  }

  /** A collection's indexes, or that it doesn't exist; {@code null} when they couldn't be read in time. */
  private record Indexes(List<BsonDocument> specs, boolean missingCollection) {}

  private static Indexes indexes(MongoDatabase db, String collection, long untilNanos) {
    long ms = left(untilNanos);
    if (ms < MIN_MS) {
      return null;
    }
    try {
      // The command itself: the driver's listIndexes answers an empty list for a collection that isn't there.
      BsonDocument r = db.withTimeout(ms, TimeUnit.MILLISECONDS).runCommand(new BsonDocument("listIndexes",
          new BsonString(collection)).append("cursor", new BsonDocument("batchSize", new BsonInt32(100))),
          ReadPreference.primary(), BsonDocument.class);
      List<BsonDocument> out = new ArrayList<>();
      for (BsonValue v : r.getDocument("cursor", new BsonDocument()).getArray("firstBatch", new BsonArray())) {
        if (v instanceof BsonDocument d) {
          out.add(d);
        }
      }
      return new Indexes(out, false);
    } catch (MongoCommandException e) {
      return e.getErrorCode() == 26 ? new Indexes(null, true) : null;
    } catch (MongoException e) {
      return null;
    }
  }

  private static String name(BsonDocument spec) {
    return spec.get("name") instanceof BsonString s ? s.getValue() : "?";
  }

  /** {@code _id_, status_1, …}: at most {@link #NAMES}, each clipped. */
  private static String names(List<BsonDocument> specs) {
    List<String> out = new ArrayList<>();
    for (BsonDocument spec : specs) {
      if (out.size() == NAMES) {
        out.add("…");
        break;
      }
      out.add(PipelineValidator.clip(name(spec)));
    }
    return out.isEmpty() ? "none" : String.join(", ", out);
  }

  // ── execute ───────────────────────────────────────────────────────────────────────────────────────────────────

  /** Runs an approved change on the primary within {@code timeoutMs}; never retried. */
  static ToolResult execute(MongoClient client, String tool, ConnectionConfig cfg, MongoArgs.Change c, int timeoutMs,
      String comment, long start, Limits limits) throws ConnectorException {
    return switch (c) {
      case MongoArgs.Insert i -> insert(collection(client, i, timeoutMs), tool, cfg, i, comment, start, limits);
      case MongoArgs.Delete d -> delete(collection(client, d, timeoutMs), tool, cfg, d, comment, start);
      case MongoArgs.CreateIndex i -> runCommand(client, tool, cfg, i, timeoutMs, comment, start);
      case MongoArgs.DropIndex d -> runCommand(client, tool, cfg, d, timeoutMs, comment, start);
      case MongoArgs.CollectionChange x -> runCommand(client, tool, cfg, x, timeoutMs, comment, start);
      case MongoArgs.DropCollection d -> runCommand(client, tool, cfg, d, timeoutMs, comment, start);
      case MongoArgs.Update u -> throw new IllegalArgumentException("Updates run in MongoConnector.");
    };
  }

  /**
   * The collection of a write: the primary, acknowledged writes, the full operation deadline (server selection,
   * the wait for a connection and the server's {@code maxTimeMS}). The client disables retryable writes, so a write
   * is never replayed after an uncertain result.
   */
  private static MongoCollection<BsonDocument> collection(MongoClient client, MongoArgs.Change c, int timeoutMs) {
    return client.getDatabase(c.database()).getCollection(c.collection(), BsonDocument.class)
        .withReadPreference(ReadPreference.primary()).withWriteConcern(WriteConcern.ACKNOWLEDGED)
        .withTimeout(timeoutMs, TimeUnit.MILLISECONDS);
  }

  /**
   * One ordered {@code insertMany}. A document the server refuses (a duplicate key, a failed validation) stops it
   * there: that is a known outcome, answered as an error with the documents inserted before it. A write concern error
   * or a lost connection is left to {@link MongoErrors#change}: the outcome is unknown.
   */
  private static ToolResult insert(MongoCollection<BsonDocument> col, String tool, ConnectionConfig cfg,
      MongoArgs.Insert args, String comment, long start, Limits limits) {
    List<BsonDocument> documents = args.copies();
    int inserted;
    BulkWriteError refused = null;
    try {
      col.insertMany(documents, new InsertManyOptions().ordered(true).comment(comment));
      inserted = documents.size();
    } catch (MongoBulkWriteException e) {
      if (e.getWriteConcernError() != null || e.getWriteErrors().isEmpty()) {
        throw e;
      }
      refused = e.getWriteErrors().getFirst();
      inserted = Math.clamp(refused.getIndex(), 0, documents.size());
    }
    String ns = args.database() + "." + args.collection();
    ObjectNode out = Ejson.JSON.createObjectNode();
    out.put("tool", tool);
    out.put("connection", cfg.name());
    out.put("database", args.database());
    out.put("collection", args.collection());
    out.put("acknowledged", true);
    out.put("insertedCount", inserted);
    boolean[] cut = new boolean[1];
    out.set("insertedIds", ids(documents, inserted, limits, cut));
    if (cut[0]) {
      out.put("insertedIdsTruncated", true);
    }
    out.put("elapsedMs", Duration.ofNanos(System.nanoTime() - start).toMillis());
    if (refused == null) {
      return ToolResult.json(out, "Inserted " + count(inserted, "document") + " into " + ns + " on " + cfg.name()
          + ".");
    }
    out.put("requestedCount", documents.size());
    String message = MongoErrors.firstLine(refused.getMessage());
    ObjectNode error = out.putObject("writeError");
    error.put("index", refused.getIndex());
    error.put("code", refused.getCode());
    error.put("message", message);
    String which = "document " + (refused.getIndex() + 1) + " (index " + refused.getIndex() + ")";
    String text = inserted == 0
        ? "MongoDB refused " + which + " of the insert into " + ns + " on " + cfg.name() + ": " + message + " (code "
            + refused.getCode() + "). No document was inserted."
        : "Inserted " + inserted + " of " + count(documents.size(), "document") + " into " + ns + " on " + cfg.name()
            + ", then MongoDB refused " + which + ": " + message + " (code " + refused.getCode() + "). The documents "
            + "before it stay inserted; it and the ones after it weren't inserted.";
    return new ToolResult(List.of(ToolResult.Content.text(text)), out, true, null, false, null, List.of(), 0, 0,
        null);
  }

  /** The ids of the first {@code count} documents, each cut like a cell, within a quarter of the response budget. */
  private static ArrayNode ids(List<BsonDocument> documents, int count, Limits limits, boolean[] cut) {
    ArrayNode out = Ejson.JSON.createArrayNode();
    long budget = Math.max(4_096, limits.maxResponseBytes() / 4);
    int maxChars = Math.max(256, limits.maxCellChars());
    long used = 0;
    for (int i = 0; i < count; i++) {
      BsonValue id = documents.get(i).get("_id");
      BsonDocument wrapped = BoundedBson.decode(new RawBsonDocument(new BsonDocument("id", id == null
          ? BsonNull.VALUE : id), CODEC), maxChars, new int[1]);
      String json = Ejson.relaxed(wrapped);
      if (used + json.length() > budget) {
        cut[0] = true;
        break;
      }
      used += json.length();
      out.add(Ejson.JSON.readTree(json).get("id"));
    }
    return out;
  }

  private static ToolResult delete(MongoCollection<BsonDocument> col, String tool, ConnectionConfig cfg,
      MongoArgs.Delete args, String comment, long start) {
    DeleteOptions options = new DeleteOptions().comment(comment);
    DeleteResult result = args.many() ? col.deleteMany(args.filter(), options) : col.deleteOne(args.filter(),
        options);
    ObjectNode out = Ejson.JSON.createObjectNode();
    out.put("tool", tool);
    out.put("connection", cfg.name());
    out.put("database", args.database());
    out.put("collection", args.collection());
    out.put("acknowledged", result.wasAcknowledged());
    out.put("deletedCount", result.getDeletedCount());
    out.put("elapsedMs", Duration.ofNanos(System.nanoTime() - start).toMillis());
    return ToolResult.json(out, "Deleted " + count(result.getDeletedCount(), "document") + " from "
        + args.database() + "." + args.collection() + " on " + cfg.name() + ".");
  }

  /**
   * {@code createIndexes}, {@code dropIndexes} or {@code drop} as the person approved it, with the call id as
   * {@code comment}; the driver adds {@code maxTimeMS} from the remaining time. A write concern error in the answer
   * means the change was made but may not last: an unknown outcome.
   */
  private static ToolResult runCommand(MongoClient client, String tool, ConnectionConfig cfg, MongoArgs.Change c,
      int timeoutMs, String comment, long start) throws ConnectorException {
    BsonDocument command = MongoConnector.wireCommand(c, 1, 0).append("comment", new BsonString(comment));
    if (c instanceof MongoArgs.CollectionChange x && x.rename() && x.uuid() == null) {
      throw ConnectorException.denied("The rename requires approval for a verified source collection UUID.");
    }
    String commandDb = c instanceof MongoArgs.CollectionChange x && x.rename() ? "admin" : c.database();
    MongoDatabase db = client.getDatabase(commandDb).withTimeout(timeoutMs, TimeUnit.MILLISECONDS);
    BsonDocument reply = db.runCommand(command, ReadPreference.primary(), BsonDocument.class);
    if (reply.get("writeConcernError") instanceof BsonDocument wce) {
      MongoErrors.Change kind = kind(c);
      throw MongoErrors.unknown(MongoErrors.unconfirmed(kind, cfg.name(), wce.getString("errmsg",
          new BsonString("no details")).getValue()), kind, null);
    }
    String ns = c.database() + "." + c.collection();
    ObjectNode out = Ejson.JSON.createObjectNode();
    out.put("tool", tool);
    out.put("connection", cfg.name());
    out.put("database", c.database());
    out.put("collection", c.collection());
    String text;
    switch (c) {
      case MongoArgs.CreateIndex i -> {
        boolean created = created(reply);
        out.put("name", i.name());
        out.put("created", created);
        if (reply.get("numIndexesBefore") instanceof BsonNumber before
            && reply.get("numIndexesAfter") instanceof BsonNumber after) {
          out.put("indexesBefore", before.intValue());
          out.put("indexesAfter", after.intValue());
        }
        boolean collectionCreated = reply.getBoolean("createdCollectionAutomatically", BsonBoolean.FALSE).getValue();
        if (collectionCreated) {
          out.put("createdCollection", true);
        }
        text = created ? "Created index " + i.name() + " on " + ns + " on " + cfg.name() + "."
            + (collectionCreated ? " MongoDB created the collection for it." : "")
            : "Index " + i.name() + " already exists on " + ns + " on " + cfg.name() + ": MongoDB built nothing.";
      }
      case MongoArgs.DropIndex d -> {
        out.put("name", d.name());
        out.put("dropped", true);
        if (reply.get("nIndexesWas") instanceof BsonNumber was) {
          out.put("indexesBefore", was.intValue());
        }
        text = "Dropped index " + d.name() + " of " + ns + " on " + cfg.name() + ".";
      }
      case MongoArgs.CollectionChange x -> {
        if (x.rename()) out.put("destination", x.destination());
        out.put("acknowledged", true);
        text = x.rename() ? "Renamed " + ns + " to " + x.destination() + "." : "Collection " + ns + " is ready.";
      }
      case MongoArgs.DropCollection d -> {
        out.put("dropped", true);
        if (reply.get("nIndexesWas") instanceof BsonNumber was) {
          out.put("indexesBefore", was.intValue());
        }
        text = "Dropped collection " + ns + " on " + cfg.name() + " with its documents and indexes.";
      }
      default -> throw new IllegalArgumentException("Not a command of its own: " + tool);
    }
    out.put("elapsedMs", Duration.ofNanos(System.nanoTime() - start).toMillis());
    return ToolResult.json(out, text);
  }

  /**
   * Whether {@code createIndexes} built an index: more indexes after than before, on the server or on any shard
   * ({@code raw}); MongoDB notes "all indexes already exist" otherwise.
   */
  static boolean created(BsonDocument reply) {
    if (reply.get("numIndexesBefore") instanceof BsonNumber before
        && reply.get("numIndexesAfter") instanceof BsonNumber after) {
      return after.intValue() > before.intValue();
    }
    if (reply.get("raw") instanceof BsonDocument raw) {
      for (BsonValue shard : raw.values()) {
        if (shard instanceof BsonDocument d && created(d)) {
          return true;
        }
      }
      return false;
    }
    return !reply.containsKey("note");
  }

  static String count(long n, String noun) {
    return NumberFormat.getIntegerInstance(Locale.US).format(n) + " " + noun + (n == 1 ? "" : "s");
  }
}
