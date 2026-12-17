package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connectors.mongodb.Ejson.BadArgument;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.bson.BsonDecimal128;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonInt64;
import org.bson.types.Decimal128;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.node.ObjectNode;

/**
 * The change tools besides updates without a server: their arguments, classification, the namespace and policy
 * refusals, the request size of an insert, the exact command each approval shows, the payload that runs, and that
 * nothing runs without an approved payload.
 */
class MongoChangesTest {

  private static final MongoConnector CONNECTOR = new MongoConnector();
  private static final ConnectionConfig CONFIG = Fixtures.uri(Env.DEV, "mongodb://127.0.0.1:1/orders");
  private static final List<String> CHANGES = List.of("mongo_insert", "mongo_delete", "mongo_delete_many",
      "mongo_create_index", "mongo_drop_index", "mongo_drop_collection");

  @AfterAll
  static void close() {
    CONNECTOR.close();
  }

  /** Valid arguments of each change tool on orders.orders. */
  private static ObjectNode valid(String tool) {
    return Fixtures.json(switch (tool) {
      case "mongo_insert" -> "{\"collection\":\"orders\",\"documents\":[{\"_id\":1,\"sku\":\"a\"},{\"sku\":\"b\"}]}";
      case "mongo_update", "mongo_update_many" -> "{\"collection\":\"orders\",\"filter\":{\"status\":\"stale\"},"
          + "\"update\":{\"$set\":{\"status\":\"gone\"}}}";
      case "mongo_delete", "mongo_delete_many" -> "{\"collection\":\"orders\",\"filter\":{\"status\":\"stale\"}}";
      case "mongo_create_index" -> "{\"collection\":\"orders\",\"keys\":{\"status\":1}}";
      case "mongo_drop_index" -> "{\"collection\":\"orders\",\"name\":\"status_1\"}";
      default -> "{\"collection\":\"orders\"}";
    });
  }

  private static Classification classify(String tool, ObjectNode args) {
    return classify(tool, args, CONFIG);
  }

  private static Classification classify(String tool, ObjectNode args, ConnectionConfig cfg) {
    return CONNECTOR.classify(Fixtures.call(tool, args.toString()), cfg, Fixtures.policy(cfg.env()));
  }

  /** A context too short for prepare to read the server: the preview without I/O. */
  private static Fixtures.Context quick(Env env) {
    return new Fixtures.Context(env, Fixtures.Context.limits(env), Duration.ofSeconds(1), null);
  }

  private static ActionPreview preview(String tool, ObjectNode args, ConnectionConfig cfg) {
    PreparedAction p = CONNECTOR.prepare(Fixtures.call(tool, args.toString()), cfg, Fixtures.Secrets.none(),
        quick(cfg.env()));
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    return p.preview();
  }

  private static Limits requestLimit(Env env, long bytes) {
    Limits l = Fixtures.Context.limits(env);
    return new Limits(l.maxRows(), l.maxLines(), l.maxResponseBytes(), bytes, l.maxOutputBytes(), l.maxStderrBytes(),
        l.maxCellChars(), l.statementTimeout(), l.commandTimeout(), l.toolTimeout(), l.maxRange());
  }

  // ── classification ────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void everyChangeIsAMutationWithAOneLineReason() {
    Map<String, String> reasons = Map.of(
        "mongo_insert", "Insert 2 documents into orders.orders.",
        "mongo_delete", "Delete one matching document from orders.orders.",
        "mongo_delete_many", "Delete all matching documents from orders.orders.",
        "mongo_create_index", "Create index status_1 on orders.orders.",
        "mongo_drop_index", "Drop index status_1 of orders.orders.",
        "mongo_drop_collection", "Drop collection orders.orders with its documents and indexes.");
    for (String tool : CHANGES) {
      Classification c = classify(tool, valid(tool));
      assertThat(c.kind()).as(tool).isEqualTo(Classification.Kind.MUTATION);
      assertThat(c.reason()).as(tool).isEqualTo(reasons.get(tool));
    }
    assertThat(classify("mongo_delete_many", valid("mongo_delete_many").put("filter", "{}")).reason())
        .isEqualTo("Delete every document of orders.orders.");
  }

  @Test
  void argumentsThatDontParseAreRefusedAsBadArguments() {
    String deep = "{\"a\":".repeat(70) + "1" + "}".repeat(70);
    List<String[]> cases = List.of(
        new String[] {"mongo_insert", "{\"collection\":\"orders\"}"},
        new String[] {"mongo_insert", "{\"collection\":\"orders\",\"documents\":[]}"},
        new String[] {"mongo_insert", "{\"collection\":\"orders\",\"documents\":{\"_id\":1}}"},
        new String[] {"mongo_insert", "{\"collection\":\"orders\",\"documents\":[1]}"},
        new String[] {"mongo_insert", "{\"collection\":\"orders\",\"documents\":[\"{a: ObjectId('zz')}\"]}"},
        new String[] {"mongo_insert", "{\"collection\":\"orders\",\"documents\":[" + deep + "]}"},
        new String[] {"mongo_insert", "{\"collection\":\"or$ders\",\"documents\":[{}]}"},
        new String[] {"mongo_delete", "{\"collection\":\"orders\"}"},
        new String[] {"mongo_delete_many", "{\"collection\":\"orders\",\"filter\":null}"},
        new String[] {"mongo_delete_many", "{\"collection\":\"orders\",\"filter\":5}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\"}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":\"{a: 1}\"}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":2}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":\"2d\"}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"$**\":1}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a..b\":1}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},\"name\":\"*\"}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},\"name\":\"\"}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},\"unique\":\"yes\"}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},"
            + "\"expireAfterSeconds\":-1}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},"
            + "\"partialFilterExpression\":{}}"},
        new String[] {"mongo_create_index", "{\"collection\":\"orders\",\"keys\":{\"a\":1},\"sparse\":true,"
            + "\"partialFilterExpression\":{\"a\":{\"$exists\":true}}}"},
        new String[] {"mongo_drop_index", "{\"collection\":\"orders\"}"},
        new String[] {"mongo_drop_index", "{\"collection\":\"orders\",\"name\":\"\"}"},
        new String[] {"mongo_drop_collection", "{\"collection\":\".orders\"}"});
    for (String[] c : cases) {
      Classification result = CONNECTOR.classify(Fixtures.call(c[0], c[1]), CONFIG, Fixtures.policy(Env.DEV));
      assertThat(result.ruleId()).as(c[0] + " " + c[1]).isEqualTo("dev.mongodb.bad-argument");
    }
    StringBuilder keys = new StringBuilder("{");
    for (int i = 0; i < 33; i++) {
      keys.append(i == 0 ? "" : ",").append("\"k").append(i).append("\":1");
    }
    assertThat(classify("mongo_create_index", Fixtures.json("{\"collection\":\"orders\",\"keys\":" + keys + "}}"))
        .reason()).isEqualTo("An index has 1 to 32 keys.");
  }

  @Test
  void insertedDocumentsAreDataNotOperators() {
    ObjectNode args = Fixtures.json("{\"collection\":\"orders\",\"documents\":[{\"$where\":\"field\","
        + "\"note\":{\"$function\":1,\"$out\":\"x\"}}]}");

    assertThat(classify("mongo_insert", args).kind()).isEqualTo(Classification.Kind.MUTATION);
  }

  @Test
  void deleteFiltersAndPartialIndexesGetTheChecksOfAFilter() {
    Classification out = classify("mongo_delete_many", valid("mongo_delete_many").set("filter",
        Fixtures.json("{\"a\":{\"$out\":1}}")));
    assertThat(out.ruleId()).isEqualTo("dev.mongodb.write-stage");
    assertThat(out.reason()).isEqualTo("$out writes to a collection. mongo_delete_many doesn't allow $out or $merge.");
    assertThat(classify("mongo_delete", valid("mongo_delete").set("filter", Fixtures.json("{\"$where\":\"1\"}")))
        .ruleId()).isEqualTo("dev.mongodb.server-js");
    assertThat(classify("mongo_delete", valid("mongo_delete").put("filter", "{$expr: {$_internalOp: 1}}"))
        .ruleId()).isEqualTo("dev.mongodb.internal-operator");
    assertThat(classify("mongo_create_index", valid("mongo_create_index").set("partialFilterExpression",
        Fixtures.json("{\"$where\":\"true\"}"))).ruleId()).isEqualTo("dev.mongodb.server-js");
    assertThat(classify("mongo_create_index", valid("mongo_create_index").set("partialFilterExpression",
        Fixtures.json("{\"a\":{\"$_internalX\":1}}"))).ruleId()).isEqualTo("dev.mongodb.internal-operator");
    assertThat(classify("mongo_create_index", valid("mongo_create_index").set("partialFilterExpression",
        Fixtures.json("{\"status\":{\"$eq\":\"paid\"}}"))).kind()).isEqualTo(Classification.Kind.MUTATION);
  }

  @Test
  void theNamespaceRulesOfTheUpdatesApplyToEveryChange() {
    ConnectionConfig scoped = Fixtures.config(Env.DEV, """
        {"connection":{"uri":"mongodb://127.0.0.1:1/orders","databases":["orders"]},
         "advanced":{"namespaceAllowlist":["orders.orders"]}}
        """);
    for (String tool : CHANGES) {
      for (ObjectNode denied : List.of(valid(tool).put("database", "inventory"), valid(tool).put("collection",
          "customers"))) {
        assertThat(classify(tool, denied, scoped).ruleId()).as(tool + " " + denied)
            .isEqualTo("dev.mongodb.namespace-not-allowed");
      }
      assertThat(classify(tool, valid(tool), scoped).kind()).as(tool).isEqualTo(Classification.Kind.MUTATION);
      // Without an allowlist the system databases and system.* collections stay closed.
      for (ObjectNode closed : List.of(valid(tool).put("database", "admin"), valid(tool).put("database", "local"),
          valid(tool).put("database", "config"), valid(tool).put("collection", "system.views"))) {
        assertThat(classify(tool, closed).kind()).as(tool + " " + closed).isEqualTo(Classification.Kind.DENY);
      }
    }
  }

  @Test
  void theIdIndexAndEveryIndexAtOnceAreNeverDropped() {
    Classification id = classify("mongo_drop_index", valid("mongo_drop_index").put("name", "_id_"));
    Classification all = classify("mongo_drop_index", valid("mongo_drop_index").put("name", "*"));

    assertThat(id.ruleId()).isEqualTo("dev.mongodb.index-not-allowed");
    assertThat(id.reason()).startsWith("The _id_ index can't be dropped");
    assertThat(all.ruleId()).isEqualTo("dev.mongodb.index-not-allowed");
    assertThat(all.reason()).startsWith("* drops every index of a collection");
  }

  /** A connection whose allowlist names two system collections of orders. */
  private static final ConnectionConfig SYSTEM_OPEN = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":"
      + "\"mongodb://127.0.0.1:1/orders\"},\"advanced\":{\"namespaceAllowlist\":[\"orders.system.js\","
      + "\"orders.system.views\",\"orders.*\"]}}");

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many",
      "mongo_create_index", "mongo_drop_index", "mongo_drop_collection"})
  void noChangeTouchesASystemCollectionEvenWhenTheAllowlistNamesIt(String tool) {
    for (String collection : List.of("system.js", "system.views", "system.profile")) {
      ObjectNode args = valid(tool).put("collection", collection);
      var call = Fixtures.call(tool, args.toString());

      Classification c = classify(tool, args, SYSTEM_OPEN);
      assertThat(c.ruleId()).as(tool + " " + collection).isEqualTo("dev.mongodb.system-collection");
      assertThat(c.reason()).isEqualTo("orders." + collection + " is a system collection: GateRook never changes "
          + "system.* collections, even when the connection's allowlist names one. They are the server's own: "
          + "system.js holds stored JavaScript, system.views defines views.");
      PreparedAction p = CONNECTOR.prepare(call, SYSTEM_OPEN, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV));
      assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(p.message()).isEqualTo(c.reason());
      // A payload edited after approval is refused again before any connection.
      ObjectNode payload = MongoArgs.parse(tool, args, "orders").canonical().put("maxTimeMS", 1_000);
      assertThatThrownBy(() -> CONNECTOR.execute(call, SYSTEM_OPEN, Fixtures.Secrets.none(),
          Fixtures.Context.approved(Env.DEV, payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).isEqualTo(c.reason());
          });
    }
    // Without an allowlist, and in a system database, the same rule answers.
    assertThat(classify(tool, valid(tool).put("collection", "system.js")).ruleId())
        .isEqualTo("dev.mongodb.system-collection");
    assertThat(classify(tool, valid(tool).put("database", "admin").put("collection", "system.users")).ruleId())
        .isEqualTo("dev.mongodb.system-collection");
    assertThat(CONNECTOR.openClients()).isZero();
  }

  @Test
  void readsOfASystemCollectionKeepTheAllowlistsRule() {
    List<String[]> reads = List.of(new String[] {"mongo_find", "{\"collection\":\"system.js\"}"},
        new String[] {"mongo_aggregate", "{\"collection\":\"system.views\",\"pipeline\":[{\"$match\":{}}]}"},
        new String[] {"mongo_count", "{\"collection\":\"system.js\"}"},
        new String[] {"mongo_explain", "{\"collection\":\"system.views\"}"});
    for (String[] r : reads) {
      assertThat(CONNECTOR.classify(Fixtures.call(r[0], r[1]), SYSTEM_OPEN, Fixtures.policy(Env.DEV)).kind())
          .as(r[0] + " with the allowlist").isEqualTo(Classification.Kind.READ);
      assertThat(CONNECTOR.classify(Fixtures.call(r[0], r[1]), CONFIG, Fixtures.policy(Env.DEV)).ruleId())
          .as(r[0] + " without it").isEqualTo("dev.mongodb.namespace-not-allowed");
    }
  }

  @Test
  void anInsertLargerThanTheRequestLimitIsRefusedWhole() throws Exception {
    ObjectNode args = Fixtures.json("{\"collection\":\"orders\",\"documents\":[{\"pad\":\"" + "x".repeat(600)
        + "\"},{\"pad\":\"" + "y".repeat(600) + "\"}]}");
    long bytes = ((MongoArgs.Insert) MongoArgs.parse("mongo_insert", args, "orders")).bytes();
    Limits small = requestLimit(Env.DEV, bytes - 1);
    Limits exact = requestLimit(Env.DEV, bytes);

    Classification denied = CONNECTOR.classify(Fixtures.call("mongo_insert", args.toString()), CONFIG,
        new PolicyView(Env.DEV, "dev.mongodb", null, small));
    assertThat(denied.ruleId()).isEqualTo("dev.mongodb.request-too-large");
    assertThat(denied.reason()).isEqualTo("The 2 documents take " + String.format(Locale.US, "%,d", bytes)
        + " bytes of BSON; a request on this endpoint carries at most " + String.format(Locale.US, "%,d", bytes - 1)
        + " bytes (1 KB). Insert fewer or smaller documents per call; nothing was inserted.");
    assertThat(CONNECTOR.classify(Fixtures.call("mongo_insert", args.toString()), CONFIG,
        new PolicyView(Env.DEV, "dev.mongodb", null, exact)).kind()).isEqualTo(Classification.Kind.MUTATION);
    PreparedAction rejected = CONNECTOR.prepare(Fixtures.call("mongo_insert", args.toString()), CONFIG,
        Fixtures.Secrets.none(), new Fixtures.Context(Env.DEV, small, Duration.ofSeconds(1), null));
    assertThat(rejected.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    ObjectNode payload = MongoArgs.parse("mongo_insert", args, "orders").canonical().put("maxTimeMS", 1000);
    assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("mongo_insert", args.toString()), CONFIG,
        Fixtures.Secrets.none(), new Fixtures.Context(Env.DEV, small, Duration.ofSeconds(5), payload)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("nothing was inserted");
        });
    assertThat(CONNECTOR.openClients()).isZero();
  }

  // ── the approval ──────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anInsertShowsItsDocumentsAsSentAndWhichGetANewId() {
    ConnectionConfig prod = Fixtures.config(Env.PROD, "{\"connection\":{\"uri\":\"mongodb://mongo.example.com/"
        + "orders\"},\"advanced\":{\"maxTimeMs\":1500}}");
    ActionPreview p = preview("mongo_insert", Fixtures.json("{\"collection\":\"orders\",\"documents\":[{\"_id\":1,"
        + "\"sku\":\"a\"},\"{sku: 'b', at: ISODate('2026-10-22T00:00:00Z'), n: NumberLong('9007199254740993')}\"]}"),
        prod);

    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(p.text()).isEqualTo("{\"insert\": \"orders\", \"documents\": [{\"_id\": 1, \"sku\": \"a\"}, "
        + "{\"sku\": \"b\", \"at\": {\"$date\": \"2026-10-22T00:00:00Z\"}, \"n\": {\"$numberLong\": "
        + "\"9007199254740993\"}}], \"ordered\": true, \"maxTimeMS\": 1500}");
    assertThat(p.target()).isEqualTo("orders-mongo · mongo.example.com/orders · primary");
    assertThat(p.summary()).isEqualTo("insert orders.orders · orders-mongo (prod)");
    assertThat(p.fields()).contains(new ActionPreview.Field("Documents", "2"),
        new ActionPreview.Field("Ids", "a new ObjectId for the one document without _id"),
        new ActionPreview.Field("Write concern", "acknowledged (the server's default)"),
        new ActionPreview.Field("Time limit", "1.5 s"));
    assertThat(p.fields()).extracting(ActionPreview.Field::label).doesNotContain("Read preference",
        "Documents returned");
    assertThat(p.auditFacets()).isEqualTo(Map.of("mongo.namespace", "orders.orders", "mongo.command", "insert"));
    assertThat(p.payload().path("documents").size()).isEqualTo(2);
    assertThat(p.payload().at("/documents/1/n/$numberLong").asString()).isEqualTo("9007199254740993");
    assertThat(p.payload().path("maxTimeMS").asInt()).isEqualTo(1500);
  }

  @Test
  void aDeleteShowsItsFilterAndWarnsWhenItMatchesEverything() {
    ActionPreview many = preview("mongo_delete_many", valid("mongo_delete_many").put("filter", "{}"), CONFIG);
    ActionPreview one = preview("mongo_delete", valid("mongo_delete").put("filter", "{}"), CONFIG);
    ActionPreview filtered = preview("mongo_delete", valid("mongo_delete"), CONFIG);

    assertThat(many.text()).isEqualTo("{\"delete\": \"orders\", \"deletes\": [{\"q\": {}, \"limit\": 0}], "
        + "\"ordered\": true, \"maxTimeMS\": 5000}");
    assertThat(many.fields()).contains(new ActionPreview.Field("Documents affected",
        "every document of the collection"));
    assertThat(many.warnings()).containsExactly("The filter {} matches every document: this deletes every document "
        + "of orders.orders.");
    assertThat(many.summary()).startsWith("deleteMany orders.orders");
    assertThat(many.auditFacets()).containsEntry("mongo.command", "deleteMany");
    assertThat(one.text()).isEqualTo("{\"delete\": \"orders\", \"deletes\": [{\"q\": {}, \"limit\": 1}], "
        + "\"ordered\": true, \"maxTimeMS\": 5000}");
    assertThat(one.warnings()).containsExactly("The filter {} matches every document: MongoDB deletes the first one "
        + "it finds.");
    assertThat(filtered.warnings()).isEmpty();
    assertThat(filtered.fields()).contains(new ActionPreview.Field("Documents affected", "at most one"));
    assertThat(filtered.payload().path("filter").asString()).isEqualTo("{\"status\": \"stale\"}");
    assertThat(filtered.payload().path("many").asBoolean(true)).isFalse();
  }

  @Test
  void anIndexBuildShowsItsKeysOptionsAndWhatItCosts() {
    ActionPreview p = preview("mongo_create_index", Fixtures.json("{\"collection\":\"orders\",\"keys\":"
        + "{\"created_at\":-1},\"name\":\"by_age\",\"unique\":true,\"expireAfterSeconds\":3600,"
        + "\"partialFilterExpression\":{\"status\":\"paid\"}}"), CONFIG);
    ActionPreview plain = preview("mongo_create_index", Fixtures.json("{\"collection\":\"orders\",\"keys\":"
        + "{\"status\":1,\"created_at\":-1.0,\"title\":\"text\"}}"), CONFIG);

    assertThat(p.text()).isEqualTo("{\"createIndexes\": \"orders\", \"indexes\": [{\"key\": {\"created_at\": -1}, "
        + "\"name\": \"by_age\", \"unique\": true, \"expireAfterSeconds\": 3600, \"partialFilterExpression\": "
        + "{\"status\": \"paid\"}}], \"maxTimeMS\": 5000}");
    assertThat(p.fields()).contains(new ActionPreview.Field("Index", "by_age"),
        new ActionPreview.Field("Keys", "{\"created_at\": -1}"),
        new ActionPreview.Field("Options", "unique, TTL: documents expire 3,600 s after their date, partial: "
            + "{\"status\": \"paid\"}"));
    assertThat(p.warnings()).hasSize(3);
    assertThat(p.warnings().get(0)).startsWith("Building an index reads every document of orders.orders");
    assertThat(p.warnings().get(2)).isEqualTo("A TTL index deletes documents on its own: MongoDB removes each "
        + "document 3,600 s after the date in its created_at field.");
    assertThat(p.auditFacets()).containsEntry("mongo.command", "createIndexes");
    // The keys keep their order; -1.0 is sent as -1, and the name is the driver's.
    assertThat(plain.text()).isEqualTo("{\"createIndexes\": \"orders\", \"indexes\": [{\"key\": {\"status\": 1, "
        + "\"created_at\": -1, \"title\": \"text\"}, \"name\": \"status_1_created_at_-1_title_text\"}], "
        + "\"maxTimeMS\": 5000}");
    assertThat(plain.fields()).contains(new ActionPreview.Field("Options", "none"));
    assertThat(plain.payload().path("name").asString()).isEqualTo("status_1_created_at_-1_title_text");
  }

  @Test
  void dropsShowTheCommandAndWhatIsLost() {
    ActionPreview index = preview("mongo_drop_index", valid("mongo_drop_index"), CONFIG);
    ActionPreview collection = preview("mongo_drop_collection", valid("mongo_drop_collection"), CONFIG);

    assertThat(index.text()).isEqualTo("{\"dropIndexes\": \"orders\", \"index\": \"status_1\", \"maxTimeMS\": 5000}");
    assertThat(index.warnings()).containsExactly("Queries that use status_1 fall back to another index or a "
        + "collection scan until it is built again.");
    assertThat(index.auditFacets()).containsEntry("mongo.command", "dropIndexes");
    assertThat(collection.text()).isEqualTo("{\"drop\": \"orders\", \"maxTimeMS\": 5000}");
    assertThat(collection.warnings()).containsExactly("Drops orders.orders: the collection, all its documents and "
        + "all its indexes are removed. This can't be undone.");
    assertThat(collection.fields()).contains(new ActionPreview.Field("Removes", "the collection, all its documents "
        + "and all its indexes"));
    assertThat(collection.target()).endsWith("· primary");
    assertThat(collection.summary()).isEqualTo("drop orders.orders · orders-mongo (dev)");
  }

  /** The core shows an agent's note to the approver as unverified; the command and its payload never carry it. */
  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many",
      "mongo_create_index", "mongo_drop_index", "mongo_drop_collection"})
  void everyChangeTakesANoteForTheApproverThatIsNeverSent(String tool) {
    ToolDefinition definition = CONNECTOR.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst()
        .orElseThrow();
    assertThat(definition.inputSchema().at("/properties/note/maxLength").asInt()).as(tool).isEqualTo(500);
    ObjectNode args = valid(tool).put("note", "Clean up after the export test");
    assertThat(classify(tool, args).kind()).as(tool).isEqualTo(Classification.Kind.MUTATION);
    ActionPreview p = preview(tool, args, CONFIG);
    assertThat(p.text()).as(tool).doesNotContain("export test");
    assertThat(p.payload().has("note")).as(tool).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many",
      "mongo_create_index", "mongo_drop_index", "mongo_drop_collection"})
  void thePreviewIsTheCommandWithoutAWriteConcernOfItsOwn(String tool) {
    ActionPreview described = CONNECTOR.describeAction(Fixtures.call(tool, valid(tool).toString()), CONFIG);
    ActionPreview prepared = preview(tool, valid(tool), CONFIG);

    // The writes use the server's default write concern: the driver sends none, and the fields say which it is.
    assertThat(prepared.text()).doesNotContain("writeConcern").endsWith(", \"maxTimeMS\": 5000}");
    if (List.of("mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many")
        .contains(tool)) {
      assertThat(prepared.fields()).as(tool).contains(new ActionPreview.Field("Write concern",
          "acknowledged (the server's default)"));
    }
    assertThat(described.text()).doesNotContain("maxTimeMS");
    assertThat(without((ObjectNode) described.payload(), "maxTimeMS"))
        .isEqualTo(without((ObjectNode) prepared.payload(), "maxTimeMS"));
    assertThat(prepared.impact()).as("no time was left to read the server").isEmpty();
  }

  private static ObjectNode without(ObjectNode node, String field) {
    ObjectNode copy = node.deepCopy();
    copy.remove(field);
    return copy;
  }

  // ── the payload ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theApprovedPayloadParsesToExactlyTheReviewedChange() {
    ObjectNode insert = Fixtures.json("{\"collection\":\"orders\",\"documents\":[\"{_id: ObjectId("
        + "'507f1f77bcf86cd799439011'), at: ISODate('2026-10-22T00:00:00Z'), n: NumberLong('9007199254740993'), "
        + "d: NumberDecimal('1.10'), i: 7}\",{\"nested\":{\"a\":[1,{\"b\":2.5}]}}]}");
    List<ObjectNode> all = List.of(insert, valid("mongo_delete").put("filter", "{_id: ObjectId("
        + "'507f1f77bcf86cd799439011')}"), valid("mongo_delete_many"), Fixtures.json("{\"collection\":\"orders\","
        + "\"keys\":{\"b\":-1,\"a\":1},\"unique\":true,\"sparse\":true,\"expireAfterSeconds\":0}"),
        Fixtures.json("{\"collection\":\"orders\",\"keys\":{\"a\":\"hashed\"},\"partialFilterExpression\":"
            + "{\"a\":{\"$gt\":{\"$numberLong\":\"5\"}}}}"), valid("mongo_drop_index"),
        valid("mongo_drop_collection"));
    List<String> tools = List.of("mongo_insert", "mongo_delete", "mongo_delete_many", "mongo_create_index",
        "mongo_create_index", "mongo_drop_index", "mongo_drop_collection");
    for (int i = 0; i < all.size(); i++) {
      MongoArgs original = MongoArgs.parse(tools.get(i), all.get(i), "orders");
      assertThat(MongoArgs.parse(tools.get(i), original.canonical(), null)).as(tools.get(i)).isEqualTo(original);
    }
    MongoArgs.Insert parsed = (MongoArgs.Insert) MongoArgs.parse("mongo_insert", insert, "orders");
    BsonDocument first = parsed.documents().getFirst();
    assertThat(first.get("_id").isObjectId()).isTrue();
    assertThat(first.get("at").isDateTime()).isTrue();
    assertThat(first.get("n")).isEqualTo(new BsonInt64(9007199254740993L));
    assertThat(first.get("d")).isEqualTo(new BsonDecimal128(Decimal128.parse("1.10")));
    assertThat(first.get("i")).isEqualTo(new BsonInt32(7));
    MongoArgs.CreateIndex index = (MongoArgs.CreateIndex) MongoArgs.parse("mongo_create_index", all.get(3),
        "orders");
    assertThat(index.keys().keySet()).containsExactly("b", "a");
    assertThat(index.name()).isEqualTo("b_-1_a_1");
    assertThat(index.expireAfterSeconds()).isZero();
  }

  @Test
  void aDeletePayloadStaysBoundToItsTool() {
    ObjectNode one = MongoArgs.parse("mongo_delete", valid("mongo_delete"), "orders").canonical();

    assertThatThrownBy(() -> MongoArgs.parse("mongo_delete_many", one, null)).isInstanceOf(BadArgument.class)
        .hasMessageContaining("doesn't match mongo_delete_many");
    assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("mongo_delete_many", valid("mongo_delete_many")
        .toString()), CONFIG, Fixtures.Secrets.none(), Fixtures.Context.approved(Env.DEV, one)))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThat(CONNECTOR.openClients()).isZero();
  }

  @Test
  void defaultIndexNamesAreTheDrivers() {
    assertThat(MongoArgs.defaultIndexName(BsonDocument.parse("{status: 1, created_at: -1}")))
        .isEqualTo("status_1_created_at_-1");
    assertThat(MongoArgs.defaultIndexName(BsonDocument.parse("{title: 'text', loc: '2dsphere'}")))
        .isEqualTo("title_text_loc_2dsphere");
    assertThat(MongoArgs.defaultIndexName(BsonDocument.parse("{'customer.id': 'hashed'}")))
        .isEqualTo("customer.id_hashed");
  }

  // ── execution ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void nothingRunsWithoutAPayloadAuthorizedByApprovalOrBypass() {
    ExecContext approvedWithoutPayload = mock(ExecContext.class);
    when(approvedWithoutPayload.approved()).thenReturn(true);
    when(approvedWithoutPayload.approvedPayload()).thenReturn(Optional.empty());
    when(approvedWithoutPayload.limits()).thenReturn(Fixtures.Context.limits(Env.DEV));

    for (String tool : CHANGES) {
      for (ExecContext context : List.of(Fixtures.Context.of(Env.DEV), approvedWithoutPayload)) {
        assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call(tool, valid(tool).toString()), CONFIG,
            Fixtures.Secrets.none(), context))
            .as(tool).isInstanceOfSatisfying(ConnectorException.class, e -> {
              assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
              assertThat(e.getMessage()).startsWith("MongoDB ")
                  .endsWith("require a prepared payload authorized by approval or Bypass.");
            });
      }
    }
    assertThat(CONNECTOR.openClients()).isZero();
  }

  @Test
  void anEditedPayloadIsCheckedAgainBeforeAnyConnection() {
    List<String[]> edited = List.of(
        new String[] {"mongo_drop_index", "{\"database\":\"orders\",\"collection\":\"orders\",\"name\":\"_id_\"}"},
        new String[] {"mongo_drop_collection", "{\"database\":\"orders\",\"collection\":\"system.views\"}"},
        new String[] {"mongo_drop_collection", "{\"database\":\"admin\",\"collection\":\"users\"}"},
        new String[] {"mongo_insert", "{\"database\":\"local\",\"collection\":\"oplog.rs\",\"documents\":[{}]}"},
        new String[] {"mongo_delete_many", "{\"database\":\"orders\",\"collection\":\"orders\",\"filter\":"
            + "\"{\\\"$where\\\": \\\"sleep(100)\\\"}\",\"many\":true}"},
        new String[] {"mongo_create_index", "{\"database\":\"orders\",\"collection\":\"orders\",\"keys\":{\"a\":"
            + "{\"$numberInt\":\"1\"}},\"name\":\"a_1\",\"partialFilterExpression\":\"{\\\"$where\\\": \\\"1\\\"}\"}"});
    for (String[] e : edited) {
      assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call(e[0], valid(e[0]).toString()), CONFIG,
          Fixtures.Secrets.none(), Fixtures.Context.approved(Env.DEV, Fixtures.json(e[1]))))
          .as(e[1]).isInstanceOfSatisfying(ConnectorException.class,
              x -> assertThat(x.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(CONNECTOR.openClients()).isZero();
  }

  @Test
  void prepareApprovesWithoutAnImpactWhenTheServerCantAnswerInTime() {
    try (MongoConnector connector = new MongoConnector()) {
      long start = System.nanoTime();
      PreparedAction p = connector.prepare(Fixtures.call("mongo_drop_collection", valid("mongo_drop_collection")
          .toString()), CONFIG, Fixtures.Secrets.none(), new Fixtures.Context(Env.DEV,
          Fixtures.Context.limits(Env.DEV), Duration.ofMillis(2_500), null));

      assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
      assertThat(p.preview().impact()).isEmpty();
      assertThat(p.preview().warnings()).hasSize(1);
      assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(2_400));
    }
  }

  // ── the schemas ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theInputSchemasRequireWhatEachChangeNeedsAndNothingElse() {
    SchemaRegistry registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    for (String tool : CHANGES) {
      var schema = registry.getSchema(CONNECTOR.manifest().tools().stream().filter(t -> t.name().equals(tool))
          .findFirst().orElseThrow().inputSchema());
      ObjectNode ok = valid(tool).put("connection", "orders-mongo");
      assertThat(schema.validate(ok)).as(tool).isEmpty();
      assertThat(schema.validate(ok.deepCopy().put("many", true))).as(tool + " many").isNotEmpty();
      assertThat(schema.validate(ok.deepCopy().put("limit", 1))).as(tool + " limit").isNotEmpty();
      for (String required : List.of("documents", "filter", "keys", "name")) {
        if (ok.has(required)) {
          assertThat(schema.validate(without(ok, required))).as(tool + " " + required).isNotEmpty();
        }
      }
    }
    var index = registry.getSchema(CONNECTOR.manifest().tools().stream()
        .filter(t -> t.name().equals("mongo_create_index")).findFirst().orElseThrow().inputSchema());
    assertThat(index.validate(Fixtures.json("{\"connection\":\"c\",\"collection\":\"o\",\"keys\":{\"a\":\"2d\"}}")))
        .isNotEmpty();
    assertThat(index.validate(Fixtures.json("{\"connection\":\"c\",\"collection\":\"o\",\"keys\":{\"a\":-1,"
        + "\"b\":\"2dsphere\"},\"expireAfterSeconds\":60}"))).isEmpty();
  }
}
