package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoDatabase;
import com.mongodb.client.model.IndexOptions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.bson.Document;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Inserts, deletes, index changes and collection drops against a disposable server: the approved payload, what
 * {@code prepare} reads before the approval, known and unknown outcomes, and the server's own permissions.
 */
class MongoChangesIT {

  private static final String COLLECTION = "change_cases";
  private static final MongoConnector CONNECTOR = new MongoConnector();
  private static LocalMongod mongod;

  @BeforeAll
  static void start() throws Exception {
    mongod = LocalMongod.start(LocalMongod.defaultBinary(), true, false);
  }

  @AfterAll
  static void stop() {
    CONNECTOR.close();
    if (mongod != null) {
      mongod.close();
    }
  }

  @BeforeEach
  void seed() {
    try (MongoClient root = mongod.root()) {
      MongoDatabase orders = root.getDatabase("orders");
      for (String name : List.of(COLLECTION, "validated", "created_by_insert", "created_by_index",
          "created_by_schema", "samples_ts", "renamed_cases")) {
        orders.getCollection(name).drop();
      }
      orders.getCollection(COLLECTION).insertMany(List.of(
          new Document("_id", 1).append("status", "pending").append("sku", "a"),
          new Document("_id", 2).append("status", "pending").append("sku", "b"),
          new Document("_id", 3).append("status", "shipped").append("sku", "c")));
      orders.runCommand(new Document("create", "validated").append("validator", new Document("$jsonSchema",
          new Document("required", List.of("sku")))));
    }
  }

  @AfterEach
  void noFailPoint() {
    try (MongoClient root = mongod.root()) {
      root.getDatabase("admin").runCommand(new Document("configureFailPoint", "failCommand").append("mode", "off"));
    }
  }

  private static ConnectionConfig config(String user) {
    return Fixtures.config("change-mongo-" + user, Env.DEV, "{\"connection\":{\"uri\":\"" + mongod.uri("orders")
        + "\",\"readPreference\":\"secondaryPreferred\"},\"credentials\":{\"user\":\"" + user
        + "\",\"authSource\":\"admin\"}}", 1);
  }

  private static Fixtures.Secrets secrets(String user) {
    return Fixtures.Secrets.password(LocalMongod.password(user));
  }

  private static ToolCall call(String tool, String arguments) {
    ObjectNode args = Fixtures.json(arguments);
    if (!args.has("collection")) {
      args.put("collection", COLLECTION);
    }
    return Fixtures.call(tool, args.toString());
  }

  /** classify, prepare as the core does before it asks the person. */
  private static PreparedAction prepare(String tool, String arguments) {
    ToolCall call = call(tool, arguments);
    ConnectionConfig config = config("gw_rw");
    Classification c = CONNECTOR.classify(call, config, Fixtures.policy(Env.DEV));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.MUTATION);
    return CONNECTOR.prepare(call, config, secrets("gw_rw"), Fixtures.Context.of(Env.DEV));
  }

  /** classify, prepare, then execute the approved payload. */
  private static ToolResult run(String tool, String arguments) throws ConnectorException {
    PreparedAction prepared = prepare(tool, arguments);
    assertThat(prepared.outcome()).as(prepared.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    return CONNECTOR.execute(call(tool, arguments), config("gw_rw"), secrets("gw_rw"),
        Fixtures.Context.approved(Env.DEV, prepared.preview().payload()));
  }

  private static List<Document> documents(String collection) {
    try (MongoClient root = mongod.root()) {
      return root.getDatabase("orders").getCollection(collection).find().sort(new Document("_id", 1))
          .into(new ArrayList<>());
    }
  }

  private static List<String> indexes(String collection) {
    try (MongoClient root = mongod.root()) {
      List<String> out = new ArrayList<>();
      root.getDatabase("orders").getCollection(collection).listIndexes().forEach(i -> out.add(i.getString("name")));
      return out;
    }
  }

  private static List<String> collections() {
    try (MongoClient root = mongod.root()) {
      return root.getDatabase("orders").listCollectionNames().into(new ArrayList<>());
    }
  }

  /** The next {@code command} this server receives fails as {@code data} says (a fail point of test servers). */
  private static void failNext(String command, Document data) {
    try (MongoClient root = mongod.root()) {
      root.getDatabase("admin").runCommand(new Document("configureFailPoint", "failCommand")
          .append("mode", new Document("times", 1)).append("data", data.append("failCommands", List.of(command))));
    }
  }

  private static String field(ActionPreview p, String label) {
    return p.impact().stream().filter(f -> f.label().equals(label)).findFirst().map(ActionPreview.Field::value)
        .orElse(null);
  }

  @Test
  void creationEnforcesTheReviewedValidatorAndTimeSeriesOptions() throws Exception {
    assertThat(run("mongo_create_collection", """
        {"collection":"created_by_schema","validator":{"$jsonSchema":{"bsonType":"object",
          "required":["sku"],"properties":{"sku":{"bsonType":"string"}}}}}
        """).isError()).isFalse();
    assertThat(run("mongo_insert", """
        {"collection":"created_by_schema","documents":[{"sku":15}]}
        """).structuredContent().at("/writeError/code").asInt()).isEqualTo(121);
    assertThat(run("mongo_create_collection", """
        {"collection":"samples_ts","timeSeries":{"timeField":"observed","metaField":"sensor","granularity":"hours"}}
        """).isError()).isFalse();
    try (MongoClient root = mongod.root()) {
      var item = root.getDatabase("orders").listCollections().filter(new Document("name", "samples_ts")).first();
      assertThat(item.getString("type")).isEqualTo("timeseries");
      assertThat(item.get("options", Document.class).get("timeseries", Document.class).get("timeField"))
          .isEqualTo("observed");
    }
  }

  @Test
  void renamePinsTheCollectionAndPreservesAnExistingDestination() throws Exception {
    var rename = """
        {"collection":"change_cases","destination":"renamed_cases"}
        """;
    var approved = prepare("mongo_rename_collection", rename).preview().payload();
    assertThat(approved.path("sourceUuid").asString()).isNotBlank();
    assertThatThrownBy(() -> CONNECTOR.execute(call("mongo_rename_collection", rename), config("gw_rw"), secrets("gw_rw"),
        Fixtures.Context.bypassed(Env.DEV, approved))).hasMessageContaining("human");
    String create = "{\"collection\":\"created_by_schema\"}";
    var createPayload = prepare("mongo_create_collection", create).preview().payload();
    assertThatThrownBy(() -> CONNECTOR.execute(call("mongo_create_collection", create), config("gw_rw"), secrets("gw_rw"),
        Fixtures.Context.bypassed(Env.DEV, createPayload))).hasMessageContaining("human");
    try (MongoClient root = mongod.root()) {
      var db = root.getDatabase("orders");
      db.getCollection(COLLECTION).drop();
      db.getCollection(COLLECTION).insertOne(new Document("_id", "replacement"));
    }
    assertThatThrownBy(() -> CONNECTOR.execute(call("mongo_rename_collection", rename), config("gw_rw"),
        secrets("gw_rw"), Fixtures.Context.approved(Env.DEV, approved))).isInstanceOf(ConnectorException.class);
    assertThat(collections()).contains(COLLECTION).doesNotContain("renamed_cases");
    assertThatThrownBy(() -> run("mongo_rename_collection", """
        {"collection":"change_cases","destination":"validated"}
        """)).isInstanceOf(ConnectorException.class);
    assertThat(collections()).contains(COLLECTION, "validated");
    assertThat(run("mongo_rename_collection", rename).structuredContent().path("acknowledged").asBoolean()).isTrue();
    assertThat(documents("renamed_cases")).extracting(d -> d.get("_id")).containsExactly("replacement");
  }

  @Test
  void databaseStatisticsOnlyIncludePermittedCollectionsAndRenameChecksBothNames() throws Exception {
    var config = config("gw_rw");
    var scoped = config.config().deepCopy();
    ((ObjectNode) scoped).putObject("advanced").putArray("namespaceAllowlist").add("orders.change_cases");
    var cfg = Fixtures.config("restricted-stats", Env.DEV, scoped.toString(), 1);
    var ctx = Fixtures.Context.of(Env.DEV);
    var dbStats = CONNECTOR.execute(Fixtures.call("mongo_database_stats", "{}"), cfg, secrets("gw_rw"), ctx)
        .structuredContent();
    assertThat(dbStats.path("documents").asInt()).isEqualTo(3);
    assertThat(dbStats.path("collections").asInt()).isOne();
    assertThat(dbStats.path("truncated").asBoolean()).isFalse();
    assertThat(dbStats.has("collection")).isFalse();
    var collStats = CONNECTOR.execute(call("mongo_collection_stats", "{}"), cfg, secrets("gw_rw"), ctx)
        .structuredContent();
    assertThat(collStats.path("documents").asInt()).isEqualTo(3);
    assertThat(collStats.path("storageBytes").asLong()).isPositive();
    assertThatThrownBy(() -> CONNECTOR.execute(call("mongo_collection_stats", "{\"collection\":\"validated\"}"),
        cfg, secrets("gw_rw"), ctx)).isInstanceOf(ConnectorException.class);
    assertThat(CONNECTOR.prepare(call("mongo_rename_collection", "{\"destination\":\"other\"}"), cfg,
        secrets("gw_rw"), ctx).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
  }

  @Test
  void canonicalScalarWrappersSurviveReviewAtTheDocumentDepthLimit() throws Exception {
    String doc = "{\"child\":".repeat(Ejson.MAX_DEPTH - 1) + "{\"value\":27}" + "}".repeat(Ejson.MAX_DEPTH - 1);
    var args = Fixtures.json("{}");
    args.putArray("documents").add(doc);
    assertThat(run("mongo_insert", args.toString()).structuredContent().path("insertedCount").asInt()).isOne();
    var excessive = Fixtures.json("{}");
    excessive.putArray("documents").add("{\"nested\":" + doc + "}");
    assertThat(CONNECTOR.classify(call("mongo_insert", excessive.toString()), config("gw_rw"), Fixtures.policy(Env.DEV))
        .reason()).contains("nested deeper than");
  }

  // ── mongo_insert ──────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anInsertAddsTheDocumentsInOrderAndAnswersTheirIds() throws Exception {
    ToolResult r = run("mongo_insert", "{\"documents\":[{\"_id\":10,\"sku\":\"x\"},\"{sku: 'y', at: "
        + "ISODate('2026-10-22T00:00:00Z')}\"]}");

    JsonNode body = r.structuredContent();
    assertThat(r.isError()).isFalse();
    assertThat(body.path("insertedCount").asInt()).isEqualTo(2);
    assertThat(body.at("/insertedIds/0").asInt()).isEqualTo(10);
    assertThat(body.at("/insertedIds/1/$oid").asString()).hasSize(24);
    assertThat(r.content().getFirst().text()).isEqualTo("Inserted 2 documents into orders.change_cases on "
        + "change-mongo-gw_rw.");
    List<Document> docs = documents(COLLECTION);
    assertThat(docs).hasSize(5);
    assertThat(docs.stream().filter(d -> "y".equals(d.getString("sku"))).findFirst().orElseThrow().get("at"))
        .isInstanceOf(java.util.Date.class);
  }

  @Test
  void anInsertIntoACollectionThatIsntThereSaysItCreatesIt() throws Exception {
    PreparedAction p = prepare("mongo_insert", "{\"collection\":\"created_by_insert\",\"documents\":[{\"a\":1}]}");

    assertThat(p.preview().warnings()).contains("orders.created_by_insert doesn't exist: the insert creates it.");
    run("mongo_insert", "{\"collection\":\"created_by_insert\",\"documents\":[{\"a\":1}]}");
    assertThat(collections()).contains("created_by_insert");
    assertThat(prepare("mongo_insert", "{\"documents\":[{\"a\":1}]}").preview().warnings()).isEmpty();
  }

  @Test
  void aDuplicateKeyStopsTheInsertThereAndSaysHowManyWentIn() throws Exception {
    ToolResult r = run("mongo_insert", "{\"documents\":[{\"_id\":20},{\"_id\":1},{\"_id\":21}]}");

    JsonNode body = r.structuredContent();
    assertThat(r.isError()).isTrue();
    assertThat(body.path("insertedCount").asInt()).isEqualTo(1);
    assertThat(body.path("insertedIds").toString()).isEqualTo("[20]");
    assertThat(body.path("requestedCount").asInt()).isEqualTo(3);
    assertThat(body.at("/writeError/index").asInt()).isEqualTo(1);
    assertThat(body.at("/writeError/code").asInt()).isEqualTo(11000);
    assertThat(body.at("/writeError/message").asString()).contains("duplicate key");
    assertThat(r.content().getFirst().text()).startsWith("Inserted 1 of 3 documents into orders.change_cases on "
        + "change-mongo-gw_rw, then MongoDB refused document 2 (index 1): E11000");
    assertThat(documents(COLLECTION)).extracting(d -> d.get("_id")).containsExactly(1, 2, 3, 20);
  }

  @Test
  void aDocumentTheValidatorRefusesIsAKnownOutcome() throws Exception {
    ToolResult r = run("mongo_insert", "{\"collection\":\"validated\",\"documents\":[{\"name\":\"no sku\"},"
        + "{\"sku\":\"z\"}]}");

    assertThat(r.isError()).isTrue();
    assertThat(r.structuredContent().path("insertedCount").asInt()).isZero();
    assertThat(r.structuredContent().at("/writeError/code").asInt()).isEqualTo(121);
    assertThat(r.content().getFirst().text()).startsWith("MongoDB refused document 1 (index 0) of the insert into "
        + "orders.validated").endsWith("No document was inserted.");
    assertThat(documents("validated")).isEmpty();
  }

  @Test
  void anInsertWhoseConnectionClosedBeforeTheAnswerIsAnUnknownOutcome() {
    failNext("insert", new Document("closeConnection", true));

    assertThatThrownBy(() -> run("mongo_insert", "{\"documents\":[{\"_id\":30}]}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("Outcome unknown: the connection to change-mongo-gw_rw was lost after "
              + "the insert was sent").endsWith("It may have inserted documents; read them before retrying.");
        });
  }

  @Test
  void anInsertTheServerAppliedButCouldNotConfirmIsAnUnknownOutcome() {
    failNext("insert", new Document("writeConcernError", new Document("code", 79).append("errmsg", "no such write "
        + "concern mode")));

    assertThatThrownBy(() -> run("mongo_insert", "{\"documents\":[{\"_id\":31}]}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("Outcome unknown: MongoDB applied the insert on change-mongo-gw_rw "
              + "but couldn't confirm it with its replicas");
        });
    assertThat(documents(COLLECTION)).extracting(d -> d.get("_id")).as("the insert did apply").contains(31);
  }

  @Test
  void theApprovedDocumentsAreInsertedNotTheArgumentsOfTheCall() throws Exception {
    PreparedAction prepared = prepare("mongo_insert", "{\"documents\":[{\"_id\":40,\"approved\":true}]}");

    CONNECTOR.execute(call("mongo_insert", "{\"documents\":[{\"_id\":41,\"approved\":false}]}"), config("gw_rw"),
        secrets("gw_rw"), Fixtures.Context.approved(Env.DEV, prepared.preview().payload()));

    assertThat(documents(COLLECTION)).extracting(d -> d.get("_id")).contains(40).doesNotContain(41);
  }

  // ── mongo_delete, mongo_delete_many ───────────────────────────────────────────────────────────────────────────

  @Test
  void aDeleteRemovesOneMatchingDocumentAndDeleteManyAllOfThem() throws Exception {
    PreparedAction one = prepare("mongo_delete", "{\"filter\":{\"status\":\"pending\"}}");
    assertThat(field(one.preview(), "Matching documents now")).isEqualTo("2");

    ToolResult deleted = run("mongo_delete", "{\"filter\":{\"status\":\"pending\"}}");
    assertThat(deleted.structuredContent().path("deletedCount").asLong()).isEqualTo(1);
    assertThat(deleted.content().getFirst().text()).isEqualTo("Deleted 1 document from orders.change_cases on "
        + "change-mongo-gw_rw.");
    assertThat(documents(COLLECTION)).hasSize(2);

    assertThat(field(prepare("mongo_delete_many", "{\"filter\":{\"status\":\"lost\"}}").preview(),
        "Matching documents now")).isEqualTo("none");
    assertThat(run("mongo_delete_many", "{\"filter\":{\"status\":{\"$in\":[\"pending\",\"shipped\"]}}}")
        .structuredContent().path("deletedCount").asLong()).isEqualTo(2);
    assertThat(documents(COLLECTION)).isEmpty();
  }

  @Test
  void anEmptyFilterDeletesEveryDocumentAndTheApprovalSaysSo() throws Exception {
    PreparedAction p = prepare("mongo_delete_many", "{\"filter\":{}}");

    assertThat(p.preview().warnings()).contains("The filter {} matches every document: this deletes every document "
        + "of orders.change_cases.");
    assertThat(field(p.preview(), "Matching documents now")).isEqualTo("every document: about 3 (estimated)");
    assertThat(run("mongo_delete_many", "{\"filter\":{}}").structuredContent().path("deletedCount").asLong())
        .isEqualTo(3);
    assertThat(documents(COLLECTION)).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_delete", "mongo_delete_many"})
  void aDeleteWhoseConnectionClosedBeforeTheAnswerIsAnUnknownOutcome(String tool) {
    failNext("delete", new Document("closeConnection", true));

    assertThatThrownBy(() -> run(tool, "{\"filter\":{\"_id\":1}}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("Outcome unknown: the connection to change-mongo-gw_rw was lost after "
              + "the delete was sent").contains("look for");
        });
  }

  // ── mongo_create_index, mongo_drop_index ──────────────────────────────────────────────────────────────────────

  @Test
  void anIndexIsBuiltOnceAndASecondRequestSaysItAlreadyExists() throws Exception {
    ToolResult first = run("mongo_create_index", "{\"keys\":{\"status\":1,\"sku\":-1}}");
    assertThat(first.structuredContent().path("name").asString()).isEqualTo("status_1_sku_-1");
    assertThat(first.structuredContent().path("created").asBoolean()).isTrue();
    assertThat(indexes(COLLECTION)).containsExactly("_id_", "status_1_sku_-1");

    PreparedAction again = prepare("mongo_create_index", "{\"keys\":{\"status\":1,\"sku\":-1}}");
    assertThat(field(again.preview(), "Existing indexes")).isEqualTo("_id_, status_1_sku_-1");
    assertThat(field(again.preview(), "Documents")).isEqualTo("about 3 (estimated)");
    assertThat(again.preview().warnings()).anyMatch(w -> w.startsWith("An index named status_1_sku_-1 already "
        + "exists"));
    ToolResult second = CONNECTOR.execute(call("mongo_create_index", "{\"keys\":{\"status\":1,\"sku\":-1}}"),
        config("gw_rw"), secrets("gw_rw"), Fixtures.Context.approved(Env.DEV, again.preview().payload()));
    assertThat(second.structuredContent().path("created").asBoolean()).isFalse();
    assertThat(second.content().getFirst().text()).endsWith("MongoDB built nothing.");
  }

  @Test
  void anIndexKeepsItsOptionsAndAUniqueIndexOverDuplicatesFails() throws Exception {
    run("mongo_create_index", "{\"keys\":{\"sku\":1},\"name\":\"by_sku\",\"unique\":true,"
        + "\"partialFilterExpression\":{\"status\":\"pending\"}}");
    try (MongoClient root = mongod.root()) {
      Document spec = root.getDatabase("orders").getCollection(COLLECTION).listIndexes().into(new ArrayList<>())
          .stream().filter(d -> d.getString("name").equals("by_sku")).findFirst().orElseThrow();
      assertThat(spec.getBoolean("unique")).isTrue();
      assertThat(spec.get("partialFilterExpression", Document.class).getString("status")).isEqualTo("pending");
    }

    assertThatThrownBy(() -> run("mongo_create_index", "{\"keys\":{\"status\":1},\"unique\":true}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("duplicate key");
        });
    assertThat(indexes(COLLECTION)).containsExactly("_id_", "by_sku");
  }

  @Test
  void aTtlIndexSaysHowManyDocumentsItWouldExpireAtOnce() {
    try (MongoClient root = mongod.root()) {
      long now = System.currentTimeMillis();
      root.getDatabase("orders").getCollection(COLLECTION).updateMany(new Document("_id", new Document("$in",
          List.of(1, 2))), new Document("$set", new Document("at", new java.util.Date(now - 2 * 86_400_000L))));
      root.getDatabase("orders").getCollection(COLLECTION).updateOne(new Document("_id", 3),
          new Document("$set", new Document("at", new java.util.Date(now))));
    }

    PreparedAction p = prepare("mongo_create_index", "{\"keys\":{\"at\":1},\"expireAfterSeconds\":86400}");

    assertThat(field(p.preview(), "Expired at once")).isEqualTo("2");
    assertThat(p.preview().warnings()).contains("2 documents are already older than the TTL: MongoDB deletes them "
        + "within about a minute of the build.").anyMatch(w -> w.startsWith("A TTL index deletes documents on its "
        + "own"));
    assertThat(field(prepare("mongo_create_index", "{\"keys\":{\"at\":1},\"expireAfterSeconds\":"
        + (7 * 86_400) + "}").preview(), "Expired at once")).isEqualTo("none");
    assertThat(indexes(COLLECTION)).as("prepare builds nothing").containsExactly("_id_");
  }

  @Test
  void anIndexOnACollectionThatIsntThereCreatesItAndSaysSo() throws Exception {
    PreparedAction p = prepare("mongo_create_index", "{\"collection\":\"created_by_index\",\"keys\":{\"a\":1}}");
    assertThat(p.preview().warnings()).contains("orders.created_by_index doesn't exist: MongoDB creates it with this "
        + "index.");

    ToolResult r = run("mongo_create_index", "{\"collection\":\"created_by_index\",\"keys\":{\"a\":1}}");
    assertThat(r.structuredContent().path("createdCollection").asBoolean()).isTrue();
    assertThat(indexes("created_by_index")).contains("a_1");
  }

  @Test
  void anIndexBuildTheServerAppliedButCouldNotConfirmIsAnUnknownOutcome() {
    failNext("createIndexes", new Document("writeConcernError", new Document("code", 79).append("errmsg",
        "no such write concern mode")));

    assertThatThrownBy(() -> run("mongo_create_index", "{\"keys\":{\"sku\":1}}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("Outcome unknown: MongoDB applied the index build on "
              + "change-mongo-gw_rw but couldn't confirm it").contains("list the collection's indexes");
        });
    assertThat(indexes(COLLECTION)).as("the index was built").contains("sku_1");
  }

  @Test
  void dropIndexRemovesTheNamedIndexAfterShowingItsDefinition() throws Exception {
    try (MongoClient root = mongod.root()) {
      root.getDatabase("orders").getCollection(COLLECTION).createIndex(new Document("status", 1),
          new IndexOptions().name("status_1").unique(false));
    }
    PreparedAction p = prepare("mongo_drop_index", "{\"name\":\"status_1\"}");
    assertThat(field(p.preview(), "Definition")).isEqualTo("{\"key\": {\"status\": 1}, \"name\": \"status_1\"}");

    ToolResult r = run("mongo_drop_index", "{\"name\":\"status_1\"}");
    assertThat(r.structuredContent().path("dropped").asBoolean()).isTrue();
    assertThat(r.structuredContent().path("indexesBefore").asInt()).isEqualTo(2);
    assertThat(indexes(COLLECTION)).containsExactly("_id_");

    PreparedAction missing = prepare("mongo_drop_index", "{\"name\":\"status_1\"}");
    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).isEqualTo("orders.change_cases has no index status_1. Its indexes: _id_.");
    PreparedAction noCollection = prepare("mongo_drop_index", "{\"collection\":\"never_made\",\"name\":\"a_1\"}");
    assertThat(noCollection.message()).startsWith("orders.never_made doesn't exist");
  }

  @Test
  void theIdIndexIsNeverDroppedNotEvenFromAnEditedPayload() {
    ToolCall call = call("mongo_drop_index", "{\"name\":\"_id_\"}");
    assertThat(CONNECTOR.classify(call, config("gw_rw"), Fixtures.policy(Env.DEV)).ruleId())
        .isEqualTo("dev.mongodb.index-not-allowed");

    assertThatThrownBy(() -> CONNECTOR.execute(call, config("gw_rw"), secrets("gw_rw"), Fixtures.Context.approved(
        Env.DEV, Fixtures.json("{\"database\":\"orders\",\"collection\":\"" + COLLECTION + "\",\"name\":\"_id_\"}"))))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(indexes(COLLECTION)).contains("_id_");
  }

  // ── mongo_drop_collection ─────────────────────────────────────────────────────────────────────────────────────

  @Test
  void dropCollectionShowsWhatIsLostThenRemovesIt() throws Exception {
    try (MongoClient root = mongod.root()) {
      root.getDatabase("orders").getCollection(COLLECTION).createIndex(new Document("sku", 1));
    }
    PreparedAction p = prepare("mongo_drop_collection", "{}");
    assertThat(field(p.preview(), "Documents")).isEqualTo("about 3 (estimated)");
    assertThat(field(p.preview(), "Indexes")).isEqualTo("2: _id_, sku_1");
    assertThat(p.preview().warnings()).containsExactly("Drops orders.change_cases: the collection, all its documents "
        + "and all its indexes are removed. This can't be undone.");

    ToolResult r = run("mongo_drop_collection", "{}");
    assertThat(r.structuredContent().path("dropped").asBoolean()).isTrue();
    assertThat(collections()).doesNotContain(COLLECTION);

    PreparedAction again = prepare("mongo_drop_collection", "{}");
    assertThat(again.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(again.message()).startsWith("orders.change_cases doesn't exist: there is nothing to drop.");
  }

  @Test
  void aDropWhoseConnectionClosedBeforeTheAnswerIsAnUnknownOutcome() {
    failNext("drop", new Document("closeConnection", true));

    assertThatThrownBy(() -> run("mongo_drop_collection", "{}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("Outcome unknown: the connection to change-mongo-gw_rw was lost after "
              + "the drop was sent");
        });
  }

  // ── what the gateway and the server refuse ────────────────────────────────────────────────────────────────────

  /** Arguments of each change tool on change_cases that would change something there. */
  private static String sample(String tool) {
    return switch (tool) {
      case "mongo_insert" -> "{\"documents\":[{\"_id\":60}]}";
      case "mongo_delete" -> "{\"filter\":{\"_id\":1}}";
      case "mongo_delete_many" -> "{\"filter\":{}}";
      case "mongo_create_index" -> "{\"keys\":{\"status\":1}}";
      case "mongo_drop_index" -> "{\"name\":\"sku_1\"}";
      default -> "{}";
    };
  }

  /** An index for the drop to find, then the state that no refused change may alter. */
  private static void unchanged(Runnable refused) {
    try (MongoClient root = mongod.root()) {
      root.getDatabase("orders").getCollection(COLLECTION).createIndex(new Document("sku", 1));
    }
    refused.run();
    assertThat(documents(COLLECTION)).extracting(d -> d.get("_id")).containsExactly(1, 2, 3);
    assertThat(indexes(COLLECTION)).containsExactly("_id_", "sku_1");
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_delete", "mongo_delete_many", "mongo_create_index",
      "mongo_drop_index", "mongo_drop_collection"})
  void nothingRunsWithoutAnApprovedPayload(String tool) {
    unchanged(() -> assertThatThrownBy(() -> CONNECTOR.execute(call(tool, sample(tool)), config("gw_rw"),
        secrets("gw_rw"), Fixtures.Context.of(Env.DEV))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).endsWith("require a prepared payload authorized by approval or Bypass.");
        }));
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_delete", "mongo_delete_many", "mongo_create_index",
      "mongo_drop_index", "mongo_drop_collection"})
  void aNamespaceTheConnectionDoesntAllowNeverReachesTheServer(String tool) {
    ConnectionConfig scoped = Fixtures.config("scoped-mongo", Env.DEV, "{\"connection\":{\"uri\":\""
        + mongod.uri("orders") + "\"},\"credentials\":{\"user\":\"gw_rw\",\"authSource\":\"admin\"},"
        + "\"advanced\":{\"namespaceAllowlist\":[\"orders.orders\"]}}", 1);
    ToolCall call = call(tool, sample(tool));
    // A payload approved before the allowlist changed, or edited: execute checks it again.
    ObjectNode payload = MongoArgs.parse(tool, call.arguments(), "orders").canonical().put("maxTimeMS", 5_000);

    assertThat(CONNECTOR.classify(call, scoped, Fixtures.policy(Env.DEV)).ruleId())
        .isEqualTo("dev.mongodb.namespace-not-allowed");
    assertThat(CONNECTOR.prepare(call, scoped, secrets("gw_rw"), Fixtures.Context.of(Env.DEV)).outcome())
        .isEqualTo(PreparedAction.Outcome.REJECT);
    unchanged(() -> assertThatThrownBy(() -> CONNECTOR.execute(call, scoped, secrets("gw_rw"),
        Fixtures.Context.approved(Env.DEV, payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("isn't in the collections this connection may read");
        }));
  }

  /** The definitions of orders' collections, views and time series: what a write to system.views would change. */
  private static List<Document> definitions() {
    try (MongoClient root = mongod.root()) {
      List<Document> out = root.getDatabase("orders").listCollections().into(new ArrayList<>());
      out.sort(java.util.Comparator.comparing(d -> d.getString("name")));
      return out;
    }
  }

  private static List<Document> storedFunctions() {
    try (MongoClient root = mongod.root()) {
      return root.getDatabase("orders").getCollection("system.js").find().into(new ArrayList<>());
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete", "mongo_delete_many",
      "mongo_create_index", "mongo_drop_index", "mongo_drop_collection"})
  void noChangeReachesASystemCollectionEvenWhenTheAllowlistNamesIt(String tool) throws Exception {
    // root may write system.js; the allowlist names both collections; the validator is what stops the change.
    try (MongoClient root = mongod.root()) {
      root.getDatabase("orders").getCollection("system.js").replaceOne(new Document("_id", "f"),
          new Document("_id", "f").append("value", "function () { return 1; }"),
          new com.mongodb.client.model.ReplaceOptions().upsert(true));
    }
    ConnectionConfig open = Fixtures.config("system-mongo", Env.DEV, "{\"connection\":{\"uri\":\""
        + mongod.uri("orders") + "\"},\"credentials\":{\"user\":\"" + LocalMongod.ROOT + "\",\"authSource\":"
        + "\"admin\"},\"advanced\":{\"namespaceAllowlist\":[\"orders.*\",\"orders.system.js\","
        + "\"orders.system.views\"]}}", 1);
    String args = switch (tool) {
      case "mongo_insert" -> "{\"documents\":[{\"_id\":\"g\",\"value\":\"function () { return 2; }\"}]}";
      case "mongo_update", "mongo_update_many" -> "{\"filter\":{},\"update\":{\"$set\":{\"value\":1}}}";
      case "mongo_delete", "mongo_delete_many" -> "{\"filter\":{}}";
      case "mongo_create_index" -> "{\"keys\":{\"value\":1}}";
      case "mongo_drop_index" -> "{\"name\":\"value_1\"}";
      default -> "{}";
    };
    List<Document> functions = storedFunctions();
    List<Document> definitions = definitions();
    assertThat(functions).hasSize(1);
    assertThat(definitions).extracting(d -> d.getString("name")).contains("paid_orders", "metrics");

    for (String collection : List.of("system.js", "system.views")) {
      ToolCall call = call(tool, Fixtures.json(args).put("collection", collection).toString());
      assertThat(CONNECTOR.classify(call, open, Fixtures.policy(Env.DEV)).ruleId()).as(collection)
          .isEqualTo("dev.mongodb.system-collection");
      assertThat(CONNECTOR.prepare(call, open, secrets(LocalMongod.ROOT), Fixtures.Context.of(Env.DEV)).outcome())
          .isEqualTo(PreparedAction.Outcome.REJECT);
      ObjectNode payload = MongoArgs.parse(tool, call.arguments(), "orders").canonical().put("maxTimeMS", 5_000);
      assertThatThrownBy(() -> CONNECTOR.execute(call, open, secrets(LocalMongod.ROOT), Fixtures.Context.approved(
          Env.DEV, payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).startsWith("orders." + collection + " is a system collection");
          });
    }

    assertThat(storedFunctions()).isEqualTo(functions);
    assertThat(definitions()).isEqualTo(definitions);
    try (MongoClient root = mongod.root()) {
      List<String> names = new ArrayList<>();
      root.getDatabase("orders").getCollection("system.js").listIndexes().forEach(i -> names.add(i.getString("name")));
      assertThat(names).containsExactly("_id_");
    }
    // Reads keep the allowlist's rule: the same connection still reads the collection it names.
    ToolResult read = CONNECTOR.execute(Fixtures.call("mongo_find", "{\"collection\":\"system.js\"}"), open,
        secrets(LocalMongod.ROOT), Fixtures.Context.of(Env.DEV));
    assertThat(read.structuredContent().path("documents").toString())
        .isEqualTo("[{\"_id\":\"f\",\"value\":\"function () { return 1; }\"}]");
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_insert", "mongo_delete_many", "mongo_create_index", "mongo_drop_index",
      "mongo_drop_collection"})
  void aReadOnlyUserIsStillRefusedByTheServer(String tool) {
    String args = sample(tool);
    ToolCall call = call(tool, args);
    ConnectionConfig config = config("gw_ro");
    PreparedAction prepared = CONNECTOR.prepare(call, config, secrets("gw_ro"), Fixtures.Context.of(Env.DEV));
    ObjectNode payload = prepared.outcome() == PreparedAction.Outcome.APPROVAL
        ? (ObjectNode) prepared.preview().payload()
        : MongoArgs.parse(tool, Fixtures.json(call.arguments().toString()), "orders").canonical();

    assertThatThrownBy(() -> CONNECTOR.execute(call, config, secrets("gw_ro"), Fixtures.Context.approved(Env.DEV,
        payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("not authorized");
        });
    assertThat(documents(COLLECTION)).hasSize(3);
    assertThat(collections()).contains(COLLECTION);
  }

  @Test
  void anExpiredDeadlineDoesNotWrite() {
    PreparedAction prepared = prepare("mongo_insert", "{\"documents\":[{\"_id\":70}]}");
    Fixtures.Context expired = new Fixtures.Context(Env.DEV, Fixtures.Context.limits(Env.DEV),
        Duration.ofSeconds(-1), prepared.preview().payload());

    assertThatThrownBy(() -> CONNECTOR.execute(call("mongo_insert", "{\"documents\":[{\"_id\":70}]}"),
        config("gw_rw"), secrets("gw_rw"), expired)).isInstanceOfSatisfying(ConnectorException.class,
        e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT));
    assertThat(documents(COLLECTION)).hasSize(3);
  }
}
