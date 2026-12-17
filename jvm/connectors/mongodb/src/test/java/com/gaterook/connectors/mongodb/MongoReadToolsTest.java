package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolDefinition;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.util.List;
import org.bson.BsonDocument;
import org.bson.RawBsonDocument;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code mongo_count} and {@code mongo_explain} without a server: their arguments, the checks they share with
 * {@code mongo_find} and {@code mongo_aggregate}, the command each sends, and the summary of an explain answer.
 */
class MongoReadToolsTest {

  private static final MongoConnector CONNECTOR = new MongoConnector();
  private static final ConnectionConfig CONFIG = Fixtures.uri(Env.DEV, "mongodb://127.0.0.1:1/orders");
  private static final SchemaRegistry SCHEMAS = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);

  @AfterAll
  static void close() {
    CONNECTOR.close();
  }

  private static Classification classify(String tool, String args) {
    return classify(tool, args, CONFIG);
  }

  private static Classification classify(String tool, String args, ConnectionConfig cfg) {
    return CONNECTOR.classify(Fixtures.call(tool, args), cfg, Fixtures.policy(cfg.env()));
  }

  private static ToolDefinition definition(String tool) {
    return CONNECTOR.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst().orElseThrow();
  }

  // ── mongo_count ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aCountIsAReadOfAFilterOrOfTheCollectionsMetadata() {
    for (String args : List.of("{\"collection\":\"orders\"}", "{\"collection\":\"orders\",\"filter\":{\"status\":"
        + "\"paid\"}}", "{\"collection\":\"orders\",\"filter\":\"{_id: ObjectId('507f1f77bcf86cd799439011')}\"}",
        "{\"collection\":\"orders\",\"estimate\":true}",
        "{\"collection\":\"orders\",\"estimate\":true,\"filter\":{}}")) {
      assertThat(classify("mongo_count", args).kind()).as(args).isEqualTo(Classification.Kind.READ);
    }
    MongoArgs.Count c = (MongoArgs.Count) MongoArgs.parse("mongo_count", Fixtures.json("{\"collection\":\"orders\","
        + "\"filter\":{\"n\":{\"$numberLong\":\"9007199254740993\"}}}"), "orders");
    assertThat(c.estimate()).isFalse();
    assertThat(MongoArgs.parse("mongo_count", c.canonical(), null)).isEqualTo(c);
  }

  @Test
  void anEstimateTakesNoFilter() {
    Classification c = classify("mongo_count", "{\"collection\":\"orders\",\"estimate\":true,\"filter\":{\"a\":1}}");

    assertThat(c.ruleId()).isEqualTo("dev.mongodb.bad-argument");
    assertThat(c.reason()).startsWith("estimate counts the whole collection from its metadata");
    assertThat(classify("mongo_count", "{\"collection\":\"orders\",\"estimate\":\"yes\"}").ruleId())
        .isEqualTo("dev.mongodb.bad-argument");
  }

  @Test
  void aCountsFilterGetsTheChecksOfAFindFilter() {
    assertThat(classify("mongo_count", "{\"collection\":\"orders\",\"filter\":{\"$where\":\"sleep(100)\"}}").ruleId())
        .isEqualTo("dev.mongodb.server-js");
    assertThat(classify("mongo_count", "{\"collection\":\"orders\",\"filter\":{\"$expr\":{\"$function\":{}}}}")
        .ruleId()).isEqualTo("dev.mongodb.server-js");
    assertThat(classify("mongo_count", "{\"collection\":\"orders\",\"filter\":{\"a\":{\"$_internalX\":1}}}")
        .ruleId()).isEqualTo("dev.mongodb.internal-operator");
    Classification out = classify("mongo_count", "{\"collection\":\"orders\",\"filter\":{\"a\":{\"$out\":1}}}");
    assertThat(out.ruleId()).isEqualTo("dev.mongodb.write-stage");
    assertThat(out.reason()).isEqualTo("$out writes to a collection. mongo_count is read-only.");
    assertThat(classify("mongo_count", "{\"database\":\"admin\",\"collection\":\"system.users\"}").ruleId())
        .isEqualTo("dev.mongodb.namespace-not-allowed");
    assertThat(classify("mongo_count", "{\"database\":\"local\",\"collection\":\"oplog.rs\",\"estimate\":true}")
        .ruleId()).isEqualTo("dev.mongodb.namespace-not-allowed");
    ConnectionConfig scoped = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":\"mongodb://127.0.0.1:1/orders\","
        + "\"databases\":[\"orders\"]},\"advanced\":{\"namespaceAllowlist\":[\"orders.orders\"]}}");
    assertThat(classify("mongo_count", "{\"collection\":\"customers\"}", scoped).ruleId())
        .isEqualTo("dev.mongodb.namespace-not-allowed");
    assertThat(classify("mongo_count", "{\"database\":\"inventory\",\"collection\":\"orders\"}", scoped).ruleId())
        .isEqualTo("dev.mongodb.namespace-not-allowed");
    assertThat(classify("mongo_count", "{\"collection\":\"orders\"}", scoped).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void aCountShowsTheCommandTheDriverSends() {
    ActionPreview exact = CONNECTOR.prepare(Fixtures.call("mongo_count", "{\"collection\":\"orders\",\"filter\":"
        + "{\"status\":\"paid\"}}"), CONFIG, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV)).preview();
    ActionPreview estimate = CONNECTOR.prepare(Fixtures.call("mongo_count", "{\"collection\":\"orders\","
        + "\"estimate\":true}"), CONFIG, Fixtures.Secrets.none(), Fixtures.Context.of(Env.PROD)).preview();

    assertThat(exact.text()).isEqualTo("{\"aggregate\": \"orders\", \"pipeline\": [{\"$match\": {\"status\": "
        + "\"paid\"}}, {\"$group\": {\"_id\": 1, \"n\": {\"$sum\": 1}}}], \"maxTimeMS\": 5000}");
    assertThat(exact.auditFacets()).containsEntry("mongo.command", "count").containsEntry("mongo.namespace",
        "orders.orders");
    assertThat(exact.fields()).contains(new ActionPreview.Field("Count", "exact: every matching document"),
        new ActionPreview.Field("Read preference", "primary"));
    assertThat(exact.payload().has("limit")).isFalse();
    assertThat(exact.payload().path("maxTimeMS").asInt()).isEqualTo(5000);
    assertThat(estimate.text()).isEqualTo("{\"count\": \"orders\", \"maxTimeMS\": 3000}");
    assertThat(estimate.fields()).contains(new ActionPreview.Field("Count", "estimated from the collection's "
        + "metadata"));
  }

  // ── mongo_explain ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anExplanationIsAReadOfAFindOrAPipeline() {
    MongoArgs.Explain find = (MongoArgs.Explain) MongoArgs.parse("mongo_explain", Fixtures.json(
        "{\"collection\":\"orders\",\"filter\":{\"status\":\"paid\"},\"sort\":{\"_id\":-1},\"limit\":5}"), "orders");
    MongoArgs.Explain pipeline = (MongoArgs.Explain) MongoArgs.parse("mongo_explain", Fixtures.json(
        "{\"collection\":\"orders\",\"pipeline\":[{\"$match\":{}}],\"verbosity\":\"executionStats\"}"), "orders");
    // A client that fills in the schema's defaults sends an empty filter and skip 0 with a pipeline.
    MongoArgs.Explain defaults = (MongoArgs.Explain) MongoArgs.parse("mongo_explain", Fixtures.json(
        "{\"collection\":\"orders\",\"pipeline\":[{\"$match\":{}}],\"filter\":{},\"skip\":0}"), "orders");

    assertThat(find.query()).isInstanceOf(MongoArgs.Find.class);
    assertThat(find.verbosity()).isEqualTo("queryPlanner");
    assertThat(find.executes()).isFalse();
    assertThat(pipeline.query()).isInstanceOf(MongoArgs.Aggregate.class);
    assertThat(pipeline.executes()).isTrue();
    assertThat(defaults.query()).isInstanceOf(MongoArgs.Aggregate.class);
    for (MongoArgs.Explain e : List.of(find, pipeline)) {
      assertThat(MongoArgs.parse("mongo_explain", e.canonical(), null)).isEqualTo(e);
      assertThat(classify("mongo_explain", e.canonical().toString()).kind()).isEqualTo(Classification.Kind.READ);
    }
  }

  @Test
  void aPipelineIsExplainedWithoutTheArgumentsOfAFind() {
    for (String field : List.of("\"filter\":{\"a\":1}", "\"projection\":{\"a\":1}", "\"sort\":{\"a\":1}",
        "\"skip\":3")) {
      Classification c = classify("mongo_explain", "{\"collection\":\"orders\",\"pipeline\":[{\"$match\":{}}],"
          + field + "}");
      assertThat(c.ruleId()).as(field).isEqualTo("dev.mongodb.bad-argument");
      assertThat(c.reason()).as(field).contains("belongs to a find");
    }
    for (String bad : List.of("{\"collection\":\"orders\",\"verbosity\":\"allPlansExecution\"}",
        "{\"collection\":\"orders\",\"limit\":0}", "{\"collection\":\"orders\",\"pipeline\":[]}",
        "{\"collection\":\"orders\",\"pipeline\":{\"$match\":{}}}")) {
      assertThat(classify("mongo_explain", bad).ruleId()).as(bad).isEqualTo("dev.mongodb.bad-argument");
    }
  }

  @Test
  void theExplainedQueryGetsExactlyTheChecksOfTheToolThatRunsIt() {
    String[][] cases = {
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$out\":\"stolen\"}]}", "write-stage"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$facet\":{\"a\":[{\"$merge\":\"x\"}]}}]}", "write-stage"},
        {"{\"collection\":\"orders\",\"filter\":{\"$out\":\"x\"}}", "write-stage"},
        {"{\"collection\":\"orders\",\"filter\":{\"$where\":\"sleep(1000)\"}}", "server-js"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$addFields\":{\"x\":{\"$function\":{}}}}]}", "server-js"},
        {"{\"collection\":\"orders\",\"projection\":{\"x\":{\"$_internalJsEmit\":{}}}}", "server-js"},
        {"{\"collection\":\"orders\",\"sort\":{\"$_internalOperator\":1}}", "internal-operator"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$currentOp\":{}}]}", "stage-not-allowed"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$lookup\":{\"from\":\"system.users\",\"localField\":\"a\","
            + "\"foreignField\":\"b\",\"as\":\"c\"}}]}", "namespace-not-allowed"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$lookup\":{\"from\":{\"db\":\"admin\",\"coll\":\"system.users\"},"
            + "\"localField\":\"a\",\"foreignField\":\"b\",\"as\":\"c\"}}]}", "namespace-not-allowed"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$unionWith\":\"system.profile\"}]}", "namespace-not-allowed"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$graphLookup\":{\"from\":\"system.js\",\"startWith\":\"$a\","
            + "\"connectFromField\":\"a\",\"connectToField\":\"b\",\"as\":\"c\"}}]}", "namespace-not-allowed"},
        {"{\"database\":\"admin\",\"collection\":\"system.users\"}", "namespace-not-allowed"},
        {"{\"collection\":\"orders\",\"pipeline\":[{\"$match\":{},\"$limit\":1}]}", "bad-stage"}};
    for (String[] c : cases) {
      Classification explained = classify("mongo_explain", c[0]);
      assertThat(explained.ruleId()).as(c[0]).isEqualTo("dev.mongodb." + c[1]);
      // The tool that would run it refuses it with the same rule.
      String runner = c[0].contains("\"pipeline\"") ? "mongo_aggregate" : "mongo_find";
      assertThat(classify(runner, c[0]).ruleId()).as(runner + " " + c[0]).isEqualTo(explained.ruleId());
    }
    assertThat(classify("mongo_explain", "{\"collection\":\"orders\",\"pipeline\":[{\"$out\":\"x\"}]}").reason())
        .isEqualTo("$out writes to a collection. mongo_explain is read-only.");
    ConnectionConfig limited = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":\"mongodb://127.0.0.1:1/orders\"},"
        + "\"advanced\":{\"namespaceAllowlist\":[\"orders.orders\"]}}");
    assertThat(classify("mongo_explain", "{\"collection\":\"orders\",\"pipeline\":[{\"$lookup\":{\"from\":"
        + "\"customers\",\"localField\":\"a\",\"foreignField\":\"b\",\"as\":\"c\"}}]}", limited).ruleId())
        .isEqualTo("dev.mongodb.namespace-not-allowed");
  }

  @Test
  void anExplanationWrapsTheCommandTheReadToolWouldSendWithTheCallsLimits() {
    ActionPreview find = CONNECTOR.prepare(Fixtures.call("mongo_explain", "{\"collection\":\"orders\",\"filter\":"
        + "{\"status\":\"paid\"},\"limit\":4}"), CONFIG, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV))
        .preview();
    // prod: at most 100 documents and 3 s, as for mongo_aggregate.
    ActionPreview pipeline = CONNECTOR.prepare(Fixtures.call("mongo_explain", "{\"collection\":\"orders\","
        + "\"pipeline\":[{\"$match\":{\"status\":\"paid\"}}],\"limit\":500,\"verbosity\":\"executionStats\"}"),
        Fixtures.uri(Env.PROD, "mongodb://h/orders"), Fixtures.Secrets.none(), Fixtures.Context.of(Env.PROD))
        .preview();

    assertThat(find.text()).isEqualTo("{\"explain\": {\"find\": \"orders\", \"filter\": {\"status\": \"paid\"}, "
        + "\"skip\": 0, \"limit\": 5, \"allowDiskUse\": false}, \"verbosity\": \"queryPlanner\", \"maxTimeMS\": 5000}");
    assertThat(find.fields()).contains(new ActionPreview.Field("Explains", "find, at most 4 documents"),
        new ActionPreview.Field("Verbosity", "queryPlanner: plans the query, runs nothing"));
    assertThat(find.auditFacets()).containsEntry("mongo.command", "explain");
    assertThat(find.payload().path("limit").asInt()).isEqualTo(4);
    assertThat(find.payload().path("verbosity").asString()).isEqualTo("queryPlanner");
    assertThat(pipeline.text()).isEqualTo("{\"explain\": {\"aggregate\": \"orders\", \"pipeline\": [{\"$match\": "
        + "{\"status\": \"paid\"}}, {\"$limit\": 101}], \"allowDiskUse\": false, \"cursor\": {}}, \"verbosity\": "
        + "\"executionStats\", \"maxTimeMS\": 3000}");
    assertThat(pipeline.fields()).contains(new ActionPreview.Field("Verbosity", "executionStats: runs the query"));
    assertThat(pipeline.target()).endsWith("· secondaryPreferred");
  }

  @Test
  void executeRefusesADeniedExplanationOrAnEditedPayloadBeforeAnyConnection() {
    for (String args : List.of("{\"collection\":\"orders\",\"pipeline\":[{\"$out\":\"stolen\"}]}",
        "{\"collection\":\"orders\",\"filter\":{\"$where\":\"sleep(1000)\"}}",
        "{\"database\":\"admin\",\"collection\":\"system.users\"}")) {
      assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("mongo_explain", args), CONFIG,
          Fixtures.Secrets.password("pw"), Fixtures.Context.of(Env.DEV)))
          .as(args).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    for (String args : List.of("{\"collection\":\"orders\",\"filter\":{\"$where\":\"sleep(1000)\"}}",
        "{\"database\":\"admin\",\"collection\":\"system.users\",\"estimate\":true}")) {
      assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("mongo_count", args), CONFIG,
          Fixtures.Secrets.password("pw"), Fixtures.Context.of(Env.DEV)))
          .as(args).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    ObjectNode payload = Fixtures.json("{\"database\":\"orders\",\"collection\":\"orders\",\"pipeline\":"
        + "[{\"$merge\":\"x\"}],\"verbosity\":\"executionStats\",\"limit\":5,\"maxTimeMS\":1000}");
    assertThatThrownBy(() -> CONNECTOR.execute(Fixtures.call("mongo_explain", "{\"collection\":\"orders\"}"), CONFIG,
        Fixtures.Secrets.none(), Fixtures.Context.approved(Env.DEV, payload)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).startsWith("$merge writes to a collection");
        });
    assertThat(CONNECTOR.openClients()).isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_count", "mongo_explain"})
  void theInputSchemasTakeOnlyTheirArguments(String tool) {
    var schema = SCHEMAS.getSchema(definition(tool).inputSchema());

    assertThat(schema.validate(Fixtures.json("{\"connection\":\"orders-mongo\",\"collection\":\"orders\"}")))
        .isEmpty();
    assertThat(schema.validate(Fixtures.json("{\"connection\":\"orders-mongo\"}"))).isNotEmpty();
    assertThat(schema.validate(Fixtures.json("{\"connection\":\"orders-mongo\",\"collection\":\"orders\","
        + "\"update\":{}}"))).isNotEmpty();
  }

  // ── the summary of an explain answer ──────────────────────────────────────────────────────────────────────────

  private static final String FIND_IXSCAN = """
      {"explainVersion": "1",
       "queryPlanner": {"namespace": "orders.orders", "winningPlan": {"isCached": false, "stage": "LIMIT",
         "limitAmount": 51, "inputStage": {"stage": "FETCH", "inputStage": {"stage": "IXSCAN",
           "keyPattern": {"status": 1}, "indexName": "status_1", "direction": "forward"}}},
         "rejectedPlans": [{"stage": "COLLSCAN"}]},
       "executionStats": {"executionSuccess": true, "nReturned": 2, "executionTimeMillis": 1,
         "totalKeysExamined": 2, "totalDocsExamined": 2, "executionStages": {"stage": "LIMIT"}},
       "command": {"find": "orders", "filter": {"status": "pending"}},
       "serverInfo": {"host": "mongo-1.internal", "port": 27017, "version": "8.0.23"}, "ok": 1}
      """;

  @Test
  void theSummaryOfAFindNamesItsPlanItsIndexesAndWhatItExamined() {
    for (BsonDocument explain : List.of(BsonDocument.parse(FIND_IXSCAN), RawBsonDocument.parse(FIND_IXSCAN))) {
      JsonNode s = MongoExplain.summary(explain, true);

      assertThat(s.path("winningPlan").toString()).isEqualTo("{\"stage\":\"LIMIT\",\"inputStages\":[{\"stage\":"
          + "\"FETCH\",\"inputStages\":[{\"stage\":\"IXSCAN\",\"indexName\":\"status_1\",\"keyPattern\":"
          + "{\"status\":1}}]}]}");
      assertThat(s.path("indexes").toString()).isEqualTo("[\"status_1\"]");
      assertThat(s.path("collectionScan").asBoolean()).as("a rejected plan isn't the plan").isFalse();
      assertThat(s.path("nReturned").asLong()).isEqualTo(2);
      assertThat(s.path("totalKeysExamined").asLong()).isEqualTo(2);
      assertThat(s.path("totalDocsExamined").asLong()).isEqualTo(2);
      assertThat(s.path("executionTimeMillis").asLong()).isEqualTo(1);
      assertThat(s.has("stages")).isFalse();
      assertThat(MongoExplain.planLine(explain)).isEqualTo("LIMIT > FETCH > IXSCAN status_1");
      assertThat(MongoExplain.summary(explain, false).has("nReturned")).isFalse();
    }
  }

  @Test
  void theSummaryReadsSlotBasedPlansCursorStagesAndShards() {
    BsonDocument sbe = RawBsonDocument.parse("""
        {"explainVersion": "2", "queryPlanner": {"winningPlan": {"queryPlan": {"stage": "GROUP",
          "inputStage": {"stage": "COLLSCAN", "direction": "forward"}}, "slotBasedPlan": {"stages": "[2] group"}}}}
        """);
    BsonDocument cursor = RawBsonDocument.parse("""
        {"explainVersion": "1", "stages": [
          {"$cursor": {"queryPlanner": {"winningPlan": {"stage": "PROJECTION_SIMPLE",
            "inputStage": {"stage": "IXSCAN", "indexName": "status_1"}}},
            "executionStats": {"nReturned": 7, "executionTimeMillis": 2, "totalKeysExamined": 7,
              "totalDocsExamined": 0}}},
          {"$group": {"_id": "$status"}}, {"$sort": {"sortKey": {"_id": 1}}}], "ok": 1}
        """);
    BsonDocument sharded = RawBsonDocument.parse("""
        {"queryPlanner": {"winningPlan": {"stage": "SHARD_MERGE", "shards": [
          {"shardName": "shard-a", "connectionString": "a/host-a:27018", "winningPlan": {"stage": "FETCH",
            "inputStage": {"stage": "IXSCAN", "indexName": "status_1"}}},
          {"shardName": "shard-b", "connectionString": "b/host-b:27018", "winningPlan": {"stage": "COLLSCAN"}}]}},
         "executionStats": {"nReturned": 5, "executionTimeMillis": 3, "totalKeysExamined": 2,
           "totalDocsExamined": 5}}
        """);

    JsonNode s = MongoExplain.summary(sbe, false);
    assertThat(s.path("winningPlan").toString()).isEqualTo("{\"stage\":\"GROUP\",\"inputStages\":[{\"stage\":"
        + "\"COLLSCAN\"}]}");
    assertThat(s.path("collectionScan").asBoolean()).isTrue();
    assertThat(s.path("indexes").isEmpty()).isTrue();

    JsonNode c = MongoExplain.summary(cursor, true);
    assertThat(c.path("indexes").toString()).isEqualTo("[\"status_1\"]");
    assertThat(c.path("stages").toString()).isEqualTo("[\"$cursor\",\"$group\",\"$sort\"]");
    assertThat(c.path("nReturned").asLong()).isEqualTo(7);
    assertThat(c.path("totalDocsExamined").asLong()).isZero();
    assertThat(MongoExplain.planLine(cursor)).isEqualTo("PROJECTION_SIMPLE > IXSCAN status_1 · then $group, $sort");

    JsonNode sh = MongoExplain.summary(sharded, true);
    assertThat(sh.at("/winningPlan/inputStages/0/shard").asString()).isEqualTo("shard-a");
    assertThat(sh.at("/winningPlan/inputStages/1/stage").asString()).isEqualTo("COLLSCAN");
    assertThat(sh.path("indexes").toString()).isEqualTo("[\"status_1\"]");
    assertThat(sh.path("collectionScan").asBoolean()).isTrue();
    assertThat(sh.path("nReturned").asLong()).isEqualTo(5);
    assertThat(sh.toString()).doesNotContain("host-a");
    assertThat(MongoExplain.planLine(sharded)).isEqualTo("SHARD_MERGE(FETCH > IXSCAN status_1, COLLSCAN)");
  }

  @Test
  void aPlanOfThousandsOfStagesIsSummarizedWithinItsBounds() {
    // An $or of 500 indexed branches: OR over 500 IXSCANs.
    StringBuilder branches = new StringBuilder();
    for (int i = 0; i < 500; i++) {
      branches.append(i == 0 ? "" : ",").append("{\"stage\":\"IXSCAN\",\"indexName\":\"i").append(i).append("_1\"}");
    }
    BsonDocument wide = RawBsonDocument.parse("{\"queryPlanner\":{\"winningPlan\":{\"stage\":\"FETCH\","
        + "\"inputStage\":{\"stage\":\"OR\",\"inputStages\":[" + branches + "]}}}}");
    // Deeper than the tree shows, not deeper than the walk that finds the collection scan goes.
    StringBuilder deep = new StringBuilder("{\"stage\":\"COLLSCAN\"}");
    for (int i = 0; i < 50; i++) {
      deep.insert(0, "{\"stage\":\"S" + i + "\",\"inputStage\":").append('}');
    }
    BsonDocument tall = RawBsonDocument.parse("{\"queryPlanner\":{\"winningPlan\":" + deep + "}}");

    JsonNode w = MongoExplain.summary(wide, false);
    assertThat(w.at("/winningPlan/inputStages/0/inputStages").size()).isLessThan(MongoExplain.TREE_NODES);
    assertThat(w.at("/winningPlan/inputStages/0/truncated").asBoolean()).isTrue();
    assertThat(w.path("indexes").size()).isEqualTo(32);
    assertThat(MongoExplain.planLine(wide)).startsWith("FETCH > OR(IXSCAN i0_1, IXSCAN i1_1").endsWith(", …)");

    JsonNode t = MongoExplain.summary(tall, false);
    assertThat(t.toString()).contains("\"truncated\":true").doesNotContain("COLLSCAN");
    assertThat(t.path("collectionScan").asBoolean()).as("the walk reaches deeper than the tree").isTrue();
    assertThat(MongoExplain.planLine(tall)).hasSizeLessThanOrEqualTo(501).contains("> …");
  }

  @Test
  void theOutputSchemasDescribeTheAnswers() {
    JsonNode count = Fixtures.json("{\"database\":\"orders\",\"collection\":\"orders\",\"count\":3,"
        + "\"estimated\":false,\"elapsedMs\":1,\"warnings\":[]}");
    ObjectNode explain = Fixtures.json("{\"database\":\"orders\",\"collection\":\"orders\",\"operation\":\"find\","
        + "\"verbosity\":\"executionStats\",\"explain\":null,\"truncated\":true,\"truncatedReason\":\"size_limit\","
        + "\"elapsedMs\":2,\"readPreference\":\"primary\",\"warnings\":[]}");
    explain.set("summary", MongoExplain.summary(BsonDocument.parse(FIND_IXSCAN), true));

    assertThat(SCHEMAS.getSchema(definition("mongo_count").outputSchema()).validate(count)).isEmpty();
    assertThat(SCHEMAS.getSchema(definition("mongo_explain").outputSchema()).validate(explain)).isEmpty();
  }
}
