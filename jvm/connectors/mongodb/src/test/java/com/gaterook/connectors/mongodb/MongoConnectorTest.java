package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.EndpointView;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The connector without a server: manifest, tools per endpoint, classification, the exact action, refusals. */
class MongoConnectorTest {

  private final MongoConnector connector = new MongoConnector();

  @AfterEach
  void close() {
    connector.close();
  }

  @Test
  void manifestIsTheCatalogCard() {
    ConnectorManifest m = connector.manifest();

    assertThat(m.id()).isEqualTo("mongodb");
    assertThat(m.kind()).isEqualTo(ConnectorManifest.Kind.BUILT_IN);
    assertThat(m.name()).isEqualTo("MongoDB");
    assertThat(m.group()).isEqualTo("Databases");
    assertThat(m.icon()).isEqualTo("leaf");
    assertThat(m.configSchema().path("type").asString()).isEqualTo("object");
    assertThat(m.policySchema()).isNull();
  }

  @Test
  void publishesReadToolsAndApprovalByDefaultChangeTools() {
    List<ToolDefinition> tools = connector.manifest().tools();
    List<String> reads = List.of("mongo_find", "mongo_aggregate", "mongo_count", "mongo_explain",
        "mongo_collection_stats", "mongo_database_stats");
    // Inserting loses nothing; the others remove or overwrite data, an index too: a TTL index makes MongoDB delete
    // documents by itself.
    List<String> constructive = List.of("mongo_insert", "mongo_create_collection");

    assertThat(tools).extracting(ToolDefinition::name).containsExactly("mongo_find", "mongo_aggregate",
        "mongo_count", "mongo_explain", "mongo_insert", "mongo_update", "mongo_update_many", "mongo_delete",
        "mongo_delete_many", "mongo_create_index", "mongo_drop_index", "mongo_collection_stats", "mongo_database_stats",
        "mongo_create_collection", "mongo_rename_collection", "mongo_drop_collection");
    for (ToolDefinition t : tools) {
      assertThat(t.name()).matches("^mongo_[a-z0-9_]{1,58}$");
      assertThat(t.title()).as(t.name()).isNotBlank().isNotEqualTo(t.name());
      assertThat(t.description()).as(t.name()).isNotBlank();
      assertThat(t.inputSchema().path("type").asString()).isEqualTo("object");
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection").toString()).isEqualTo("{\"type\":\"string\"}");
      assertThat(t.inputSchema().path("required").toString()).as(t.name()).contains("\"connection\"");
      if (!t.name().equals("mongo_database_stats")) {
        assertThat(t.inputSchema().path("required").toString()).contains("\"collection\"");
      }
      assertThat(t.risk().privateData()).isTrue();
      assertThat(t.risk().untrustedContent()).isTrue();
      assertThat(t.defaultMode()).as(t.name()).isNotIn(Mode.OFF, Mode.BYPASS);
      assertThat(t.prodDefaultMode()).as(t.name()).isNotIn(Mode.OFF, Mode.BYPASS);
      if (reads.contains(t.name())) {
        assertThat(t.nature()).as(t.name()).isEqualTo(Nature.READ);
        assertThat(t.mutating()).as(t.name()).isFalse();
        assertThat(t.defaultMode()).isEqualTo(Mode.READ_ONLY);
        assertThat(t.prodDefaultMode()).isEqualTo(Mode.READ_ONLY);
        assertThat(t.outputSchema()).as(t.name()).isNotNull();
        assertThat(t.annotations()).isEqualTo(ToolDefinition.Annotations.read());
      } else {
        assertThat(t.nature()).as(t.name()).isEqualTo(Nature.MUTATION);
        assertThat(t.mutating()).as(t.name()).isTrue();
        assertThat(t.defaultMode()).isEqualTo(Mode.APPROVAL);
        assertThat(t.prodDefaultMode()).isEqualTo(Mode.APPROVAL);
        assertThat(t.outputSchema()).as(t.name()).isNull();
        assertThat(t.readOnlyModeAllowed()).isFalse();
        assertThat(t.annotations()).as(t.name())
            .isEqualTo(ToolDefinition.Annotations.write(!constructive.contains(t.name())));
        if (!t.name().startsWith("mongo_update")) {
          assertThat(t.description()).as(t.name()).contains("Requires approval by default.");
        }
      }
      assertThat(t.annotations().openWorldHint()).isFalse();
    }
  }

  @Test
  void theManifestDescriptionNamesWhatTheToolsDo() {
    assertThat(connector.manifest().description()).isEqualTo("Find, count, aggregate and explain queries; insert, "
        + "update and delete documents; manage indexes. Changes require approval by default.");
  }

  @Test
  void onAnEndpointTheDescriptionsCarryTheStrictestLimits() {
    ConnectionConfig dev = Fixtures.config("dev-mongo", Env.DEV, "{\"connection\":{\"uri\":\"mongodb://h/o\"}}", 1);
    ConnectionConfig quick = Fixtures.config("quick-mongo", Env.DEV, "{\"connection\":{\"uri\":\"mongodb://h/o\"},"
        + "\"advanced\":{\"maxTimeMs\":1500}}", 1);
    EndpointView one = new EndpointView("dev", Env.DEV, List.of(dev), Map.of("dev-mongo",
        Fixtures.Context.limits(Env.DEV)), List.of());
    EndpointView two = new EndpointView("dev", Env.DEV, List.of(dev, quick), Map.of("dev-mongo",
        Fixtures.Context.limits(Env.DEV), "quick-mongo", Fixtures.Context.limits(Env.DEV)), List.of());
    ConnectionConfig prod = Fixtures.config("prod-mongo", Env.PROD, "{\"connection\":{\"uri\":\"mongodb://h/o\"}}",
        1);
    EndpointView incident = new EndpointView("incident-prod", Env.PROD, List.of(prod), Map.of("prod-mongo",
        Fixtures.Context.limits(Env.PROD)), List.of());

    assertThat(tool(connector.tools(one), "mongo_find").description())
        .isEqualTo("Find documents with a filter and a projection. Max 1,000 documents, 5 s.");
    assertThat(tool(connector.tools(two), "mongo_aggregate").description())
        .isEqualTo("Run an aggregation pipeline. $out and $merge are refused. Max 1,000 documents, 1.5 s.");
    assertThat(tool(connector.tools(incident), "mongo_find").description()).endsWith("Max 100 documents, 3 s.");
    assertThat(tool(connector.tools(incident), "mongo_find").inputSchema()).isEqualTo(connector.manifest().tools()
        .getFirst().inputSchema());
    for (ToolDefinition change : connector.tools(two)) {
      if (change.mutating() && !change.name().equals("mongo_insert")) {
        assertThat(change.description()).as(change.name()).endsWith(" Time limit 1.5 s.")
            .doesNotContain("Max 1,000 documents");
      }
    }
    assertThat(tool(connector.tools(incident), "mongo_update_many").description())
        .contains("all documents matching a filter", "read document limit does not cap updates")
        .endsWith("Time limit 3 s.").doesNotContain("Max 100 documents");
    // The demo limits send at most 256 KB per request on every environment; the core's prod default is 64 KB.
    assertThat(tool(connector.tools(two), "mongo_insert").description())
        .endsWith(" Max 256 KB of documents per request. Time limit 1.5 s.");
    assertThat(tool(connector.tools(incident), "mongo_insert").description())
        .endsWith(" Max 256 KB of documents per request. Time limit 3 s.");
    assertThat(tool(MongoTools.withLimits(connector.manifest().tools(), 100, Duration.ofSeconds(3), 64 * 1024),
        "mongo_insert").description()).endsWith(" Max 64 KB of documents per request. Time limit 3 s.");
    assertThat(tool(MongoTools.withLimits(connector.manifest().tools(), 100, Duration.ofSeconds(3), 0),
        "mongo_insert").description()).endsWith("stops the insert at that document. Time limit 3 s.");
    assertThat(tool(connector.tools(incident), "mongo_count").description()).endsWith(" Time limit 3 s.")
        .doesNotContain("Max 100 documents");
    assertThat(tool(connector.tools(incident), "mongo_explain").description())
        .contains("executionStats runs the query within the time limit")
        .endsWith(" Max 100 documents per explained query, 3 s.");
    assertThat(tool(connector.tools(incident), "mongo_delete_many").description())
        .contains("read document limit does not cap deletes").endsWith(" Time limit 3 s.");
  }

  private static ToolDefinition tool(List<ToolDefinition> tools, String name) {
    return tools.stream().filter(t -> t.name().equals(name)).findFirst().orElseThrow();
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_update", "mongo_update_many"})
  void updateSchemasRequireAnExplicitFilterAndUpdateAndRejectReadLimits(String tool) {
    ToolDefinition definition = connector.manifest().tools().stream().filter(t -> t.name().equals(tool))
        .findFirst().orElseThrow();
    var schema = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
        .getSchema(definition.inputSchema());
    var valid = Fixtures.json("{\"connection\":\"orders-mongo\",\"collection\":\"orders\","
        + "\"filter\":{},\"update\":{\"$set\":{\"status\":\"paid\"}}}");

    assertThat(schema.validate(valid)).isEmpty();
    for (String required : List.of("filter", "update")) {
      assertThat(schema.validate(valid.deepCopy().remove(required))).as(required).isNotEmpty();
      assertThat(schema.validate(valid.deepCopy().putNull(required))).as(required + " null").isNotEmpty();
    }
    assertThat(schema.validate(valid.deepCopy().put("limit", 1))).isNotEmpty();
    assertThat(schema.validate(valid.deepCopy().put("many", false))).isNotEmpty();
    assertThat(schema.validate(valid.deepCopy().put("upsert", "true"))).isNotEmpty();
    assertThat(schema.validate(valid.deepCopy().set("update", Ejson.JSON.readTree(
        "[{\"$set\":{\"status\":\"paid\"}}]")))).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"mongo_update", "mongo_update_many"})
  void updatePreviewShowsTheWriteScopeAndPreservesTheApprovedOperation(String tool) {
    boolean many = tool.equals("mongo_update_many");
    ConnectionConfig cfg = Fixtures.config(Env.PROD, "{\"connection\":{\"uri\":\"mongodb://mongo.example.com/orders\","
        + "\"readPreference\":\"secondaryPreferred\"},\"advanced\":{\"maxTimeMs\":1500}}");
    ToolCall call = Fixtures.call(tool, "{\"collection\":\"orders\",\"filter\":{\"status\":\"pending\"},"
        + "\"update\":{\"$inc\":{\"attempts\":1}},\"upsert\":true}");

    PreparedAction prepared = connector.prepare(call, cfg, Fixtures.Secrets.none(), Fixtures.Context.of(Env.PROD));
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ActionPreview p = prepared.preview();
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.JSON);
    // The command as the driver sends it: WriteConcern.ACKNOWLEDGED is the server's default and isn't sent.
    assertThat(p.text()).isEqualTo("{\"update\": \"orders\", \"updates\": [{\"q\": {\"status\": \"pending\"}, "
        + "\"u\": {\"$inc\": {\"attempts\": 1}}, \"multi\": " + many + ", \"upsert\": true}], \"ordered\": true, "
        + "\"maxTimeMS\": 1500}");
    assertThat(p.target()).endsWith("· primary").doesNotContain("secondaryPreferred");
    assertThat(p.summary()).startsWith((many ? "updateMany" : "update") + " orders.orders");
    assertThat(p.fields()).containsExactly(new ActionPreview.Field("Database", "orders"),
        new ActionPreview.Field("Collection", "orders"), new ActionPreview.Field("Documents affected", many
            ? "all matching documents" : "at most one"), new ActionPreview.Field("Upsert", "insert if no match"),
        new ActionPreview.Field("Write concern", "acknowledged (the server's default)"),
        new ActionPreview.Field("Time limit", "1.5 s"));
    assertThat(p.fields()).extracting(ActionPreview.Field::label)
        .doesNotContain("Read preference", "Documents returned");
    assertThat(p.payload().path("database").asString()).isEqualTo("orders");
    assertThat(p.payload().path("filter").asString()).isEqualTo("{\"status\": \"pending\"}");
    assertThat(p.payload().path("update").asString()).isEqualTo("{\"$inc\": {\"attempts\": {\"$numberInt\": \"1\"}}}");
    assertThat(p.payload().path("many").asBoolean()).isEqualTo(many);
    assertThat(p.payload().path("upsert").asBoolean()).isTrue();
    assertThat(p.payload().path("maxTimeMS").asInt()).isEqualTo(1500);
    assertThat(p.payload().has("limit")).isFalse();
  }

  @Test
  void unknownToolsAndUnusableConnectionsAreDenied() {
    ConnectionConfig ok = Fixtures.uri(Env.DEV, "mongodb://h/orders");
    ConnectionConfig userInUri = Fixtures.uri(Env.DEV, "mongodb://gw:hunter2@h/orders");

    Classification unknown = connector.classify(Fixtures.call("mongo_unknown_command",
        "{\"collection\":\"orders\"}"), ok, Fixtures.policy(Env.DEV));
    Classification bad = connector.classify(Fixtures.call("mongo_find", "{\"collection\":\"orders\"}"), userInUri,
        Fixtures.policy(Env.DEV));

    assertThat(unknown.ruleId()).isEqualTo("dev.mongodb.unknown-tool");
    assertThat(bad.ruleId()).isEqualTo("dev.mongodb.bad-config");
    assertThat(bad.reason()).contains("Remove the user name and password").doesNotContain("hunter2");
  }

  @Test
  void theExactActionIsTheCommandAsSentWithTheCallsLimits() {
    ConnectionConfig cfg = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":\"mongodb://mongo.dev.internal:27017/"
        + "orders\",\"readPreference\":\"secondaryPreferred\"}}");
    ToolCall call = Fixtures.call("mongo_find", "{\"collection\":\"orders\",\"filter\":{\"status\":\"paid\","
        + "\"n\":{\"$lt\":5}},\"projection\":{\"s\":1,\"n\":1},\"sort\":{\"n\":-1},\"limit\":4}");

    PreparedAction prepared = connector.prepare(call, cfg, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV));

    ActionPreview p = prepared.preview();
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(p.text()).isEqualTo("{\"find\": \"orders\", \"filter\": {\"status\": \"paid\", \"n\": {\"$lt\": 5}}, "
        + "\"projection\": {\"s\": 1, \"n\": 1}, \"sort\": {\"n\": -1}, \"skip\": 0, \"limit\": 5, \"maxTimeMS\": 5000, "
        + "\"allowDiskUse\": false}");
    assertThat(p.target()).isEqualTo("orders-mongo · mongo.dev.internal:27017/orders · secondaryPreferred");
    assertThat(p.summary()).isEqualTo("find orders.orders · orders-mongo (dev)");
    assertThat(p.fields()).extracting(ActionPreview.Field::value).contains("at most 4", "5 s (maxTimeMS)");
    assertThat(p.payload().path("filter").asString()).isEqualTo("{\"status\": \"paid\", \"n\": {\"$lt\": "
        + "{\"$numberInt\": \"5\"}}}");
    assertThat(p.payload().path("limit").asInt()).isEqualTo(4);
  }

  @Test
  void anAggregationShowsTheGatewaysLimitStageAndEscapesInvisibleCharacters() {
    ConnectionConfig cfg = Fixtures.uri(Env.PROD, "mongodb://h/orders");
    ToolCall call = Fixtures.call("mongo_aggregate", "{\"collection\":\"orders\",\"pipeline\":[{\"$match\":"
        + "{\"note\":\"pay\u202Edetsil\"}}],\"limit\":500}");

    ActionPreview p = connector.prepare(call, cfg, Fixtures.Secrets.none(), Fixtures.Context.of(Env.PROD)).preview();

    // prod: at most 100 documents and 3 s. The driver's JSON writer escapes the right-to-left override: the person
    // reads \u202e where the agent hid the character, and it is still exactly the document that is sent.
    assertThat(p.text()).isEqualTo("{\"aggregate\": \"orders\", \"pipeline\": [{\"$match\": {\"note\": "
        + "\"pay\\u202edetsil\"}}, {\"$limit\": 101}], \"maxTimeMS\": 3000, \"allowDiskUse\": false}");
    assertThat(p.payload().at("/pipeline/0/$match/note").asString()).isEqualTo("pay\u202Edetsil");
    assertThat(p.target()).endsWith("· secondaryPreferred");
  }

  @Test
  void anArgumentThatDoesntParseRejectsTheRequest() {
    PreparedAction p = connector.prepare(Fixtures.call("mongo_find", "{\"collection\":\"orders\",\"filter\":\"{a:\"}"),
        Fixtures.uri(Env.DEV, "mongodb://h/orders"), Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV));

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(p.message()).startsWith("filter isn't Extended JSON");
  }

  @Test
  void aRegularExpressionDoesntHideNestingFromTheDepthLimit() {
    // The quote inside /"/ once opened a "string" for the depth count, which then skipped every bracket up to the
    // quote of the next regular expression: 50,000 levels reached the driver's recursive reader and took the stack.
    String deep = "[".repeat(49_900) + "]".repeat(49_900);
    String filter = "{\"a\": /\"/, \"b\": " + deep + ", \"c\": /\"/}";
    ConnectionConfig cfg = Fixtures.uri(Env.DEV, "mongodb://h/orders");

    Classification c = connector.classify(Fixtures.call("mongo_find", args("orders",
        filter)), cfg, Fixtures.policy(Env.DEV));

    assertThat(c.ruleId()).isEqualTo("dev.mongodb.bad-argument");
    assertThat(c.reason()).isEqualTo("filter is nested deeper than 64 levels.");
    // A regular expression with a quote stays a regular expression.
    assertThat(connector.classify(Fixtures.call("mongo_find", args("orders",
        "{\"a\": /\"/, \"c\": /\"/i}")), cfg, Fixtures.policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  /** {@code mongo_find} arguments with {@code filter} as an Extended JSON string. */
  private static String args(String collection, String filter) {
    return Ejson.JSON.createObjectNode().put("collection", collection).put("filter", filter).toString();
  }

  @Test
  void executeRefusesWhatClassifyDeniesBeforeAnyConnection() {
    // Called directly, as if classify had been skipped: nothing is built, nothing is sent.
    ConnectionConfig cfg = Fixtures.uri(Env.DEV, "mongodb://127.0.0.1:1/orders");
    for (String[] c : new String[][] {
        {"mongo_aggregate", "{\"collection\":\"orders\",\"pipeline\":[{\"$out\":\"stolen\"}]}"},
        {"mongo_aggregate", "{\"collection\":\"orders\",\"pipeline\":[{\"$facet\":{\"a\":[{\"$merge\":\"x\"}]}}]}"},
        {"mongo_find", "{\"collection\":\"orders\",\"filter\":{\"$where\":\"sleep(1000)\"}}"},
        {"mongo_find", "{\"database\":\"admin\",\"collection\":\"system.users\"}"}}) {
      long t = System.nanoTime();
      assertThatThrownBy(() -> connector.execute(Fixtures.call(c[0], c[1]), cfg, Fixtures.Secrets.password("pw"),
          Fixtures.Context.of(Env.DEV)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.DENIED));
      assertThat(Duration.ofNanos(System.nanoTime() - t)).isLessThan(Duration.ofMillis(500));
    }
    assertThat(connector.openClients()).isZero();
  }

  @Test
  void anApprovedCallRunsThePayloadAndChecksItAgain() {
    ConnectionConfig cfg = Fixtures.uri(Env.DEV, "mongodb://127.0.0.1:1/orders");
    // A payload naming $out (edited after approval) is refused exactly like the arguments would be.
    var payload = Fixtures.json("{\"database\":\"orders\",\"collection\":\"orders\",\"pipeline\":[{\"$out\":\"x\"}],"
        + "\"limit\":5,\"maxTimeMS\":1000}");

    assertThatThrownBy(() -> connector.execute(Fixtures.call("mongo_aggregate", "{\"collection\":\"orders\","
        + "\"pipeline\":[{\"$match\":{}}]}"), cfg, Fixtures.Secrets.none(), Fixtures.Context.approved(Env.DEV,
        payload)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).startsWith("$out writes to a collection");
        });
  }

  @Test
  void anUnusableConnectionFailsItsTestWithTheField() {
    TestResult r = connector.test(Fixtures.uri(Env.PROD, "mongodb://h/orders?tlsInsecure=true"),
        Fixtures.Secrets.none(), Fixtures.Context.of(Env.PROD));

    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("mongo.config");
    assertThat(r.hints()).extracting(TestResult.Hint::field).containsExactly("/connection/uri");
  }

  @Test
  void aRefusedPortFailsTheTestWithTheKitsText() {
    ConnectionConfig cfg = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":\"mongodb://127.0.0.1:1/orders\"},"
        + "\"credentials\":{\"user\":\"gw_reader\"},\"advanced\":{\"serverSelectionTimeoutMs\":1000}}");

    TestResult r = connector.test(cfg, Fixtures.Secrets.password("smoke-only-0001"), Fixtures.Context.of(Env.DEV));

    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("mongo.refused");
    assertThat(r.error().message()).isEqualTo("127.0.0.1:1 refused the connection on port 1. Is mongod running?");
    assertThat(r.error().technical()).doesNotContain("smoke-only-0001");
  }

  @Test
  void aUserWithoutAStoredPasswordIsNamed() {
    ConnectionConfig cfg = Fixtures.config(Env.DEV, "{\"connection\":{\"uri\":\"mongodb://127.0.0.1:1/orders\"},"
        + "\"credentials\":{\"user\":\"gw_reader\"}}");

    TestResult r = connector.test(cfg, Fixtures.Secrets.none(), Fixtures.Context.of(Env.DEV));

    assertThat(r.error().code()).isEqualTo("mongo.secret");
    assertThat(r.error().message()).startsWith("No password is stored for gw_reader");
  }
}
