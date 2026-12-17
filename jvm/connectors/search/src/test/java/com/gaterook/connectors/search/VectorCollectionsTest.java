package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import mockwebserver3.MockResponse;
import mockwebserver3.SocketEffect;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * vector_create_collection, vector_delete_collection and vector_delete by filter on fakes of the five stores: what
 * classify refuses without I/O, what prepare looks up (a name that is taken, a collection that must exist, what it
 * holds, how many records a filter matches), the exact request an approver sees, and the approved payload as the only
 * thing that runs.
 */
class VectorCollectionsTest {

  private static final TestSecrets QDRANT_KEY = new TestSecrets().with(QdrantBackend.API_KEY, "qdrant-key-0001");

  /** What the approver saw, and what the approved run answered. */
  private record Approved(ActionPreview preview, JsonNode answer, String text) {}

  private static Classification classify(Connector c, ConnectionConfig cfg, String tool, String args) {
    return c.classify(TestCtx.call(tool, args), cfg, TestCtx.policy(cfg.type()));
  }

  /** Classify, prepare, refuse to run unapproved, then run the approved payload: the core's path. */
  private static Approved approve(Connector c, ConnectionConfig cfg, TestSecrets s, String tool, String args)
      throws Exception {
    ToolCall call = TestCtx.call(tool, args);
    Classification cl = c.classify(call, cfg, TestCtx.policy(cfg.type()));
    assertThat(cl.kind()).as(cl.reason()).isEqualTo(Classification.Kind.MUTATION);
    PreparedAction p = c.prepare(call, cfg, s, TestCtx.of());
    assertThat(p.outcome()).as(String.valueOf(p.message())).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().payload()).isNotNull();
    assertThat(p.preview().text()).doesNotContain("key-0001").doesNotContain("note for");
    assertThatThrownBy(() -> c.execute(call, cfg, s, TestCtx.of())).hasMessageContaining("Not approved");
    var result = c.execute(call, cfg, s, TestCtx.of().approved(p.preview().payload()));
    return new Approved(p.preview(), result.structuredContent(), result.content().getFirst().text());
  }

  private static PreparedAction prepare(Connector c, ConnectionConfig cfg, TestSecrets s, String tool, String args)
      throws ConnectorException {
    return c.prepare(TestCtx.call(tool, args), cfg, s, TestCtx.of());
  }

  private static String body(ActionPreview p) {
    return p.text().substring(p.text().indexOf("\n\n") + 2);
  }

  private static String line(ActionPreview p) {
    return p.text().substring(0, p.text().indexOf('\n'));
  }

  private static Map<String, String> fields(List<ActionPreview.Field> list) {
    Map<String, String> out = new LinkedHashMap<>();
    list.forEach(f -> out.put(f.label(), f.value()));
    return out;
  }

  private static ConnectionConfig qdrant(String url) {
    return TestCtx.config("qdrant", "{\"url\": \"" + url + "\", \"auth\": {\"method\": \"apiKey\"}, \"collections\": "
        + "[\"docs\", \"kb_*\"]}");
  }

  // ── The tools ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void everyStorePublishesTheSameChangeToolsWithANoteAndApprovalByDefault() {
    List<ToolDefinition> first = null;
    for (Connector c : Connectors.vectorDatabases()) {
      List<String> optional = java.util.Set.of("chroma", "pinecone", "qdrant").contains(c.manifest().id())
          ? List.of(VectorTools.METADATA) : List.of();
      var all = c.manifest().tools();
      assertThat(all.subList(8, all.size())).extracting(ToolDefinition::name).containsExactlyElementsOf(optional);
      List<ToolDefinition> tools = all.subList(0, 8);
      assertThat(tools).extracting(ToolDefinition::name).containsExactly(VectorTools.LIST, VectorTools.DESCRIBE,
          VectorTools.GET, VectorTools.QUERY, VectorTools.UPSERT, VectorTools.DELETE, VectorTools.CREATE,
          VectorTools.DROP);
      if (first == null) {
        first = tools;
      }
      assertThat(tools).as(c.manifest().id()).isEqualTo(first);
      assertThat(c.manifest().description()).as(c.manifest().id()).contains("wait for approval").endsWith(".");
    }
    for (ToolDefinition t : first) {
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("vector_");
      assertThat(t.inputSchema().has("oneOf")).as(t.name()).isFalse();
      if (t.nature() == ToolDefinition.Nature.MUTATION) {
        assertThat(t.defaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
        assertThat(t.prodDefaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
        assertThat(t.outputSchema()).isNull();
        assertThat(t.inputSchema().at("/properties/note").toString()).as(t.name()).isEqualTo("{\"type\":\"string\","
            + "\"maxLength\":500,\"description\":\"Why you need this change. Shown to the approver as unverified.\"}");
      }
    }
    Map<String, Boolean> destructive = new LinkedHashMap<>();
    first.stream().filter(ToolDefinition::mutating).forEach(t -> destructive.put(t.name(),
        t.annotations().destructiveHint()));
    assertThat(destructive).containsExactly(Map.entry(VectorTools.UPSERT, false), Map.entry(VectorTools.DELETE, true),
        Map.entry(VectorTools.CREATE, false), Map.entry(VectorTools.DROP, true));
  }

  @Test
  void classifyReadsTheNewArgumentsWithoutIoAndHonoursTheList() {
    ConnectionConfig q = qdrant("https://qdrant.example.com:6333");
    Connector qdrant = Connectors.qdrant();
    Classification create = classify(qdrant, q, VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3, "
        + "\"metric\": \"dot\", \"note\": \"a test\"}");
    assertThat(create.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(create.reason()).isEqualTo("Creates collection kb_new (dimension 3, dot)");
    assertThat(classify(qdrant, q, VectorTools.DROP, "{\"collection\": \"docs\"}").reason())
        .isEqualTo("Deletes collection docs with every record");
    assertThat(classify(qdrant, q, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": {\"city\": "
        + "\"Berlin\"}}").reason()).isEqualTo("Deletes the records of docs that match a filter");
    // The existing delete by id reads as before.
    assertThat(classify(qdrant, q, VectorTools.DELETE, "{\"collection\": \"docs\", \"ids\": [1, 2]}").reason())
        .isEqualTo("Deletes 2 records from docs");

    for (String[] bad : new String[][] {
        // A new name must match the connection's list, as any other.
        {VectorTools.CREATE, "{\"collection\": \"payroll\", \"dimension\": 3}", "dev.qdrant.not-listed"},
        {VectorTools.DROP, "{\"collection\": \"payroll\"}", "dev.qdrant.not-listed"},
        {VectorTools.CREATE, "{\"collection\": \"kb/x\", \"dimension\": 3}", "dev.qdrant.bad-argument"},
        {VectorTools.CREATE, "{\"collection\": \"kb_new\"}", "dev.qdrant.unsupported"},
        {VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 0}", "dev.qdrant.bad-argument"},
        {VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 20001}", "dev.qdrant.bad-argument"},
        {VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3, \"metric\": \"hamming\"}",
            "dev.qdrant.bad-argument"},
        {VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3, \"cloud\": \"aws\"}",
            "dev.qdrant.unsupported"},
        {VectorTools.DELETE, "{\"collection\": \"docs\"}", "dev.qdrant.bad-argument"},
        {VectorTools.DELETE, "{\"collection\": \"docs\", \"ids\": [1], \"filter\": {\"a\": 1}}",
            "dev.qdrant.bad-argument"},
        {VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": {}}", "dev.qdrant.bad-filter"},
        {VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": {\"a\": {\"$regex\": \"x\"}}}",
            "dev.qdrant.bad-filter"},
        {VectorTools.DELETE, "{\"collection\": \"payroll\", \"filter\": {\"a\": 1}}", "dev.qdrant.not-listed"}}) {
      Classification cl = classify(qdrant, q, bad[0], bad[1]);
      assertThat(cl.kind()).as(bad[1]).isEqualTo(Classification.Kind.DENY);
      assertThat(cl.ruleId()).as(bad[1]).isEqualTo(bad[2]);
    }
    assertThat(classify(qdrant, q, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": {}}").hint())
        .contains(VectorTools.DROP);

    // What each store needs, or can't honour, for a new collection.
    ConnectionConfig pinecone = TestCtx.config("pinecone", "{\"collections\": [\"kb-*\"]}");
    assertThat(classify(Connectors.pinecone(), pinecone, VectorTools.CREATE, "{\"collection\": \"kb-new\", "
        + "\"dimension\": 3}").reason()).contains("cloud").contains("region");
    assertThat(classify(Connectors.pinecone(), pinecone, VectorTools.CREATE, "{\"collection\": \"kb-new\", "
        + "\"dimension\": 3, \"cloud\": \"aws\", \"region\": \"us east\"}").ruleId()).isEqualTo("dev.pinecone"
        + ".bad-argument");
    assertThat(classify(Connectors.pinecone(), pinecone, VectorTools.CREATE, "{\"collection\": \"kb-new\", "
        + "\"dimension\": 3, \"cloud\": \"aws\", \"region\": \"us-east-1\"}").kind())
        .isEqualTo(Classification.Kind.MUTATION);
    ConnectionConfig weaviate = TestCtx.config("weaviate", "{\"url\": \"https://w.example.com\", \"auth\": "
        + "{\"method\": \"apiKey\"}}");
    Classification dimensioned = classify(Connectors.weaviate(), weaviate, VectorTools.CREATE, "{\"collection\": "
        + "\"Article\", \"dimension\": 3}");
    assertThat(dimensioned.ruleId()).isEqualTo("dev.weaviate.unsupported");
    assertThat(dimensioned.reason()).contains("first object");
    assertThat(classify(Connectors.weaviate(), weaviate, VectorTools.CREATE, "{\"collection\": \"article\"}")
        .ruleId()).isEqualTo("dev.weaviate.bad-argument");
    ConnectionConfig chroma = TestCtx.config("chroma", "{\"url\": \"https://c.example.com\", \"auth\": {\"method\": "
        + "\"none\"}}");
    assertThat(classify(Connectors.chroma(), chroma, VectorTools.CREATE, "{\"collection\": \"docs\", \"dimension\": "
        + "3}").reason()).contains("first records");
    assertThat(classify(Connectors.chroma(), chroma, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": "
        + "{\"a\": {\"$exists\": true}}}").ruleId()).isEqualTo("dev.chroma.bad-filter");
    ConnectionConfig milvus = TestCtx.config("milvus", "{\"url\": \"https://m.example.com\", \"auth\": {\"method\": "
        + "\"token\"}}");
    assertThat(classify(Connectors.milvus(), milvus, VectorTools.CREATE, "{\"collection\": \"kb_new\"}").ruleId())
        .isEqualTo("dev.milvus.unsupported");
    assertThat(classify(Connectors.milvus(), milvus, VectorTools.DELETE, "{\"collection\": \"kb\", \"filter\": "
        + "{\"city or 1\": \"x\"}}").ruleId()).isEqualTo("dev.milvus.bad-filter");
  }

  // ── Qdrant ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void qdrantCreatesACollectionWhoseNameIsFreeAndDeletesOneThatExists() throws Exception {
    try (FakeServer q = new FakeServer()) {
      q.on("PUT /collections/kb_new", 200, "{\"result\": true, \"status\": \"ok\"}")
          .on("GET /collections/docs", 200, "{\"result\": {\"status\": \"green\", \"points_count\": 7, \"config\": "
              + "{\"params\": {\"vectors\": {\"size\": 3, \"distance\": \"Cosine\"}}}, \"payload_schema\": {}}}")
          .on("DELETE /collections/docs", 200, "{\"result\": true, \"status\": \"ok\"}");
      Connector c = Connectors.qdrant();
      ConnectionConfig cfg = qdrant(q.url());

      Approved created = approve(c, cfg, QDRANT_KEY, VectorTools.CREATE, "{\"collection\": \"kb_new\", "
          + "\"dimension\": 3, \"metric\": \"euclidean\", \"note\": \"note for the test\"}");
      assertThat(created.preview().text()).isEqualTo("PUT " + q.url() + "/collections/kb_new\napi-key: ‹secret›\n\n"
          + "{\"vectors\":{\"size\":3,\"distance\":\"Euclid\"}}");
      assertThat(fields(created.preview().fields())).containsEntry("Collection", "kb_new")
          .containsEntry("Dimension", "3").containsEntry("Metric", "euclidean (Qdrant's Euclid)");
      assertThat(fields(created.preview().impact())).containsEntry("Undo", VectorTools.DROP + " deletes it again");
      assertThat(created.preview().payload().toString()).doesNotContain("note");
      assertThat(created.answer().path("created").asBoolean()).isTrue();
      assertThat(created.text()).isEqualTo("Created collection kb_new.");
      // It looked the name up first, then sent exactly what the approver saw.
      assertThat(q.to("GET /collections/kb_new")).hasSize(1);
      assertThat(FakeServer.body(q.to("PUT /collections/kb_new").getLast())).isEqualTo(body(created.preview()));
      assertThat(q.to("PUT /collections/kb_new").getLast().getHeaders().get("api-key")).isEqualTo("qdrant-key-0001");

      // A name that is taken is refused before any approval.
      PreparedAction taken = prepare(c, cfg, QDRANT_KEY, VectorTools.CREATE, "{\"collection\": \"docs\", "
          + "\"dimension\": 3}");
      assertThat(taken.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(taken.message()).contains("docs already exists").contains(VectorTools.DROP);

      Approved dropped = approve(c, cfg, QDRANT_KEY, VectorTools.DROP, "{\"collection\": \"docs\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + q.url() + "/collections/docs\napi-key: ‹secret›\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Records", "7").containsEntry("Dimension", "3")
          .containsEntry("Metric", "Cosine");
      assertThat(fields(dropped.preview().impact()).get("Deletes")).isEqualTo("The collection docs on 127.0.0.1:"
          + q.port() + " with every record it holds (7 records, dimension 3, metric Cosine)");
      assertThat(dropped.preview().warnings()).anySatisfy(w -> assertThat(w).contains("can't be undone"));
      assertThat(dropped.answer().path("deleted").asBoolean()).isTrue();
      assertThat(q.to("DELETE /collections/docs")).hasSize(1);

      // A collection that doesn't exist has nothing to delete.
      PreparedAction missing = prepare(c, cfg, QDRANT_KEY, VectorTools.DROP, "{\"collection\": \"kb_gone\"}");
      assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(missing.message()).contains("kb_gone doesn't exist");
    }
  }

  @Test
  void qdrantDeletesByFilterAfterCountingWhatItMatches() throws Exception {
    try (FakeServer q = new FakeServer()) {
      q.on("POST /collections/docs/points/count", r -> FakeServer.jsonBody(r).toString().contains("Berlin")
              ? FakeServer.json(200, "{\"result\": {\"count\": 2}, \"status\": \"ok\"}")
              : FakeServer.json(200, "{\"result\": {\"count\": 0}, \"status\": \"ok\"}"))
          .on("POST /collections/docs/points/delete", 200, "{\"result\": {\"operation_id\": 9, \"status\": "
              + "\"completed\"}, \"status\": \"ok\"}");
      Connector c = Connectors.qdrant();
      ConnectionConfig cfg = qdrant(q.url());
      Approved deleted = approve(c, cfg, QDRANT_KEY, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": "
          + "{\"city\": \"Berlin\", \"year\": {\"$lt\": 2020}}}");
      String filter = "{\"must\":[{\"key\":\"city\",\"match\":{\"value\":\"Berlin\"}},{\"key\":\"year\",\"range\":"
          + "{\"lt\":2020}}]}";
      assertThat(deleted.preview().text()).isEqualTo("POST " + q.url() + "/collections/docs/points/delete?wait=true\n"
          + "api-key: ‹secret›\n\n{\"filter\":" + filter + "}");
      assertThat(FakeServer.jsonBody(q.to("POST /collections/docs/points/count").getFirst()).toString())
          .isEqualTo("{\"filter\":" + filter + ",\"exact\":true}");
      assertThat(fields(deleted.preview().fields())).containsEntry("Matching now", "2 records")
          .containsEntry("Filter", "{\"$and\":[{\"city\":{\"$eq\":\"Berlin\"}},{\"year\":{\"$lt\":2020}}]}");
      assertThat(fields(deleted.preview().impact()).get("Deletes")).contains("(now 2 records)");
      assertThat(deleted.preview().auditFacets()).containsEntry("op", Change.DELETE_WHERE);
      assertThat(FakeServer.body(q.to("POST /collections/docs/points/delete").getLast()))
          .isEqualTo(body(deleted.preview()));
      assertThat(deleted.text()).isEqualTo("Deleted the records of docs that matched the filter.");

      // Nothing matches: no approval is asked for a delete that changes nothing.
      PreparedAction none = prepare(c, cfg, QDRANT_KEY, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": "
          + "{\"city\": \"Paris\"}}");
      assertThat(none.outcome()).isEqualTo(PreparedAction.Outcome.NO_CHANGE);
      assertThat(none.message()).contains("nothing to delete");
      assertThat(q.to("POST /collections/docs/points/delete")).hasSize(1);
    }
  }

  @Test
  void theApprovedCollectionChangeIsTheOnlyThingThatRuns() throws Exception {
    try (FakeServer q = new FakeServer()) {
      q.on("PUT /collections/kb_new", r -> new MockResponse.Builder()
          .onResponseStart(SocketEffect.ShutdownConnection.INSTANCE).build());
      Connector c = Connectors.qdrant();
      ConnectionConfig cfg = qdrant(q.url());
      ToolCall create = TestCtx.call(VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3}");
      ObjectNode payload = (ObjectNode) c.prepare(create, cfg, QDRANT_KEY, TestCtx.of()).preview().payload();
      assertThat(payload.path("op").asString()).isEqualTo(Change.CREATE);
      assertThat(payload.at("/spec/dimension").asInt()).isEqualTo(3);

      // Another tool, another collection, or a spec classify would refuse: nothing is sent.
      ToolCall drop = TestCtx.call(VectorTools.DROP, "{\"collection\": \"kb_new\"}");
      assertThatThrownBy(() -> c.execute(drop, cfg, QDRANT_KEY, TestCtx.of().approved(payload)))
          .hasMessageContaining("another change");
      ObjectNode unlisted = payload.deepCopy().put("target", "payroll");
      assertThatThrownBy(() -> c.execute(create, cfg, QDRANT_KEY, TestCtx.of().approved(unlisted)))
          .hasMessageContaining("isn't one of the collections");
      ObjectNode huge = payload.deepCopy();
      ((ObjectNode) huge.get("spec")).put("dimension", 1_000_000);
      assertThatThrownBy(() -> c.execute(create, cfg, QDRANT_KEY, TestCtx.of().approved(huge)))
          .hasMessageContaining("can't be created");
      ObjectNode filterless = payload.deepCopy().put("op", Change.DELETE_WHERE);
      ToolCall delete = TestCtx.call(VectorTools.DELETE, "{\"collection\": \"kb_new\", \"filter\": {\"a\": 1}}");
      assertThatThrownBy(() -> c.execute(delete, cfg, QDRANT_KEY, TestCtx.of().approved(filterless)))
          .hasMessageContaining("no filter");
      assertThat(q.to("PUT /collections/kb_new")).isEmpty();

      // The answer to the creation is lost: an unknown outcome, sent once, never retried.
      assertThatThrownBy(() -> c.execute(create, cfg, QDRANT_KEY, TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
      assertThat(q.to("PUT /collections/kb_new")).hasSize(1);
    }
  }

  @Test
  void theStoresRefusalOfACreationChangesNothingAndAReadOnlyKeyMayNotDelete() throws Exception {
    try (FakeServer q = new FakeServer()) {
      q.on("PUT /collections/kb_new", 409, "{\"status\": {\"error\": \"Wrong input: Collection `kb_new` already "
              + "exists!\"}}")
          .on("GET /collections/docs", 200, "{\"result\": {\"points_count\": 1, \"config\": {\"params\": {}}}}")
          .on("DELETE /collections/docs", 403, "{\"status\": {\"error\": \"Forbidden: Global manage access is "
              + "required\"}}");
      Connector c = Connectors.qdrant();
      ConnectionConfig cfg = qdrant(q.url());
      ToolCall create = TestCtx.call(VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3}");
      JsonNode payload = c.prepare(create, cfg, QDRANT_KEY, TestCtx.of()).preview().payload();
      assertThatThrownBy(() -> c.execute(create, cfg, QDRANT_KEY, TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.BAD_INPUT)).hasMessageContaining("already exists");
      ToolCall drop = TestCtx.call(VectorTools.DROP, "{\"collection\": \"docs\"}");
      JsonNode dropPayload = c.prepare(drop, cfg, QDRANT_KEY, TestCtx.of()).preview().payload();
      assertThatThrownBy(() -> c.execute(drop, cfg, QDRANT_KEY, TestCtx.of().approved(dropPayload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.DENIED)).hasMessageContaining("nothing changed");
    }
  }

  @Test
  void describeActionShowsTheRequestWithoutIo() {
    Connector c = Connectors.qdrant();
    ConnectionConfig cfg = qdrant("https://qdrant.example.com:6333");
    ActionPreview p = c.describeAction(TestCtx.call(VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": "
        + "4}"), cfg);
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(line(p)).isEqualTo("PUT https://qdrant.example.com:6333/collections/kb_new");
    assertThat(p.payload().path("op").asString()).isEqualTo(Change.CREATE);
    ActionPreview refused = c.describeAction(TestCtx.call(VectorTools.CREATE, "{\"collection\": \"kb_new\"}"), cfg);
    assertThat(refused.kind()).isEqualTo(ActionPreview.Kind.TEXT);
    assertThat(refused.payload().has("op")).isFalse();
  }

  // ── Pinecone ────────────────────────────────────────────────────────────────────────────────────────────────

  private static String index(FakeServer f, String name, String spec, String protection) {
    return "{\"name\": \"" + name + "\", \"dimension\": 3, \"metric\": \"cosine\", \"host\": \"127.0.0.1:" + f.port()
        + "\", \"spec\": " + spec + ", \"deletion_protection\": \"" + protection + "\", \"status\": {\"ready\": "
        + "true, \"state\": \"Ready\"}}";
  }

  @Test
  void pineconeCreatesAServerlessIndexAndRefusesToDeleteAProtectedOne() throws Exception {
    try (FakeServer p = new FakeServer()) {
      String serverless = "{\"serverless\": {\"cloud\": \"aws\", \"region\": \"us-east-1\"}}";
      p.on("POST /indexes", 201, "{\"name\": \"kb-new\", \"dimension\": 3, \"metric\": \"dotproduct\", \"host\": "
              + "\"kb-new-x.svc.aped.pinecone.io\", \"status\": {\"ready\": false, \"state\": \"Initializing\"}}")
          .on("GET /indexes/kb-docs", 200, index(p, "kb-docs", serverless, "disabled"))
          .on("GET /indexes/kb-safe", 200, index(p, "kb-safe", serverless, "enabled"))
          .on("POST /describe_index_stats", 200, "{\"totalVectorCount\": 5, \"namespaces\": {\"\": {\"vectorCount\": "
              + "5}}}")
          .on("DELETE /indexes/kb-docs", r -> new MockResponse.Builder().code(202).build())
          .on("POST /vectors/delete", 200, "{}");
      Connector c = new VectorConnector(new PineconeBackend(URI.create(p.url())));
      ConnectionConfig cfg = TestCtx.config("pinecone", "{\"collections\": [\"kb-*\"]}");
      TestSecrets key = new TestSecrets().with(PineconeBackend.API_KEY, "pc-key-0001");

      Approved created = approve(c, cfg, key, VectorTools.CREATE, "{\"collection\": \"kb-new\", \"dimension\": 3, "
          + "\"metric\": \"dot\", \"cloud\": \"aws\", \"region\": \"us-east-1\"}");
      assertThat(created.preview().text()).isEqualTo("POST " + p.url() + "/indexes\nApi-Key: ‹secret›\n"
          + "X-Pinecone-API-Version: " + PineconeBackend.API_VERSION + "\n\n{\"name\":\"kb-new\",\"dimension\":3,"
          + "\"metric\":\"dotproduct\",\"spec\":{\"serverless\":{\"cloud\":\"aws\",\"region\":\"us-east-1\"}}}");
      assertThat(fields(created.preview().fields())).containsEntry("Index", "kb-new").containsEntry("Cloud", "aws")
          .containsEntry("Region", "us-east-1").containsEntry("Metric", "dot (Pinecone's dotproduct)");
      assertThat(created.answer().path("ready").asBoolean()).isFalse();
      assertThat(created.text()).startsWith("Created index kb-new: Pinecone makes the index ready in a moment");
      assertThat(p.to("POST /indexes").getLast().getHeaders().get("Api-Key")).isEqualTo("pc-key-0001");

      Approved dropped = approve(c, cfg, key, VectorTools.DROP, "{\"collection\": \"kb-docs\"}");
      assertThat(line(dropped.preview())).isEqualTo("DELETE " + p.url() + "/indexes/kb-docs");
      assertThat(fields(dropped.preview().fields())).containsEntry("Records", "5").containsEntry("Dimension", "3")
          .containsEntry("Metric", "cosine");
      assertThat(dropped.answer().path("deleted").asBoolean()).isTrue();

      PreparedAction safe = prepare(c, cfg, key, VectorTools.DROP, "{\"collection\": \"kb-safe\"}");
      assertThat(safe.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(safe.message()).contains("deletion protection");

      // A serverless index counts no records by a filter: the approver is told so, and the delete goes to its host.
      Approved filtered = approve(c, cfg, key, VectorTools.DELETE, "{\"collection\": \"kb-docs\", \"namespace\": "
          + "\"eu\", \"filter\": {\"genre\": {\"$in\": [\"a\", \"b\"]}}}");
      assertThat(filtered.preview().text()).isEqualTo("POST http://127.0.0.1:" + p.port() + "/vectors/delete\n"
          + "Api-Key: ‹secret›\nX-Pinecone-API-Version: " + PineconeBackend.API_VERSION + "\n\n{\"filter\":"
          + "{\"genre\":{\"$in\":[\"a\",\"b\"]}},\"namespace\":\"eu\"}");
      assertThat(fields(filtered.preview().fields()).get("Matching now")).contains("serverless indexes don't count");
      assertThat(p.to("POST /describe_index_stats")).hasSize(1);
    }
  }

  @Test
  void pineconeCountsWhatAFilterMatchesOnAPodBasedIndex() throws Exception {
    try (FakeServer p = new FakeServer()) {
      p.on("GET /indexes/kb-pods", 200, index(p, "kb-pods", "{\"pod\": {\"environment\": \"us-east1-gcp\"}}",
              "disabled"))
          .on("POST /describe_index_stats", 200, "{\"namespaces\": {\"\": {\"vectorCount\": 4}}}");
      Connector c = new VectorConnector(new PineconeBackend(URI.create(p.url())));
      ConnectionConfig cfg = TestCtx.config("pinecone", "{}");
      TestSecrets key = new TestSecrets().with(PineconeBackend.API_KEY, "pc-key-0001");
      PreparedAction prepared = prepare(c, cfg, key, VectorTools.DELETE, "{\"collection\": \"kb-pods\", \"filter\": "
          + "{\"year\": {\"$gte\": 2020}}}");
      assertThat(fields(prepared.preview().fields())).containsEntry("Matching now", "4 records");
      assertThat(FakeServer.jsonBody(p.to("POST /describe_index_stats").getFirst()).toString())
          .isEqualTo("{\"filter\":{\"year\":{\"$gte\":2020}}}");
    }
  }

  // ── Milvus ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void milvusCreatesInQuickSetupAndDeletesByAnExpression() throws Exception {
    try (FakeServer m = new FakeServer()) {
      m.on("POST /v2/vectordb/collections/has", r -> FakeServer.json(200, FakeServer.jsonBody(r).path(
              "collectionName").asString().equals("kb_new") ? "{\"code\": 0, \"data\": {\"has\": false}}"
              : "{\"code\": 0, \"data\": {\"has\": true}}"))
          .on("POST /v2/vectordb/collections/create", 200, "{\"code\": 0, \"data\": {}}")
          .on("POST /v2/vectordb/collections/describe", 200, "{\"code\": 0, \"data\": {\"fields\": [{\"name\": "
              + "\"id\", \"type\": \"Int64\", \"primaryKey\": true}, {\"name\": \"vector\", \"type\": "
              + "\"FloatVector\", \"params\": [{\"key\": \"dim\", \"value\": \"3\"}]}], \"indexes\": [{\"fieldName\": "
              + "\"vector\", \"metricType\": \"COSINE\"}], \"load\": \"LoadStateLoaded\"}}")
          .on("POST /v2/vectordb/partitions/list", 200, "{\"code\": 0, \"data\": [\"_default\"]}")
          .on("POST /v2/vectordb/entities/query", r -> FakeServer.json(200, FakeServer.jsonBody(r).path("filter")
              .asString().isEmpty() ? "{\"code\": 0, \"data\": [{\"count(*)\": 12}]}"
              : "{\"code\": 0, \"data\": [{\"count(*)\": 2}]}"))
          .on("POST /v2/vectordb/collections/drop", 200, "{\"code\": 0, \"data\": {}}")
          .on("POST /v2/vectordb/entities/delete", 200, "{\"code\": 0, \"data\": {\"deleteCount\": 2}}");
      Connector c = Connectors.milvus();
      ConnectionConfig cfg = TestCtx.config("milvus", "{\"url\": \"" + m.url() + "\", \"auth\": {\"method\": "
          + "\"token\"}}");
      TestSecrets key = new TestSecrets().with(MilvusBackend.TOKEN, "milvus-key-0001");

      Approved created = approve(c, cfg, key, VectorTools.CREATE, "{\"collection\": \"kb_new\", \"dimension\": 3}");
      assertThat(created.preview().text()).isEqualTo("POST " + m.url() + "/v2/vectordb/collections/create\n"
          + "Authorization: Bearer ‹secret›\n\n{\"dbName\":\"default\",\"collectionName\":\"kb_new\",\"dimension\":3,"
          + "\"metricType\":\"COSINE\",\"idType\":\"Int64\",\"primaryFieldName\":\"id\",\"vectorFieldName\":"
          + "\"vector\",\"autoId\":false}");
      assertThat(created.answer().path("primaryKey").asString()).isEqualTo("id (Int64)");
      // Milvus answers code 0 to a creation of a collection that exists: GateRook asked first.
      PreparedAction taken = prepare(c, cfg, key, VectorTools.CREATE, "{\"collection\": \"kb\", \"dimension\": 3}");
      assertThat(taken.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);

      Approved dropped = approve(c, cfg, key, VectorTools.DROP, "{\"collection\": \"kb\"}");
      assertThat(dropped.preview().text()).isEqualTo("POST " + m.url() + "/v2/vectordb/collections/drop\n"
          + "Authorization: Bearer ‹secret›\n\n{\"dbName\":\"default\",\"collectionName\":\"kb\"}");
      assertThat(fields(dropped.preview().fields())).containsEntry("Records", "12")
          .containsEntry("Dimension", "vector 3").containsEntry("Metric", "vector COSINE");

      Approved filtered = approve(c, cfg, key, VectorTools.DELETE, "{\"collection\": \"kb\", \"namespace\": \"eu\", "
          + "\"filter\": {\"city\": \"Berlin\", \"year\": {\"$lt\": 2020}}}");
      assertThat(body(filtered.preview())).isEqualTo("{\"dbName\":\"default\",\"collectionName\":\"kb\",\"filter\":"
          + "\"(city == \\\"Berlin\\\") and (year < 2020)\",\"partitionName\":\"eu\"}");
      JsonNode count = FakeServer.jsonBody(m.to("POST /v2/vectordb/entities/query").getLast());
      assertThat(count.path("filter").asString()).isEqualTo("(city == \"Berlin\") and (year < 2020)");
      assertThat(count.path("partitionNames").toString()).isEqualTo("[\"eu\"]");
      assertThat(fields(filtered.preview().fields())).containsEntry("Matching now", "2 records");
      assertThat(filtered.answer().path("deleted").asLong()).isEqualTo(2);
      assertThat(filtered.text()).isEqualTo("Deleted the records of kb that matched the filter (2 records).");
    }
  }

  // ── Weaviate ────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void weaviateWritesTheDeleteFilterTypedByTheSchema() throws Exception {
    String schema = "{\"class\": \"Docs\", \"vectorizer\": \"none\", \"vectorIndexConfig\": {\"distance\": "
        + "\"cosine\"}, \"properties\": [{\"name\": \"city\", \"dataType\": [\"text\"]}, {\"name\": \"year\", "
        + "\"dataType\": [\"number\"]}, {\"name\": \"tags\", \"dataType\": [\"text[]\"]}]}";
    try (FakeServer w = new FakeServer()) {
      w.on("GET /v1/schema/Docs", 200, schema)
          .on("POST /v1/schema", 200, "{\"class\": \"KbNew\"}")
          .on("POST /v1/graphql", 200, "{\"data\": {\"Aggregate\": {\"Docs\": [{\"meta\": {\"count\": 3}}]}}}")
          .on("DELETE /v1/schema/Docs", 200, "")
          .on("DELETE /v1/batch/objects", 200, "{\"results\": {\"matches\": 3, \"limit\": 10000, \"successful\": 3, "
              + "\"failed\": 0, \"objects\": null}}");
      Connector c = Connectors.weaviate();
      ConnectionConfig cfg = TestCtx.config("weaviate", "{\"url\": \"" + w.url() + "\", \"auth\": {\"method\": "
          + "\"apiKey\"}}");
      TestSecrets key = new TestSecrets().with(WeaviateBackend.API_KEY, "weaviate-key-0001");

      Approved created = approve(c, cfg, key, VectorTools.CREATE, "{\"collection\": \"KbNew\", \"metric\": "
          + "\"euclidean\"}");
      assertThat(created.preview().text()).isEqualTo("POST " + w.url() + "/v1/schema\nAuthorization: Bearer "
          + "‹secret›\n\n{\"class\":\"KbNew\",\"vectorizer\":\"none\",\"vectorIndexConfig\":{\"distance\":"
          + "\"l2-squared\"}}");
      assertThat(fields(created.preview().fields())).containsEntry("Dimension", "Fixed by the first records");

      Approved filtered = approve(c, cfg, key, VectorTools.DELETE, "{\"collection\": \"Docs\", \"filter\": "
          + "{\"city\": \"Berlin\", \"year\": {\"$gte\": 2021}, \"tags\": {\"$nin\": [\"x\"]}}}");
      assertThat(filtered.preview().text()).isEqualTo("DELETE " + w.url() + "/v1/batch/objects\nAuthorization: "
          + "Bearer ‹secret›\n\n{\"match\":{\"class\":\"Docs\",\"where\":{\"operator\":\"And\",\"operands\":["
          + "{\"path\":[\"city\"],\"operator\":\"Equal\",\"valueText\":\"Berlin\"},{\"path\":[\"year\"],"
          + "\"operator\":\"GreaterThanEqual\",\"valueNumber\":2021.0},{\"operator\":\"Not\",\"operands\":[{\"path\":"
          + "[\"tags\"],\"operator\":\"ContainsAny\",\"valueTextArray\":[\"x\"]}]}]}},\"output\":\"minimal\","
          + "\"dryRun\":false}");
      // The count is GraphQL's Aggregate of the same filter.
      String count = FakeServer.jsonBody(w.to("POST /v1/graphql").getLast()).path("query").asString();
      assertThat(count).startsWith("{ Aggregate { Docs(where: {operator: And").contains("valueNumber: 2021.0")
          .endsWith("{ meta { count } } } }");
      assertThat(fields(filtered.preview().fields())).containsEntry("Matching now", "3 records");
      assertThat(filtered.preview().warnings()).anySatisfy(w2 -> assertThat(w2).contains("10,000"));
      assertThat(filtered.answer().path("deleted").asLong()).isEqualTo(3);

      Approved dropped = approve(c, cfg, key, VectorTools.DROP, "{\"collection\": \"Docs\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + w.url() + "/v1/schema/Docs\nAuthorization: Bearer "
          + "‹secret›\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Records", "3").containsEntry("Metric", "cosine");
    }
  }

  @Test
  void weaviateSaysWhenADeleteReachedItsLimitAndRefusesAFilterOfTheWrongType() throws Exception {
    String schema = "{\"class\": \"Docs\", \"properties\": [{\"name\": \"year\", \"dataType\": [\"int\"]}]}";
    try (FakeServer w = new FakeServer()) {
      w.on("GET /v1/schema/Docs", 200, schema)
          .on("POST /v1/graphql", 200, "{\"data\": {\"Aggregate\": {\"Docs\": [{\"meta\": {\"count\": 25000}}]}}}")
          .on("DELETE /v1/batch/objects", 200, "{\"results\": {\"matches\": 10000, \"limit\": 10000, \"successful\": "
              + "10000, \"failed\": 0}}");
      Connector c = Connectors.weaviate();
      ConnectionConfig cfg = TestCtx.config("weaviate", "{\"url\": \"" + w.url() + "\", \"auth\": {\"method\": "
          + "\"none\"}}");
      Approved filtered = approve(c, cfg, new TestSecrets(), VectorTools.DELETE, "{\"collection\": \"Docs\", "
          + "\"filter\": {\"year\": {\"$lt\": 2000}}}");
      assertThat(body(filtered.preview())).contains("\"valueInt\":2000");
      assertThat(filtered.answer().path("note").asString()).contains("run the same delete again");
      PreparedAction wrong = prepare(c, cfg, new TestSecrets(), VectorTools.DELETE, "{\"collection\": \"Docs\", "
          + "\"filter\": {\"year\": \"old\"}}");
      assertThat(wrong.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(wrong.message()).contains("year holds integers");
    }
  }

  // ── Chroma ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void chromaCreatesWithItsSpaceDeletesByNameAndByAFilterOnTheCollectionsId() throws Exception {
    String id = "6f2a1c0e-1111-4222-8333-444455556666";
    String coll = "/api/v2/tenants/default_tenant/databases/default_database/collections";
    try (FakeServer ch = new FakeServer()) {
      ch.on("GET " + coll + "/docs", 200, "{\"id\": \"" + id + "\", \"name\": \"docs\", \"dimension\": 3, "
              + "\"configuration_json\": {\"hnsw\": {\"space\": \"cosine\"}}}")
          .on("POST " + coll, 200, "{\"id\": \"0a0a0a0a-1111-4222-8333-444455556666\", \"name\": \"kb-new\"}")
          .on("GET " + coll + "/" + id + "/count", 200, "7")
          .on("DELETE " + coll + "/docs", 200, "{}")
          .on("POST " + coll + "/" + id + "/get", 200, "{\"ids\": [\"a\", \"c\"]}")
          .on("POST " + coll + "/" + id + "/delete", 200, "{\"deleted\": 2}");
      Connector c = Connectors.chroma();
      ConnectionConfig cfg = TestCtx.config("chroma", "{\"url\": \"" + ch.url() + "\", \"auth\": {\"method\": "
          + "\"none\"}}");
      TestSecrets none = new TestSecrets();

      Approved created = approve(c, cfg, none, VectorTools.CREATE, "{\"collection\": \"kb-new\", \"metric\": "
          + "\"dot\"}");
      assertThat(created.preview().text()).isEqualTo("POST " + ch.url() + coll + "\n\n{\"name\":\"kb-new\","
          + "\"configuration\":{\"hnsw\":{\"space\":\"ip\"}}}");
      assertThat(created.answer().path("id").asString()).isEqualTo("0a0a0a0a-1111-4222-8333-444455556666");

      Approved filtered = approve(c, cfg, none, VectorTools.DELETE, "{\"collection\": \"docs\", \"filter\": "
          + "{\"city\": \"Berlin\"}}");
      assertThat(filtered.preview().text()).isEqualTo("POST " + ch.url() + coll + "/" + id + "/delete\n\n"
          + "{\"where\":{\"city\":{\"$eq\":\"Berlin\"}}}");
      assertThat(FakeServer.jsonBody(ch.to("POST " + coll + "/" + id + "/get").getLast()).toString())
          .isEqualTo("{\"where\":{\"city\":{\"$eq\":\"Berlin\"}},\"include\":[],\"limit\":1001}");
      assertThat(fields(filtered.preview().fields())).containsEntry("Matching now", "2 records");
      assertThat(filtered.answer().path("deleted").asLong()).isEqualTo(2);

      Approved dropped = approve(c, cfg, none, VectorTools.DROP, "{\"collection\": \"docs\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + ch.url() + coll + "/docs\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Records", "7").containsEntry("Dimension", "3")
          .containsEntry("Metric", "cosine");
      assertThat(ch.to("DELETE " + coll + "/docs")).hasSize(1);
    }
  }

  @Test
  void chromaSaysWhenAFilterMatchesMoreThanItCounts() throws Exception {
    String id = "6f2a1c0e-1111-4222-8333-444455556666";
    String coll = "/api/v2/tenants/default_tenant/databases/default_database/collections";
    StringBuilder ids = new StringBuilder();
    for (int i = 0; i <= ChromaBackend.COUNT_LIMIT; i++) {
      ids.append(i == 0 ? "" : ",").append("\"r").append(i).append('"');
    }
    try (FakeServer ch = new FakeServer()) {
      ch.on("GET " + coll + "/docs", 200, "{\"id\": \"" + id + "\", \"name\": \"docs\"}")
          .on("POST " + coll + "/" + id + "/get", 200, "{\"ids\": [" + ids + "]}");
      Connector c = Connectors.chroma();
      ConnectionConfig cfg = TestCtx.config("chroma", "{\"url\": \"" + ch.url() + "\", \"auth\": {\"method\": "
          + "\"none\"}}");
      PreparedAction p = prepare(c, cfg, new TestSecrets(), VectorTools.DELETE, "{\"collection\": \"docs\", "
          + "\"filter\": {\"year\": {\"$gt\": 1}}}");
      assertThat(fields(p.preview().fields())).containsEntry("Matching now", "more than 1,000 records");
    }
  }
}
