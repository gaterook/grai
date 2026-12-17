package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import mockwebserver3.MockResponse;
import mockwebserver3.RecordedRequest;
import mockwebserver3.SocketEffect;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The Firestore connector against a fake of Firestore's REST API and of Google's token endpoints. */
class FirestoreConnectorTest {

  private static final String DOCS = "projects/acme-stage/databases/(default)/documents";
  private static final String API = "/v1/" + DOCS;
  private static final AtomicInteger CALLS = new AtomicInteger();

  private FakeGoogle google;
  private FirestoreConnector firestore;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeEach
  void start() throws Exception {
    google = new FakeGoogle();
    firestore = new FirestoreConnector(google.cloud);
  }

  @AfterEach
  void stop() {
    firestore.close();
    google.close();
  }

  private static ConnectionConfig configWith(Env env, String credentials, String... collections) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", "acme-stage");
    c.set("credentials", TestCtx.JSON.readTree(credentials));
    if (collections.length > 0) {
      var list = c.putArray("collections");
      for (String col : collections) {
        list.add(col);
      }
    }
    return new ConnectionConfig("conn-fs-" + env.id(), env.id() + "-firestore", "firestore", env, 1, c,
        Set.of("/credentials/serviceAccountKey"), null);
  }

  private static ConnectionConfig config(Env env, String... collections) {
    return configWith(env, "{\"source\": \"adc\"}", collections);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".firestore", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_fs_" + CALLS.incrementAndGet(), tool, "dev-firestore",
        (ObjectNode) TestCtx.JSON.readTree(args), null);
  }

  private Classification classify(String tool, String args, String... collections) {
    return firestore.classify(call(tool, args), config(Env.DEV, collections), policy(Env.DEV));
  }

  private static String doc(String path, String fields) {
    return "{\"name\": \"" + DOCS + "/" + path + "\", \"fields\": " + fields + ", \"createTime\": "
        + "\"2026-01-02T03:04:05.123456Z\", \"updateTime\": \"2026-01-03T03:04:05.654321Z\"}";
  }

  private static MockResponse results(String... docs) {
    StringBuilder out = new StringBuilder("[");
    for (String d : docs) {
      out.append(out.length() > 1 ? "," : "").append("{\"document\": ").append(d)
          .append(", \"readTime\": \"2026-01-04T00:00:00Z\"}");
    }
    if (docs.length == 0) {
      out.append("{\"readTime\": \"2026-01-04T00:00:00Z\"}");
    }
    return FakeGoogle.json(200, out.append("]").toString());
  }

  // ── Tools and routes ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void publishesItsToolsWithTheWriteAwaitingApproval() {
    var m = firestore.manifest();
    assertThat(m.id()).isEqualTo("firestore");
    assertThat(m.name()).isEqualTo("Cloud Firestore");
    assertThat(m.icon()).isEqualTo("database");
    assertThat(m.group()).isEqualTo("Databases");
    assertThat(m.description()).endsWith(".");
    assertThat(m.configSchema().at("/x-card/description").asString())
        .isEqualTo("Documents, collections, queries and counts. Changes wait for approval.");
    assertThat(m.tools()).extracting(ToolDefinition::name).containsExactly("firestore_list_collections",
        "firestore_get_document", "firestore_query", "firestore_count", "firestore_write", "firestore_batch_write",
        "firestore_list_indexes", "firestore_create_index", "firestore_delete_index", "firestore_read_rules",
        "firestore_check_rules");
    for (ToolDefinition t : m.tools()) {
      assertThat(t.name()).matches("^firestore_[a-z0-9_]{1,54}$");
      assertThat(t.inputSchema().path("type").asString()).as(t.name()).isEqualTo("object");
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection")).as(t.name())
          .isEqualTo(JsonNodeFactory.instance.objectNode().put("type", "string"));
      assertThat(t.inputSchema().has("oneOf")).as(t.name()).isFalse();
      assertThat(t.title()).isNotEqualTo(t.name());
      assertThat(t.description()).as(t.name()).isNotBlank();
      assertThat(List.of(t.defaultMode(), t.prodDefaultMode())).as(t.name())
          .doesNotContain(ToolDefinition.Mode.OFF, ToolDefinition.Mode.BYPASS);
    }
    Map<String, ToolDefinition> byName = new HashMap<>();
    m.tools().forEach(t -> byName.put(t.name(), t));
    for (String read : List.of("firestore_list_collections", "firestore_get_document", "firestore_query",
        "firestore_count")) {
      ToolDefinition t = byName.get(read);
      assertThat(t.nature()).as(read).isEqualTo(ToolDefinition.Nature.READ);
      assertThat(t.annotations()).as(read).isEqualTo(ToolDefinition.Annotations.read());
      assertThat(List.of(t.defaultMode(), t.prodDefaultMode())).as(read).containsOnly(ToolDefinition.Mode.READ_ONLY);
    }
    assertThat(byName.get("firestore_count").outputSchema().path("type").asString()).isEqualTo("object");
    for (String change : List.of("firestore_write", "firestore_batch_write")) {
      ToolDefinition write = byName.get(change);
      assertThat(write.mutating()).as(change).isTrue();
      assertThat(write.nature()).as(change).isEqualTo(ToolDefinition.Nature.MUTATION);
      assertThat(write.readOnlyModeAllowed()).as(change).isFalse();
      assertThat(write.annotations()).as(change).isEqualTo(ToolDefinition.Annotations.write(true));
      assertThat(write.outputSchema()).as(change).isNull();
      assertThat(List.of(write.defaultMode(), write.prodDefaultMode())).as(change)
          .containsOnly(ToolDefinition.Mode.APPROVAL);
    }
  }

  @Test
  void rulesCheckOnlyCompilesTheSubmittedSource() throws Exception {
    String route = "/v1/projects/acme-stage:test";
    google.on(route, r -> FakeGoogle.json(200, "{\"issues\":[{\"severity\":\"ERROR\",\"description\":\"syntax error\"}]}"));
    ToolCall request = call(FirestoreTools.RULES_CHECK, "{\"source\":\"proposed rules\"}");
    ToolResult result = firestore.execute(request, config(Env.DEV), secrets, TestCtx.of());
    assertThat(result.structuredContent().path("valid").asBoolean()).isFalse();
    ObjectNode expected = JsonNodeFactory.instance.objectNode();
    expected.putObject("source").putArray("files").addObject().put("name", "firestore.rules").put("content", "proposed rules");
    assertThat(FakeGoogle.body(google.to(route).getFirst())).isEqualTo(expected);
    request.arguments().putObject("testSuite").putArray("testCases");
    assertThatThrownBy(() -> firestore.execute(request, config(Env.DEV), secrets, TestCtx.of())).hasMessageContaining("source only");
    assertThat(google.to(route)).hasSize(1);
    assertThat(google.api()).allMatch(r -> r.getUrl().encodedPath().equals(route));
  }

  @Test
  void rulesReadsOnlyTheExactDatabasesDeployedRuleset() throws Exception {
    String release = "projects/acme-stage/releases/cloud.firestore";
    String ruleset = "projects/acme-stage/rulesets/r-1";
    google.on("/v1/" + release, r -> FakeGoogle.json(200, "{\"name\":\"" + release + "\",\"rulesetName\":\"" + ruleset + "\"}"));
    google.on("/v1/" + ruleset, r -> FakeGoogle.json(200, "{\"name\":\"" + ruleset + "\",\"source\":{\"files\":[{\"name\":\"rules\",\"content\":\"rules text\"}]}}"));
    ToolCall read = call(FirestoreTools.RULES_READ, "{}");
    assertThatThrownBy(() -> firestore.execute(read, config(Env.DEV, "orders"), secrets, TestCtx.of())).hasMessageContaining("every collection");
    assertThat(firestore.execute(read, config(Env.DEV), secrets, TestCtx.of()).structuredContent().at("/files/0/content").asString())
        .isEqualTo("rules text");
    google.on("/v1/" + release, r -> FakeGoogle.json(200, "{\"name\":\"" + release + "\",\"rulesetName\":\"projects/other/rulesets/r-2\"}"));
    assertThatThrownBy(() -> firestore.execute(read, config(Env.DEV), secrets, TestCtx.of())).hasMessageContaining("did not confirm");
    assertThat(google.to("/v1/projects/other")).isEmpty();
  }

  @Test
  void indexApprovalsStayWithTheGroupAndAreRecheckedWhenExecuted() throws Exception {
    String root = "projects/acme-stage/databases/(default)/collectionGroups/orders/indexes";
    google.on("/v1/" + root, r -> r.getMethod().equals("GET")
        ? FakeGoogle.json(200, "{\"indexes\":[{\"name\":\"" + root + "/IDX\",\"fields\":[],\"state\":\"READY\"}]}")
        : FakeGoogle.json(200, "{}"));
    ConnectionConfig cfg = config(Env.DEV, "orders");
    ToolCall list = call(FirestoreTools.LIST_INDEXES, "{\"collectionGroup\":\"orders\"}");
    JsonNode indexes = firestore.execute(list, cfg, secrets, TestCtx.of()).structuredContent().path("indexes");
    assertThat(indexes.get(0).path("indexId").asString()).isEqualTo("IDX");
    ToolCall create = call(FirestoreTools.CREATE_INDEX, "{\"collectionGroup\":\"orders\",\"fields\":["
        + "{\"fieldPath\":\"price\",\"mode\":\"ASCENDING\"},{\"fieldPath\":\"tags\",\"mode\":\"CONTAINS\"}]}");
    JsonNode approved = firestore.prepare(create, cfg, secrets, TestCtx.of()).preview().payload();
    assertThatThrownBy(() -> firestore.execute(create, cfg, secrets, TestCtx.of().bypassed(approved)))
        .isInstanceOf(ConnectorException.class);
    firestore.execute(call(FirestoreTools.CREATE_INDEX, "{}"), cfg, secrets, TestCtx.of().approved(approved));
    JsonNode definition = FakeGoogle.body(google.to("/v1/" + root).getLast());
    assertThat(definition.at("/fields/1/arrayConfig").asString()).isEqualTo("CONTAINS");
    ToolCall delete = call(FirestoreTools.DELETE_INDEX, "{\"collectionGroup\":\"orders\",\"indexId\":\"IDX\"}");
    JsonNode confirmation = firestore.prepare(delete, cfg, secrets, TestCtx.of()).preview().payload();
    assertThatThrownBy(() -> firestore.execute(delete, cfg, secrets, TestCtx.of().bypassed(confirmation)))
        .isInstanceOf(ConnectorException.class);
    firestore.execute(delete, cfg, secrets, TestCtx.of().approved(confirmation));
    assertThat(google.to("/v1/" + root + "/IDX").getFirst().getMethod()).isEqualTo("DELETE");
    assertThatThrownBy(() -> firestore.execute(delete, config(Env.DEV, "/orders"), secrets, TestCtx.of().approved(confirmation)))
        .hasMessageContaining("entire collection group");
    assertThatThrownBy(() -> firestore.execute(call(FirestoreTools.LIST_INDEXES, "{\"collectionGroup\":\"-\"}"), cfg, secrets, TestCtx.of()))
        .hasMessageContaining("specific collection group");
  }

  @Test
  void pathsAndFieldPathsAreReadStrictly() {
    assertThat(classify("firestore_get_document", "{\"document\": \"users/alice\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("firestore_get_document", "{\"document\": \"/users/alice smith\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    for (String path : List.of("users/../admin", "users/..", "users/.", "users/a#b", "users/a?b", "users/%2e%2e",
        "users/a%2Fb", "users//alice", "users/alice/", "users/__secret__", "users/a\u0000b", "users/a‮b",
        "users/a​b", "users/a\\b", "users", "users/alice/orders", "", "/")) {
      Classification c = classify("firestore_get_document", TestCtx.JSON.writeValueAsString(Map.of("document",
          path)));
      assertThat(c.kind()).as(path).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(path).isEqualTo("dev.firestore.bad-argument");
    }
    for (String field : List.of("a..b", ".a", "a.", "`open", "`a`b", "a`b", "__x__", "a.__name__", "a\u0001")) {
      Classification c = classify("firestore_query", TestCtx.JSON.writeValueAsString(Map.of("collection", "users",
          "where", List.of(Map.of("field", field, "op", "==", "value", 1)))));
      assertThat(c.kind()).as(field).isEqualTo(Classification.Kind.DENY);
    }
    assertThat(classify("firestore_query", "{\"collection\": \"users\", \"where\": [{\"field\": \"first-name\", "
        + "\"op\": \"==\", \"value\": \"Ann\"}, {\"field\": \"`a.b`.c\", \"op\": \">\", \"value\": 1}]}").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("firestore_query", "{\"collection\": \"users\", \"collectionGroup\": \"orders\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("firestore_query", "{\"collection\": \"users/alice\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("firestore_query", "{\"collection\": \"users\", \"where\": [{\"field\": \"a\", \"op\": "
        + "\"<\", \"value\": null}]}").reason()).contains("null and NaN");
    assertThat(classify("firestore_list_collections", "{\"parent\": \"users\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("firestore_nope", "{}").ruleId()).isEqualTo("dev.firestore.unknown-tool");
  }

  @Test
  void theListAllowsIdsEverywhereAndPathsWhereTheyPoint() {
    String[] list = {"orders", "/audit", "users/*/invoices"};
    Map<String, Classification.Kind> documents = Map.of(
        "users/alice", Classification.Kind.DENY,
        "orders/o-1", Classification.Kind.READ,
        "users/alice/orders/o-1", Classification.Kind.READ,
        "audit/e-1", Classification.Kind.READ,
        "teams/t/audit/e-1", Classification.Kind.DENY,
        "users/alice/invoices/i-1", Classification.Kind.READ,
        "teams/t/invoices/i-1", Classification.Kind.DENY);
    documents.forEach((path, kind) -> {
      Classification c = classify("firestore_get_document", "{\"document\": \"" + path + "\"}", list);
      assertThat(c.kind()).as(path).isEqualTo(kind);
      if (kind == Classification.Kind.DENY) {
        assertThat(c.ruleId()).isEqualTo("dev.firestore.collection-not-allowed");
      }
    });
    assertThat(classify("firestore_query", "{\"collectionGroup\": \"orders\"}", list).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("firestore_query", "{\"collectionGroup\": \"invoices\"}", list).kind())
        .as("a path never allows a collection group").isEqualTo(Classification.Kind.DENY);
    assertThat(classify("firestore_query", "{\"collection\": \"users\"}", list).kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("firestore_write", "{\"operation\": \"delete\", \"document\": \"users/alice\"}", list).kind())
        .isEqualTo(Classification.Kind.DENY);
    Classification write = classify("firestore_write", "{\"operation\": \"update\", \"document\": "
        + "\"users/alice/invoices/i-1\", \"fields\": {\"paid\": true}}", list);
    assertThat(write.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(write.facts().path("operation").asString()).isEqualTo("update");
    assertThat(write.facts().path("collection").asString()).isEqualTo("users/alice/invoices");
  }

  // ── Reads ───────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aQueryCarriesTheWholeOrderingAndPagesAfterTheLastDocumentShown() throws Exception {
    google.on(API + "/users/alice:runQuery", r -> FakeGoogle.body(r).at("/structuredQuery/startAt").isMissingNode()
        ? results(doc("users/alice/orders/o-3", "{\"created\": {\"timestampValue\": \"2026-03-01T00:00:00Z\"}, "
            + "\"total\": {\"integerValue\": \"40\"}}"), doc("users/alice/orders/o-2", "{\"created\": "
            + "{\"timestampValue\": \"2026-02-01T00:00:00Z\"}, \"total\": {\"integerValue\": \"30\"}}"),
            doc("users/alice/orders/o-1", "{\"created\": {\"timestampValue\": \"2026-01-01T00:00:00Z\"}, \"total\": "
                + "{\"integerValue\": \"20\"}}"))
        : results(doc("users/alice/orders/o-1", "{\"created\": {\"timestampValue\": \"2026-01-01T00:00:00Z\"}, "
            + "\"total\": {\"integerValue\": \"20\"}}")));
    ConnectionConfig cfg = config(Env.DEV);
    String args = "{\"collection\": \"users/alice/orders\", \"where\": [{\"field\": \"status\", \"op\": \"==\", "
        + "\"value\": \"paid\"}, {\"field\": \"refund\", \"op\": \"==\", \"value\": null}, {\"field\": \"total\", "
        + "\"op\": \">\", \"value\": 10}], \"orderBy\": [{\"field\": \"created\", \"direction\": \"desc\"}], "
        + "\"limit\": 2}";
    TestCtx ctx = TestCtx.of();
    ToolResult first = firestore.execute(call("firestore_query", args), cfg, secrets, ctx);

    RecordedRequest sent = google.to(API + "/users/alice:runQuery").getFirst();
    assertThat(sent.getMethod()).isEqualTo("POST");
    assertThat(sent.getHeaders().get("Authorization")).isEqualTo("Bearer " + google.userToken);
    assertThat(sent.getHeaders().get("x-goog-user-project")).isEqualTo("acme-billing");
    JsonNode q = FakeGoogle.body(sent).path("structuredQuery");
    assertThat(q.path("from").toString()).isEqualTo("[{\"collectionId\":\"orders\",\"allDescendants\":false}]");
    JsonNode filters = q.at("/where/compositeFilter/filters");
    assertThat(q.at("/where/compositeFilter/op").asString()).isEqualTo("AND");
    assertThat(filters.get(0).toString()).isEqualTo("{\"fieldFilter\":{\"field\":{\"fieldPath\":\"status\"},"
        + "\"op\":\"EQUAL\",\"value\":{\"stringValue\":\"paid\"}}}");
    assertThat(filters.get(1).toString()).isEqualTo("{\"unaryFilter\":{\"op\":\"IS_NULL\",\"field\":"
        + "{\"fieldPath\":\"refund\"}}}");
    assertThat(filters.get(2).at("/fieldFilter/value").toString()).isEqualTo("{\"integerValue\":\"10\"}");
    // The agent's order, the inequality's field, then __name__, each in the direction of the last.
    assertThat(q.path("orderBy").toString()).isEqualTo("[{\"field\":{\"fieldPath\":\"created\"},\"direction\":"
        + "\"DESCENDING\"},{\"field\":{\"fieldPath\":\"total\"},\"direction\":\"DESCENDING\"},{\"field\":"
        + "{\"fieldPath\":\"__name__\"},\"direction\":\"DESCENDING\"}]");
    assertThat(q.path("limit").asInt()).as("one more than asked: is there a next page").isEqualTo(3);
    assertThat(ctx.taints).contains(google.userToken);

    JsonNode out = first.structuredContent();
    assertThat(out.path("count").asInt()).isEqualTo(2);
    assertThat(out.at("/documents/0/path").asString()).isEqualTo("users/alice/orders/o-3");
    assertThat(out.at("/documents/0/id").asString()).isEqualTo("o-3");
    assertThat(out.at("/documents/0/fields/total").isIntegralNumber()).isTrue();
    assertThat(out.at("/documents/0/fields/created").asString()).isEqualTo("2026-03-01T00:00:00Z");
    String cursor = out.path("nextCursor").asString();
    assertThat(cursor).startsWith("fs1.");
    assertThat(first.content().getFirst().text()).startsWith("2 documents from users/alice/orders")
        .contains("More documents: pass nextCursor.");

    ObjectNode more = (ObjectNode) TestCtx.JSON.readTree(args);
    more.put("cursor", cursor);
    ToolResult second = firestore.execute(call("firestore_query", more.toString()), cfg, secrets, ctx.next());
    JsonNode start = FakeGoogle.body(google.to(API + "/users/alice:runQuery").getLast()).at("/structuredQuery/startAt");
    assertThat(start.path("before").asBoolean(true)).isFalse();
    assertThat(start.path("values").toString()).isEqualTo("[{\"timestampValue\":\"2026-02-01T00:00:00Z\"},"
        + "{\"integerValue\":\"30\"},{\"referenceValue\":\"" + DOCS + "/users/alice/orders/o-2\"}]");
    assertThat(second.structuredContent().path("count").asInt()).isEqualTo(1);
    assertThat(second.structuredContent().has("nextCursor")).isFalse();

    // The cursor belongs to this request of this connection.
    ObjectNode other = (ObjectNode) TestCtx.JSON.readTree(args);
    other.putArray("orderBy").addObject().put("field", "total");
    other.put("cursor", cursor);
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", other.toString()), cfg, secrets, ctx.next()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    ConnectionConfig elsewhere = new ConnectionConfig("conn-other", "other", "firestore", Env.DEV, 1, cfg.config(),
        Set.of(), null);
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", more.toString()), elsewhere, secrets,
        ctx.next())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("another connection or request"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", more.put("cursor", "fs1.forged.x")
        .toString()), cfg, secrets, ctx.next())).isInstanceOf(ConnectorException.class);
  }

  @Test
  void aCollectionGroupAndNameFiltersAreFirestores() throws Exception {
    google.on(API + ":runQuery", r -> results(doc("users/alice/orders/o-1", "{}")));
    firestore.execute(call("firestore_query", "{\"collectionGroup\": \"orders\", \"where\": [{\"field\": "
        + "\"__name__\", \"op\": \"in\", \"value\": [\"users/alice/orders/o-1\", {\"referenceValue\": "
        + "\"users/bob/orders/o-2\"}]}, {\"field\": \"score\", \"op\": \"!=\", \"value\": {\"doubleValue\": "
        + "\"NaN\"}}]}"), config(Env.DEV, "orders"), secrets, TestCtx.of());
    JsonNode q = FakeGoogle.body(google.to(API + ":runQuery").getFirst()).path("structuredQuery");
    assertThat(q.path("from").toString()).isEqualTo("[{\"collectionId\":\"orders\",\"allDescendants\":true}]");
    assertThat(q.at("/where/compositeFilter/filters/0/fieldFilter/value/arrayValue/values").toString())
        .isEqualTo("[{\"referenceValue\":\"" + DOCS + "/users/alice/orders/o-1\"},{\"referenceValue\":\"" + DOCS
            + "/users/bob/orders/o-2\"}]");
    assertThat(q.at("/where/compositeFilter/filters/1").toString()).isEqualTo("{\"unaryFilter\":{\"op\":"
        + "\"IS_NOT_NAN\",\"field\":{\"fieldPath\":\"score\"}}}");
    assertThat(q.path("orderBy").toString()).isEqualTo("[{\"field\":{\"fieldPath\":\"score\"},\"direction\":"
        + "\"ASCENDING\"},{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"ASCENDING\"}]");

    // A reference to another database is refused before anything is sent.
    assertThat(classify("firestore_query", "{\"collection\": \"users\", \"where\": [{\"field\": \"owner\", \"op\": "
        + "\"==\", \"value\": {\"referenceValue\": \"projects/other/databases/(default)/documents/users/x\"}}]}")
        .kind()).isEqualTo(Classification.Kind.DENY);
  }

  @Test
  void aDocumentComesBackAsPlainJsonOrAsMissing() throws Exception {
    google.on(API + ":batchGet", r -> {
      String name = FakeGoogle.body(r).at("/documents/0").asString();
      if (name.endsWith("/bob")) {
        return FakeGoogle.json(200, "[{\"missing\": \"" + name + "\", \"readTime\": \"2026-01-04T00:00:00Z\"}]");
      }
      return FakeGoogle.json(200, "[{\"found\": " + doc("users/alice", """
          {"name": {"stringValue": "Alice"}, "age": {"integerValue": "42"},
           "big": {"integerValue": "9007199254740993"}, "edge": {"integerValue": "9007199254740992"},
           "ratio": {"doubleValue": 0.5}, "nan": {"doubleValue": "NaN"}, "ok": {"booleanValue": true},
           "none": {"nullValue": null}, "seen": {"timestampValue": "2026-01-02T03:04:05.123456Z"},
           "raw": {"bytesValue": "AP8Q"}, "boss": {"referenceValue": "%s/users/carol"},
           "home": {"geoPointValue": {"latitude": 52.52, "longitude": 13.405}},
           "tags": {"arrayValue": {"values": [{"stringValue": "a"}, {"integerValue": "1"}]}},
           "address": {"mapValue": {"fields": {"city": {"stringValue": "Berlin"}}}},
           "empty": {"arrayValue": {}}, "long": {"stringValue": "%s"}}""".formatted(DOCS, "x".repeat(9000)))
          + ", \"readTime\": \"2026-01-04T00:00:00Z\"}]");
    });
    ToolResult r = firestore.execute(call("firestore_get_document", "{\"document\": \"users/alice\"}"),
        config(Env.DEV), secrets, TestCtx.of());
    assertThat(FakeGoogle.body(google.to(API + ":batchGet").getFirst()).toString())
        .isEqualTo("{\"documents\":[\"" + DOCS + "/users/alice\"]}");
    JsonNode d = r.structuredContent().path("document");
    assertThat(r.structuredContent().path("found").asBoolean()).isTrue();
    JsonNode f = d.path("fields");
    assertThat(f.path("name").asString()).isEqualTo("Alice");
    assertThat(f.path("age").isIntegralNumber()).isTrue();
    assertThat(f.path("big").isString()).as("beyond 2^53: text").isTrue();
    assertThat(f.path("big").asString()).isEqualTo("9007199254740993");
    assertThat(f.path("edge").isIntegralNumber()).as("2^53 itself is exact").isTrue();
    assertThat(f.path("ratio").asDouble()).isEqualTo(0.5);
    assertThat(f.path("nan").asString()).isEqualTo("NaN");
    assertThat(f.path("ok").asBoolean()).isTrue();
    assertThat(f.path("none").isNull()).isTrue();
    assertThat(f.path("seen").asString()).isEqualTo("2026-01-02T03:04:05.123456Z");
    assertThat(f.path("raw").asString()).isEqualTo("\\x00ff10");
    assertThat(f.path("boss").asString()).isEqualTo("users/carol");
    assertThat(f.path("home").toString()).isEqualTo("{\"latitude\":52.52,\"longitude\":13.405}");
    assertThat(f.path("tags").toString()).isEqualTo("[\"a\",1]");
    assertThat(f.path("address").path("city").asString()).isEqualTo("Berlin");
    assertThat(f.path("empty").toString()).isEqualTo("[]");
    assertThat(f.path("long").asString()).startsWith("xxxx").endsWith("…‹9000 characters›");
    assertThat(d.path("updateTime").asString()).isEqualTo("2026-01-03T03:04:05.654321Z");

    ToolResult missing = firestore.execute(call("firestore_get_document", "{\"document\": \"users/bob\"}"),
        config(Env.DEV), secrets, TestCtx.of());
    assertThat(missing.isError()).isFalse();
    assertThat(missing.structuredContent().path("found").asBoolean(true)).isFalse();
    assertThat(missing.content().getFirst().text()).isEqualTo("No document users/bob.");
  }

  @Test
  void aLargeDocumentIsCutToTheFieldsThatFitAndTheQueryGoesOnAfterIt() throws Exception {
    StringBuilder fields = new StringBuilder("{");
    for (int i = 0; i < 40; i++) {
      fields.append(i == 0 ? "" : ",").append("\"f").append(i).append("\": {\"stringValue\": \"")
          .append("y".repeat(900)).append("\"}");
    }
    String big = fields.append("}").toString();
    google.on(API + ":runQuery", r -> results(doc("logs/a", big), doc("logs/b", big)));
    Limits small = new Limits(100, 100, 32 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, 1_000, Duration.ofSeconds(3),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);
    ToolResult r = firestore.execute(call("firestore_query", "{\"collection\": \"logs\"}"), config(Env.DEV), secrets,
        TestCtx.of().with(small));
    assertThat(r.truncated()).isTrue();
    assertThat(r.truncatedReason()).isEqualTo("size_limit");
    JsonNode out = r.structuredContent();
    assertThat(out.path("count").asInt()).isEqualTo(1);
    assertThat(out.at("/documents/0/omittedFields").asInt()).isPositive();
    assertThat(out.path("nextCursor").asString()).startsWith("fs1.");
  }

  // ── Counts ──────────────────────────────────────────────────────────────────────────────────────────────────

  private static final SchemaRegistry SCHEMAS = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);

  /** What the answer of {@code tool} promises: its structured content holds to the tool's outputSchema. */
  private void assertKeepsItsOutputSchema(String tool, ToolResult r) {
    JsonNode schema = firestore.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst()
        .orElseThrow().outputSchema();
    assertThat(SCHEMAS.getSchema(schema).validate(r.structuredContent())).as(r.structuredContent().toString())
        .isEmpty();
  }

  @Test
  void aCountIsOneAggregationWithoutAnOrderingThatStopsAtItsCap() throws Exception {
    google.on(API + "/users/alice:runAggregationQuery",
        r -> FakeGoogle.aggregation("{\"count\": {\"integerValue\": \"12\"}}"));
    ConnectionConfig cfg = config(Env.DEV, "orders");
    String args = "{\"collection\": \"users/alice/orders\", \"where\": [{\"field\": \"status\", \"op\": \"==\", "
        + "\"value\": \"paid\"}, {\"field\": \"total\", \"op\": \">\", \"value\": 10}]}";
    assertThat(firestore.classify(call("firestore_count", args), cfg, policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.READ);
    TestCtx ctx = TestCtx.of();
    ToolResult r = firestore.execute(call("firestore_count", args), cfg, secrets, ctx);

    RecordedRequest sent = google.to(API + "/users/alice:runAggregationQuery").getFirst();
    assertThat(sent.getMethod()).isEqualTo("POST");
    assertThat(sent.getHeaders().get("Authorization")).isEqualTo("Bearer " + google.userToken);
    assertThat(ctx.taints).contains(google.userToken);
    // The filters of firestore_query, no ordering, and a count that stops at the cap.
    assertThat(FakeGoogle.body(sent).toString()).isEqualTo("{\"structuredAggregationQuery\":{\"structuredQuery\":"
        + "{\"from\":[{\"collectionId\":\"orders\",\"allDescendants\":false}],\"where\":{\"compositeFilter\":{\"op\":"
        + "\"AND\",\"filters\":[{\"fieldFilter\":{\"field\":{\"fieldPath\":\"status\"},\"op\":\"EQUAL\",\"value\":"
        + "{\"stringValue\":\"paid\"}}},{\"fieldFilter\":{\"field\":{\"fieldPath\":\"total\"},\"op\":"
        + "\"GREATER_THAN\",\"value\":{\"integerValue\":\"10\"}}}]}}},\"aggregations\":[{\"alias\":\"count\","
        + "\"count\":{\"upTo\":\"100000\"}}]}}");
    assertThat(r.structuredContent().toString()).isEqualTo("{\"collection\":\"users/alice/orders\",\"aggregations\":"
        + "[{\"alias\":\"count\",\"op\":\"count\",\"value\":12,\"upTo\":100000,\"atLeast\":false}],\"readTime\":"
        + "\"2026-01-04T00:00:00Z\"}");
    assertThat(r.content().getFirst().text()).isEqualTo("12 documents in users/alice/orders.");
    assertKeepsItsOutputSchema("firestore_count", r);

    // At the cap the count says only that there are at least that many.
    google.on(API + "/users/alice:runAggregationQuery",
        req -> FakeGoogle.aggregation("{\"count\": {\"integerValue\": \"100000\"}}"));
    ToolResult capped = firestore.execute(call("firestore_count", args), cfg, secrets, TestCtx.of());
    assertThat(capped.structuredContent().at("/aggregations/0/atLeast").asBoolean()).isTrue();
    assertThat(capped.structuredContent().at("/aggregations/0/value").asLong()).isEqualTo(100_000);
    assertThat(capped.content().getFirst().text())
        .isEqualTo("At least 100000 documents in users/alice/orders: the count stops there.");

    // Nothing matched and Firestore sent no result: what nothing aggregates to.
    google.on(API + ":runAggregationQuery", req -> FakeGoogle.json(200, "[{\"readTime\": \"2026-01-04T00:00:00Z\"}]"));
    ToolResult none = firestore.execute(call("firestore_count", "{\"collectionGroup\": \"orders\", \"aggregations\": "
        + "[{\"op\": \"count\"}, {\"op\": \"avg\", \"field\": \"total\"}]}"), cfg, secrets, TestCtx.of());
    assertThat(FakeGoogle.body(google.to(API + ":runAggregationQuery").getFirst())
        .at("/structuredAggregationQuery/structuredQuery/from").toString())
        .isEqualTo("[{\"collectionId\":\"orders\",\"allDescendants\":true}]");
    assertThat(none.structuredContent().path("collectionGroup").asString()).isEqualTo("orders");
    assertThat(none.structuredContent().at("/aggregations/0/value").asInt()).isZero();
    assertThat(none.structuredContent().at("/aggregations/1/value").isNull()).isTrue();
    assertThat(none.content().getFirst().text()).isEqualTo("every collection orders:\ncount: 0 documents\n"
        + "avg: none (no document has a number in total)");
    assertKeepsItsOutputSchema("firestore_count", none);
  }

  @Test
  void sumsAndAveragesComeBackAsQueryValuesDo() throws Exception {
    google.on(API + ":runAggregationQuery", r -> FakeGoogle.aggregation("{\"count\": {\"integerValue\": \"1\"}, "
        + "\"revenue\": {\"integerValue\": \"9007199254740993\"}, \"avg\": {\"doubleValue\": 28.5}, \"sum\": "
        + "{\"doubleValue\": \"NaN\"}, \"avg_2\": {\"nullValue\": null}, \"extra\": {\"integerValue\": \"7\"}}"));
    ToolResult r = firestore.execute(call("firestore_count", "{\"collection\": \"orders\", \"aggregations\": ["
        + "{\"op\": \"count\", \"upTo\": 1}, {\"op\": \"sum\", \"field\": \"total\", \"alias\": \"revenue\"}, "
        + "{\"op\": \"avg\", \"field\": \"total\"}, {\"op\": \"sum\", \"field\": \"first-name\"}, "
        + "{\"op\": \"avg\", \"field\": \"`a.b`.c\"}]}"), config(Env.DEV), secrets, TestCtx.of());
    assertThat(FakeGoogle.body(google.to(API + ":runAggregationQuery").getFirst())
        .at("/structuredAggregationQuery/aggregations").toString()).isEqualTo("[{\"alias\":\"count\",\"count\":"
            + "{\"upTo\":\"1\"}},{\"alias\":\"revenue\",\"sum\":{\"field\":{\"fieldPath\":\"total\"}}},{\"alias\":"
            + "\"avg\",\"avg\":{\"field\":{\"fieldPath\":\"total\"}}},{\"alias\":\"sum\",\"sum\":{\"field\":"
            + "{\"fieldPath\":\"`first-name`\"}}},{\"alias\":\"avg_2\",\"avg\":{\"field\":{\"fieldPath\":"
            + "\"`a.b`.c\"}}}]");
    JsonNode a = r.structuredContent().path("aggregations");
    assertThat(a).hasSize(5);
    assertThat(a.get(0).path("atLeast").asBoolean()).as("upTo 1 reached: at least one").isTrue();
    assertThat(a.get(1).path("value").isString()).as("beyond 2^53: text").isTrue();
    assertThat(a.get(1).path("value").asString()).isEqualTo("9007199254740993");
    assertThat(a.get(1).has("upTo")).isFalse();
    assertThat(a.get(2).path("value").asDouble()).isEqualTo(28.5);
    assertThat(a.get(3).path("value").asString()).isEqualTo("NaN");
    assertThat(a.get(3).path("field").asString()).isEqualTo("`first-name`");
    assertThat(a.get(4).path("value").isNull()).isTrue();
    assertThat(r.structuredContent().toString()).as("only what was asked").doesNotContain("extra");
    assertThat(r.content().getFirst().text()).isEqualTo("orders:\ncount: at least 1 document (the count stops "
        + "there)\nrevenue: 9007199254740993 (the sum of total)\navg: 28.5 (the average of total)\nsum: NaN (the sum "
        + "of `first-name`)\navg_2: none (no document has a number in `a.b`.c)");
    assertKeepsItsOutputSchema("firestore_count", r);

    // An answer without an aggregation asked for, or with one that isn't a number, is no answer.
    google.on(API + ":runAggregationQuery", req -> FakeGoogle.aggregation("{\"other\": {\"integerValue\": \"1\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_count", "{\"collection\": \"orders\"}"),
        config(Env.DEV), secrets, TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("without the result of count"));
    google.on(API + ":runAggregationQuery", req -> FakeGoogle.aggregation("{\"count\": {\"mapValue\": {}}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_count", "{\"collection\": \"orders\"}"),
        config(Env.DEV), secrets, TestCtx.of())).hasMessageContaining("isn't a number");
    google.on(API + ":runAggregationQuery", req -> FakeGoogle.json(400, "[{\"error\": {\"code\": 400, \"message\": "
        + "\"The query requires an index.\", \"status\": \"FAILED_PRECONDITION\"}}]"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_count", "{\"collection\": \"orders\"}"),
        config(Env.DEV), secrets, TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("requires an index");
        });
    google.on(API + ":runAggregationQuery", req -> FakeGoogle.json(200, "[{\"readTime\": \"" + "x".repeat(70_000)
        + "\"}]"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_count", "{\"collection\": \"orders\"}"),
        config(Env.DEV), secrets, TestCtx.of())).hasMessageContaining("larger than 64 KB");
  }

  @Test
  void aSumOfAFieldTheEndpointMasksComesBackMasked() throws Exception {
    google.on(API + ":runAggregationQuery", r -> FakeGoogle.aggregation("{\"sum\": {\"integerValue\": \"4242\"}, "
        + "\"avg\": {\"doubleValue\": 4242.0}, \"avg_2\": {\"doubleValue\": 12.5}, \"count\": {\"integerValue\": "
        + "\"1\"}}"));
    // One document's secret, spelled out by an aggregation over it alone, is masked as the document's field would be.
    ToolResult r = firestore.execute(call("firestore_count", "{\"collection\": \"users\", \"where\": [{\"field\": "
        + "\"__name__\", \"op\": \"==\", \"value\": \"alice\"}], \"aggregations\": [{\"op\": \"sum\", \"field\": "
        + "\"secret\"}, {\"op\": \"avg\", \"field\": \"billing.apiKey\"}, {\"op\": \"avg\", \"field\": \"total\"}, "
        + "{\"op\": \"count\"}]}"), config(Env.DEV), secrets, TestCtx.of());
    JsonNode a = r.structuredContent().path("aggregations");
    assertThat(a.get(0).path("value").asString()).isEqualTo(FirestoreCount.MASKED);
    assertThat(a.get(1).path("value").asString()).isEqualTo(FirestoreCount.MASKED);
    assertThat(a.get(2).path("value").asDouble()).isEqualTo(12.5);
    assertThat(a.get(3).path("value").asInt()).isOne();
    assertThat(r.content().getFirst().text()).doesNotContain("4242");
    assertKeepsItsOutputSchema("firestore_count", r);
  }

  @Test
  void aCountKeepsToTheListAndReadsItsAggregationsStrictly() {
    String[] list = {"orders", "users/*/invoices"};
    assertThat(classify("firestore_count", "{\"collection\": \"users\"}", list).ruleId())
        .isEqualTo("dev.firestore.collection-not-allowed");
    assertThat(classify("firestore_count", "{\"collectionGroup\": \"invoices\"}", list).ruleId())
        .as("a path never allows a collection group").isEqualTo("dev.firestore.collection-not-allowed");
    assertThat(classify("firestore_count", "{\"collectionGroup\": \"orders\"}", list).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("firestore_count", "{\"collection\": \"users/alice/invoices\", \"aggregations\": [{\"op\": "
        + "\"count\", \"upTo\": 100000}, {\"op\": \"sum\", \"field\": \"total\", \"alias\": \"count_2\"}, "
        + "{\"op\": \"count\", \"upTo\": 1}, {\"op\": \"avg\", \"field\": \"a.b\"}, {\"op\": \"avg\", "
        + "\"field\": \"c\"}]}", list).kind()).isEqualTo(Classification.Kind.READ);
    for (String args : List.of("{}", "{\"collection\": \"orders\", \"collectionGroup\": \"orders\"}",
        "{\"collection\": \"orders/o-1\"}",
        "{\"collection\": \"orders\", \"aggregations\": []}",
        "{\"collection\": \"orders\", \"aggregations\": {\"op\": \"count\"}}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\"}, {\"op\": \"count\"}, {\"op\": "
            + "\"count\"}, {\"op\": \"count\"}, {\"op\": \"count\"}, {\"op\": \"count\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"max\", \"field\": \"total\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"field\": \"total\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"sum\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"avg\", \"field\": \"__name__\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"sum\", \"field\": \"a..b\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"upTo\": 100001}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"upTo\": 0}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"upTo\": 1.5}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"sum\", \"field\": \"a\", \"upTo\": 5}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"alias\": \"n\"}, {\"op\": \"sum\", "
            + "\"field\": \"a\", \"alias\": \"n\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"alias\": \"__n__\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"alias\": \"a.b\"}]}",
        "{\"collection\": \"orders\", \"aggregations\": [{\"op\": \"count\", \"alias\": \"9lives\"}]}",
        "{\"collection\": \"orders\", \"orderBy\": [{\"field\": \"total\"}]}",
        "{\"collection\": \"orders\", \"limit\": 5}", "{\"collection\": \"orders\", \"cursor\": \"fs1.x\"}",
        "{\"collection\": \"orders\", \"where\": [{\"field\": \"a\", \"op\": \"<\", \"value\": null}]}")) {
      Classification c = classify("firestore_count", args, list);
      assertThat(c.kind()).as(args).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(args).isEqualTo("dev.firestore.bad-argument");
    }
    assertThat(google.requests).isEmpty();
  }

  @Test
  void aCountDefaultAliasNeverTakesAGivenOne() throws Exception {
    FirestoreCount q = FirestoreCount.of(TestCtx.JSON.readTree("{\"collection\": \"orders\", \"aggregations\": ["
        + "{\"op\": \"sum\", \"field\": \"a\"}, {\"op\": \"count\", \"alias\": \"sum\"}, {\"op\": \"sum\", "
        + "\"field\": \"b\"}, {\"op\": \"count\"}]}"), FirestoreSettings.of(config(Env.DEV)));
    assertThat(q.aggregations()).extracting(FirestoreCount.Aggregation::alias)
        .containsExactly("sum_2", "sum", "sum_3", "count");
    assertThat(q.aggregations().get(1).upTo()).isEqualTo(FirestoreCount.MAX_COUNT);
  }

  @Test
  void aCountAnEndpointPutInApprovalRunsTheApprovedArguments() throws Exception {
    google.on(API + ":runAggregationQuery", r -> FakeGoogle.aggregation("{\"count\": {\"integerValue\": \"3\"}}"));
    ActionPreview preview = firestore.describeAction(call("firestore_count", "{\"collection\": \"orders\"}"),
        config(Env.PROD));
    assertThat(preview.payload().toString()).isEqualTo("{\"tool\":\"firestore_count\",\"arguments\":"
        + "{\"collection\":\"orders\"}}");
    ToolResult r = firestore.execute(call("firestore_count", "{\"collection\": \"users\"}"), config(Env.PROD),
        secrets, TestCtx.of().env(Env.PROD).approved(preview.payload()));
    assertThat(r.structuredContent().path("collection").asString()).isEqualTo("orders");
  }

  @Test
  void listingKeepsToTheListAndPagesWithFirestoresToken() throws Exception {
    google.on(API + "/users/alice:listCollectionIds", r -> FakeGoogle.body(r).has("pageToken")
        ? FakeGoogle.json(200, "{\"collectionIds\": [\"orders\"]}")
        : FakeGoogle.json(200, "{\"collectionIds\": [\"private\"], \"nextPageToken\": \"t-2\"}"));
    ConnectionConfig cfg = config(Env.DEV, "orders", "invoices");
    ToolResult r = firestore.execute(call("firestore_list_collections", "{\"parent\": \"users/alice\", \"limit\": "
        + "5}"), cfg, secrets, TestCtx.of());
    List<RecordedRequest> sent = google.to(API + "/users/alice:listCollectionIds");
    assertThat(sent).hasSize(2);
    assertThat(FakeGoogle.body(sent.get(0)).toString()).isEqualTo("{\"pageSize\":5}");
    assertThat(FakeGoogle.body(sent.get(1)).toString()).isEqualTo("{\"pageSize\":5,\"pageToken\":\"t-2\"}");
    assertThat(r.structuredContent().path("collections").toString()).isEqualTo("[\"orders\"]");
    assertThat(r.structuredContent().has("nextCursor")).isFalse();
    assertThat(r.content().getFirst().text()).isEqualTo("1 collection under users/alice: orders");

    google.on(API + ":listCollectionIds", req -> FakeGoogle.json(200, "{\"collectionIds\": [\"orders\", "
        + "\"users\"], \"nextPageToken\": \"t-9\"}"));
    ToolResult root = firestore.execute(call("firestore_list_collections", "{\"limit\": 1}"), cfg, secrets,
        TestCtx.of());
    String cursor = root.structuredContent().path("nextCursor").asString();
    firestore.execute(call("firestore_list_collections", "{\"limit\": 1, \"cursor\": \"" + cursor + "\"}"), cfg,
        secrets, TestCtx.of());
    assertThat(FakeGoogle.body(google.to(API + ":listCollectionIds").getLast()).path("pageToken").asString())
        .isEqualTo("t-9");
  }

  // ── Writes ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aWriteRunsOnlyAfterApprovalAndRunsExactlyWhatWasShown() throws Exception {
    google.on(API + ":commit", r -> FakeGoogle.json(200, "{\"writeResults\": [{\"updateTime\": "
        + "\"2026-05-01T00:00:00Z\"}], \"commitTime\": \"2026-05-01T00:00:00Z\"}"));
    ConnectionConfig cfg = config(Env.DEV, "users");
    ToolCall create = call("firestore_write", "{\"operation\": \"create\", \"document\": \"users/alice\", "
        + "\"fields\": {\"name\": \"Alice\", \"age\": 42, \"ratio\": 0.5, \"tags\": [\"a\", \"b\"], \"meta\": "
        + "{\"since\": {\"timestampValue\": \"2026-01-02T03:04:05Z\"}, \"boss\": {\"referenceValue\": "
        + "\"users/carol\"}}, \"first-name\": \"A\"}, \"note\": \"New customer\"}");
    assertThat(firestore.classify(create, cfg, policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.MUTATION);
    ActionPreview preview = firestore.describeAction(create, cfg);
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(preview.target()).isEqualTo("dev-firestore · acme-stage/(default) · users/alice");
    assertThat(preview.auditFacets()).containsEntry("operation", "create").containsEntry("collection", "users");
    JsonNode write = preview.payload().at("/writes/0");
    assertThat(write.at("/update/name").asString()).isEqualTo(DOCS + "/users/alice");
    assertThat(write.at("/currentDocument/exists").asBoolean(true)).isFalse();
    assertThat(write.has("updateMask")).isFalse();
    assertThat(write.at("/update/fields/age").toString()).isEqualTo("{\"integerValue\":\"42\"}");
    assertThat(write.at("/update/fields/meta/mapValue/fields/boss/referenceValue").asString())
        .isEqualTo(DOCS + "/users/carol");

    assertThatThrownBy(() -> firestore.execute(create, cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(google.to(API + ":commit")).isEmpty();

    // The call's own arguments say something else: what runs is what the person approved.
    ToolCall other = call("firestore_write", "{\"operation\": \"delete\", \"document\": \"users/bob\"}");
    ToolResult done = firestore.execute(other, cfg, secrets, TestCtx.of().approved(preview.payload()));
    RecordedRequest sent = google.to(API + ":commit").getFirst();
    assertThat(sent.getBody().utf8()).isEqualTo(preview.text());
    assertThat(done.structuredContent().path("committed").asBoolean()).isTrue();
    assertThat(done.structuredContent().path("updateTime").asString()).isEqualTo("2026-05-01T00:00:00Z");
    assertThat(done.content().getFirst().text()).isEqualTo("Created users/alice.");

    ActionPreview update = firestore.describeAction(call("firestore_write", "{\"operation\": \"update\", "
        + "\"document\": \"users/alice\", \"fields\": {\"age\": 43, \"first-name\": \"Ann\"}}"), cfg);
    assertThat(update.payload().at("/writes/0/updateMask/fieldPaths").toString())
        .isEqualTo("[\"age\",\"`first-name`\"]");
    assertThat(update.payload().at("/writes/0/currentDocument/exists").asBoolean()).isTrue();
    firestore.execute(other, cfg, secrets, TestCtx.of().approved(update.payload()));
    assertThat(google.to(API + ":commit").getLast().getBody().utf8()).isEqualTo(update.text());

    ActionPreview delete = firestore.describeAction(other, config(Env.DEV, "users"));
    assertThat(delete.payload().toString()).isEqualTo("{\"writes\":[{\"delete\":\"" + DOCS + "/users/bob\","
        + "\"currentDocument\":{\"exists\":true}}]}");
    assertThat(delete.warnings()).anySatisfy(w -> assertThat(w).contains("subcollections"));
  }

  @Test
  void anApprovedWriteIsReadBackAndNothingElseRuns() {
    ConnectionConfig cfg = config(Env.DEV, "users");
    ObjectNode good = (ObjectNode) firestore.describeAction(call("firestore_write", "{\"operation\": \"update\", "
        + "\"document\": \"users/alice\", \"fields\": {\"age\": 43}}"), cfg).payload();
    List<ObjectNode> tampered = List.of(
        withAt(good, "/writes/0/update/name", DOCS.replace("acme-stage", "acme-prod") + "/users/alice"),
        withAt(good, "/writes/0/update/name", DOCS + "/secrets/alice"),
        withAt(good, "/writes/0/currentDocument/exists", "x"),
        add(good, "/writes/0", "updateTransforms"),
        add(good, "", "transaction"),
        withAt(good, "/writes/0/updateMask/fieldPaths/0", "other"),
        withAt(good, "/writes/0/update/fields/age", "plain"));
    for (ObjectNode t : tampered) {
      assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
          TestCtx.of().approved(t))).as(t.toString()).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(google.to(API + ":commit")).isEmpty();
  }

  private static ObjectNode withAt(ObjectNode tree, String pointer, String value) {
    ObjectNode copy = tree.deepCopy();
    int slash = pointer.lastIndexOf('/');
    JsonNode parent = copy.at(pointer.substring(0, slash));
    String key = pointer.substring(slash + 1);
    if (parent instanceof ObjectNode o) {
      o.put(key, value);
    } else if (parent instanceof tools.jackson.databind.node.ArrayNode a) {
      a.set(Integer.parseInt(key), JsonNodeFactory.instance.stringNode(value));
    }
    return copy;
  }

  private static ObjectNode add(ObjectNode tree, String pointer, String key) {
    ObjectNode copy = tree.deepCopy();
    ((ObjectNode) (pointer.isEmpty() ? copy : copy.at(pointer))).putArray(key);
    return copy;
  }

  @Test
  void aSetHasNoPreconditionAndAMergingSetMasksExactlyItsFields() throws Exception {
    FakeGoogle.Documents docs = google.documents(API).with(DOCS + "/users/alice");
    ConnectionConfig cfg = config(Env.DEV, "users");
    ToolCall set = call("firestore_write", "{\"operation\": \"set\", \"document\": \"users/alice\", \"fields\": "
        + "{\"name\": \"Alice\", \"age\": 42}}");
    Classification c = firestore.classify(set, cfg, policy(Env.DEV));
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.facts().path("operation").asString()).isEqualTo("set");
    assertThat(c.facts().path("merge").asBoolean(true)).isFalse();
    ActionPreview whole = firestore.describeAction(set, cfg);
    assertThat(whole.payload().toString()).as("the whole document, no precondition, no mask")
        .isEqualTo("{\"writes\":[{\"update\":{\"name\":\"" + DOCS + "/users/alice\",\"fields\":{\"name\":"
            + "{\"stringValue\":\"Alice\"},\"age\":{\"integerValue\":\"42\"}}}}]}");
    assertThat(whole.text()).isEqualTo(GoogleHttp.PRETTY.writeValueAsString(whole.payload()));
    assertThat(whole.fields()).contains(new ActionPreview.Field("Operation", "Set: create the document, or replace "
        + "every field of it if it exists"), new ActionPreview.Field("Exists now", "Not read"));
    assertThat(whole.warnings()).anySatisfy(w -> assertThat(w).contains("no precondition"))
        .anySatisfy(w -> assertThat(w).contains("a field the write doesn't name is removed"));
    assertThat(whole.auditFacets()).containsEntry("operation", "set");

    ToolCall merge = call("firestore_write", "{\"operation\": \"set\", \"document\": \"users/bob\", \"merge\": true, "
        + "\"fields\": {\"age\": 43, \"first-name\": \"Bob\", \"address\": {\"city\": \"Berlin\"}}}");
    assertThat(firestore.classify(merge, cfg, policy(Env.DEV)).facts().path("merge").asBoolean()).isTrue();
    ActionPreview merging = firestore.describeAction(merge, cfg);
    JsonNode w = merging.payload().at("/writes/0");
    assertThat(w.has("currentDocument")).as("no precondition").isFalse();
    assertThat(w.at("/updateMask/fieldPaths").toString()).isEqualTo("[\"age\",\"`first-name`\",\"address\"]");
    assertThat(w.at("/update/fields/address/mapValue/fields/city/stringValue").asString()).isEqualTo("Berlin");
    assertThat(merging.warnings()).noneSatisfy(x -> assertThat(x).contains("is removed"));
    assertThat(merging.summary()).isEqualTo("firestore_write on dev-firestore: set with merge users/bob");

    // What runs is the approved body, sent unchanged; the merging set creates the document that is missing.
    ToolCall other = call("firestore_write", "{\"operation\": \"delete\", \"document\": \"users/alice\"}");
    ToolResult done = firestore.execute(other, cfg, secrets, TestCtx.of().approved(whole.payload()));
    assertThat(google.to(API + ":commit").getLast().getBody().utf8()).isEqualTo(whole.text());
    assertThat(done.content().getFirst().text()).isEqualTo("Set users/alice: it holds the 2 fields written.");
    assertThat(done.structuredContent().path("merge").asBoolean(true)).isFalse();
    ToolResult merged = firestore.execute(other, cfg, secrets, TestCtx.of().approved(merging.payload()));
    assertThat(google.to(API + ":commit").getLast().getBody().utf8()).isEqualTo(merging.text());
    assertThat(merged.content().getFirst().text()).isEqualTo("Set 3 fields of users/bob; the others stay.");
    assertThat(merged.structuredContent().path("commitTime").asString())
        .isEqualTo(FakeGoogle.Documents.COMMIT_TIME);
    assertThat(docs.names).contains(DOCS + "/users/alice", DOCS + "/users/bob");

    // merge belongs to set, and a merging set writes something.
    for (String args : List.of(
        "{\"operation\": \"update\", \"document\": \"users/a\", \"merge\": true, \"fields\": {\"a\": 1}}",
        "{\"operation\": \"create\", \"document\": \"users/a\", \"merge\": true, \"fields\": {\"a\": 1}}",
        "{\"operation\": \"delete\", \"document\": \"users/a\", \"merge\": true}",
        "{\"operation\": \"set\", \"document\": \"users/a\", \"merge\": true}",
        "{\"operation\": \"set\", \"document\": \"users/a\", \"merge\": true, \"fields\": {}}",
        "{\"operation\": \"set\", \"document\": \"users/a\", \"merge\": \"yes\", \"fields\": {\"a\": 1}}",
        "{\"operation\": \"set\", \"document\": \"users\", \"fields\": {\"a\": 1}}",
        "{\"operation\": \"set\", \"document\": \"users/a\", \"fields\": {\"__x__\": 1}}",
        "{\"operation\": \"upsert\", \"document\": \"users/a\", \"fields\": {\"a\": 1}}")) {
      Classification refused = firestore.classify(call("firestore_write", args), cfg, policy(Env.DEV));
      assertThat(refused.kind()).as(args).isEqualTo(Classification.Kind.DENY);
      assertThat(refused.ruleId()).as(args).isEqualTo("dev.firestore.bad-argument");
    }
    assertThat(firestore.classify(call("firestore_write", "{\"operation\": \"set\", \"document\": \"orders/o-1\", "
        + "\"merge\": true, \"fields\": {\"a\": 1}}"), cfg, policy(Env.DEV)).ruleId())
        .isEqualTo("dev.firestore.collection-not-allowed");
    assertThat(firestore.classify(call("firestore_write", "{\"operation\": \"set\", \"document\": \"users/a\"}"), cfg,
        policy(Env.DEV)).kind()).as("a set without fields leaves the document without any")
        .isEqualTo(Classification.Kind.MUTATION);
    assertThat(firestore.classify(call("firestore_write", "{\"operation\": \"set\", \"document\": \"users/a\", "
        + "\"fields\": {\"blob\": \"" + "z".repeat(300 * 1024) + "\"}}"), cfg, policy(Env.DEV)).ruleId())
        .isEqualTo("dev.firestore.too-large");
  }

  @Test
  void prepareReadsWhetherASetCreatesOrReplacesAndNothingElse() throws Exception {
    google.documents(API).with(DOCS + "/users/alice");
    ConnectionConfig cfg = config(Env.DEV, "users");
    ToolCall existing = call("firestore_write", "{\"operation\": \"set\", \"document\": \"users/alice\", \"fields\": "
        + "{\"a\": 1}}");
    PreparedAction replaces = firestore.prepare(existing, cfg, secrets, TestCtx.of());
    assertThat(replaces.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(FakeGoogle.body(google.to(API + ":batchGet").getFirst()).toString())
        .isEqualTo("{\"documents\":[\"" + DOCS + "/users/alice\"]}");
    assertThat(replaces.preview().fields()).contains(new ActionPreview.Field("Operation", "Set: replace every field "
        + "of the document, which exists"), new ActionPreview.Field("Exists now", "Yes, read when this request was "
        + "made"));
    assertThat(replaces.preview().warnings()).anySatisfy(w -> assertThat(w).contains("whether or not the document "
        + "exists when it runs")).anySatisfy(w -> assertThat(w).contains("is removed"));
    // The exact action is the same whatever the read found, and nothing the read found shows.
    ActionPreview described = firestore.describeAction(existing, cfg);
    assertThat(replaces.preview().payload()).isEqualTo(described.payload());
    assertThat(replaces.preview().text()).isEqualTo(described.text()).doesNotContain("kept");

    PreparedAction creates = firestore.prepare(call("firestore_write", "{\"operation\": \"set\", \"document\": "
        + "\"users/bob\", \"merge\": true, \"fields\": {\"a\": 1}}"), cfg, secrets, TestCtx.of());
    assertThat(creates.preview().fields()).contains(new ActionPreview.Field("Operation", "Set with merge: create the "
        + "document with 1 field, as it doesn't exist"), new ActionPreview.Field("Exists now", "No, read when this "
        + "request was made"));
    assertThat(creates.preview().warnings()).noneSatisfy(w -> assertThat(w).contains("is removed"));

    // A read that fails or runs out of time says the approval doesn't know.
    google.on(API + ":batchGet", r -> FakeGoogle.json(503, "{\"error\": {\"code\": 503, \"message\": \"Unavailable.\","
        + " \"status\": \"UNAVAILABLE\"}}"));
    PreparedAction failed = firestore.prepare(existing, cfg, secrets, TestCtx.of());
    assertThat(failed.preview().fields()).contains(new ActionPreview.Field("Operation", "Set: create the document, "
        + "or replace every field of it if it exists"), new ActionPreview.Field("Exists now", "Not known: the read "
        + "when this request was made failed"));
    assertThat(failed.preview().payload()).isEqualTo(described.payload());
    google.on(API + ":batchGet", r -> new MockResponse.Builder().onResponseStart(SocketEffect.Stall.INSTANCE).build());
    PreparedAction stalled = firestore.prepare(existing, cfg, secrets, TestCtx.of().timeout(Duration.ofSeconds(1)));
    assertThat(stalled.preview().fields()).contains(new ActionPreview.Field("Exists now", "Not known: the read when "
        + "this request was made failed"));

    // Any other call is its exact action without I/O, and nothing was written.
    int sent = google.api().size();
    for (String args : List.of("{\"operation\": \"create\", \"document\": \"users/c\", \"fields\": {\"a\": 1}}",
        "{\"operation\": \"update\", \"document\": \"users/c\", \"fields\": {\"a\": 1}}",
        "{\"operation\": \"delete\", \"document\": \"users/c\"}",
        "{\"operation\": \"set\", \"document\": \"secrets/c\", \"fields\": {\"a\": 1}}")) {
      ToolCall write = call("firestore_write", args);
      assertThat(firestore.prepare(write, cfg, secrets, TestCtx.of()).preview().payload()).as(args)
          .isEqualTo(firestore.describeAction(write, cfg).payload());
    }
    ToolCall query = call("firestore_query", "{\"collection\": \"users\"}");
    assertThat(firestore.prepare(query, cfg, secrets, TestCtx.of()).preview().payload().path("tool").asString())
        .isEqualTo("firestore_query");
    assertThat(google.api()).hasSize(sent);
    assertThat(google.to(API + ":commit")).isEmpty();
  }

  @Test
  void anApprovedSetIsReadBackLikeTheOtherWrites() {
    ConnectionConfig cfg = config(Env.DEV, "users");
    ObjectNode set = (ObjectNode) firestore.describeAction(call("firestore_write", "{\"operation\": \"set\", "
        + "\"document\": \"users/alice\", \"fields\": {\"age\": 43}}"), cfg).payload();
    ObjectNode merge = (ObjectNode) firestore.describeAction(call("firestore_write", "{\"operation\": \"set\", "
        + "\"document\": \"users/alice\", \"merge\": true, \"fields\": {\"age\": 43}}"), cfg).payload();
    ObjectNode numberInMask = merge.deepCopy();
    ((tools.jackson.databind.node.ArrayNode) numberInMask.at("/writes/0/updateMask/fieldPaths"))
        .set(0, JsonNodeFactory.instance.numberNode(5));
    ObjectNode emptyMerge = merge.deepCopy();
    ((ObjectNode) emptyMerge.at("/writes/0/update")).putObject("fields");
    ((ObjectNode) emptyMerge.at("/writes/0/updateMask")).putArray("fieldPaths");
    ObjectNode maskedCreate = merge.deepCopy();
    ((ObjectNode) maskedCreate.at("/writes/0")).putObject("currentDocument").put("exists", false);
    ObjectNode unmaskedUpdate = set.deepCopy();
    ((ObjectNode) unmaskedUpdate.at("/writes/0")).putObject("currentDocument").put("exists", true);
    ObjectNode twoWrites = set.deepCopy();
    ((tools.jackson.databind.node.ArrayNode) twoWrites.get("writes")).add(merge.at("/writes/0").deepCopy());
    List<ObjectNode> tampered = List.of(add(set, "/writes/0", "updateTransforms"),
        withAt(set, "/writes/0/update/name", DOCS + "/secrets/alice"),
        withAt(set, "/writes/0/update/fields/age", "plain"),
        withAt(merge, "/writes/0/updateMask/fieldPaths/0", "other"), numberInMask, emptyMerge, maskedCreate,
        unmaskedUpdate, twoWrites);
    for (ObjectNode t : tampered) {
      assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
          TestCtx.of().approved(t))).as(t.toString()).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(google.to(API + ":commit")).isEmpty();
  }

  // ── Batches ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static String batch(String... writes) {
    return "{\"writes\": [" + String.join(", ", writes) + "], \"note\": \"Seed the fixture\"}";
  }

  private static String deletes(String collection, int n) {
    List<String> out = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      out.add("{\"operation\": \"delete\", \"document\": \"" + collection + "/d-" + i + "\"}");
    }
    return batch(out.toArray(String[]::new));
  }

  @Test
  void aBatchIsOneAtomicCommitOfExactlyTheApprovedWrites() throws Exception {
    FakeGoogle.Documents docs = google.documents(API).with(DOCS + "/users/bob", DOCS + "/users/carol");
    ConnectionConfig cfg = config(Env.DEV, "users", "orders");
    ToolCall call = call("firestore_batch_write", batch(
        "{\"operation\": \"create\", \"document\": \"users/alice\", \"fields\": {\"name\": \"Alice\"}}",
        "{\"operation\": \"set\", \"document\": \"/orders/o-1\", \"fields\": {\"total\": 40}}",
        "{\"operation\": \"set\", \"document\": \"orders/o-2\", \"merge\": true, \"fields\": {\"total\": 50, "
            + "\"first-name\": \"x\"}}",
        "{\"operation\": \"update\", \"document\": \"users/bob\", \"fields\": {\"age\": 43}}",
        "{\"operation\": \"delete\", \"document\": \"users/carol\"}"));
    Classification c = firestore.classify(call, cfg, policy(Env.DEV));
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.facts().toString()).isEqualTo("{\"operation\":\"batch\",\"writes\":5,\"operations\":{\"create\":1,"
        + "\"set\":2,\"update\":1,\"delete\":1},\"collections\":[\"users\",\"orders\"]}");

    ActionPreview preview = firestore.describeAction(call, cfg);
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(preview.text()).isEqualTo(GoogleHttp.PRETTY.writeValueAsString(preview.payload()));
    // Every write with the precondition of its operation in firestore_write, in the order given.
    JsonNode writes = preview.payload().path("writes");
    assertThat(preview.payload().size()).isOne();
    assertThat(writes).hasSize(5);
    assertThat(writes.get(0).toString()).isEqualTo("{\"update\":{\"name\":\"" + DOCS + "/users/alice\",\"fields\":"
        + "{\"name\":{\"stringValue\":\"Alice\"}}},\"currentDocument\":{\"exists\":false}}");
    assertThat(writes.get(1).toString()).isEqualTo("{\"update\":{\"name\":\"" + DOCS + "/orders/o-1\",\"fields\":"
        + "{\"total\":{\"integerValue\":\"40\"}}}}");
    assertThat(writes.get(2).toString()).isEqualTo("{\"update\":{\"name\":\"" + DOCS + "/orders/o-2\",\"fields\":"
        + "{\"total\":{\"integerValue\":\"50\"},\"first-name\":{\"stringValue\":\"x\"}}},\"updateMask\":"
        + "{\"fieldPaths\":[\"total\",\"`first-name`\"]}}");
    assertThat(writes.get(3).toString()).isEqualTo("{\"update\":{\"name\":\"" + DOCS + "/users/bob\",\"fields\":"
        + "{\"age\":{\"integerValue\":\"43\"}}},\"updateMask\":{\"fieldPaths\":[\"age\"]},\"currentDocument\":"
        + "{\"exists\":true}}");
    assertThat(writes.get(4).toString()).isEqualTo("{\"delete\":\"" + DOCS + "/users/carol\",\"currentDocument\":"
        + "{\"exists\":true}}");
    assertThat(preview.fields()).containsExactly(
        new ActionPreview.Field("Operation", "5 writes in one commit: Firestore applies all of them or none"),
        new ActionPreview.Field("Writes", "1 create, 2 set, 1 update, 1 delete"),
        new ActionPreview.Field("writes[0]", "create · users/alice · 1 field"),
        new ActionPreview.Field("writes[1]", "set · orders/o-1 · 1 field"),
        new ActionPreview.Field("writes[2]", "set with merge · orders/o-2 · 2 fields"),
        new ActionPreview.Field("writes[3]", "update · users/bob · 1 field"),
        new ActionPreview.Field("writes[4]", "delete · users/carol"));
    assertThat(preview.warnings()).anySatisfy(w -> assertThat(w).contains("refuses the whole batch"))
        .anySatisfy(w -> assertThat(w).contains("no precondition"))
        .anySatisfy(w -> assertThat(w).contains("subcollections"));
    assertThat(preview.summary())
        .isEqualTo("firestore_batch_write on dev-firestore: 5 writes (1 create, 2 set, 1 update, 1 delete)");
    assertThat(preview.target()).isEqualTo("dev-firestore · acme-stage/(default) · 5 documents");
    assertThat(preview.auditFacets()).containsEntry("operation", "batch").containsEntry("writes", "5")
        .containsEntry("collections", "users, orders");
    // prepare reads nothing for a batch: its exact action is the preview.
    assertThat(firestore.prepare(call, cfg, secrets, TestCtx.of()).preview().payload()).isEqualTo(preview.payload());

    assertThatThrownBy(() -> firestore.execute(call, cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(google.api()).isEmpty();

    // The call's own arguments say something else: what runs is the approved body, in one request.
    ToolCall other = call("firestore_batch_write", batch("{\"operation\": \"delete\", \"document\": \"users/bob\"}"));
    ToolResult done = firestore.execute(other, cfg, secrets, TestCtx.of().approved(preview.payload()));
    List<RecordedRequest> sent = google.to(API + ":commit");
    assertThat(sent).hasSize(1);
    assertThat(sent.getFirst().getMethod()).isEqualTo("POST");
    assertThat(sent.getFirst().getBody().utf8()).isEqualTo(preview.text());
    assertThat(done.structuredContent().toString()).isEqualTo("{\"committed\":true,\"writes\":5,\"operations\":"
        + "{\"create\":1,\"set\":2,\"update\":1,\"delete\":1},\"commitTime\":\"" + FakeGoogle.Documents.COMMIT_TIME
        + "\"}");
    assertThat(done.content().getFirst().text()).isEqualTo("Committed 5 writes in one commit (1 create, 2 set, "
        + "1 update, 1 delete) at " + FakeGoogle.Documents.COMMIT_TIME + ".");
    assertThat(docs.names).containsExactlyInAnyOrder(DOCS + "/users/alice", DOCS + "/orders/o-1",
        DOCS + "/orders/o-2", DOCS + "/users/bob");
  }

  @Test
  void everyWriteOfABatchKeepsToTheListAndADocumentComesOnce() {
    String[] list = {"orders", "users/*/invoices"};
    Classification secret = classify("firestore_batch_write", batch(
        "{\"operation\": \"set\", \"document\": \"orders/o-1\", \"fields\": {}}",
        "{\"operation\": \"delete\", \"document\": \"secrets/stripe\"}"), list);
    assertThat(secret.ruleId()).isEqualTo("dev.firestore.collection-not-allowed");
    assertThat(secret.reason()).startsWith("writes[1]: secrets isn't one of the collections agents may use");
    Classification twice = classify("firestore_batch_write", batch(
        "{\"operation\": \"set\", \"document\": \"orders/o-1\", \"fields\": {}}",
        "{\"operation\": \"update\", \"document\": \"users/u/invoices/i-1\", \"fields\": {\"paid\": true}}",
        "{\"operation\": \"delete\", \"document\": \"/orders/o-1\"}"), list);
    assertThat(twice.ruleId()).isEqualTo("dev.firestore.bad-argument");
    assertThat(twice.reason()).isEqualTo("writes[2] writes orders/o-1 again, as writes[0] does: a document may appear "
        + "only once in a batch.");
    for (String args : List.of("{}", "{\"writes\": []}", "{\"writes\": {}}", batch("\"orders/o-1\""),
        batch("{\"operation\": \"upsert\", \"document\": \"orders/o-1\"}"),
        batch("{\"operation\": \"update\", \"document\": \"orders/o-1\"}"),
        batch("{\"operation\": \"create\", \"document\": \"orders/o-1\", \"merge\": true, \"fields\": {\"a\": 1}}"),
        batch("{\"operation\": \"delete\", \"document\": \"orders/o-1\", \"fields\": {\"a\": 1}}"),
        batch("{\"operation\": \"set\", \"document\": \"orders\", \"fields\": {\"a\": 1}}"),
        batch("{\"operation\": \"set\", \"document\": \"orders/o-1\", \"fields\": {\"a\": [[1]]}}"),
        deletes("orders", FirestoreBatch.MAX_WRITES + 1))) {
      Classification c = classify("firestore_batch_write", args, list);
      assertThat(c.kind()).as(args).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(args).isEqualTo("dev.firestore.bad-argument");
    }
    assertThat(classify("firestore_batch_write", batch("{\"operation\": \"upsert\", \"document\": \"orders/o-1\"}"),
        list).reason()).isEqualTo("writes[0]: operation must be create, set, update or delete.");
    Classification hundred = classify("firestore_batch_write", deletes("orders", FirestoreBatch.MAX_WRITES), list);
    assertThat(hundred.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(hundred.facts().path("writes").asInt()).isEqualTo(100);
    // The call's request size bounds the whole batch, though each write alone would fit.
    String half = "{\"operation\": \"set\", \"document\": \"orders/o-%d\", \"fields\": {\"blob\": \""
        + "z".repeat(150 * 1024) + "\"}}";
    assertThat(classify("firestore_write", half.formatted(1), list).kind()).isEqualTo(Classification.Kind.MUTATION);
    Classification large = classify("firestore_batch_write", batch(half.formatted(1), half.formatted(2)), list);
    assertThat(large.ruleId()).isEqualTo("dev.firestore.too-large");
    assertThat(large.reason()).startsWith("The batch is 300 KB, larger than the 256 KB");
    assertThat(google.requests).isEmpty();
  }

  @Test
  void aBatchOfAHundredWritesListsTheFirstOnesAndCountsTheRest() {
    ActionPreview p = firestore.describeAction(call("firestore_batch_write", deletes("orders",
        FirestoreBatch.MAX_WRITES)), config(Env.DEV, "orders"));
    assertThat(p.payload().path("writes")).hasSize(100);
    assertThat(p.fields()).hasSize(2 + FirestoreBatch.SHOWN + 1);
    assertThat(p.fields().get(1)).isEqualTo(new ActionPreview.Field("Writes", "100 delete"));
    assertThat(p.fields().get(2 + FirestoreBatch.SHOWN - 1))
        .isEqualTo(new ActionPreview.Field("writes[24]", "delete · orders/d-24"));
    assertThat(p.fields().getLast()).isEqualTo(new ActionPreview.Field("More", "75 more, writes[25] to writes[99]: "
        + "the request body holds every write"));
    assertThat(p.warnings()).noneSatisfy(w -> assertThat(w).contains("no precondition"));
  }

  @Test
  void aFailedPreconditionNamesItsWriteAndNoWriteApplies() throws Exception {
    FakeGoogle.Documents docs = google.documents(API).with(DOCS + "/users/alice2", DOCS + "/users/bob");
    ConnectionConfig cfg = config(Env.DEV, "users");
    ActionPreview exists = firestore.describeAction(call("firestore_batch_write", batch(
        "{\"operation\": \"delete\", \"document\": \"users/bob\"}",
        "{\"operation\": \"create\", \"document\": \"users/alice\", \"fields\": {}}",
        "{\"operation\": \"create\", \"document\": \"users/alice2\", \"fields\": {}}")), cfg);
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(exists.payload()))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).isEqualTo("Firestore refused the batch at writes[2], the create of "
              + "users/alice2: the document already exists. No write of the batch was applied.");
        });
    assertThat(docs.names).as("all or none").containsExactlyInAnyOrder(DOCS + "/users/alice2", DOCS + "/users/bob");
    ActionPreview missing = firestore.describeAction(call("firestore_batch_write", batch(
        "{\"operation\": \"set\", \"document\": \"users/carol\", \"fields\": {}}",
        "{\"operation\": \"update\", \"document\": \"users/nobody\", \"fields\": {\"a\": 1}}")), cfg);
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(missing.payload()))).hasMessage("Firestore refused the batch at writes[1], the update "
            + "of users/nobody: the document doesn't exist. No write of the batch was applied.");
    assertThat(docs.applied).isEmpty();
    assertThat(docs.names).doesNotContain(DOCS + "/users/carol");

    // A message that names no write of the batch says what Firestore said; other refusals keep their meaning.
    google.on(API + ":commit", r -> FakeGoogle.json(404, "{\"error\": {\"code\": 404, \"message\": \"No document to "
        + "update: somewhere else\", \"status\": \"NOT_FOUND\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(missing.payload()))).hasMessage("Firestore refused the batch: a document it updates or "
            + "deletes doesn't exist (No document to update: somewhere else). No write of the batch was applied.");
    google.on(API + ":commit", r -> FakeGoogle.json(403, "{\"error\": {\"code\": 403, \"message\": \"Missing or "
        + "insufficient permissions.\", \"status\": \"PERMISSION_DENIED\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(missing.payload()))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("roles/datastore.user").endsWith("No write of the batch was applied.");
        });
    google.on(API + ":commit", r -> FakeGoogle.json(400, "{\"error\": {\"code\": 400, \"message\": \"Invalid value "
        + "in " + DOCS + "/users/nobody.\", \"status\": \"INVALID_ARGUMENT\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(missing.payload()))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).startsWith("Firestore refused the batch at writes[1], the update of "
              + "users/nobody. Firestore refused the request: Invalid value in ");
        });
    assertThat(google.to(API + ":commit")).as("one request per approved call").hasSize(5);
  }

  @Test
  void aLostAnswerToABatchIsUnknownAndNeverRetried() {
    ConnectionConfig cfg = config(Env.DEV, "users");
    JsonNode payload = firestore.describeAction(call("firestore_batch_write", batch(
        "{\"operation\": \"set\", \"document\": \"users/a\", \"fields\": {}}",
        "{\"operation\": \"delete\", \"document\": \"users/b\"}")), cfg).payload();
    google.on(API + ":commit", r -> FakeGoogle.json(503, "{\"error\": {\"code\": 503, \"message\": \"The service is "
        + "currently unavailable.\", \"status\": \"UNAVAILABLE\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).contains("all of them or none");
        });
    google.on(API + ":commit", r -> new MockResponse.Builder().onResponseStart(SocketEffect.ShutdownConnection.INSTANCE)
        .build());
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    google.on(API + ":commit", r -> new MockResponse.Builder().onResponseStart(SocketEffect.Stall.INSTANCE).build());
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().timeout(Duration.ofSeconds(2)).approved(payload))).isInstanceOfSatisfying(
            ConnectorException.class, e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    assertThat(google.to(API + ":commit")).as("never retried").hasSize(3);
    // Committed, with an answer cut short: committed all the same.
    google.on(API + ":commit", r -> FakeGoogle.json(200, "{\"commitTime\": "));
    ToolResult done = assertDoesNotThrowExecute(cfg, payload);
    assertThat(done.structuredContent().path("committed").asBoolean()).isTrue();
    assertThat(done.structuredContent().has("commitTime")).isFalse();
    assertThat(done.content().getFirst().text()).isEqualTo("Committed 2 writes in one commit (1 set, 1 delete).");
  }

  private ToolResult assertDoesNotThrowExecute(ConnectionConfig cfg, JsonNode payload) {
    try {
      return firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets, TestCtx.of().approved(payload));
    } catch (ConnectorException e) {
      throw new AssertionError(e);
    }
  }

  @Test
  void anApprovedBatchIsReadBackAndNothingElseRuns() {
    ConnectionConfig cfg = config(Env.DEV, "users");
    ObjectNode good = (ObjectNode) firestore.describeAction(call("firestore_batch_write", batch(
        "{\"operation\": \"set\", \"document\": \"users/a\", \"fields\": {\"n\": 1}}",
        "{\"operation\": \"delete\", \"document\": \"users/b\"}")), cfg).payload();
    ObjectNode duplicate = good.deepCopy();
    ((tools.jackson.databind.node.ArrayNode) duplicate.get("writes")).add(good.at("/writes/0").deepCopy());
    ObjectNode empty = good.deepCopy();
    empty.putArray("writes");
    ObjectNode many = (ObjectNode) firestore.describeAction(call("firestore_batch_write", deletes("users", 100)), cfg)
        .payload().deepCopy();
    ((tools.jackson.databind.node.ArrayNode) many.get("writes")).add(good.at("/writes/0").deepCopy());
    ObjectNode notAWrite = good.deepCopy();
    ((tools.jackson.databind.node.ArrayNode) notAWrite.get("writes")).set(0, JsonNodeFactory.instance.stringNode("x"));
    ObjectNode unconditional = good.deepCopy();
    ((ObjectNode) unconditional.at("/writes/1")).remove("currentDocument");
    List<ObjectNode> tampered = List.of(duplicate, empty, many, notAWrite, unconditional,
        withAt(good, "/writes/1/delete", DOCS.replace("acme-stage", "acme-prod") + "/users/b"),
        withAt(good, "/writes/1/delete", DOCS + "/secrets/b"),
        add(good, "", "transaction"), add(good, "/writes/0", "updateTransforms"),
        withAt(good, "/writes/0/update/fields/n", "plain"));
    for (ObjectNode t : tampered) {
      assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
          TestCtx.of().approved(t))).as(t.toString()).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    // Two writes don't run as firestore_write.
    assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(good))).isInstanceOf(ConnectorException.class);
    assertThat(google.to(API + ":commit")).isEmpty();
  }

  @Test
  void aLostAnswerToAWriteIsUnknownAndRefusalsSayWhatHappened() {
    ConnectionConfig cfg = config(Env.DEV);
    JsonNode payload = firestore.describeAction(call("firestore_write", "{\"operation\": \"create\", \"document\": "
        + "\"users/alice\", \"fields\": {\"a\": 1}}"), cfg).payload();
    google.on(API + ":commit", r -> FakeGoogle.json(503, "{\"error\": {\"code\": 503, \"message\": \"The service is "
        + "currently unavailable.\", \"status\": \"UNAVAILABLE\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    google.on(API + ":commit", r -> new MockResponse.Builder().onResponseStart(SocketEffect.ShutdownConnection.INSTANCE)
        .build());
    assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    int sent = google.to(API + ":commit").size();
    google.on(API + ":commit", r -> FakeGoogle.json(409, "{\"error\": {\"code\": 409, \"message\": \"Document "
        + "already exists: " + DOCS + "/users/alice\", \"status\": \"ALREADY_EXISTS\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("already exists, so nothing changed");
        });
    assertThat(google.to(API + ":commit")).as("never retried").hasSize(sent + 1);
  }

  @Test
  void aStalledReadIsATimeoutAndTheConnectionDescribesItself() {
    google.on(API + ":runQuery", r -> new MockResponse.Builder().onResponseStart(SocketEffect.Stall.INSTANCE).build());
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", "{\"collection\": \"users\"}"),
        config(Env.DEV), secrets, TestCtx.of().timeout(Duration.ofSeconds(2))))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT));
    JsonNode d = firestore.describe(config(Env.DEV, "orders"), secrets, TestCtx.of(), "orders").orElseThrow();
    assertThat(d.path("project").asString()).isEqualTo("acme-stage");
    assertThat(d.path("database").asString()).isEqualTo("(default)");
    assertThat(d.path("collections").toString()).isEqualTo("[\"orders\"]");
    assertThat(d.path("collection").asString()).contains("firestore_query");
  }

  @Test
  void firestoresRefusalsSayWhatToDo() {
    ConnectionConfig cfg = config(Env.DEV);
    google.on(API + ":batchGet", r -> FakeGoogle.json(403, "{\"error\": {\"code\": 403, \"message\": \"Missing or "
        + "insufficient permissions.\", \"status\": \"PERMISSION_DENIED\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_get_document", "{\"document\": \"users/a\"}"), cfg,
        secrets, TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("insufficient permissions", "roles/datastore.viewer"));
    google.on(API + ":batchGet", r -> FakeGoogle.json(403, """
        {"error": {"code": 403, "message": "Cloud Firestore API has not been used in project 987",
         "status": "PERMISSION_DENIED", "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo",
         "reason": "SERVICE_DISABLED", "metadata": {"consumer": "projects/987",
         "service": "firestore.googleapis.com"}}]}}"""));
    assertThatThrownBy(() -> firestore.execute(call("firestore_get_document", "{\"document\": \"users/a\"}"), cfg,
        secrets, TestCtx.of())).hasMessageContaining("gcloud services enable firestore.googleapis.com "
            + "--project=987");
    google.on(API + ":runQuery", r -> FakeGoogle.json(400, "[{\"error\": {\"code\": 400, \"message\": \"The query "
        + "requires an index. You can create it here: https://console.firebase.google.com/project/acme/indexes\", "
        + "\"status\": \"FAILED_PRECONDITION\"}}]"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", "{\"collection\": \"users\", \"where\": "
        + "[{\"field\": \"a\", \"op\": \"==\", \"value\": 1}], \"orderBy\": [{\"field\": \"b\"}]}"), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("requires an index", "console.firebase.google.com");
        });
    google.on(API + ":runQuery", r -> FakeGoogle.json(200, "[{\"error\": {\"code\": 400, \"message\": \"Invalid "
        + "query.\", \"status\": \"INVALID_ARGUMENT\"}}]"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", "{\"collection\": \"users\"}"), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    google.on(API + ":listCollectionIds", r -> FakeGoogle.json(401, "{\"error\": {\"code\": 401, \"message\": "
        + "\"Request had invalid authentication credentials.\", \"status\": \"UNAUTHENTICATED\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_list_collections", "{}"), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE);
          assertThat(e.getMessage()).contains("gcloud auth application-default login");
        });
  }

  // ── Credentials and Test connection ─────────────────────────────────────────────────────────────────────────

  @Test
  void testConnectionNamesThePersonSignedInAndWarnsOnProd() {
    google.on(API + ":listCollectionIds", r -> FakeGoogle.json(200, "{\"collectionIds\": [\"orders\", \"users\"]}"));
    TestResult r = firestore.test(config(Env.PROD), secrets, TestCtx.of().env(Env.PROD));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("alice@example.com");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("identity", "collections");
    assertThat(r.checks().get(0).detail()).isEqualTo("Signed in as alice@example.com");
    assertThat(r.checks().get(1).detail()).isEqualTo("2 collections at the root that agents may use: orders, users");
    assertThat(r.hints()).anySatisfy(h -> {
      assertThat(h.code()).isEqualTo("firestore.long-lived-credentials");
      assertThat(h.severity()).isEqualTo(TestResult.Severity.WARNING);
      assertThat(h.text()).contains("your own Google sign-in");
    });
    RecordedRequest info = google.to("/tokeninfo").getFirst();
    assertThat(info.getMethod()).isEqualTo("POST");
    assertThat(info.getHeaders().get("Authorization")).isEqualTo("Bearer " + google.userToken);
    assertThat(info.getUrl().query()).as("the token never in a URL").isNull();
    assertThat(r.metadataUpdate().path("project").asString()).isEqualTo("acme-stage");
    assertThat(FakeGoogle.body(google.to(API + ":listCollectionIds").getFirst()).path("pageSize").asInt())
        .isEqualTo(FirestoreConnector.PROBE);
  }

  @Test
  void anImpersonatedTokenOrAKeysTokenIsLimitedToDatastore() throws Exception {
    google.on(API + ":listCollectionIds", r -> FakeGoogle.json(200, "{}"));
    TestResult impersonated = firestore.test(configWith(Env.PROD, "{\"source\": \"adc\", \"impersonate\": \""
        + FakeGoogle.SA + "\", \"lifetimeSeconds\": 600}"), secrets, TestCtx.of().env(Env.PROD));
    assertThat(impersonated.ok()).as(String.valueOf(impersonated.error())).isTrue();
    assertThat(impersonated.identity()).isEqualTo(FakeGoogle.SA);
    assertThat(impersonated.checks().getFirst().detail()).isEqualTo("Impersonates " + FakeGoogle.SA + " for 10 min");
    assertThat(impersonated.hints()).noneSatisfy(h -> assertThat(h.code())
        .isEqualTo("firestore.long-lived-credentials"));
    JsonNode iam = FakeGoogle.body(google.requests.stream().filter(q -> q.getUrl().encodedPath()
        .endsWith(":generateAccessToken")).findFirst().orElseThrow());
    assertThat(iam.path("scope").toString()).isEqualTo("[\"https://www.googleapis.com/auth/datastore\"]");
    assertThat(iam.path("lifetime").asString()).isEqualTo("600s");
    assertThat(google.to(API + ":listCollectionIds").getLast().getHeaders().get("Authorization"))
        .isEqualTo("Bearer " + google.impersonatedToken);

    TestSecrets key = new TestSecrets().with("/credentials/serviceAccountKey", FakeGoogle.serviceAccountKey());
    TestResult withKey = firestore.test(configWith(Env.DEV, "{\"source\": \"serviceAccountKey\"}"), key, TestCtx.of());
    assertThat(withKey.identity()).isEqualTo(FakeGoogle.KEY_SA);
    RecordedRequest token = google.requests.stream().filter(q -> q.getUrl().encodedPath().equals("/token")
        && q.getBody().utf8().contains("jwt-bearer")).findFirst().orElseThrow();
    assertThat(FakeGoogle.assertion(token).path("scope").asString())
        .isEqualTo("https://www.googleapis.com/auth/datastore");
    assertThat(withKey.hints()).extracting(TestResult.Hint::code).contains("firestore.no-collections");
  }

  @Test
  void aTestApiWithoutTestTokensGetsNoToken() {
    try (CloudCredentials real = new CloudCredentials(google.endpoints(false), Clock.systemUTC());
        FirestoreConnector c = new FirestoreConnector(real)) {
      assertThatThrownBy(() -> c.execute(call("firestore_get_document", "{\"document\": \"users/alice\"}"),
          config(Env.DEV), secrets, TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).contains("only to Google's own hosts");
          });
      assertThat(c.test(config(Env.DEV), secrets, TestCtx.of()).error().code()).isEqualTo("firestore.credentials");
    }
    assertThat(google.requests).isEmpty();
  }

  @Test
  void anIncompleteConnectionIsRefusedWithoutAnyRequest() {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", "Not A Project");
    c.putObject("credentials").put("source", "adc");
    ConnectionConfig broken = new ConnectionConfig("conn-x", "x", "firestore", Env.DEV, 1, c, Set.of(), null);
    assertThat(firestore.classify(call("firestore_list_collections", "{}"), broken, policy(Env.DEV)).ruleId())
        .isEqualTo("dev.firestore.bad-config");
    assertThat(firestore.test(broken, secrets, TestCtx.of()).error().code()).isEqualTo("firestore.settings");
    ObjectNode badList = (ObjectNode) config(Env.DEV).config().deepCopy();
    badList.putArray("collections").add("users#x");
    assertThat(firestore.test(new ConnectionConfig("conn-y", "y", "firestore", Env.DEV, 1, badList, Set.of(), null),
        secrets, TestCtx.of()).error().code()).isEqualTo("firestore.settings");
    assertThat(firestore.health(broken, secrets, TestCtx.of()).state()).isEqualTo(HealthResult.State.UNREACHABLE);
    assertThat(google.requests).isEmpty();
  }

  @Test
  void aWriteLargerThanARequestMayBeIsRefused() {
    String fields = "{\"blob\": \"" + "z".repeat(300 * 1024) + "\"}";
    Classification c = firestore.classify(call("firestore_write", "{\"operation\": \"create\", \"document\": "
        + "\"users/alice\", \"fields\": " + fields + "}"), config(Env.DEV), policy(Env.DEV));
    assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).isEqualTo("dev.firestore.too-large");
  }
}
