package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;
import static org.assertj.core.groups.Tuple.tuple;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.cloudauth.CloudLocal;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The Firestore connector against Google's real Cloud Firestore emulator, through the emulator setting: Test
 * connection, the reads (documents, queries with their cursors, collection groups, listings, counts with sums and
 * averages) and approved writes and batches, preconditions and atomic refusals as the emulator itself decides them, the
 * suggestions, and the admin token past rules that deny everything. The emulator runs from firebase-tools' cached jar
 * ({@code GW_FIRESTORE_EMULATOR_JAR} names another); without it the class is skipped. Projects are {@code demo-…}, the
 * emulators' offline demo projects, one per test so that none sees another's data. Google is a fake on loopback here,
 * and the test checks it hears nothing.
 */
class FirestoreEmulatorIT {

  static final String NAME = "Firestore emulator";
  static final String VARIABLE = "GW_FIRESTORE_EMULATOR_JAR";
  static final String JAR = "cloud-firestore-emulator-v1.22.0.jar";
  private static final AtomicInteger CALLS = new AtomicInteger();
  private static EmulatorProcess emulator;

  @TempDir
  Path home;

  private FakeGoogle google;
  private FirestoreConnector firestore;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeAll
  static void startEmulator() throws Exception {
    emulator = EmulatorProcess.start(NAME, VARIABLE, JAR, List.of(), List.of("--host=127.0.0.1", "--port=%d"), "/");
  }

  @AfterAll
  static void stopEmulator() throws InterruptedException {
    if (emulator != null) {
      emulator.close();
    }
  }

  @BeforeEach
  void start() throws Exception {
    EmulatorProcess.skipIfMissing(emulator, NAME, VARIABLE, JAR);
    google = new FakeGoogle();
    // This computer's own gcloud files stay out of it: a home of the test's, without a Google sign-in.
    firestore = new FirestoreConnector(google.cloud, new CloudLocal(new CloudEndpoints(null, null,
        home.resolve("no-adc.json"), null, null, null), Map.<String, String>of()::get, home));
  }

  @AfterEach
  void stop() {
    if (google == null) {
      return;
    }
    firestore.close();
    try {
      assertThat(google.requests).as("Google hears nothing of a connection to the emulator").isEmpty();
    } finally {
      google.close();
    }
  }

  private static ConnectionConfig config(String project, String... collections) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", project);
    c.putObject("credentials").put("source", "adc");
    if (collections.length > 0) {
      var list = c.putArray("collections");
      for (String col : collections) {
        list.add(col);
      }
    }
    c.putObject("advanced").put("emulator", emulator.url());
    return new ConnectionConfig("conn-" + project, "dev-firestore", "firestore", Env.DEV, 1, c, Set.of(), null);
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_fsit_" + CALLS.incrementAndGet(), tool, "dev-firestore",
        (ObjectNode) TestCtx.JSON.readTree(args), null);
  }

  /** Runs a read. */
  private ToolResult read(ConnectionConfig cfg, String tool, String args) throws ConnectorException {
    return firestore.execute(call(tool, args), cfg, secrets, TestCtx.of());
  }

  /** Previews a change as the approval shows it, then runs what was approved. */
  private ToolResult approve(ConnectionConfig cfg, String tool, String args) throws ConnectorException {
    ActionPreview preview = firestore.describeAction(call(tool, args), cfg);
    assertThat(preview.target()).startsWith("dev-firestore · Firestore emulator at 127.0.0.1:" + emulator.port + " · ");
    return firestore.execute(call(tool, "{}"), cfg, secrets, TestCtx.of().approved(preview.payload()));
  }

  @Test
  void writesBatchesQueriesAndCountsRunOnTheEmulator() throws Exception {
    ConnectionConfig cfg = config("demo-gr-firestore");
    TestResult empty = firestore.test(cfg, secrets, TestCtx.of());
    assertThat(empty.ok()).as(String.valueOf(empty.error())).isTrue();
    assertThat(empty.serverVersion()).isEqualTo("Firestore emulator · 127.0.0.1:" + emulator.port
        + " · demo-gr-firestore/(default)");
    assertThat(empty.checks()).extracting(TestResult.Check::name, TestResult.Check::ok)
        .containsExactly(tuple("emulator", true), tuple("collections", true));
    assertThat(empty.hints()).extracting(TestResult.Hint::code).containsExactly("firestore.emulator",
        "firestore.no-collections");

    assertThat(approve(cfg, "firestore_write", "{\"operation\": \"create\", \"document\": \"users/alice\", "
        + "\"fields\": {\"name\": \"Alice\", \"score\": 3, \"since\": {\"timestampValue\": \"2026-01-02T03:04:05Z\"}}}")
        .content().getFirst().text()).isEqualTo("Created users/alice.");
    // The emulator itself refuses a second create: the precondition travels with the write.
    assertThatThrownBy(() -> approve(cfg, "firestore_write", "{\"operation\": \"create\", \"document\": "
        + "\"users/alice\", \"fields\": {\"name\": \"Again\"}}")).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).isEqualTo("The document already exists, so nothing changed."));

    ToolResult batch = approve(cfg, "firestore_batch_write", "{\"writes\": [{\"operation\": \"create\", "
        + "\"document\": \"users/bob\", \"fields\": {\"name\": \"Bob\", \"score\": 5}}, {\"operation\": \"set\", "
        + "\"document\": \"users/carol\", \"fields\": {\"name\": \"Carol\", \"score\": 7}}, {\"operation\": "
        + "\"update\", \"document\": \"users/alice\", \"fields\": {\"score\": 4}}, {\"operation\": \"create\", "
        + "\"document\": \"users/alice/orders/o-1\", \"fields\": {\"total\": 12.5}}]}");
    assertThat(batch.structuredContent().path("writes").asInt()).isEqualTo(4);
    assertThat(batch.structuredContent().path("commitTime").asString()).isNotBlank();
    // One failed precondition refuses the whole batch: the create before it isn't applied either.
    assertThatThrownBy(() -> approve(cfg, "firestore_batch_write", "{\"writes\": [{\"operation\": \"create\", "
        + "\"document\": \"users/dave\", \"fields\": {\"name\": \"Dave\"}}, {\"operation\": \"update\", \"document\": "
        + "\"users/zed\", \"fields\": {\"name\": \"Zed\"}}]}")).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.getMessage()).startsWith("The Firestore emulator at 127.0.0.1:" + emulator.port + " refused "
              + "the batch").endsWith("No write of the batch was applied.");
        });
    assertThat(read(cfg, "firestore_get_document", "{\"document\": \"users/dave\"}").structuredContent()
        .path("found").asBoolean(true)).isFalse();

    // A set reads, from the emulator, whether its document exists before anyone approves it.
    PreparedAction set = firestore.prepare(call("firestore_write", "{\"operation\": \"set\", \"document\": "
        + "\"users/bob\", \"merge\": true, \"fields\": {\"team\": \"red\"}}"), cfg, secrets, TestCtx.of());
    assertThat(set.preview().fields()).extracting(ActionPreview.Field::label, ActionPreview.Field::value)
        .contains(tuple("Exists now", "Yes, read when this request was made"));
    firestore.execute(call("firestore_write", "{}"), cfg, secrets, TestCtx.of().approved(set.preview().payload()));

    JsonNode bob = read(cfg, "firestore_get_document", "{\"document\": \"users/bob\"}").structuredContent();
    assertThat(bob.at("/document/fields/name").asString()).isEqualTo("Bob");
    assertThat(bob.at("/document/fields/team").asString()).as("merge kept the other fields").isEqualTo("red");
    JsonNode alice = read(cfg, "firestore_get_document", "{\"document\": \"users/alice\"}").structuredContent();
    assertThat(alice.at("/document/fields/score").asInt()).isEqualTo(4);
    assertThat(alice.at("/document/fields/since").asString()).isEqualTo("2026-01-02T03:04:05Z");

    // A query pages after the last document shown, with the cursor sealed for this connection and the emulator.
    String query = "{\"collection\": \"users\", \"where\": [{\"field\": \"score\", \"op\": \">=\", \"value\": 4}], "
        + "\"orderBy\": [{\"field\": \"score\", \"direction\": \"desc\"}], \"limit\": 2}";
    TestCtx ctx = TestCtx.of();
    ToolResult page = firestore.execute(call("firestore_query", query), cfg, secrets, ctx);
    List<String> ids = new ArrayList<>();
    page.structuredContent().path("documents").forEach(d -> ids.add(d.path("id").asString()));
    String cursor = page.structuredContent().path("nextCursor").asString();
    assertThat(cursor).startsWith("fs1.");
    ObjectNode next = (ObjectNode) TestCtx.JSON.readTree(query);
    next.put("cursor", cursor);
    ToolResult rest = firestore.execute(call("firestore_query", next.toString()), cfg, secrets, ctx.next());
    rest.structuredContent().path("documents").forEach(d -> ids.add(d.path("id").asString()));
    assertThat(ids).containsExactly("carol", "bob", "alice");
    assertThat(rest.structuredContent().has("nextCursor")).isFalse();

    JsonNode group = read(cfg, "firestore_query", "{\"collectionGroup\": \"orders\"}").structuredContent();
    assertThat(group.at("/documents/0/path").asString()).isEqualTo("users/alice/orders/o-1");
    assertThat(group.at("/documents/0/fields/total").asDouble()).isEqualTo(12.5);

    JsonNode counted = read(cfg, "firestore_count", "{\"collection\": \"users\", \"aggregations\": [{\"op\": "
        + "\"count\"}, {\"op\": \"sum\", \"field\": \"score\"}, {\"op\": \"avg\", \"field\": \"score\"}]}")
        .structuredContent();
    assertThat(counted.at("/aggregations/0/value").asInt()).isEqualTo(3);
    assertThat(counted.at("/aggregations/0/atLeast").asBoolean(true)).isFalse();
    assertThat(counted.at("/aggregations/1/value").asInt()).isEqualTo(16);
    assertThat(counted.at("/aggregations/2/value").asDouble()).isCloseTo(16.0 / 3, within(1e-9));
    assertThat(read(cfg, "firestore_count", "{\"collection\": \"users\", \"aggregations\": [{\"op\": \"count\", "
        + "\"upTo\": 2}]}").structuredContent().at("/aggregations/0/atLeast").asBoolean()).isTrue();

    assertThat(read(cfg, "firestore_list_collections", "{}").content().getFirst().text()).isEqualTo("1 collection at "
        + "the root of demo-gr-firestore/(default) in the Firestore emulator at 127.0.0.1:" + emulator.port
        + ": users");
    assertThat(read(cfg, "firestore_list_collections", "{\"parent\": \"users/alice\"}").structuredContent()
        .path("collections").toString()).isEqualTo("[\"orders\"]");

    assertThat(approve(cfg, "firestore_write", "{\"operation\": \"delete\", \"document\": \"users/carol\"}")
        .content().getFirst().text()).isEqualTo("Deleted users/carol.");
    assertThatThrownBy(() -> approve(cfg, "firestore_write", "{\"operation\": \"delete\", \"document\": "
        + "\"users/carol\"}")).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).startsWith("The document doesn't exist, so nothing changed"));

    TestResult full = firestore.test(cfg, secrets, TestCtx.of());
    assertThat(full.checks().get(1).detail()).isEqualTo("1 collection at the root that agents may use: users");
    assertThat(firestore.health(cfg, secrets, TestCtx.of()).state()).isNotEqualTo(HealthResult.State.UNREACHABLE);
  }

  @Test
  void theCollectionListHoldsOnTheEmulatorToo() throws Exception {
    ConnectionConfig all = config("demo-gr-list");
    approve(all, "firestore_batch_write", "{\"writes\": [{\"operation\": \"create\", \"document\": \"orders/o-1\", "
        + "\"fields\": {\"total\": 1}}, {\"operation\": \"create\", \"document\": \"secrets/s-1\", \"fields\": "
        + "{\"key\": \"x\"}}]}");
    ConnectionConfig orders = config("demo-gr-list", "orders");
    assertThat(read(orders, "firestore_list_collections", "{}").structuredContent().path("collections").toString())
        .isEqualTo("[\"orders\"]");
    assertThatThrownBy(() -> read(orders, "firestore_get_document", "{\"document\": \"secrets/s-1\"}"))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    Suggestions s = firestore.suggest(new ConnectionConfig("draft", "draft", "firestore", Env.DEV, 0, all.config(),
        Set.of(), null), secrets, TestCtx.of(), Suggestions.Scope.SERVICE);
    assertThat(s.fields().get("/collections").options()).extracting(Suggestions.Option::value)
        .containsExactlyInAnyOrder("orders", "secrets");
  }

  @Test
  void theAdminTokenGoesPastRulesThatDenyEverything() throws Exception {
    String project = "demo-gr-rules";
    String rules = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n"
        + "    match /{document=**} {\n      allow read, write: if false;\n    }\n  }\n}\n";
    ObjectNode body = TestCtx.JSON.createObjectNode();
    body.putObject("rules").putArray("files").addObject().put("name", "firestore.rules").put("content", rules);
    try (HttpClient http = HttpClient.newHttpClient()) {
      HttpResponse<String> loaded = http.send(HttpRequest.newBuilder(URI.create(emulator.url()
              + "/emulator/v1/projects/" + project + ":securityRules"))
          .PUT(HttpRequest.BodyPublishers.ofString(body.toString())).header("Content-Type", "application/json")
          .build(), HttpResponse.BodyHandlers.ofString());
      assertThat(loaded.statusCode()).as(loaded.body()).isEqualTo(200);
      // The rules hold for a request without the admin token.
      HttpResponse<String> denied = http.send(HttpRequest.newBuilder(URI.create(emulator.url() + "/v1/projects/"
              + project + "/databases/(default)/documents:batchGet"))
          .POST(HttpRequest.BodyPublishers.ofString("{\"documents\": [\"projects/" + project + "/databases/(default)/"
              + "documents/users/alice\"]}")).header("Content-Type", "application/json").build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(denied.statusCode()).as(denied.body()).isEqualTo(403);
    }
    ConnectionConfig cfg = config(project);
    assertThat(approve(cfg, "firestore_write", "{\"operation\": \"create\", \"document\": \"users/alice\", "
        + "\"fields\": {\"name\": \"Alice\"}}").content().getFirst().text()).isEqualTo("Created users/alice.");
    assertThat(read(cfg, "firestore_get_document", "{\"document\": \"users/alice\"}").structuredContent()
        .at("/document/fields/name").asString()).isEqualTo("Alice");
  }
}
