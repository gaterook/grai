package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.groups.Tuple.tuple;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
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
 * The Realtime Database connector against Firebase's real Realtime Database emulator, through the emulator setting:
 * Test connection, rtdb_get (shallow, queries, values), approved sets, updates, pushes and deletes, the namespace taken
 * from Database URL, the suggestions, and the admin token past rules that deny everything. The emulator runs from
 * firebase-tools' cached jar ({@code GW_RTDB_EMULATOR_JAR} names another); without it the class is skipped. Databases
 * are {@code demo-…}, one namespace per test so that none sees another's data. Google is a fake on loopback here, and
 * the test checks it hears nothing.
 */
class RtdbEmulatorIT {

  static final String NAME = "Realtime Database emulator";
  static final String VARIABLE = "GW_RTDB_EMULATOR_JAR";
  static final String JAR = "firebase-database-emulator-v4.11.2.jar";
  private static final AtomicInteger CALLS = new AtomicInteger();
  private static EmulatorProcess emulator;

  @TempDir
  Path home;

  private FakeGoogle google;
  private RtdbConnector rtdb;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeAll
  static void startEmulator() throws Exception {
    emulator = EmulatorProcess.start(NAME, VARIABLE, JAR, List.of("-Duser.language=en"),
        List.of("--host", "127.0.0.1", "--port", "%d"), "/.json?ns=demo-gr-ready");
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
    rtdb = new RtdbConnector(google.cloud, new CloudLocal(new CloudEndpoints(null, null, home.resolve("no-adc.json"),
        null, null, null), Map.<String, String>of()::get, home));
  }

  @AfterEach
  void stop() {
    if (google == null) {
      return;
    }
    rtdb.close();
    try {
      assertThat(google.requests).as("Google hears nothing of a connection to the emulator").isEmpty();
    } finally {
      google.close();
    }
  }

  /** A connection to the database {@code name} ({@code https://<name>.firebaseio.com}) on the emulator. */
  private static ConnectionConfig config(String name, String... paths) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("databaseUrl", "https://" + name + ".firebaseio.com");
    c.putObject("credentials").put("source", "adc");
    if (paths.length > 0) {
      var list = c.putArray("paths");
      for (String p : paths) {
        list.add(p);
      }
    }
    c.putObject("advanced").put("emulator", emulator.url());
    return new ConnectionConfig("conn-" + name, "dev-rtdb", "firebase-rtdb", Env.DEV, 1, c, Set.of(), null);
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_rtdbit_" + CALLS.incrementAndGet(), tool, "dev-rtdb",
        (ObjectNode) TestCtx.JSON.readTree(args), null);
  }

  private JsonNode get(ConnectionConfig cfg, String args) throws ConnectorException {
    return rtdb.execute(call("rtdb_get", args), cfg, secrets, TestCtx.of()).structuredContent();
  }

  /** Previews a write as the approval shows it, then runs what was approved. */
  private ToolResult approve(ConnectionConfig cfg, String args) throws ConnectorException {
    ActionPreview preview = rtdb.describeAction(call("rtdb_write", args), cfg);
    assertThat(preview.text()).contains(" " + emulator.url() + "/").contains(".json?ns=")
        .contains("\nAuthorization: Bearer owner\n");
    return rtdb.execute(call("rtdb_write", "{}"), cfg, secrets, TestCtx.of().approved(preview.payload()));
  }

  @Test
  void setsUpdatesPushesDeletesAndReadsRunOnTheEmulator() throws Exception {
    ConnectionConfig cfg = config("demo-gr-default-rtdb");
    TestResult empty = rtdb.test(cfg, secrets, TestCtx.of());
    assertThat(empty.ok()).as(String.valueOf(empty.error())).isTrue();
    assertThat(empty.serverVersion()).isEqualTo("Realtime Database emulator · 127.0.0.1:" + emulator.port
        + " · demo-gr-default-rtdb");
    assertThat(empty.checks()).extracting(TestResult.Check::name, TestResult.Check::detail)
        .containsExactly(tuple("emulator", "The Realtime Database emulator at 127.0.0.1:" + emulator.port
            + " answered for namespace demo-gr-default-rtdb: no Google sign-in, nothing goes to Google"),
            tuple("data", "The database is empty"));

    assertThat(approve(cfg, "{\"operation\": \"set\", \"path\": \"/users/alice\", \"value\": {\"name\": \"Alice\", "
        + "\"score\": 3, \"seen\": {\".sv\": \"timestamp\"}}}").content().getFirst().text())
        .isEqualTo("Set /users/alice.");
    approve(cfg, "{\"operation\": \"set\", \"path\": \"/users/bob\", \"value\": {\"name\": \"Bob\", \"score\": 5}}");
    assertThat(approve(cfg, "{\"operation\": \"update\", \"path\": \"/users/alice\", \"value\": {\"profile/city\": "
        + "\"Berlin\", \"score\": null}}").content().getFirst().text())
        .isEqualTo("Updated 2 children of /users/alice.");

    ToolResult pushed = approve(cfg, "{\"operation\": \"push\", \"path\": \"/messages\", \"value\": {\"t\": "
        + "\"hi\"}}");
    String key = pushed.structuredContent().path("key").asString();
    assertThat(key).startsWith("-");
    assertThat(pushed.structuredContent().path("child").asString()).isEqualTo("/messages/" + key);
    assertThat(get(cfg, "{\"path\": \"/messages/" + key + "/t\"}").path("value").asString()).isEqualTo("hi");

    JsonNode root = get(cfg, "{}");
    assertThat(root.path("shallow").asBoolean()).isTrue();
    assertThat(root.path("value").propertyNames()).containsExactlyInAnyOrder("messages", "users");
    JsonNode alice = get(cfg, "{\"path\": \"/users/alice\"}").path("value");
    assertThat(alice.path("name").asString()).isEqualTo("Alice");
    assertThat(alice.at("/profile/city").asString()).isEqualTo("Berlin");
    assertThat(alice.has("score")).as("null removed it").isFalse();
    assertThat(alice.path("seen").isIntegralNumber()).as("the server value became a timestamp").isTrue();
    JsonNode first = get(cfg, "{\"path\": \"/users\", \"orderBy\": \"$key\", \"limitToFirst\": 1}").path("value");
    assertThat(first.propertyNames()).containsExactly("alice");
    JsonNode keys = get(cfg, "{\"path\": \"/users\", \"shallow\": true}").path("value");
    assertThat(keys.propertyNames()).containsExactlyInAnyOrder("alice", "bob");
    assertThat(keys.path("alice").asBoolean()).as("keys only").isTrue();

    assertThat(approve(cfg, "{\"operation\": \"delete\", \"path\": \"/users/alice\"}").content().getFirst().text())
        .isEqualTo("Deleted /users/alice.");
    assertThat(rtdb.execute(call("rtdb_get", "{\"path\": \"/users/alice\"}"), cfg, secrets, TestCtx.of()).content()
        .getFirst().text()).isEqualTo("No data at /users/alice.");

    TestResult listed = rtdb.test(config("demo-gr-default-rtdb", "messages"), secrets, TestCtx.of());
    assertThat(listed.checks().getLast().detail()).isEqualTo("1 top-level path agents may use: messages");
    assertThat(rtdb.health(cfg, secrets, TestCtx.of()).state()).isNotEqualTo(HealthResult.State.UNREACHABLE);
  }

  @Test
  void theNamespaceIsTheDatabaseUrlsFirstLabelAndTheListHoldsThere() throws Exception {
    ConnectionConfig one = config("demo-gr-one");
    ConnectionConfig two = config("demo-gr-two");
    approve(one, "{\"operation\": \"set\", \"path\": \"/only-in-one\", \"value\": true}");
    assertThat(get(one, "{\"path\": \"/only-in-one\"}").path("value").asBoolean()).isTrue();
    assertThat(get(two, "{\"path\": \"/only-in-one\"}").path("value").isNull()).as("another namespace").isTrue();
    // A regional URL names its namespace the same way.
    ObjectNode regional = (ObjectNode) one.config().deepCopy();
    regional.put("databaseUrl", "https://demo-gr-one.europe-west1.firebasedatabase.app");
    assertThat(get(new ConnectionConfig("conn-regional", "dev-rtdb", "firebase-rtdb", Env.DEV, 1, regional, Set.of(),
        null), "{\"path\": \"/only-in-one\"}").path("value").asBoolean()).isTrue();

    approve(one, "{\"operation\": \"set\", \"path\": \"/secrets\", \"value\": {\"k\": \"v\"}}");
    ConnectionConfig limited = config("demo-gr-one", "only-*");
    assertThat(get(limited, "{\"path\": \"/\"}").path("value").toString()).isEqualTo("{\"only-in-one\":true}");
    assertThatThrownBy(() -> get(limited, "{\"path\": \"/secrets\"}")).isInstanceOfSatisfying(
        ConnectorException.class, e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));

    Suggestions s = rtdb.suggest(new ConnectionConfig("draft", "draft", "firebase-rtdb", Env.DEV, 0, one.config(),
        Set.of(), null), secrets, TestCtx.of(), Suggestions.Scope.SERVICE);
    assertThat(s.fields().get("/paths").options()).extracting(Suggestions.Option::value)
        .containsExactlyInAnyOrder("only-in-one", "secrets");
    assertThat(s.notes()).containsExactly("2 top-level paths in namespace demo-gr-one in the Realtime Database "
        + "emulator at 127.0.0.1:" + emulator.port + ": choose the ones agents may use, or leave Paths empty for the "
        + "whole database.");
  }

  @Test
  void anOrderByAChildWithoutAnIndexIsTheEmulatorsRefusal() throws Exception {
    ConnectionConfig cfg = config("demo-gr-index");
    approve(cfg, "{\"operation\": \"set\", \"path\": \"/scores\", \"value\": {\"a\": {\"n\": 1}, \"b\": {\"n\": 2}}}");
    assertThatThrownBy(() -> get(cfg, "{\"path\": \"/scores\", \"orderBy\": \"n\", \"limitToFirst\": 1}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).startsWith("The Realtime Database emulator at 127.0.0.1:" + emulator.port);
        });
  }

  @Test
  void theAdminTokenGoesPastRulesThatDenyEverything() throws Exception {
    String namespace = "demo-gr-rules";
    try (HttpClient http = HttpClient.newHttpClient()) {
      HttpResponse<String> loaded = http.send(HttpRequest.newBuilder(URI.create(emulator.url()
              + "/.settings/rules.json?ns=" + namespace)).header("Authorization", "Bearer owner")
          .PUT(HttpRequest.BodyPublishers.ofString("{\"rules\": {\".read\": false, \".write\": false}}")).build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(loaded.statusCode()).as(loaded.body()).isEqualTo(200);
      // The rules hold for a request without the admin token.
      HttpResponse<String> denied = http.send(HttpRequest.newBuilder(URI.create(emulator.url() + "/users.json?ns="
          + namespace)).build(), HttpResponse.BodyHandlers.ofString());
      assertThat(denied.statusCode()).as(denied.body()).isEqualTo(401);
    }
    ConnectionConfig cfg = config(namespace);
    approve(cfg, "{\"operation\": \"set\", \"path\": \"/users/alice\", \"value\": {\"name\": \"Alice\"}}");
    assertThat(get(cfg, "{\"path\": \"/users/alice/name\"}").path("value").asString()).isEqualTo("Alice");
  }
}
