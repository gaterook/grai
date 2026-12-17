package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.groups.Tuple.tuple;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.cloudauth.CloudLocal;
import com.gaterook.connectors.cloudauth.GoogleLocal;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import mockwebserver3.MockResponse;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A dev connection's Realtime Database emulator: only on dev, only a loopback address; every request goes to it in the
 * database's namespace ({@code ?ns=}, the first label of Database URL) with the emulators' admin token, and Google
 * hears of none of them, sign-in, impersonation, token information and the management API included. Two fakes on
 * loopback: Google, which a stray request would reach, and the emulator, which answers as the database's REST API. No
 * real emulator runs here (RtdbEmulatorIT runs one).
 */
class RtdbEmulatorTest {

  private static final String URL = "https://acme-default-rtdb.firebaseio.com";
  private static final String NS = "ns=acme-default-rtdb";
  private static final AtomicInteger CALLS = new AtomicInteger();

  @TempDir
  Path home;

  private FakeGoogle google;
  private FakeGoogle emulator;
  private RtdbConnector rtdb;
  private final TestSecrets secrets = new TestSecrets();

  @BeforeEach
  void start() throws IOException {
    google = new FakeGoogle();
    emulator = new FakeGoogle();
    // A computer without a Google sign-in, and gcloud working in demo-acme: an emulator needs no sign-in.
    Path gcloud = Files.createDirectories(home.resolve(".config/gcloud/configurations"));
    Files.writeString(home.resolve(".config/gcloud/active_config"), "default\n");
    Files.writeString(gcloud.resolve("config_default"), "[core]\nproject = demo-acme\n");
    CloudLocal local = new CloudLocal(new CloudEndpoints(null, null, home.resolve("no-adc.json"), null, null, null),
        Map.<String, String>of()::get, home);
    rtdb = new RtdbConnector(google.cloud, local);
  }

  @AfterEach
  void stop() {
    rtdb.close();
    emulator.close();
    google.close();
  }

  private String at() {
    return emulator.base();
  }

  private String address() {
    return at().substring("http://".length());
  }

  /** A connection that would impersonate a service account on Google: with an emulator, nothing of it is used. */
  private static ConnectionConfig config(Env env, String url, String emulatorUrl, String... paths) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("databaseUrl", url);
    c.putObject("credentials").put("source", "adc").put("impersonate", FakeGoogle.SA);
    if (paths.length > 0) {
      var list = c.putArray("paths");
      for (String p : paths) {
        list.add(p);
      }
    }
    if (emulatorUrl != null) {
      c.putObject("advanced").put("emulator", emulatorUrl);
    }
    return new ConnectionConfig("conn-rtdb-emu", "dev-rtdb", "firebase-rtdb", env, 1, c,
        Set.of("/credentials/serviceAccountKey"), null);
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_rtdbe_" + CALLS.incrementAndGet(), tool, "dev-rtdb",
        (ObjectNode) TestCtx.JSON.readTree(args), null);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".firebase-rtdb", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private void assertEveryRequestCarriesTheAdminTokenAloneInTheNamespace() {
    assertThat(emulator.requests).isNotEmpty().allSatisfy(r -> {
      assertThat(r.getHeaders().values("Authorization")).containsExactly("Bearer owner");
      assertThat(r.getHeaders().get("x-goog-user-project")).isNull();
      assertThat(r.getTarget()).contains("?" + NS);
    });
  }

  @Test
  void stageAndProdRefuseTheEmulatorAndNothingIsSent() {
    for (Env env : List.of(Env.STAGE, Env.PROD)) {
      ConnectionConfig cfg = config(env, URL, at());
      String refused = "Realtime Database emulator is for dev connections only: on " + env.id() + " requests go to "
          + "Google. Remove it, or make this a dev connection.";
      assertThatThrownBy(() -> RtdbSettings.of(cfg)).hasMessage(refused);
      Classification c = rtdb.classify(call("rtdb_get", "{}"), cfg, policy(env));
      assertThat(c.ruleId()).isEqualTo(env.id() + ".firebase-rtdb.bad-config");
      TestResult t = rtdb.test(cfg, secrets, TestCtx.of().env(env));
      assertThat(t.error().code()).isEqualTo("rtdb.settings");
      assertThat(t.error().message()).isEqualTo(refused);
      assertThat(rtdb.health(cfg, secrets, TestCtx.of().env(env)).state()).isEqualTo(HealthResult.State.UNREACHABLE);
      assertThatThrownBy(() -> rtdb.execute(call("rtdb_get", "{\"path\": \"/users\"}"), cfg, secrets,
          TestCtx.of().env(env))).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
      assertThat(rtdb.describeAction(call("rtdb_write", "{\"operation\": \"delete\", \"path\": \"/users/a\"}"), cfg)
          .text()).isEqualTo("Not runnable: " + refused);
    }
    assertThat(google.requests).isEmpty();
    assertThat(emulator.requests).isEmpty();
  }

  @Test
  void testConnectionReadsTheNamespaceOnTheEmulatorAloneAndSaysSo() {
    emulator.on("/.json", r -> FakeGoogle.json(200, "{\"users\": true, \"public-feed\": true, \"secrets\": true}"));
    TestCtx ctx = TestCtx.of();
    TestResult r = rtdb.test(config(Env.DEV, URL, at(), "users", "public-*"), secrets, ctx);

    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isNull();
    assertThat(r.serverVersion()).isEqualTo("Realtime Database emulator · " + address() + " · acme-default-rtdb");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("emulator", "data");
    assertThat(r.checks().getFirst().detail()).isEqualTo("The Realtime Database emulator at " + address() + " "
        + "answered for namespace acme-default-rtdb: no Google sign-in, nothing goes to Google");
    assertThat(r.checks().get(1).detail()).isEqualTo("2 top-level paths agents may use: users, public-feed");
    assertThat(r.hints()).extracting(TestResult.Hint::code).containsExactly("rtdb.emulator");
    assertThat(r.hints().getFirst().field()).isEqualTo("/advanced/emulator");
    assertThat(r.hints().getFirst().text()).startsWith("Requests go to namespace acme-default-rtdb in the Realtime "
        + "Database emulator at " + address() + " on this computer, not to Google");
    assertThat(r.metadataUpdate().path("namespace").asString()).isEqualTo("acme-default-rtdb");
    assertThat(r.metadataUpdate().path("endpoint").asString()).isEqualTo("emulator");

    assertThat(emulator.requests).singleElement().satisfies(q -> {
      assertThat(q.getMethod()).isEqualTo("GET");
      assertThat(q.getTarget()).isEqualTo("/.json?" + NS + "&shallow=true");
    });
    assertEveryRequestCarriesTheAdminTokenAloneInTheNamespace();
    assertThat(google.requests).as("no sign-in, impersonation or token information").isEmpty();
    assertThat(google.cloud.issued()).isEmpty();
    assertThat(ctx.taints).isEmpty();
  }

  @Test
  void theNamespaceIsTheFirstLabelOfTheDatabaseUrl() throws Exception {
    emulator.on("/users.json", r -> FakeGoogle.json(200, "{\"u1\": {\"score\": 3}}"));
    ConnectionConfig regional = config(Env.DEV, "https://acme-eu.europe-west1.firebasedatabase.app", at());
    assertThat(RtdbSettings.of(regional).namespace()).isEqualTo("acme-eu");
    rtdb.execute(call("rtdb_get", "{\"path\": \"/users\"}"), regional, secrets, TestCtx.of());
    assertThat(emulator.requests.getLast().getTarget()).isEqualTo("/users.json?ns=acme-eu");

    ToolResult r = rtdb.execute(call("rtdb_get", "{\"path\": \"/users\", \"orderBy\": \"score\", \"limitToFirst\": "
        + "5, \"startAt\": \"a b\"}"), config(Env.DEV, URL, at()), secrets, TestCtx.of());
    assertThat(emulator.requests.getLast().getTarget())
        .isEqualTo("/users.json?" + NS + "&orderBy=%22score%22&limitToFirst=5&startAt=%22a%20b%22");
    assertThat(r.structuredContent().at("/value/u1/score").asInt()).isEqualTo(3);
    assertThat(google.requests).isEmpty();
  }

  @Test
  void approvalsShowTheEmulatorsRequestAndTheApprovedWritesRunThere() throws Exception {
    String key = "-NqXyZ0aBcDeFgHiJkLm";
    emulator.on("/users", r -> new MockResponse.Builder().code(204).build());
    emulator.on("/messages.json", r -> FakeGoogle.pushed(r, key));
    ConnectionConfig cfg = config(Env.DEV, URL, at(), "users", "messages");
    ActionPreview.Field field = new ActionPreview.Field("Emulator", "The Realtime Database emulator at " + address()
        + " on this computer, namespace acme-default-rtdb, not Google: the emulator's data");

    ToolCall set = call("rtdb_write", "{\"operation\": \"set\", \"path\": \"/users/alice\", \"value\": {\"name\": "
        + "\"Alice\"}}");
    assertThat(rtdb.classify(set, cfg, policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.MUTATION);
    ActionPreview preview = rtdb.describeAction(set, cfg);
    assertThat(preview.text()).isEqualTo("PUT " + at() + "/users/alice.json?" + NS + "&print=silent\n"
        + "Authorization: Bearer owner\nContent-Type: application/json; charset=utf-8\n\n{\n  \"name\" : \"Alice\"\n}");
    assertThat(preview.target()).isEqualTo("dev-rtdb · Realtime Database emulator at " + address()
        + " · acme-default-rtdb · /users/alice");
    assertThat(preview.summary()).isEqualTo("rtdb_write on dev-rtdb (Realtime Database emulator): set /users/alice");
    assertThat(preview.fields()).first().isEqualTo(field);
    ToolResult done = rtdb.execute(call("rtdb_write", "{}"), cfg, secrets, TestCtx.of().approved(preview.payload()));
    assertThat(done.content().getFirst().text()).isEqualTo("Set /users/alice.");
    RecordedRequest sent = emulator.requests.getLast();
    assertThat(sent.getMethod() + " " + emulator.base() + sent.getTarget())
        .isEqualTo(preview.text().substring(0, preview.text().indexOf('\n')));
    assertThat(sent.getBody().utf8()).isEqualTo(preview.text().substring(preview.text().indexOf("\n\n") + 2));

    ActionPreview push = rtdb.describeAction(call("rtdb_write", "{\"operation\": \"push\", \"path\": \"/messages\", "
        + "\"value\": {\"t\": \"hi\"}}"), cfg);
    assertThat(push.text()).startsWith("POST " + at() + "/messages.json?" + NS + "\nAuthorization: Bearer owner\n");
    ToolResult pushed = rtdb.execute(call("rtdb_write", "{}"), cfg, secrets, TestCtx.of().approved(push.payload()));
    assertThat(pushed.structuredContent().path("key").asString()).isEqualTo(key);
    assertThat(pushed.structuredContent().path("child").asString()).isEqualTo("/messages/" + key);
    assertThat(emulator.requests.getLast().getTarget()).isEqualTo("/messages.json?" + NS);

    ActionPreview delete = rtdb.describeAction(call("rtdb_write", "{\"operation\": \"delete\", \"path\": "
        + "\"/users/alice\"}"), cfg);
    assertThat(delete.text()).isEqualTo("DELETE " + at() + "/users/alice.json?" + NS + "&print=silent\n"
        + "Authorization: Bearer owner\n");
    rtdb.execute(call("rtdb_write", "{}"), cfg, secrets, TestCtx.of().approved(delete.payload()));
    assertThat(emulator.requests.getLast().getMethod()).isEqualTo("DELETE");

    // A read an endpoint put in Approval names the emulator too.
    ActionPreview read = rtdb.describeAction(call("rtdb_get", "{\"path\": \"/users\"}"), cfg);
    assertThat(read.target()).isEqualTo("dev-rtdb · Realtime Database emulator at " + address()
        + " · acme-default-rtdb");
    assertThat(read.fields()).containsExactly(field);
    assertThat(rtdb.describe(cfg, secrets, TestCtx.of(), null).orElseThrow().path("emulator").asString())
        .isEqualTo("The Realtime Database emulator at " + address() + " on this computer, namespace "
            + "acme-default-rtdb, not Google: test data, and its security rules don't apply to these calls");

    assertEveryRequestCarriesTheAdminTokenAloneInTheNamespace();
    assertThat(google.requests).isEmpty();
  }

  @Test
  void suggestionsReadTheEmulatorsNamespaceAndNeverAskGoogle() {
    emulator.on("/.json", r -> FakeGoogle.json(200, "{\"users\": true, \"public-feed\": true}"));
    ConnectionConfig draft = new ConnectionConfig("draft-rtdb-emu", "draft", "firebase-rtdb", Env.DEV, 0,
        config(Env.DEV, URL, at()).config(), Set.of(GoogleLocal.KEY_FIELD), null);

    Suggestions local = rtdb.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.LOCAL);
    // The URL still names the namespace, so gcloud's project and the impersonated account's are still offered.
    assertThat(local.fields().get("/databaseUrl").options()).extracting(Suggestions.Option::value)
        .containsExactly("https://demo-acme-default-rtdb.firebaseio.com",
            "https://acme-stage-default-rtdb.firebaseio.com");
    assertThat(local.notes()).as("an emulator needs no Google sign-in").doesNotContain(GoogleLocal.NO_SIGN_IN);

    Suggestions s = rtdb.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.SERVICE);
    Suggestions.Field paths = s.fields().get("/paths");
    assertThat(paths.options()).extracting(Suggestions.Option::value).containsExactly("users", "public-feed");
    assertThat(paths.source()).isEqualTo("the Realtime Database emulator at " + address());
    assertThat(s.notes()).containsExactly("2 top-level paths in namespace acme-default-rtdb in the Realtime Database "
        + "emulator at " + address() + ": choose the ones agents may use, or leave Paths empty for the whole "
        + "database.");
    assertThat(emulator.requests).extracting(RecordedRequest::getTarget).containsExactly("/.json?" + NS
        + "&shallow=true");
    assertEveryRequestCarriesTheAdminTokenAloneInTheNamespace();
    assertThat(google.requests).as("the management API is Google's").isEmpty();
    assertThat(google.cloud.issued()).isEmpty();

    emulator.on("/.json", r -> FakeGoogle.json(200, "null"));
    assertThat(rtdb.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.SERVICE).notes())
        .containsExactly("Namespace acme-default-rtdb in the Realtime Database emulator at " + address()
            + " is empty.");
  }

  @Test
  void anEmulatorThatDoesntAnswerSaysWhatToStart() throws IOException {
    int closed;
    try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      closed = s.getLocalPort();
    }
    TestResult r = rtdb.test(config(Env.DEV, URL, "http://127.0.0.1:" + closed), secrets, TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("rtdb.unreachable");
    assertThat(r.error().message()).startsWith("Can't connect to the Realtime Database emulator at 127.0.0.1:"
        + closed).endsWith("Check that the Realtime Database emulator runs on 127.0.0.1:" + closed + " (firebase "
            + "emulators:start --only database).");
    assertThat(r.checks()).extracting(TestResult.Check::name, TestResult.Check::ok)
        .containsExactly(tuple("emulator", false));
    assertThat(google.requests).isEmpty();
  }

  @Test
  void theEmulatorsRefusalsNameItAndGiveNoAdviceOfGoogles() {
    ConnectionConfig cfg = config(Env.DEV, URL, at());
    emulator.on("/users.json", r -> FakeGoogle.json(403, "{\"error\": \"Invalid Firebase database name\"}"));
    assertThatThrownBy(() -> rtdb.execute(call("rtdb_get", "{\"path\": \"/users\"}"), cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).isEqualTo("The Realtime Database emulator at " + address() + " refused the "
              + "request (403): Invalid Firebase database name. GateRook asks it for namespace acme-default-rtdb, "
              + "the first label of Database URL, with the emulators' admin token, to which security rules don't "
              + "apply: check that what listens on " + address() + " is the Realtime Database emulator.");
        });
    JsonNode payload = rtdb.describeAction(call("rtdb_write", "{\"operation\": \"set\", \"path\": \"/users/a\", "
        + "\"value\": 1}"), cfg).payload();
    emulator.on("/users/a.json", r -> FakeGoogle.json(503, "{\"error\": \"busy\"}"));
    assertThatThrownBy(() -> rtdb.execute(call("rtdb_write", "{}"), cfg, secrets, TestCtx.of().approved(payload)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("The Realtime Database emulator at " + address() + " failed with 503 "
              + "during the change");
        });
    assertThat(emulator.to("/users/a.json")).as("never retried").hasSize(1);
    assertThat(rtdb.health(cfg, secrets, TestCtx.of()).state()).isEqualTo(HealthResult.State.UNREACHABLE);
    assertThat(google.requests).isEmpty();
  }
}
