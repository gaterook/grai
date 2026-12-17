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
import com.gaterook.connector.api.PreparedAction;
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
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A dev connection's Firestore emulator: only on dev, only a loopback address; every request goes to it on Google's
 * paths with the emulators' admin token, and Google hears of none of them, sign-in, impersonation, token information
 * and database listing included. Two fakes on loopback: Google, which a stray request would reach (its test token
 * endpoint lets a token go anywhere), and the emulator, which answers in the shapes of Firestore's REST API. No real
 * emulator runs here (FirestoreEmulatorIT runs one).
 */
class FirestoreEmulatorTest {

  private static final String DOCS = "projects/demo-acme/databases/(default)/documents";
  private static final String API = "/v1/" + DOCS;
  private static final AtomicInteger CALLS = new AtomicInteger();

  @TempDir
  Path home;

  private FakeGoogle google;
  private FakeGoogle emulator;
  private FirestoreConnector firestore;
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
    firestore = new FirestoreConnector(google.cloud, local);
  }

  @AfterEach
  void stop() {
    firestore.close();
    emulator.close();
    google.close();
  }

  /** The emulator's address as a person enters it: {@code http://127.0.0.1:<port>}. */
  private String at() {
    return emulator.base();
  }

  /** {@code 127.0.0.1:<port>}, as texts name it. */
  private String address() {
    return at().substring("http://".length());
  }

  /** A connection that would impersonate a service account on Google: with an emulator, nothing of it is used. */
  private static ConnectionConfig config(Env env, String emulatorUrl, String... collections) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("project", "demo-acme");
    c.putObject("credentials").put("source", "adc").put("impersonate", FakeGoogle.SA);
    if (collections.length > 0) {
      var list = c.putArray("collections");
      for (String col : collections) {
        list.add(col);
      }
    }
    if (emulatorUrl != null) {
      c.putObject("advanced").put("emulator", emulatorUrl);
    }
    return new ConnectionConfig("conn-fs-emu", "dev-firestore", "firestore", env, 1, c,
        Set.of("/credentials/serviceAccountKey"), null);
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_fse_" + CALLS.incrementAndGet(), tool, "dev-firestore",
        (ObjectNode) TestCtx.JSON.readTree(args), null);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".firestore", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static String doc(String path, String fields) {
    return "{\"name\": \"" + DOCS + "/" + path + "\", \"fields\": " + fields + ", \"createTime\": "
        + "\"2026-01-02T03:04:05Z\", \"updateTime\": \"2026-01-03T03:04:05Z\"}";
  }

  /** Every request the emulator got carried the admin token alone, and no Google header. */
  private void assertEveryRequestCarriesTheAdminTokenAlone() {
    assertThat(emulator.requests).isNotEmpty().allSatisfy(r -> {
      assertThat(r.getHeaders().values("Authorization")).containsExactly("Bearer owner");
      assertThat(r.getHeaders().get("x-goog-user-project")).isNull();
    });
  }

  @Test
  void stageAndProdRefuseTheEmulatorAndNothingIsSent() {
    for (Env env : List.of(Env.STAGE, Env.PROD)) {
      ConnectionConfig cfg = config(env, at());
      String refused = "Firestore emulator is for dev connections only: on " + env.id() + " requests go to Google. "
          + "Remove it, or make this a dev connection.";
      assertThatThrownBy(() -> FirestoreSettings.of(cfg)).hasMessage(refused);
      Classification c = firestore.classify(call("firestore_list_collections", "{}"), cfg, policy(env));
      assertThat(c.ruleId()).isEqualTo(env.id() + ".firestore.bad-config");
      assertThat(c.reason()).isEqualTo(refused);
      TestResult t = firestore.test(cfg, secrets, TestCtx.of().env(env));
      assertThat(t.error().code()).isEqualTo("firestore.settings");
      assertThat(t.error().message()).isEqualTo(refused);
      assertThat(firestore.health(cfg, secrets, TestCtx.of().env(env)).state())
          .isEqualTo(HealthResult.State.UNREACHABLE);
      assertThatThrownBy(() -> firestore.execute(call("firestore_list_collections", "{}"), cfg, secrets,
          TestCtx.of().env(env))).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
      assertThat(firestore.describeAction(call("firestore_write", "{\"operation\": \"delete\", \"document\": "
          + "\"users/a\"}"), cfg).text()).isEqualTo("Not runnable: " + refused);
      assertThat(firestore.suggest(cfg, secrets, TestCtx.of().env(env), Suggestions.Scope.SERVICE).notes())
          .contains(refused);
    }
    assertThat(google.requests).isEmpty();
    assertThat(emulator.requests).isEmpty();
  }

  @Test
  void testConnectionAsksTheEmulatorAloneAndSaysSo() {
    emulator.on(API + ":listCollectionIds", r -> FakeGoogle.json(200, "{\"collectionIds\": [\"orders\", "
        + "\"users\"]}"));
    TestCtx ctx = TestCtx.of();
    TestResult r = firestore.test(config(Env.DEV, at()), secrets, ctx);

    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).as("no Google identity is asked for").isNull();
    assertThat(r.serverVersion()).isEqualTo("Firestore emulator · " + address() + " · demo-acme/(default)");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("emulator", "collections");
    assertThat(r.checks()).extracting(TestResult.Check::ok).containsExactly(true, true);
    assertThat(r.checks().getFirst().detail()).isEqualTo("The Firestore emulator at " + address() + " answered: no "
        + "Google sign-in, nothing goes to Google");
    assertThat(r.checks().get(1).detail()).isEqualTo("2 collections at the root that agents may use: orders, users");
    assertThat(r.hints()).extracting(TestResult.Hint::code).containsExactly("firestore.emulator");
    assertThat(r.hints().getFirst().field()).isEqualTo("/advanced/emulator");
    assertThat(r.hints().getFirst().text()).isEqualTo("Requests go to the Firestore emulator at " + address() + " on "
        + "this computer, not to Google: no Google sign-in or token is used. GateRook sends the emulators' admin "
        + "token (Authorization: Bearer owner), so the emulator's security rules don't apply. Agents see the "
        + "emulator's data, never production's.");
    assertThat(r.metadataUpdate().path("endpoint").asString()).isEqualTo("emulator");
    assertThat(r.metadataUpdate().path("project").asString()).isEqualTo("demo-acme");
    assertThat(r.permissions().details().path("securityRules").asString()).startsWith("not applied");

    RecordedRequest listed = emulator.requests.getFirst();
    assertThat(listed.getMethod()).isEqualTo("POST");
    assertThat(listed.getUrl().encodedPath()).isEqualTo(API + ":listCollectionIds");
    assertThat(FakeGoogle.body(listed).path("pageSize").asInt()).isEqualTo(FirestoreConnector.PROBE);
    assertEveryRequestCarriesTheAdminTokenAlone();
    assertThat(google.requests).as("no sign-in, impersonation or token information").isEmpty();
    assertThat(google.cloud.issued()).isEmpty();
    assertThat(ctx.taints).as("the admin token is no secret to mask").isEmpty();

    // An empty emulator says so, without speaking of credentials.
    emulator.on(API + ":listCollectionIds", q -> FakeGoogle.json(200, "{}"));
    assertThat(firestore.test(config(Env.DEV, at()), secrets, TestCtx.of()).hints())
        .extracting(TestResult.Hint::text).contains("There is no collection yet at the root of demo-acme/(default) "
            + "in the Firestore emulator at " + address() + ".");
  }

  @Test
  void readsGoToTheEmulatorOnGooglesPathsAndItsCursorsStayThere() throws Exception {
    emulator.documents(API).with(DOCS + "/users/alice");
    emulator.on(API + ":listCollectionIds", r -> FakeGoogle.json(200, "{\"collectionIds\": [\"orders\", "
        + "\"users\"]}"));
    emulator.on(API + ":runQuery", r -> FakeGoogle.body(r).at("/structuredQuery/startAt").isMissingNode()
        ? FakeGoogle.json(200, "[{\"document\": " + doc("orders/o-1", "{\"total\": {\"integerValue\": \"10\"}}")
            + "}, {\"document\": " + doc("orders/o-2", "{\"total\": {\"integerValue\": \"20\"}}") + "}]")
        : FakeGoogle.json(200, "[{\"document\": " + doc("orders/o-2", "{\"total\": {\"integerValue\": \"20\"}}")
            + "}]"));
    emulator.on(API + ":runAggregationQuery", r -> FakeGoogle.aggregation("{\"count\": {\"integerValue\": \"2\"}, "
        + "\"revenue\": {\"integerValue\": \"30\"}}"));
    ConnectionConfig cfg = config(Env.DEV, at());

    ToolResult alice = firestore.execute(call("firestore_get_document", "{\"document\": \"users/alice\"}"), cfg,
        secrets, TestCtx.of());
    assertThat(alice.structuredContent().path("found").asBoolean()).isTrue();
    assertThat(emulator.to(API + ":batchGet")).singleElement()
        .satisfies(r -> assertThat(FakeGoogle.body(r).at("/documents/0").asString()).isEqualTo(DOCS + "/users/alice"));

    ToolResult listed = firestore.execute(call("firestore_list_collections", "{}"), cfg, secrets, TestCtx.of());
    assertThat(listed.content().getFirst().text()).isEqualTo("2 collections at the root of demo-acme/(default) in the "
        + "Firestore emulator at " + address() + ": orders, users");

    String query = "{\"collection\": \"orders\", \"orderBy\": [{\"field\": \"total\"}], \"limit\": 1}";
    TestCtx ctx = TestCtx.of();
    ToolResult first = firestore.execute(call("firestore_query", query), cfg, secrets, ctx);
    String cursor = first.structuredContent().path("nextCursor").asString();
    assertThat(cursor).startsWith("fs1.");
    ObjectNode next = (ObjectNode) TestCtx.JSON.readTree(query);
    next.put("cursor", cursor);
    ToolResult second = firestore.execute(call("firestore_query", next.toString()), cfg, secrets, ctx.next());
    assertThat(second.structuredContent().at("/documents/0/id").asString()).isEqualTo("o-2");
    assertThat(FakeGoogle.body(emulator.to(API + ":runQuery").getLast()).at("/structuredQuery/startAt/values/0")
        .toString()).isEqualTo("{\"integerValue\":\"10\"}");
    // The same connection without the emulator goes to Google: the emulator's cursor doesn't page there.
    ConnectionConfig onGoogle = config(Env.DEV, null);
    assertThatThrownBy(() -> firestore.execute(call("firestore_query", next.toString()), onGoogle, secrets,
        ctx.next())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("another connection or request"));

    ToolResult count = firestore.execute(call("firestore_count", "{\"collection\": \"orders\", \"aggregations\": "
        + "[{\"op\": \"count\"}, {\"op\": \"sum\", \"field\": \"total\", \"alias\": \"revenue\"}]}"), cfg, secrets,
        TestCtx.of());
    assertThat(count.structuredContent().at("/aggregations/0/value").asInt()).isEqualTo(2);
    assertThat(count.structuredContent().at("/aggregations/1/value").asInt()).isEqualTo(30);
    assertThat(emulator.to(API + ":runAggregationQuery")).hasSize(1);

    assertThat(firestore.health(cfg, secrets, TestCtx.of()).state()).isEqualTo(HealthResult.State.HEALTHY);
    JsonNode described = firestore.describe(cfg, secrets, TestCtx.of(), null).orElseThrow();
    assertThat(described.path("emulator").asString()).isEqualTo("The Firestore emulator at " + address() + " on this "
        + "computer, not Google: test data, and its security rules don't apply to these calls");

    // A read an endpoint put in Approval names the emulator too.
    ActionPreview read = firestore.describeAction(call("firestore_query", query), cfg);
    assertThat(read.target()).isEqualTo("dev-firestore · Firestore emulator at " + address() + " · demo-acme");
    assertThat(read.fields()).extracting(ActionPreview.Field::label).containsExactly("Emulator");

    assertEveryRequestCarriesTheAdminTokenAlone();
    assertThat(google.requests).isEmpty();
  }

  @Test
  void approvalsNameTheEmulatorAndTheApprovedWritesRunThere() throws Exception {
    FakeGoogle.Documents documents = emulator.documents(API).with(DOCS + "/users/bob");
    ConnectionConfig cfg = config(Env.DEV, at(), "users");
    ActionPreview.Field field = new ActionPreview.Field("Emulator", "The Firestore emulator at " + address() + " on "
        + "this computer, not Google: the emulator's data");

    ToolCall create = call("firestore_write", "{\"operation\": \"create\", \"document\": \"users/alice\", "
        + "\"fields\": {\"name\": \"Alice\"}}");
    assertThat(firestore.classify(create, cfg, policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.MUTATION);
    ActionPreview preview = firestore.describeAction(create, cfg);
    assertThat(preview.target()).isEqualTo("dev-firestore · Firestore emulator at " + address()
        + " · demo-acme/(default) · users/alice");
    assertThat(preview.summary()).isEqualTo("firestore_write on dev-firestore (Firestore emulator): create "
        + "users/alice");
    assertThat(preview.fields()).first().isEqualTo(field);
    assertThat(preview.payload().at("/writes/0/update/name").asString()).isEqualTo(DOCS + "/users/alice");
    ToolResult created = firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(preview.payload()));
    assertThat(created.content().getFirst().text()).isEqualTo("Created users/alice.");
    RecordedRequest commit = emulator.to(API + ":commit").getFirst();
    assertThat(commit.getBody().utf8()).isEqualTo(preview.text());
    assertThat(documents.names).contains(DOCS + "/users/alice");

    // A set reads whether its document exists, from the emulator, before anyone approves it.
    PreparedAction set = firestore.prepare(call("firestore_write", "{\"operation\": \"set\", \"document\": "
        + "\"users/bob\", \"fields\": {\"name\": \"Bob\"}}"), cfg, secrets, TestCtx.of());
    assertThat(set.preview().fields()).extracting(ActionPreview.Field::label, ActionPreview.Field::value)
        .contains(tuple("Emulator", field.value()), tuple("Exists now", "Yes, read when this request was made"));
    assertThat(emulator.to(API + ":batchGet")).hasSize(1);

    ToolCall batch = call("firestore_batch_write", "{\"writes\": [{\"operation\": \"update\", \"document\": "
        + "\"users/bob\", \"fields\": {\"age\": 40}}, {\"operation\": \"delete\", \"document\": \"users/alice\"}]}");
    ActionPreview batched = firestore.describeAction(batch, cfg);
    assertThat(batched.target()).isEqualTo("dev-firestore · Firestore emulator at " + address()
        + " · demo-acme/(default) · 2 documents");
    assertThat(batched.summary()).startsWith("firestore_batch_write on dev-firestore (Firestore emulator): 2 writes");
    assertThat(batched.fields()).first().isEqualTo(field);
    ToolResult committed = firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(batched.payload()));
    assertThat(committed.structuredContent().path("writes").asInt()).isEqualTo(2);
    assertThat(emulator.to(API + ":commit").getLast().getBody().utf8()).isEqualTo(batched.text());
    assertThat(documents.names).containsExactly(DOCS + "/users/bob");

    // A refused batch names the emulator, and none of its writes applied.
    ActionPreview again = firestore.describeAction(call("firestore_batch_write", "{\"writes\": [{\"operation\": "
        + "\"create\", \"document\": \"users/bob\"}]}"), cfg);
    assertThatThrownBy(() -> firestore.execute(call("firestore_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(again.payload()))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).startsWith("The Firestore emulator at " + address() + " refused the "
                + "batch at writes[0], the create of users/bob: the document already exists."));

    assertEveryRequestCarriesTheAdminTokenAlone();
    assertThat(google.requests).isEmpty();
  }

  @Test
  void suggestionsAskTheEmulatorAndNeverGoogle() {
    emulator.on(API + ":listCollectionIds", r -> FakeGoogle.json(200, "{\"collectionIds\": [\"orders\", "
        + "\"users\"]}"));
    ConnectionConfig draft = new ConnectionConfig("draft-fs-emu", "draft", "firestore", Env.DEV, 0,
        config(Env.DEV, at()).config(), Set.of(GoogleLocal.KEY_FIELD), null);

    Suggestions local = firestore.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.LOCAL);
    assertThat(local.fields().get("/project").value()).isEqualTo("demo-acme");
    assertThat(local.notes()).as("an emulator needs no Google sign-in").doesNotContain(GoogleLocal.NO_SIGN_IN);
    // Without the emulator, the same computer is told to sign in.
    ConnectionConfig onGoogle = new ConnectionConfig("draft-fs", "draft", "firestore", Env.DEV, 0,
        config(Env.DEV, null).config(), Set.of(GoogleLocal.KEY_FIELD), null);
    assertThat(firestore.suggest(onGoogle, secrets, TestCtx.of(), Suggestions.Scope.LOCAL).notes())
        .contains(GoogleLocal.NO_SIGN_IN);

    Suggestions s = firestore.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.SERVICE);
    Suggestions.Field collections = s.fields().get("/collections");
    assertThat(collections.options()).extracting(Suggestions.Option::value).containsExactly("orders", "users");
    assertThat(collections.source()).isEqualTo("demo-acme/(default) in the Firestore emulator at " + address());
    assertThat(s.notes()).containsExactly("2 top-level collections in demo-acme/(default) in the Firestore emulator "
        + "at " + address() + ": choose the ones agents may use, or leave Collections empty for all of them.");
    assertThat(s.fields()).as("the emulator lists no databases").doesNotContainKey("/database");
    assertThat(emulator.requests).extracting(r -> r.getUrl().encodedPath())
        .containsExactly(API + ":listCollectionIds");
    assertEveryRequestCarriesTheAdminTokenAlone();
    assertThat(google.requests).isEmpty();
    assertThat(google.cloud.issued()).isEmpty();
  }

  @Test
  void anEmulatorThatDoesntAnswerSaysWhatToStart() throws IOException {
    int closed;
    try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      closed = s.getLocalPort();
    }
    TestResult r = firestore.test(config(Env.DEV, "http://127.0.0.1:" + closed), secrets, TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("firestore.unreachable");
    assertThat(r.error().message()).startsWith("Can't connect to the Firestore emulator at 127.0.0.1:" + closed)
        .endsWith("Check that the Firestore emulator runs on 127.0.0.1:" + closed + " (firebase emulators:start "
            + "--only firestore).");
    assertThat(r.checks()).extracting(TestResult.Check::name, TestResult.Check::ok)
        .containsExactly(tuple("emulator", false));
    assertThat(google.requests).isEmpty();
  }

  @Test
  void theEmulatorsRefusalsNameItAndGiveNoAdviceOfGoogles() {
    ConnectionConfig cfg = config(Env.DEV, at());
    emulator.on(API + ":batchGet", r -> FakeGoogle.json(403, "{\"error\": {\"code\": 403, \"message\": \"\\nfalse "
        + "for 'get' @ L5\", \"status\": \"PERMISSION_DENIED\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_get_document", "{\"document\": \"users/a\"}"), cfg,
        secrets, TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).startsWith("The Firestore emulator at " + address() + " refused the request "
              + "(403): ").contains("check that what listens on " + address() + " is the Firestore emulator")
              .doesNotContain("roles/", "gcloud");
        });
    JsonNode payload = firestore.describeAction(call("firestore_write", "{\"operation\": \"create\", \"document\": "
        + "\"users/a\", \"fields\": {\"a\": 1}}"), cfg).payload();
    emulator.on(API + ":commit", r -> FakeGoogle.json(503, "{\"error\": {\"code\": 503, \"message\": \"busy\"}}"));
    assertThatThrownBy(() -> firestore.execute(call("firestore_write", "{}"), cfg, secrets,
        TestCtx.of().approved(payload))).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).startsWith("The Firestore emulator at " + address() + " failed with 503 during "
              + "the change");
        });
    assertThat(emulator.to(API + ":commit")).as("never retried").hasSize(1);
    assertThat(google.requests).isEmpty();
  }
}
