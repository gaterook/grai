package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.cloudauth.GcpSpec;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The emulator setting of both Firebase connections, read as strictly as DynamoDB's local endpoint: only a loopback
 * name with its port, over http or https, nothing else in the URL, and only on a dev connection; and a caller of an
 * emulator that never gets a Google credential, whatever path asks.
 */
class EmulatorTest {

  @Test
  void theEmulatorIsALoopbackAddressWithItsPortOnADevConnection() throws Exception {
    Map<String, String> good = Map.of(
        "http://localhost:8080", "http://localhost:8080",
        "http://127.0.0.1:9000/", "http://127.0.0.1:9000",
        "https://[::1]:8443", "https://[::1]:8443",
        " HTTP://LOCALHOST:8080 ", "http://localhost:8080");
    for (Emulator.Kind kind : Emulator.Kind.values()) {
      for (Map.Entry<String, String> e : good.entrySet()) {
        Emulator emulator = Emulator.parse(e.getKey(), Env.DEV, kind);
        assertThat(emulator.base()).as(e.getKey()).hasToString(e.getValue());
        assertThat(emulator.kind()).isEqualTo(kind);
      }
      assertThat(Emulator.parse(null, Env.PROD, kind)).isNull();
      assertThat(Emulator.parse("  ", Env.STAGE, kind)).isNull();
      for (String bad : List.of("http://localhost", "http://localhost:0", "http://localhost:65536",
          "http://127.0.0.2:8080", "http://0.0.0.0:8080", "http://10.0.0.5:8080", "http://[::ffff:127.0.0.1]:8080",
          "http://[0:0:0:0:0:0:0:1]:8080", "http://localhost.:8080", "http://firebase.localhost:8080",
          "https://firestore.googleapis.com", "https://acme-default-rtdb.firebaseio.com", "http://emulator:8080",
          "ftp://localhost:8080", "http://user@localhost:8080", "http://localhost:8080@evil.example:80",
          "http://localhost:8080/v1", "http://localhost:8080/?ns=acme", "http://localhost:8080?ns=acme",
          "http://localhost:8080#x", "localhost:8080", "127.0.0.1:8080", "http://local host:8080")) {
        assertThatThrownBy(() -> Emulator.parse(bad, Env.DEV, kind)).as(bad)
            .isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
      }
    }
  }

  @Test
  void theRefusalsSayWhatToEnterInDynamoDbsWords() {
    Emulator.Kind fs = Emulator.Kind.FIRESTORE;
    String example = " Enter it as http://localhost:8080, where the Firestore emulator listens by default.";
    assertThat(refusal("http://localhost:8080", Env.STAGE, fs)).isEqualTo("Firestore emulator is for dev connections "
        + "only: on stage requests go to Google. Remove it, or make this a dev connection.");
    assertThat(refusal("http://localhost:8080", Env.PROD, fs)).isEqualTo("Firestore emulator is for dev connections "
        + "only: on prod requests go to Google. Remove it, or make this a dev connection.");
    assertThat(refusal("http://local host:8080", Env.DEV, fs)).isEqualTo("Firestore emulator isn't a URL." + example);
    assertThat(refusal("ftp://localhost:8080", Env.DEV, fs)).isEqualTo("Firestore emulator starts with http:// or "
        + "https://." + example);
    assertThat(refusal("http://10.0.0.5:8080", Env.DEV, fs)).isEqualTo("Firestore emulator is an address of this "
        + "computer: localhost, 127.0.0.1 or [::1]. GateRook sends requests nowhere else instead of Google." + example);
    for (String extra : List.of("http://localhost:8080/v1", "http://localhost:8080?x=1",
        "http://user@localhost:8080")) {
      assertThat(refusal(extra, Env.DEV, fs)).as(extra).isEqualTo("Enter Firestore emulator without a path, query or "
          + "user." + example);
    }
    assertThat(refusal("http://localhost", Env.DEV, fs)).isEqualTo("Firestore emulator names its port." + example);
    assertThat(refusal("http://localhost", Env.DEV, Emulator.Kind.REALTIME_DATABASE)).isEqualTo("Realtime Database "
        + "emulator names its port. Enter it as http://localhost:9000, where the Realtime Database emulator listens "
        + "by default.");
    assertThat(refusal("http://localhost:9000", Env.PROD, Emulator.Kind.REALTIME_DATABASE)).isEqualTo("Realtime "
        + "Database emulator is for dev connections only: on prod requests go to Google. Remove it, or make this a dev "
        + "connection.");
  }

  private static String refusal(String text, Env env, Emulator.Kind kind) {
    try {
      Emulator.parse(text, env, kind);
    } catch (ConnectorException e) {
      return e.getMessage();
    }
    throw new AssertionError(text + " was accepted");
  }

  @Test
  void itNamesItselfAndTakesItsOwnUrlsOnlyWithTheAdminToken() throws Exception {
    Emulator emulator = Emulator.parse("http://127.0.0.1:8080", Env.DEV, Emulator.Kind.FIRESTORE);
    assertThat(emulator.what()).isEqualTo("the Firestore emulator at 127.0.0.1:8080");
    assertThat(emulator.subject()).isEqualTo("The Firestore emulator at 127.0.0.1:8080");
    assertThat(emulator.label()).isEqualTo("Firestore emulator at 127.0.0.1:8080");
    assertThat(emulator.reach()).isEqualTo("Check that the Firestore emulator runs on 127.0.0.1:8080 (firebase "
        + "emulators:start --only firestore).");
    assertThat(Emulator.parse("http://[::1]:9000", Env.DEV, Emulator.Kind.REALTIME_DATABASE).what())
        .isEqualTo("the Realtime Database emulator at [::1]:9000");

    URI own = URI.create("http://127.0.0.1:8080/v1/projects/demo-acme/databases/(default)/documents:commit");
    assertThat(emulator.headers(own)).isEqualTo(Map.of("Authorization", List.of("Bearer owner")));
    for (String other : List.of("https://127.0.0.1:8080/v1/x", "http://127.0.0.1:8081/v1/x", "http://localhost:8080/x",
        "https://firestore.googleapis.com/v1/x", "http://user@127.0.0.1:8080/x")) {
      assertThatThrownBy(() -> emulator.headers(URI.create(other))).as(other)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).startsWith("GateRook sends this connection's requests only to the Firestore "
                + "emulator at 127.0.0.1:8080, not to ");
          });
    }
    // localhost is checked against this computer's addresses before anything goes to it.
    Emulator named = Emulator.parse("http://localhost:8080", Env.DEV, Emulator.Kind.FIRESTORE);
    assertThat(named.headers(URI.create("http://localhost:8080/v1/x"))).containsKey("Authorization");
  }

  @Test
  void aCallerOfAnEmulatorGetsNoGoogleCredentialWhateverAsks() throws Exception {
    try (FakeGoogle google = new FakeGoogle(); GoogleHttp http = new GoogleHttp(google.cloud)) {
      ObjectNode config = JsonNodeFactory.instance.objectNode();
      config.putObject("credentials").put("source", "adc").put("impersonate", FakeGoogle.SA);
      GcpSpec spec = GcpSpec.fromConfig(config, "/credentials");
      ConnectionConfig cfg = new ConnectionConfig("conn-emu", "emu", "firestore", Env.DEV, 1, config, Set.of(), null);
      GoogleHttp.Caller c = new GoogleHttp.Caller(cfg, spec, List.of(FirestoreApi.SCOPE), new TestSecrets(),
          TestCtx.of(), Emulator.parse("http://127.0.0.1:8080", Env.DEV, Emulator.Kind.FIRESTORE));
      assertThatThrownBy(() -> http.credentials(c)).isInstanceOfSatisfying(ConnectorException.class, e -> {
        assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
        assertThat(e.getMessage()).isEqualTo("A connection to the Firestore emulator at 127.0.0.1:8080 gets no Google "
            + "token: GateRook sends its requests to the emulator alone.");
      });
      // Even where a test token endpoint would let a token go anywhere.
      assertThatThrownBy(() -> http.token(c, URI.create("https://firestore.googleapis.com/v1/x"), u -> true, true))
          .isInstanceOf(ConnectorException.class);
      assertThat(google.requests).isEmpty();
      assertThat(google.cloud.issued()).isEmpty();
    }
  }
}
