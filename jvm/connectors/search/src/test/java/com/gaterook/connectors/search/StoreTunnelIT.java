package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.util.Set;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A vector database of a person's own through an SSH tunnel (docs/ssh-tunnels.md): the core's guarded client takes
 * its sockets from the tunnel, so the SSH server resolves the URL's host, TLS still checks the certificate against
 * it, and the calls of one connection share the route's session and their pooled connection.
 */
class StoreTunnelIT {

  private static final String KEY = "qdrant-key-tunnel-0001";
  private static final String ROOT = "{\"title\":\"qdrant - vector search engine\",\"version\":\"1.15.4\"}";
  private static final String LIST = "{\"result\":{\"collections\":[{\"name\":\"docs\"},{\"name\":\"faq\"}]},"
      + "\"status\":\"ok\"}";

  private TunnelSshd sshd;
  private Connector qdrant;

  @BeforeEach
  void start() throws Exception {
    sshd = TunnelSshd.start();
    qdrant = Connectors.qdrant();
  }

  @AfterEach
  void stop() throws Exception {
    qdrant.close();
    sshd.close();
  }

  private ConnectionConfig cfg(String url, long version, boolean pinned, String ca) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", url);
    c.putObject("auth").put("method", "apiKey");
    c.set("sshTunnel", sshd.section(pinned));
    if (ca != null) {
      c.putObject("advanced").put("caCertificate", ca);
    }
    return new ConnectionConfig("c-test", "dev-qdrant", "qdrant", Env.DEV, version, c,
        Set.of(QdrantBackend.API_KEY, "/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with(QdrantBackend.API_KEY, KEY).with("/sshTunnel/credentials/password",
        TunnelSshd.PASSWORD);
  }

  @Test
  void onlyServersOfYourOwnOfferTheTunnel() {
    for (Connector c : new Connector[] {Connectors.qdrant(), Connectors.milvus(), Connectors.weaviate(),
        Connectors.chroma(), Connectors.meilisearch(), Connectors.typesense()}) {
      assertThat(c.manifest().configSchema().path("properties").has("sshTunnel")).as(c.manifest().id()).isTrue();
    }
    for (Connector c : new Connector[] {Connectors.pinecone(), Connectors.algolia(), Connectors.azureAiSearch()}) {
      assertThat(c.manifest().configSchema().path("properties").has("sshTunnel")).as(c.manifest().id()).isFalse();
    }
  }

  @Test
  void testConnectionTrustsTheSshServerFirstThenAsksQdrantOnItsOwnComputer() throws Exception {
    try (FakeServer server = new FakeServer()) {
      server.on("GET /collections", 200, LIST).on("GET /", 200, ROOT);
      // Qdrant on the SSH server's own computer: its localhost, which plain http may reach inside the tunnel.
      String url = "http://localhost:" + server.port();
      TestResult first = qdrant.test(cfg(url, 1, false, null), secrets(), TestCtx.of());
      assertThat(first.needsConfirmation()).isNotNull();
      assertThat(server.requests).isEmpty();

      TestResult r = qdrant.test(cfg(url, 1, true, null), secrets(), TestCtx.of());
      assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
      assertThat(r.serverVersion()).isEqualTo("Qdrant 1.15.4");
      assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
          "ssh tunnel sign-in", "server", "collections");
      var root = server.to("GET /").getFirst();
      assertThat(root.getHeaders().get("api-key")).isEqualTo(KEY);
      assertThat(root.getHeaders().get("Host")).isEqualTo("localhost:" + server.port());
      assertThat(sshd.requests()).contains("localhost:" + server.port());
    }
  }

  @Test
  void plainHttpToAnotherHostOfTheSshServersNetworkNeedsHttps() {
    TestResult r = qdrant.test(cfg("http://" + TunnelSshd.NAME + ":6333", 2, true, null), secrets(), TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().message()).contains("SSH server's own computer");
    assertThat(sshd.sessions()).isZero();
  }

  @Test
  void callsReachANameOnlyTheSshServerKnowsOverTlsAndShareTheirConnection() throws Exception {
    HeldCertificate ca = new HeldCertificate.Builder().certificateAuthority(0).build();
    HeldCertificate cert = new HeldCertificate.Builder().signedBy(ca).addSubjectAlternativeName(TunnelSshd.NAME)
        .build();
    HandshakeCertificates tls = new HandshakeCertificates.Builder().heldCertificate(cert, ca.certificate()).build();
    try (FakeServer server = new FakeServer(tls.sslSocketFactory())) {
      server.on("GET /collections", 200, LIST);
      ConnectionConfig cfg = cfg("https://" + TunnelSshd.NAME + ":" + server.port(), 3, true, ca.certificatePem());
      for (int k = 0; k < 2; k++) {
        ToolResult r = qdrant.execute(TestCtx.call(VectorTools.LIST, "{}"), cfg, secrets(), TestCtx.of());
        assertThat(r.isError()).as(String.valueOf(r.structuredContent())).isFalse();
        assertThat(r.structuredContent().toString()).contains("docs", "faq");
      }
      assertThat(server.to("GET /collections")).hasSize(2);
      // One SSH session for the connection, one channel: the second call reused the pooled TLS connection.
      assertThat(sshd.sessions()).isEqualTo(1);
      assertThat(sshd.requests()).containsExactly(TunnelSshd.NAME + ":" + server.port());
    }
  }

  @Test
  void aCertificateForAnotherNameIsRefusedThroughTheTunnelToo() throws Exception {
    HeldCertificate ca = new HeldCertificate.Builder().certificateAuthority(0).build();
    HeldCertificate cert = new HeldCertificate.Builder().signedBy(ca).addSubjectAlternativeName("other.example.com")
        .build();
    HandshakeCertificates tls = new HandshakeCertificates.Builder().heldCertificate(cert, ca.certificate()).build();
    try (FakeServer server = new FakeServer(tls.sslSocketFactory())) {
      server.on("GET /collections", 200, LIST);
      ConnectionConfig cfg = cfg("https://" + TunnelSshd.NAME + ":" + server.port(), 4, true, ca.certificatePem());
      assertThatThrownBy(() -> qdrant.execute(TestCtx.call(VectorTools.LIST, "{}"), cfg, secrets(), TestCtx.of()))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("Hostname " + TunnelSshd.NAME + " not verified");
      assertThat(server.to("GET /collections")).isEmpty();
    }
  }

  @Test
  void approvalsNameTheTunnelAndSuggestionsAskTheServerThroughIt() throws Exception {
    try (FakeServer server = new FakeServer()) {
      server.on("GET /collections", 200, LIST).on("POST /collections/docs/points", 200,
          "{\"result\":[],\"status\":\"ok\"}");
      ConnectionConfig cfg = cfg("http://localhost:" + server.port(), 5, true, null);
      PreparedAction p = qdrant.prepare(TestCtx.call(VectorTools.UPSERT, "{\"collection\": \"docs\", \"records\": "
          + "[{\"id\": 1, \"vector\": [0.1, 0.2]}]}"), cfg, secrets(), TestCtx.of());
      assertThat(p.preview()).as(p.message()).isNotNull();
      assertThat(p.preview().target()).contains("localhost:" + server.port(), " via 127.0.0.1:" + sshd.port());

      assertThat(qdrant.suggest(cfg, secrets(), TestCtx.of(), Suggestions.Scope.LOCAL).isEmpty()).isTrue();
      Suggestions service = qdrant.suggest(cfg, secrets(), TestCtx.of(), Suggestions.Scope.SERVICE);
      assertThat(service.fields().get("/collections").options()).extracting(Suggestions.Option::value)
          .contains("docs", "faq");
    }
  }
}
