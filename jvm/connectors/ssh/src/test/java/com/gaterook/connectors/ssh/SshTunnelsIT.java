package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import com.gaterook.connectors.support.PersonOnly;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * SSH tunnels of database connections against an in-process SSH server ({@link TunnelSshd}) and plain TCP and HTTP
 * servers behind it: the host key's trust, the sign-in, channels to a name only the SSH server knows, read timeouts,
 * what the SSH server refuses, the fixed list of addresses no tunnel reaches, sessions per version of a connection,
 * and the two proxies on loopback with their own credentials.
 */
class SshTunnelsIT {

  private TunnelSshd sshd;
  private SshTunnels tunnels;
  private Echo echo;

  @BeforeEach
  void start() throws Exception {
    sshd = TunnelSshd.start();
    tunnels = new SshTunnels("test");
    echo = new Echo();
  }

  @AfterEach
  void stop() throws IOException {
    tunnels.close();
    sshd.close();
    echo.close();
  }

  // ── The form ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theSectionComesBeforeAdvancedAndItsSignInFieldsAreItsOwn() {
    JsonNode schema = TestConfigs.json("""
        {"type":"object","properties":{"connection":{"type":"object"},"credentials":{"type":"object"},
         "advanced":{"type":"object"}},"$defs":{"other":{"type":"string"}}}""");
    JsonNode with = SshTunnels.withTunnel(schema);
    List<String> order = new ArrayList<>();
    with.path("properties").properties().forEach(e -> order.add(e.getKey()));
    assertThat(order).containsExactly("connection", "credentials", "sshTunnel", "advanced");
    assertThat(with.path("$defs").has("sshTunnelCredentials")).isTrue();
    assertThat(with.path("$defs").has("other")).isTrue();
    assertThat(schema.path("properties").has("sshTunnel")).as("the input stays as it was").isFalse();
    // What Trust writes, and the known_hosts lines that trust as a pin does, are the person's alone.
    assertThat(PersonOnly.covers(with, "/sshTunnel/hostKeys/pinned")).isTrue();
    assertThat(PersonOnly.covers(with, "/sshTunnel/hostKeys/knownHosts")).isTrue();
    // A schema without an advanced section gets the tunnel at the end.
    JsonNode flat = SshTunnels.withTunnel(TestConfigs.json("{\"properties\":{\"connection\":{}}}"));
    List<String> flatOrder = new ArrayList<>();
    flat.path("properties").properties().forEach(e -> flatOrder.add(e.getKey()));
    assertThat(flatOrder).containsExactly("connection", "sshTunnel");
  }

  @Test
  void aSectionWithoutAHostMeansNoTunnel() throws Exception {
    assertThat(tunnels.route(config("c1", 1, null))).isNull();
    ObjectNode blank = JsonNodeFactory.instance.objectNode();
    blank.put("host", " ");
    assertThat(tunnels.route(config("c1", 1, blank))).isNull();
    assertThat(SshTunnels.via(config("c1", 1, null))).isEmpty();
    assertThat(SshTunnels.via(config("c1", 1, sshd.section(true)))).isEqualTo(" via 127.0.0.1:" + sshd.port());
  }

  @Test
  void aSectionThatIsntValidIsThePersonsToFix() {
    ObjectNode noUser = sshd.section(true);
    noUser.remove("username");
    assertThatThrownBy(() -> tunnels.route(config("c1", 1, noUser))).isInstanceOf(ConnectorException.class)
        .hasMessageContaining("user");
    ObjectNode badPort = sshd.section(true).put("port", 70000);
    assertThatThrownBy(() -> tunnels.route(config("c1", 1, badPort))).hasMessageContaining("port");
  }

  // ── Trust and sign-in ─────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anUnknownHostKeyIsOfferedForTrustBeforeAnyCredentialIsResolved() throws Exception {
    TestSecrets secrets = password();
    try (SshTunnels.Route route = tunnels.ephemeral(config("c1", 1, sshd.section(false)))) {
      List<TestResult.Check> checks = new ArrayList<>();
      TestResult r = route.test(secrets, TestCtx.read(), checks);
      assertThat(r).isNotNull();
      TestResult.Confirmation c = r.needsConfirmation();
      assertThat(c.kind()).isEqualTo("host-key");
      assertThat(c.text()).startsWith("First connection to the SSH server 127.0.0.1:" + sshd.port());
      assertThat(c.data().path("host").asString()).isEqualTo("127.0.0.1");
      assertThat(c.data().path("port").asInt()).isEqualTo(sshd.port());
      assertThat(c.data().path("fingerprint").asString()).startsWith("SHA256:");
      assertThat(c.configPatch().at("/sshTunnel/hostKeys/pinned/0").asString()).isEqualTo(sshd.hostKeyLine());
      assertThat(secrets.resolved).hasValue(0);
      assertThat(sshd.passwordSignIns()).isZero();
    }
  }

  @Test
  void aChangedHostKeyFailsWithTheKeyItSaw() throws Exception {
    ObjectNode other = sshd.section(false);
    try (TunnelSshd impostor = TunnelSshd.start()) {
      other.putObject("hostKeys").putArray("pinned").add(impostor.hostKeyLine());
      try (SshTunnels.Route route = tunnels.ephemeral(config("c1", 1, other))) {
        TestResult r = route.test(password(), TestCtx.read(), new ArrayList<>());
        assertThat(r.ok()).isFalse();
        assertThat(r.error().code()).isEqualTo("ssh.host-key-changed");
        assertThat(r.details().path("publicKey").asString()).isEqualTo(sshd.hostKeyLine());
      }
    }
  }

  @Test
  void aTestSignsInAndKeepsTheSessionForItsOwnConnection() throws Exception {
    try (SshTunnels.Route route = tunnels.ephemeral(config("c1", 1, sshd.section(true)))) {
      List<TestResult.Check> checks = new ArrayList<>();
      assertThat(route.test(password(), TestCtx.read(), checks)).isNull();
      assertThat(checks).extracting(TestResult.Check::name).containsExactly("ssh tunnel host key",
          "ssh tunnel sign-in");
      assertThat(checks.get(1).detail()).isEqualTo("tunnel · password at 127.0.0.1:" + sshd.port());
      try (Socket s = route.connect(TunnelSshd.NAME, echo.port(), 2_000)) {
        assertThat(roundTrip(s, "ping")).isEqualTo("ping");
      }
    }
  }

  @Test
  void aRefusedSignInSaysWhoRefused() throws Exception {
    try (SshTunnels.Route route = tunnels.ephemeral(config("c1", 1, sshd.section(true)))) {
      TestResult r = route.test(new TestSecrets().with("/sshTunnel/credentials/password", "wrong"), TestCtx.read(),
          new ArrayList<>());
      assertThat(r.ok()).isFalse();
      assertThat(r.error().code()).isEqualTo("ssh-tunnel.auth");
      assertThat(r.error().message()).contains("rejected the password");
    }
  }

  // ── Channels ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aNameOnlyTheSshServerKnowsIsReachedThroughIt() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    TestSecrets secrets = password();
    TestCtx ctx = TestCtx.read();
    route.open(secrets, ctx);
    try (Socket s = route.connect(TunnelSshd.NAME, echo.port(), 2_000)) {
      assertThat(roundTrip(s, "hello through the tunnel")).isEqualTo("hello through the tunnel");
    }
    assertThat(sshd.requests()).containsExactly(TunnelSshd.NAME + ":" + echo.port());
    // The password of the session's sign-in is in the call's taint: an echo of it must be masked.
    assertThat(ctx.tainted()).contains(TunnelSshd.PASSWORD);
  }

  @Test
  void aReadTimeoutIsASocketTimeoutAndTheSocketGoesOn() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    try (Socket s = route.connect("127.0.0.1", echo.port(), 2_000)) {
      s.setSoTimeout(200);
      long t0 = System.nanoTime();
      assertThatThrownBy(() -> s.getInputStream().read()).isInstanceOf(SocketTimeoutException.class);
      assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)).isBetween(150L, 5_000L);
      s.setSoTimeout(5_000);
      assertThat(roundTrip(s, "after the timeout")).isEqualTo("after the timeout");
    }
  }

  @Test
  void aDialerReachesOnlyItsTarget() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    SshTunnels.Dialer dialer = route.dialer(TunnelSshd.NAME, echo.port());
    Socket other = dialer.socket();
    assertThatThrownBy(() -> other.connect(new InetSocketAddress("elsewhere.example", echo.port()), 1_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class,
            e -> assertThat(e.code()).isEqualTo("ssh-tunnel.target"));
    Socket otherPort = dialer.socket();
    assertThatThrownBy(() -> otherPort.connect(InetSocketAddress.createUnresolved(TunnelSshd.NAME, 1), 1_000))
        .isInstanceOf(SshTunnels.TunnelException.class);
    // An alias stands in for the name, as SQL Server's driver needs: the channel still goes to the target.
    Socket aliased = dialer.alias("127.0.0.2").socket();
    aliased.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.2"), echo.port()), 2_000);
    try (aliased) {
      assertThat(roundTrip(aliased, "alias")).isEqualTo("alias");
    }
    assertThat(sshd.requests()).containsExactly(TunnelSshd.NAME + ":" + echo.port());
  }

  @Test
  void anSshServerThatDoesntForwardSaysSo() throws Exception {
    try (TunnelSshd closed = TunnelSshd.start(false)) {
      SshTunnels.Route route = tunnels.route(config("c2", 1, closed.section(true)));
      route.open(password(), TestCtx.read());
      assertThatThrownBy(() -> route.connect("127.0.0.1", echo.port(), 2_000))
          .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
            assertThat(e.code()).isEqualTo("ssh-tunnel.forwarding");
            assertThat(e.getMessage()).contains("AllowTcpForwarding");
          });
    }
  }

  @Test
  void aTargetThatRefusesSaysItsAsTheSshServerSeesIt() throws Exception {
    int nothing;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      nothing = free.getLocalPort();
    }
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    assertThatThrownBy(() -> route.connect("127.0.0.1", nothing, 3_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.target");
          assertThat(e.getMessage()).contains("couldn't connect to 127.0.0.1:" + nothing)
              .contains("as the SSH server sees them");
        });
  }

  @Test
  void metadataAndReservedAddressesAreRefusedBeforeTheSshServerIsAsked() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    for (String host : List.of("169.254.169.254", "metadata.google.internal", "0.0.0.0", "2130706433")) {
      assertThatThrownBy(() -> route.connect(host, 80, 1_000)).as(host)
          .isInstanceOfSatisfying(SshTunnels.TunnelException.class,
              e -> assertThat(e.code()).isEqualTo("ssh-tunnel.blocked"));
    }
    assertThat(sshd.requests()).isEmpty();
  }

  @Test
  void aChannelNeedsTheSessionACallOpened() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    assertThatThrownBy(() -> route.connect("127.0.0.1", echo.port(), 1_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.closed");
          assertThat(e.getMessage()).contains("isn't open");
        });
  }

  @Test
  void aCallRefusesAHostKeyNobodyTrusted() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(false)));
    TestSecrets secrets = password();
    assertThatThrownBy(() -> route.open(secrets, TestCtx.read()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("isn't trusted yet");
        });
    assertThat(secrets.resolved).hasValue(0);
  }

  // ── Sessions ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void oneSessionServesTheCallsOfAVersionAndANewVersionGetsItsOwn() throws Exception {
    ConnectionConfig v1 = config("c1", 1, sshd.section(true));
    SshTunnels.Route first = tunnels.route(v1);
    first.open(password(), TestCtx.read());
    Socket kept = first.connect("127.0.0.1", echo.port(), 2_000);
    SshTunnels.Route again = tunnels.route(v1);
    assertThat(again).isSameAs(first);
    again.open(password(), TestCtx.read());
    try (Socket s = again.connect("127.0.0.1", echo.port(), 2_000)) {
      assertThat(roundTrip(s, "same session")).isEqualTo("same session");
    }
    assertThat(sshd.sessions()).isEqualTo(1);

    SshTunnels.Route second = tunnels.route(config("c1", 2, sshd.section(true)));
    assertThat(second).isNotSameAs(first);
    second.open(password(), TestCtx.read());
    assertThat(sshd.sessions()).isEqualTo(2);
    // The old version's channel goes on until it ends; then its session closes.
    assertThat(roundTrip(kept, "still the old one")).isEqualTo("still the old one");
    assertThat(first.closed()).isFalse();
    kept.close();
    awaitTrue(first::closed);
    assertThat(tunnels.routes()).isEqualTo(1);
  }

  @Test
  void forgettingAConnectionClosesItsRouteOnceIdle() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    tunnels.forget("c1");
    awaitTrue(route::closed);
    assertThat(tunnels.routes()).isZero();
    assertThatThrownBy(() -> route.open(password(), TestCtx.read())).isInstanceOf(ConnectorException.class);
  }

  // ── The SOCKS5 proxy ──────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theSocksProxyServesOnlyItsOwnPassword() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    SshTunnels.Socks socks = route.socks();
    assertThat(socks.toString()).doesNotContain(socks.password());
    // No user name and password offered: no acceptable method.
    try (Socket s = new Socket(socks.host(), socks.port())) {
      s.setSoTimeout(5_000);
      s.getOutputStream().write(new byte[] {5, 1, 0});
      assertThat(s.getInputStream().readNBytes(2)).containsExactly(5, 0xff);
    }
    // The wrong password.
    try (Socket s = new Socket(socks.host(), socks.port())) {
      s.setSoTimeout(5_000);
      assertThat(signIn(s, socks.username(), socks.password() + "x")).isEqualTo(1);
    }
    // The right one, a name the SSH server resolves.
    try (Socket s = new Socket(socks.host(), socks.port())) {
      s.setSoTimeout(5_000);
      assertThat(signIn(s, socks.username(), socks.password())).isZero();
      byte[] name = TunnelSshd.NAME.getBytes(StandardCharsets.US_ASCII);
      OutputStream out = s.getOutputStream();
      out.write(new byte[] {5, 1, 0, 3, (byte) name.length});
      out.write(name);
      out.write(new byte[] {(byte) (echo.port() >> 8), (byte) echo.port()});
      byte[] reply = s.getInputStream().readNBytes(10);
      assertThat(reply[1]).isZero();
      assertThat(roundTrip(s, "through socks")).isEqualTo("through socks");
    }
    assertThat(sshd.requests()).containsExactly(TunnelSshd.NAME + ":" + echo.port());
  }

  @Test
  void aWindowTakesOneClientWithoutAPasswordToItsTargetAndThenStopsListening() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    SshTunnels.Dialer dialer = route.dialer(TunnelSshd.NAME, echo.port());
    Socket client;
    try (SshTunnels.Window window = dialer.window()) {
      client = new Socket(window.host(), window.port());
      client.setSoTimeout(5_000);
      OutputStream out = client.getOutputStream();
      out.write(new byte[] {5, 1, 0});
      assertThat(client.getInputStream().readNBytes(2)).containsExactly(5, 0);
      byte[] name = TunnelSshd.NAME.getBytes(StandardCharsets.US_ASCII);
      out.write(new byte[] {5, 1, 0, 3, (byte) name.length});
      out.write(name);
      out.write(new byte[] {(byte) (echo.port() >> 8), (byte) echo.port()});
      assertThat(client.getInputStream().readNBytes(10)[1]).isZero();
      // The one client is taken: nobody else may connect to the window.
      int port = window.port();
      awaitTrue(() -> {
        try (Socket other = new Socket()) {
          other.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 200);
          return false;
        } catch (IOException refused) {
          return true;
        }
      });
    }
    // Closing the window keeps the connection it carried.
    try (client) {
      assertThat(roundTrip(client, "after the window")).isEqualTo("after the window");
    }
  }

  @Test
  void aWindowReachesOnlyItsTarget() throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
    route.open(password(), TestCtx.read());
    try (SshTunnels.Window window = route.dialer(TunnelSshd.NAME, echo.port()).window();
         Socket client = new Socket(window.host(), window.port())) {
      client.setSoTimeout(5_000);
      OutputStream out = client.getOutputStream();
      out.write(new byte[] {5, 1, 0});
      client.getInputStream().readNBytes(2);
      byte[] name = "elsewhere.example".getBytes(StandardCharsets.US_ASCII);
      out.write(new byte[] {5, 1, 0, 3, (byte) name.length});
      out.write(name);
      out.write(new byte[] {(byte) (echo.port() >> 8), (byte) echo.port()});
      assertThat(client.getInputStream().readNBytes(10)[1]).as("connection refused").isEqualTo((byte) 5);
    }
    assertThat(sshd.requests()).isEmpty();
  }

  // ── The HTTP proxy ────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theHttpProxyForwardsOneRequestAndKeepsItsTokenToItself() throws Exception {
    Map<String, String> seen = new ConcurrentHashMap<>();
    HttpServer origin = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    origin.createContext("/", exchange -> {
      seen.put("path", exchange.getRequestURI().toString());
      seen.put("host", String.valueOf(exchange.getRequestHeaders().getFirst("Host")));
      seen.put("auth", String.valueOf(exchange.getRequestHeaders().getFirst("Proxy-Authorization")));
      byte[] body = exchange.getRequestBody().readAllBytes();
      byte[] answer = ("got " + exchange.getRequestMethod() + " " + body.length).getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, answer.length);
      exchange.getResponseBody().write(answer);
      exchange.close();
    });
    origin.start();
    try {
      int port = origin.getAddress().getPort();
      SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
      route.open(password(), TestCtx.read());
      SshTunnels.HttpProxy proxy = route.httpProxy(TunnelSshd.NAME, port);
      assertThat(proxy.toString()).doesNotContain(proxy.authorization());
      HttpClient client = HttpClient.newBuilder().proxy(proxy.selector()).version(HttpClient.Version.HTTP_1_1)
          .connectTimeout(Duration.ofSeconds(5)).build();
      URI uri = URI.create("http://" + TunnelSshd.NAME + ":" + port + "/_cat/indices?v=true");

      HttpResponse<String> get = client.send(HttpRequest.newBuilder(uri)
          .header(SshTunnels.HttpProxy.HEADER, proxy.authorization()).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(get.statusCode()).isEqualTo(200);
      assertThat(get.body()).isEqualTo("got GET 0");
      assertThat(seen).containsEntry("path", "/_cat/indices?v=true")
          .containsEntry("host", TunnelSshd.NAME + ":" + port).containsEntry("auth", "null");

      // A body of known length, and one in chunks.
      HttpResponse<String> post = client.send(HttpRequest.newBuilder(uri)
          .header(SshTunnels.HttpProxy.HEADER, proxy.authorization())
          .POST(HttpRequest.BodyPublishers.ofString("{\"query\":1}")).build(), HttpResponse.BodyHandlers.ofString());
      assertThat(post.body()).isEqualTo("got POST 11");
      HttpResponse<String> chunked = client.send(HttpRequest.newBuilder(uri)
          .header(SshTunnels.HttpProxy.HEADER, proxy.authorization())
          .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new java.io.ByteArrayInputStream(new byte[70_000])))
          .build(), HttpResponse.BodyHandlers.ofString());
      assertThat(chunked.body()).isEqualTo("got POST 70000");

      // Without the token, or to another target, nothing goes through.
      HttpResponse<String> noToken = client.send(HttpRequest.newBuilder(uri).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(noToken.statusCode()).isEqualTo(407);
      HttpResponse<String> elsewhere = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
          + "/")).header(SshTunnels.HttpProxy.HEADER, proxy.authorization()).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(elsewhere.statusCode()).isEqualTo(403);
      assertThat(sshd.requests()).allMatch(r -> r.equals(TunnelSshd.NAME + ":" + port));
    } finally {
      origin.stop(0);
    }
  }

  @Test
  void httpsGoesThroughConnectWithTheDatabasesOwnNameChecked(@TempDir Path dir) throws Exception {
    SSLContext[] tls = certificateFor(TunnelSshd.NAME, dir);
    HttpsServer origin = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    origin.setHttpsConfigurator(new HttpsConfigurator(tls[0]));
    Map<String, String> seen = new ConcurrentHashMap<>();
    origin.createContext("/", exchange -> {
      seen.put("auth", String.valueOf(exchange.getRequestHeaders().getFirst("Proxy-Authorization")));
      byte[] answer = "secure".getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, answer.length);
      exchange.getResponseBody().write(answer);
      exchange.close();
    });
    origin.start();
    try {
      int port = origin.getAddress().getPort();
      SshTunnels.Route route = tunnels.route(config("c1", 1, sshd.section(true)));
      route.open(password(), TestCtx.read());
      SshTunnels.HttpProxy proxy = route.httpProxy(TunnelSshd.NAME, port);
      HttpClient client = HttpClient.newBuilder().proxy(proxy.selector()).sslContext(tls[1])
          .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
      HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create("https://" + TunnelSshd.NAME + ":" + port
          + "/")).header(SshTunnels.HttpProxy.HEADER, proxy.authorization()).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      assertThat(r.statusCode()).isEqualTo(200);
      assertThat(r.body()).isEqualTo("secure");
      // The JDK sent the token to the proxy with CONNECT and kept it out of the request inside TLS.
      assertThat(seen).containsEntry("auth", "null");
      assertThat(sshd.requests()).containsExactly(TunnelSshd.NAME + ":" + port);
    } finally {
      origin.stop(0);
    }
  }

  // ── Helpers ───────────────────────────────────────────────────────────────────────────────────────────────────

  private static ConnectionConfig config(String id, long version, ObjectNode tunnel) {
    ObjectNode c = JsonNodeFactory.instance.objectNode();
    c.putObject("connection").put("host", TunnelSshd.NAME).put("port", 5432);
    if (tunnel != null) {
      c.set("sshTunnel", tunnel);
    }
    return new ConnectionConfig(id, "db-" + id, "postgres", Env.DEV, version, c,
        java.util.Set.of("/sshTunnel/credentials/password"), JsonNodeFactory.instance.objectNode());
  }

  private static TestSecrets password() {
    return new TestSecrets().with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  private static String roundTrip(Socket s, String text) throws IOException {
    byte[] bytes = (text + "\n").getBytes(StandardCharsets.UTF_8);
    s.getOutputStream().write(bytes);
    s.getOutputStream().flush();
    byte[] back = new DataInputStream(s.getInputStream()).readNBytes(bytes.length);
    return new String(back, StandardCharsets.UTF_8).strip();
  }

  /** RFC 1928 greeting with user name and password, then RFC 1929; the server's status. */
  private static int signIn(Socket s, String user, String password) throws IOException {
    OutputStream out = s.getOutputStream();
    InputStream in = s.getInputStream();
    out.write(new byte[] {5, 2, 0, 2});
    assertThat(in.readNBytes(2)).containsExactly(5, 2);
    byte[] u = user.getBytes(StandardCharsets.US_ASCII);
    byte[] p = password.getBytes(StandardCharsets.US_ASCII);
    out.write(1);
    out.write(u.length);
    out.write(u);
    out.write(p.length);
    out.write(p);
    byte[] status = in.readNBytes(2);
    return status[1] & 0xff;
  }

  private static void awaitTrue(java.util.function.BooleanSupplier condition) throws InterruptedException {
    long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (!condition.getAsBoolean()) {
      if (System.nanoTime() > until) {
        throw new AssertionError("timed out");
      }
      Thread.sleep(20);
    }
  }

  /** A server certificate for {@code name} only, made with the JDK's keytool; [0] serves it, [1] trusts it. */
  private static SSLContext[] certificateFor(String name, Path dir) throws Exception {
    Path store = dir.resolve("server.p12");
    String pw = "test-only-0001";
    keytool("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=" + name,
        "-ext", "SAN=dns:" + name, "-validity", "2", "-keystore", store.toString(), "-storetype", "PKCS12",
        "-storepass", pw, "-keypass", pw, "-noprompt");
    KeyStore keys = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(store)) {
      keys.load(in, pw.toCharArray());
    }
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(keys, pw.toCharArray());
    SSLContext server = SSLContext.getInstance("TLS");
    server.init(kmf.getKeyManagers(), null, null);
    KeyStore trust = KeyStore.getInstance("PKCS12");
    trust.load(null, null);
    trust.setCertificateEntry("server", keys.getCertificate("server"));
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(trust);
    SSLContext client = SSLContext.getInstance("TLS");
    client.init(null, tmf.getTrustManagers(), null);
    return new SSLContext[] {server, client};
  }

  private static void keytool(String... args) throws IOException, InterruptedException {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
    command.addAll(List.of(args));
    Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (!p.waitFor(60, TimeUnit.SECONDS) || p.exitValue() != 0) {
      throw new IOException("keytool failed: " + out);
    }
  }

  /** A TCP server on loopback that sends back every line it receives. */
  private static final class Echo implements AutoCloseable {
    private final ServerSocket server;

    Echo() throws IOException {
      server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
      Thread.ofVirtual().start(() -> {
        while (!server.isClosed()) {
          try {
            Socket s = server.accept();
            Thread.ofVirtual().start(() -> {
              try (s) {
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                byte[] buffer = new byte[8192];
                int n;
                while ((n = in.read(buffer)) >= 0) {
                  out.write(buffer, 0, n);
                  out.flush();
                }
              } catch (IOException ignored) {
                // The client went away.
              }
            });
          } catch (IOException e) {
            return;
          }
        }
      });
    }

    int port() {
      return server.getLocalPort();
    }

    @Override
    public void close() throws IOException {
      server.close();
    }
  }
}
