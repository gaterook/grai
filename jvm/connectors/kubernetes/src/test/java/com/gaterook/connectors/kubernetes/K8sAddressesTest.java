package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.json;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.support.egress.AddressPolicy;
import com.gaterook.connectors.support.egress.EgressClients;
import com.gaterook.connectors.support.egress.EgressSpec;
import com.gaterook.connectors.support.egress.HostResolver;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * Where an API server a person configured, and the proxy in front of it, may be reached (ARCHITECTURE.md §9): private
 * addresses and this computer as before, whatever the environment's HTTP policy; never cloud metadata or GateRook's
 * own listener, by IP literal or by a name that resolves there, on tools, approvals, Test connection and health
 * checks.
 */
class K8sAddressesTest {

  private static final String VERSION = "{\"gitVersion\":\"v1.37.0\",\"platform\":\"linux/arm64\"}";
  private static final String GET_PODS = "{\"kind\":\"pods\"}";

  private final Map<String, String> token = Map.of(K8sSettings.TOKEN, "cnry-sa-token-4d1x");
  /** Names the core's resolver answers itself, like a DNS server a person doesn't control; "": no answer. */
  private final Map<String, String> names = new ConcurrentHashMap<>();
  private final List<EgressClients> guards = new ArrayList<>();
  private FakeApiServer api;
  private KubernetesConnector connector;
  private int apiPort;

  @BeforeEach
  void start() throws IOException {
    api = new FakeApiServer();
    api.json("GET", "/version", VERSION);
    apiPort = URI.create(api.url()).getPort();
    connector = new KubernetesConnector();
  }

  @AfterEach
  void stop() {
    connector.close();
    guards.forEach(EgressClients::close);
    api.close();
  }

  @Test
  void theApiServerIsNeverCalledAtACloudMetadataAddress() {
    names.put("k8s.dev.internal", "169.254.169.254");
    Map<String, String> refused = Map.of(
        "https://169.254.169.254:6443", "169.254.169.254 is a link-local, cloud metadata or reserved address",
        "https://[fd00:ec2::254]", "fd00:ec2::254 is a link-local, cloud metadata or reserved address",
        "https://metadata.google.internal", "metadata.google.internal is a cloud metadata name",
        "https://k8s.dev.internal:6443", "k8s.dev.internal resolves to 169.254.169.254");

    refused.forEach((server, reason) -> assertThatThrownBy(() -> connector.execute(call("k8s_get", GET_PODS),
        cfg(server, null), secrets(token), core(apiPort))).as(server)
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains(reason);
        }));
  }

  @Test
  void theCoresOwnListenerIsNeverCalledByAddressOrByName() {
    names.put("k8s.dev.internal", "127.0.0.1");
    for (String host : List.of("127.0.0.1", "localhost", "k8s.dev.internal")) {
      ConnectionConfig cfg = cfg("https://" + host + ":" + apiPort, null);
      assertThatThrownBy(() -> connector.execute(call("k8s_get", GET_PODS), cfg, secrets(token), core(apiPort)))
          .as(host).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).contains("is GateRook itself");
          });
      assertThatThrownBy(() -> connector.prepare(call("k8s_rollout_restart",
          "{\"kind\":\"deployment\",\"name\":\"api\"}"), cfg, secrets(token), core(apiPort)))
          .as("a change is refused before its approval is asked for")
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(api.requests).isEmpty();
  }

  @Test
  void testConnectionAndHealthExplainTheRefusal() {
    ConnectionConfig cfg = cfg(api.url(), null);

    TestResult t = connector.test(cfg, secrets(token), core(apiPort));
    assertThat(t.ok()).isFalse();
    assertThat(t.error().code()).isEqualTo("k8s.refused");
    assertThat(t.error().message()).contains("is GateRook itself");

    HealthResult h = connector.health(cfg, secrets(token), core(apiPort));
    assertThat(h.state()).isEqualTo(HealthResult.State.UNREACHABLE);
    assertThat(h.message()).contains("is GateRook itself");
    assertThat(api.requests).isEmpty();
  }

  @Test
  void aClusterOnThisComputerStillAnswersWithoutAnEnvironmentRange() {
    HealthResult h = connector.health(cfg(api.url(), null), secrets(token), core(otherPort()));

    assertThat(h.state()).as(h.message()).isNotEqualTo(HealthResult.State.UNREACHABLE);
    assertThat(api.requests("GET", "/version")).hasSize(1);
  }

  @Test
  void aProxyAtARefusedAddressGetsNoRequest() throws Exception {
    names.put("proxy.dev.internal", "169.254.169.254");
    try (ServerSocket core = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      int corePort = core.getLocalPort();
      Map<String, String> refused = Map.of(
          "http://169.254.169.254:3128", "169.254.169.254 is a link-local, cloud metadata or reserved address",
          "http://proxy.dev.internal:3128", "proxy.dev.internal resolves to 169.254.169.254",
          "http://127.0.0.1:" + corePort, "is GateRook itself");

      refused.forEach((proxy, reason) -> assertThatThrownBy(() -> connector.execute(call("k8s_get", GET_PODS),
          cfg(api.url(), proxy), secrets(token), core(corePort))).as(proxy)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).startsWith("The HTTPS proxy can't be used: ").contains(reason);
          }));
      TestResult t = connector.test(cfg(api.url(), "http://127.0.0.1:" + corePort), secrets(token), core(corePort));
      assertThat(t.error().code()).isEqualTo("k8s.refused");

      // Nothing ever connected to the listener that stands for the core.
      core.setSoTimeout(200);
      assertThatThrownBy(core::accept).isInstanceOf(SocketTimeoutException.class);
    }
    assertThat(api.requests).isEmpty();
  }

  @Test
  void aProxyOnThisComputerStillTunnelsToTheApiServer() throws Exception {
    try (ConnectProxy proxy = new ConnectProxy(InetAddress.getByName("127.0.0.1"))) {
      HealthResult h = connector.health(cfg(api.url(), "http://127.0.0.1:" + proxy.port()), secrets(token),
          core(otherPort()));

      assertThat(h.state()).as(h.message()).isNotEqualTo(HealthResult.State.UNREACHABLE);
      assertThat(proxy.targets).containsExactly("localhost:" + apiPort);
      assertThat(api.requests("GET", "/version")).hasSize(1);
    }
  }

  @Test
  void theProxyIsReachedAtTheAddressThatWasJudged() throws Exception {
    InetAddress v6 = InetAddress.getByName("::1");
    assumeTrue(canBind(v6), "this computer has no IPv6 loopback");
    // The guard's resolver answers ::1 for the proxy's name; the system's own answer starts with 127.0.0.1, where
    // nothing listens on this port. The tunnel exists only if the client went to the address that was judged.
    names.put("localhost", "::1");
    try (ConnectProxy proxy = new ConnectProxy(v6)) {
      HealthResult h = connector.health(cfg(api.url(), "http://localhost:" + proxy.port()), secrets(token),
          core(otherPort()));

      assertThat(h.state()).as(h.message()).isNotEqualTo(HealthResult.State.UNREACHABLE);
      assertThat(proxy.targets).containsExactly("localhost:" + apiPort);
    }
  }

  @Test
  void aNameWithoutAnAnswerIsRefusedUnlessAProxyResolvesIt() throws Exception {
    names.put("k8s.nowhere.invalid", "");
    ConnectionConfig direct = cfg("https://k8s.nowhere.invalid:6443", null);

    // The client would ask for the name again, and nobody would judge what it was told then.
    assertThatThrownBy(() -> connector.execute(call("k8s_get", GET_PODS), direct, secrets(token), core(otherPort())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE);
          assertThat(e.getMessage()).contains("k8s.nowhere.invalid can't be resolved");
        });
    assertThat(connector.test(direct, secrets(token), core(otherPort())).error().code()).isEqualTo("k8s.unreachable");

    // A proxy resolves the name in this computer's place: the request goes to it with the name as it is.
    try (ConnectProxy proxy = new ConnectProxy(InetAddress.getByName("127.0.0.1"))) {
      connector.health(cfg("https://k8s.nowhere.invalid:6443", "http://127.0.0.1:" + proxy.port()), secrets(token),
          core(otherPort()));

      assertThat(proxy.targets).isNotEmpty().allMatch("k8s.nowhere.invalid:6443"::equals);
    }
    assertThat(api.requests).isEmpty();
  }

  // ── fixtures ────────────────────────────────────────────────────────────────────────────────────────────────

  /** A token connection to {@code server} with the fake API server's certificate as its CA. */
  private ConnectionConfig cfg(String server, String proxy) {
    ObjectNode config = json(api.tokenConfig("app-dev"));
    config.put("server", server);
    if (proxy != null) {
      config.put("proxy", proxy);
    }
    return K8sTestKit.cfg("c1", Env.DEV, config.toString(), null);
  }

  /**
   * The context of a call in the core: its egress guard names the core's own port and resolves names; the environment
   * allows no private range (the default), which a configured cluster doesn't need.
   */
  private K8sTestKit.Ctx core(int corePort) {
    HostResolver resolver = host -> {
      String address = names.get(host);
      if (address != null && address.isEmpty()) {
        throw new UnknownHostException(host);
      }
      return address != null ? List.of(InetAddress.getByName(address)) : HostResolver.SYSTEM.resolve(host);
    };
    EgressClients egress = new EgressClients(new EgressClients.Settings("GateRook/test", Set.of(corePort), resolver));
    guards.add(egress);
    K8sTestKit.Ctx ctx = K8sTestKit.ctx(Env.DEV);
    ctx.timeout = Duration.ofSeconds(5);
    ctx.egress = egress.egress(EgressSpec.of("connection:c1", AddressPolicy.publicOnly(Set.of(corePort))));
    return ctx;
  }

  /** A port of the core that is not the fake API server's. */
  private int otherPort() {
    return apiPort == 7465 ? 7466 : 7465;
  }

  private static boolean canBind(InetAddress address) {
    try {
      new ServerSocket(0, 1, address).close();
      return true;
    } catch (IOException e) {
      return false;
    }
  }

  /** An HTTP proxy that tunnels each CONNECT to the host and port it names, like the proxies clusters sit behind. */
  private static final class ConnectProxy implements AutoCloseable {
    private final ServerSocket server;
    final List<String> targets = new CopyOnWriteArrayList<>();

    ConnectProxy(InetAddress address) throws IOException {
      server = new ServerSocket(0, 16, address);
      Thread.ofVirtual().start(() -> {
        while (!server.isClosed()) {
          try {
            Socket client = server.accept();
            Thread.ofVirtual().start(() -> tunnel(client));
          } catch (IOException e) {
            return;
          }
        }
      });
    }

    int port() {
      return server.getLocalPort();
    }

    private void tunnel(Socket client) {
      try (client) {
        InputStream in = client.getInputStream();
        // "CONNECT host:port HTTP/1.1", headers, an empty line.
        String target = head(in).split(" ")[1];
        targets.add(target);
        int colon = target.lastIndexOf(':');
        try (Socket upstream = new Socket(target.substring(0, colon), Integer.parseInt(target.substring(colon + 1)))) {
          client.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n"
              .getBytes(StandardCharsets.US_ASCII));
          Thread.ofVirtual().start(() -> {
            try (upstream) {
              in.transferTo(upstream.getOutputStream());
            } catch (IOException e) {
              // The client closed the tunnel.
            }
          });
          upstream.getInputStream().transferTo(client.getOutputStream());
        }
      } catch (IOException | RuntimeException e) {
        // The tunnel ended.
      }
    }

    private static String head(InputStream in) throws IOException {
      ByteArrayOutputStream head = new ByteArrayOutputStream();
      int b;
      while ((b = in.read()) >= 0) {
        head.write(b);
        if (head.toString(StandardCharsets.US_ASCII).endsWith("\r\n\r\n")) {
          break;
        }
      }
      return head.toString(StandardCharsets.US_ASCII);
    }

    @Override
    public void close() throws IOException {
      server.close();
    }
  }
}
