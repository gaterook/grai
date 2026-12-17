package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.ssh.testing.FakeDocker;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Docker mode of SSH tunnels (docs/ssh-tunnels.md, "A server in Docker on the SSH server") against an in-process SSH
 * server with a fake Docker ({@link FakeDocker}): a name in a Docker network leads to its container's current address,
 * a recreated container is found again, names that lead nowhere or to several containers fail with their reason,
 * addresses are refused, each way of asking Docker and its refusals, Test connection's checks and hints, the setup
 * help, and that nothing of Docker's answers but a few fields leaves the parse.
 */
class SshTunnelsDockerIT {

  private static final String NETWORK = "shop_db";
  private static final String IP = "172.30.0.5";

  private FakeDocker docker;
  private TunnelSshd sshd;
  private SshTunnels tunnels;
  private Echo echo;

  @BeforeEach
  void start() throws Exception {
    docker = new FakeDocker().network(NETWORK, "172.30.0.0/16").network("other_net", "172.31.0.0/16")
        .compose("shop", "db", "postgres:16.13", NETWORK, IP, 5432)
        .compose("shop", "backend", "shop-backend:1", NETWORK, "172.30.0.6", 8080);
    sshd = TunnelSshd.start(docker);
    // The SSH server reaches the containers' addresses as a Docker host reaches its bridge networks.
    sshd.map(IP, "127.0.0.1").map("172.30.0.6", "127.0.0.1").map("172.30.0.7", "127.0.0.1");
    tunnels = new SshTunnels("test");
    echo = new Echo();
  }

  @AfterEach
  void stop() throws IOException {
    tunnels.close();
    sshd.close();
    echo.close();
    docker.close();
  }

  // ── Names and addresses ───────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aComposeServiceLeadsToItsContainersAddressInTheNetwork() throws Exception {
    SshTunnels.Route route = open(cli());
    try (Socket s = route.connect("db", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "through docker")).isEqualTo("through docker");
    }
    // The SSH server was asked for the container's address, never for the name it can't resolve.
    assertThat(sshd.requests()).containsExactly(IP + ":" + echo.port());
    assertThat(docker.commands()).allMatch(FakeDocker.CLI::equals);
    assertThat(docker.requests()).containsExactly("GET /networks/" + NETWORK,
        "GET /containers/json?filters={\"network\":[\"" + FakeDocker.id(NETWORK) + "\"],\"status\":[\"running\"]}");
  }

  @Test
  void theContainersNameAndShortIdAnswerTooAndCaseDoesntMatter() throws Exception {
    SshTunnels.Route route = open(cli());
    for (String name : List.of("shop-db-1", "SHOP-DB-1", FakeDocker.id("shop-db-1").substring(0, 12))) {
      try (Socket s = route.connect(name, echo.port(), 5_000)) {
        assertThat(roundTrip(s, name)).isEqualTo(name);
      }
    }
    assertThat(sshd.requests()).containsOnly(IP + ":" + echo.port());
  }

  @Test
  void aLookupIsReusedForAWhileSoAPoolAsksDockerOnce() throws Exception {
    SshTunnels.Route route = open(cli());
    for (int i = 0; i < 3; i++) {
      try (Socket s = route.connect("db", echo.port(), 5_000)) {
        assertThat(roundTrip(s, "n" + i)).isEqualTo("n" + i);
      }
    }
    assertThat(docker.requests()).hasSize(2);
  }

  @Test
  void aRecreatedContainerIsFoundAtItsNewAddress() throws Exception {
    SshTunnels.Route route = open(cli());
    try (Socket s = route.connect("db", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "before")).isEqualTo("before");
    }
    // Recreated: a new address, and nothing listens at the old one any more.
    docker.move("shop-db-1", "172.30.0.7");
    sshd.refuse(IP);
    try (Socket s = route.connect("db", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "after")).isEqualTo("after");
    }
    assertThat(sshd.requests()).containsExactly(IP + ":" + echo.port(), IP + ":" + echo.port(),
        "172.30.0.7:" + echo.port());
  }

  @Test
  void anAddressThatStillDoesntAnswerAfterAnotherLookupSaysWhichContainerItIs() throws Exception {
    SshTunnels.Route route = open(cli());
    sshd.refuse(IP);
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.target");
          assertThat(e.getMessage()).contains("db:" + echo.port() + " (shop-db-1 at " + IP + ":" + echo.port()
              + " in " + NETWORK + ")").contains("listening on port " + echo.port()).contains("rootless Docker");
        });
  }

  @Test
  void aNameNoContainerAnswersToSaysWhichNamesDo() throws Exception {
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("database", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-name");
          assertThat(e.getMessage()).contains("answers to database").contains("db, backend")
              .contains("shop-db-1");
        });
    assertThat(sshd.requests()).isEmpty();
    // The route remembers why for a driver behind a proxy, which hears only a reply code.
    assertThat(route.lastFailure().code()).isEqualTo("ssh-tunnel.docker-name");
  }

  @Test
  void aOneOffContainerDoesntAnswerToItsServiceButToItsName() throws Exception {
    docker.oneOff("shop-db-1");
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class,
            e -> assertThat(e.code()).isEqualTo("ssh-tunnel.docker-name"));
    try (Socket s = route.connect("shop-db-1", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "one-off")).isEqualTo("one-off");
    }
  }

  @Test
  void severalContainersAnsweringToANameAreAmbiguous() throws Exception {
    docker.compose("crm", "db", "postgres:16.13", NETWORK, "172.30.0.8", 5432);
    sshd.map("172.30.0.8", "127.0.0.1");
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-ambiguous");
          assertThat(e.getMessage()).contains("crm-db-1, shop-db-1");
        });
    try (Socket s = route.connect("crm-db-1", echo.port(), 5_000)) {
      assertThat(s.isConnected()).isTrue();
    }
  }

  @Test
  void aMissingNetworkNamesTheBridgeNetworksThere() throws Exception {
    SshTunnels.Route route = open(docker("shop_dbx", "cli", null));
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-network");
          assertThat(e.getMessage()).contains("no Docker network shop_dbx").contains("other_net, shop_db");
        });
  }

  @Test
  void aNetworkOtherThanALocalBridgeIsRefused() throws Exception {
    docker.network("swarm_net", "overlay", "swarm", "10.0.9.0/24");
    SshTunnels.Route route = open(docker("swarm_net", "cli", null));
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-network");
          assertThat(e.getMessage()).contains("an overlay network of scope swarm").contains("local bridge");
        });
  }

  @Test
  void anAddressOrTheSshServersOwnNameIsRefusedBeforeDockerIsAsked() throws Exception {
    SshTunnels.Route route = open(cli());
    for (String host : List.of("10.0.0.5", "localhost", "::1")) {
      assertThatThrownBy(() -> route.connect(host, echo.port(), 5_000))
          .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
            assertThat(e.code()).isEqualTo("ssh-tunnel.docker-name");
            assertThat(e.getMessage()).contains("set Server runs in Docker there to No");
          });
    }
    assertThat(docker.requests()).isEmpty();
    assertThat(sshd.requests()).isEmpty();
  }

  @Test
  void anAddressOutsideTheNetworksSubnetsIsRefused() throws Exception {
    docker.move("shop-db-1", "10.9.9.9");
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-address");
          assertThat(e.getMessage()).contains("10.9.9.9").contains("172.30.0.0/16");
        });
  }

  @Test
  void aMetadataAddressFromDockerIsRefusedAsAnyTarget() throws Exception {
    docker.network("odd_net", "169.254.0.0/16").compose("odd", "db", "postgres:16.13", "odd_net", "169.254.169.254",
        5432);
    SshTunnels.Route route = open(docker("odd_net", "cli", null));
    assertThatThrownBy(() -> route.connect("db", 5432, 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class,
            e -> assertThat(e.code()).isEqualTo("ssh-tunnel.blocked"));
    assertThat(sshd.requests()).isEmpty();
  }

  @Test
  void chunkedAnswersAreRead() throws Exception {
    docker.chunked(true);
    SshTunnels.Route route = open(cli());
    try (Socket s = route.connect("db", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "chunked")).isEqualTo("chunked");
    }
  }

  // ── Asking Docker ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aUserWithoutDockerAccessIsToldWhatToChange() throws Exception {
    docker.deny("permission denied while trying to connect to the Docker daemon socket at "
        + "unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.52/version\": dial unix "
        + "/var/run/docker.sock: connect: permission denied", 1);
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-access");
          assertThat(e.getMessage()).contains("tunnel may not use Docker").contains("docker group");
        });
  }

  @Test
  void sudoThatWantsAPasswordSaysWhichRuleIsMissing() throws Exception {
    docker.deny("sudo: a password is required", 1);
    SshTunnels.Route route = open(docker(NETWORK, "sudo", null));
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-access");
          assertThat(e.getMessage()).contains("asked tunnel for a password")
              .contains("/usr/bin/docker system dial-stdio");
        });
    assertThat(docker.commands()).containsOnly(FakeDocker.SUDO);
  }

  @Test
  void aServerWithoutTheDockerCommandSaysSo() throws Exception {
    docker.deny("sh: 1: docker: not found", 127);
    SshTunnels.Route route = open(cli());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-access");
          assertThat(e.getMessage()).contains("no docker command on the PATH");
        });
  }

  @Test
  void aDockerApiAddressNeedsNoExecAtAll() throws Exception {
    int api = docker.apiPort();
    SshTunnels.Route route = open(docker(NETWORK, "api", "127.0.0.1:" + api));
    try (Socket s = route.connect("db", echo.port(), 5_000)) {
      assertThat(roundTrip(s, "via the api")).isEqualTo("via the api");
    }
    assertThat(docker.commands()).isEmpty();
    assertThat(sshd.requests()).containsExactly("127.0.0.1:" + api, "127.0.0.1:" + api, IP + ":" + echo.port());
  }

  @Test
  void aDockerApiAddressThatDoesntAnswerSaysSo() throws Exception {
    int nothing;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      nothing = free.getLocalPort();
    }
    SshTunnels.Route route = open(docker(NETWORK, "api", "127.0.0.1:" + nothing));
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-access");
          assertThat(e.getMessage()).contains("Docker API at 127.0.0.1:" + nothing);
        });
  }

  // ── Test connection, the form and its help ────────────────────────────────────────────────────────────────────

  @Test
  void testConnectionChecksDockerThenNamesTheContainerItReached() throws Exception {
    ConnectionConfig cfg = config("c1", 1, Env.DEV, cli());
    TestResult r = tunnels.test(cfg, password(), TestCtx.read(), route -> {
      try (Socket s = route.connect("db", echo.port(), 5_000)) {
        roundTrip(s, "test");
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
      return TestResult.success(1, "PostgreSQL 16.13", "app", null);
    });
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("ssh tunnel host key",
        "ssh tunnel sign-in", "ssh tunnel docker", "ssh tunnel docker container");
    assertThat(r.checks().get(2).detail()).isEqualTo("Docker 29.5.2 · bridge network shop_db · Docker CLI");
    assertThat(r.checks().get(3).detail()).isEqualTo("db → shop-db-1 · " + IP + " in shop_db");
    assertThat(r.hints()).extracting(TestResult.Hint::code).containsExactly("ssh-tunnel.docker-privilege");
    assertThat(r.hints().get(0).severity()).isEqualTo(TestResult.Severity.INFO);
    assertThat(r.hints().get(0).field()).isEqualTo("/sshTunnel/docker/mode");

    TestResult prod = tunnels.test(config("c1", 2, Env.PROD, cli()), password(), TestCtx.read(),
        route -> TestResult.success(1, null, null, null));
    assertThat(prod.hints()).extracting(TestResult.Hint::severity).containsExactly(TestResult.Severity.WARNING);
    TestResult api = tunnels.test(config("c1", 3, Env.PROD, docker(NETWORK, "api", "127.0.0.1:"
        + docker.apiPort())), password(), TestCtx.read(), route -> TestResult.success(1, null, null, null));
    assertThat(api.hints()).as("a Docker API address needs no Docker access").isEmpty();
  }

  @Test
  void testConnectionStopsAtAMissingNetworkWithItsChecksSoFar() throws Exception {
    TestResult r = tunnels.test(config("c1", 1, Env.DEV, docker("nope", "cli", null)), password(), TestCtx.read(),
        route -> TestResult.success(1, null, null, null));
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("ssh-tunnel.docker-network");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("ssh tunnel host key",
        "ssh tunnel sign-in");
  }

  @Test
  void anUnhealthyContainerIsPointedOut() throws Exception {
    docker.status("shop-db-1", "Up 2 minutes (unhealthy)");
    TestResult r = tunnels.test(config("c1", 1, Env.DEV, cli()), password(), TestCtx.read(), route -> {
      try (Socket s = route.connect("db", echo.port(), 5_000)) {
        return TestResult.success(1, null, null, null);
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
    });
    assertThat(r.hints()).extracting(TestResult.Hint::code).contains("ssh-tunnel.docker-health");
    assertThat(r.hints()).anySatisfy(h -> assertThat(h.text()).contains("shop-db-1 is unhealthy"));
  }

  @Test
  void nothingRunsOnTheSshServerBeforeItsHostKeyIsTrusted() throws Exception {
    ObjectNode tunnel = sshd.section(false);
    tunnel.putObject("docker").put("mode", "cli").put("network", NETWORK);
    TestResult r = tunnels.test(config("c1", 1, Env.DEV, tunnel), password(), TestCtx.read(),
        route -> TestResult.success(1, null, null, null));
    assertThat(r.needsConfirmation()).isNotNull();
    assertThat(docker.commands()).isEmpty();
    assertThat(docker.requests()).isEmpty();
  }

  @Test
  void theSetupHelpOffersTheNetworksThenTheNamesAndPortsOfTheChosenOne() throws Exception {
    Suggestions s = tunnels.suggest(config("c1", 1, Env.DEV, cli()), password(), TestCtx.read(),
        route -> Suggestions.none());
    assertThat(s.fields().get("/sshTunnel/docker/network").options()).extracting(Suggestions.Option::value)
        .containsExactly("shop_db");
    Suggestions.Field host = s.fields().get("/connection/host");
    assertThat(host.value()).isEqualTo("db");
    assertThat(host.options()).extracting(Suggestions.Option::value).containsExactly("db", "shop-db-1", "backend",
        "shop-backend-1");
    assertThat(host.options().get(0).detail()).isEqualTo("shop-db-1 · postgres:16.13 · Up 3 days (healthy)");
    assertThat(host.source()).isEqualTo("Docker on 127.0.0.1:" + sshd.port());
    assertThat(s.fields().get("/connection/port").value()).isEqualTo("5432");
  }

  @Test
  void aUrlConnectorIsOfferedAUrlInTheNetwork() throws Exception {
    docker.compose("metrics", "prometheus", "prom/prometheus:v3.5.0", NETWORK, "172.30.0.9", 9090);
    ConnectionConfig base = config("c1", 1, Env.DEV, cli());
    ConnectionConfig cfg = new ConnectionConfig(base.id(), base.name(), "prometheus", base.env(), base.version(),
        base.config(), base.secretFields(), base.metadata());
    Suggestions s = tunnels.suggest(cfg, password(), TestCtx.read(), route -> Suggestions.none());
    assertThat(s.fields().get("/url").value()).isEqualTo("http://prometheus:9090");
  }

  @Test
  void aUrlsHostWithAnUnderscorePicksItsNetwork() throws Exception {
    docker.container("metrics_prom", null, null, "prom/prometheus:v3.5.0", "other_net", "172.31.0.9", 9090)
        .compose("other", "prometheus", "prom/prometheus:v3.5.0", NETWORK, "172.30.0.9", 9090);
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", "http://metrics_prom:9090/prefix");
    c.set("sshTunnel", docker(null, "cli", null));
    ConnectionConfig cfg = new ConnectionConfig("c1", "metrics", "prometheus", Env.DEV, 1, c,
        java.util.Set.of("/sshTunnel/credentials/password"), JsonNodeFactory.instance.objectNode());
    Suggestions s = tunnels.suggest(cfg, password(), TestCtx.read(), route -> Suggestions.none());
    assertThat(s.fields().get("/sshTunnel/docker/network").value()).isEqualTo("other_net");
  }

  @Test
  void withoutDockerModeNothingAsksDocker() throws Exception {
    tunnels.suggest(config("c1", 1, Env.DEV, sshd.section(true)), password(), TestCtx.read(),
        route -> Suggestions.none());
    tunnels.test(config("c1", 2, Env.DEV, sshd.section(true)), password(), TestCtx.read(),
        route -> TestResult.success(1, null, null, null));
    assertThat(docker.commands()).isEmpty();
    assertThat(docker.requests()).isEmpty();
  }

  @Test
  void aNameTheSshServerCantReachMayBeAContainerSaysTheFailure() throws Exception {
    sshd.refuse("db");
    SshTunnels.Route route = tunnels.route(config("c1", 1, Env.DEV, sshd.section(true)));
    route.open(password(), TestCtx.read());
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class,
            e -> assertThat(e.getMessage()).contains("set Server runs in Docker there"));
  }

  @Test
  void dockersAnswersLeaveNothingButTheirFewFields() throws Exception {
    List<String> seen = new ArrayList<>();
    TestResult r = tunnels.test(config("c1", 1, Env.DEV, cli()), password(), TestCtx.read(), route -> {
      try (Socket s = route.connect("db", echo.port(), 5_000)) {
        seen.add(route.toString());
      } catch (IOException e) {
        throw new IllegalStateException(e);
      }
      try {
        route.connect("missing", echo.port(), 5_000).close();
      } catch (IOException e) {
        seen.add(e.getMessage());
      }
      return TestResult.success(1, null, null, null);
    });
    Suggestions s = tunnels.suggest(config("c1", 2, Env.DEV, cli()), password(), TestCtx.read(),
        route -> Suggestions.none());
    seen.add(String.valueOf(r));
    seen.add(String.valueOf(s));
    assertThat(String.join("\n", seen)).doesNotContain(FakeDocker.SECRET).doesNotContain("requirepass")
        .doesNotContain("traefik");
  }

  // ── A network not chosen yet ──────────────────────────────────────────────────────────────────────────────────

  @Test
  void withoutANetworkACallSaysWhereTheNameAnswers() throws Exception {
    SshTunnels.Route route = open(docker(null, "cli", null));
    assertThatThrownBy(() -> route.connect("db", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> {
          assertThat(e.code()).isEqualTo("ssh-tunnel.docker-network");
          assertThat(e.getMessage()).contains("Choose the Docker network").contains("db answers in shop_db");
        });
    assertThatThrownBy(() -> route.connect("nothing", echo.port(), 5_000))
        .isInstanceOfSatisfying(SshTunnels.TunnelException.class, e -> assertThat(e.getMessage())
            .contains("No running container of a bridge network").contains("other_net, shop_db"));
    assertThat(sshd.requests()).isEmpty();
  }

  @Test
  void withoutANetworkTestConnectionStillTrustsAndSignsInThenNamesTheNetwork() throws Exception {
    ObjectNode unpinned = docker(null, "cli", null);
    unpinned.remove("hostKeys");
    TestResult first = tunnels.test(config("c1", 1, Env.DEV, unpinned), password(), TestCtx.read(),
        route -> TestResult.success(1, null, null, null));
    assertThat(first.needsConfirmation()).as("the host key is offered for trust first").isNotNull();

    TestResult r = tunnels.test(config("c1", 2, Env.DEV, docker(null, "cli", null)), password(), TestCtx.read(),
        route -> {
          try (Socket s = route.connect("db", echo.port(), 5_000)) {
            return TestResult.success(1, null, null, null);
          } catch (SshTunnels.TunnelException e) {
            return TestResult.failure(e.code(), e.getMessage(), null);
          } catch (IOException e) {
            throw new IllegalStateException(e);
          }
        });
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("ssh-tunnel.docker-network");
    assertThat(r.error().message()).contains("db answers in shop_db");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("ssh tunnel host key",
        "ssh tunnel sign-in", "ssh tunnel docker");
    assertThat(r.checks().get(2).detail()).isEqualTo("Docker 29.5.2 · no network chosen yet · Docker CLI");
  }

  @Test
  void theHelperFillsInTheNetworkWhereTheHostAnswersAndOffersItsNames() throws Exception {
    docker.compose("crm", "web", "nginx:1.29", "other_net", "172.31.0.5", 80);
    Suggestions s = tunnels.suggest(config("c1", 1, Env.DEV, docker(null, "cli", null)), password(),
        TestCtx.read(), route -> Suggestions.none());
    Suggestions.Field network = s.fields().get("/sshTunnel/docker/network");
    assertThat(network.value()).isEqualTo("shop_db");
    assertThat(network.options()).extracting(Suggestions.Option::value).containsExactly("shop_db", "other_net");
    assertThat(network.options().get(0).detail()).isEqualTo("shop-backend-1, shop-db-1");
    assertThat(s.fields().get("/connection/host").options()).extracting(Suggestions.Option::value)
        .startsWith("db", "shop-db-1");
  }

  @Test
  void withoutAHostTheHelperFillsInTheNetworkOfTheContainerThatLooksLikeTheServer() throws Exception {
    ConnectionConfig base = config("c1", 1, Env.DEV, docker(null, "cli", null));
    ((ObjectNode) base.config().path("connection")).put("host", "");
    Suggestions s = tunnels.suggest(base, password(), TestCtx.read(), route -> Suggestions.none());
    assertThat(s.fields().get("/sshTunnel/docker/network").value()).isEqualTo("shop_db");
    assertThat(s.fields().get("/connection/host").value()).isEqualTo("db");
    assertThat(s.fields().get("/connection/port").value()).isEqualTo("5432");
  }

  @Test
  void aNameThatAnswersInTwoNetworksIsOfferedButNotFilledIn() throws Exception {
    docker.compose("crm", "db", "postgres:16.13", "other_net", "172.31.0.6", 5432);
    Suggestions s = tunnels.suggest(config("c1", 1, Env.DEV, docker(null, "cli", null)), password(),
        TestCtx.read(), route -> Suggestions.none());
    Suggestions.Field network = s.fields().get("/sshTunnel/docker/network");
    assertThat(network.value()).isNull();
    assertThat(network.options()).extracting(Suggestions.Option::value).containsExactlyInAnyOrder("shop_db",
        "other_net");
    assertThat(s.fields()).doesNotContainKey("/connection/host");
  }

  @Test
  void viaNamesTheNetworkForApproversAndActivity() {
    assertThat(SshTunnels.via(config("c1", 1, Env.DEV, docker(null, "cli", null))))
        .isEqualTo(" in Docker via 127.0.0.1:" + sshd.port());
    assertThat(SshTunnels.via(config("c1", 1, Env.DEV, cli()))).isEqualTo(" in Docker network shop_db via 127.0.0.1:"
        + sshd.port());
    assertThat(SshTunnels.docker(config("c1", 1, Env.DEV, cli()))).isTrue();
    assertThat(SshTunnels.docker(config("c1", 1, Env.DEV, sshd.section(true)))).isFalse();
  }

  @Test
  void theFormsDockerPartComesWithTheTunnelAndItsFieldsAreNotThePersonsAlone() {
    JsonNode with = SshTunnels.withTunnel(TestConfigs.json("{\"properties\":{\"connection\":{}}}"));
    assertThat(with.path("$defs").has("sshTunnelDocker")).isTrue();
    assertThat(com.gaterook.connectors.support.PersonOnly.covers(with, "/sshTunnel/docker/network")).isFalse();
  }

  // ── Helpers ───────────────────────────────────────────────────────────────────────────────────────────────────

  private ObjectNode cli() {
    return docker(NETWORK, "cli", null);
  }

  private ObjectNode docker(String network, String access, String apiAddress) {
    ObjectNode t = sshd.section(true);
    ObjectNode d = t.putObject("docker").put("mode", access);
    if (network != null) {
      d.put("network", network);
    }
    if (apiAddress != null) {
      d.put("apiAddress", apiAddress);
    }
    return t;
  }

  private SshTunnels.Route open(ObjectNode tunnel) throws Exception {
    SshTunnels.Route route = tunnels.route(config("c1", 1, Env.DEV, tunnel));
    route.open(password(), TestCtx.read());
    docker.clear();
    return route;
  }

  private static ConnectionConfig config(String id, long version, Env env, ObjectNode tunnel) {
    ObjectNode c = JsonNodeFactory.instance.objectNode();
    c.putObject("connection").put("host", "db").put("port", 5432);
    c.set("sshTunnel", tunnel);
    return new ConnectionConfig(id, "db-" + id, "postgres", env, version, c,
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
