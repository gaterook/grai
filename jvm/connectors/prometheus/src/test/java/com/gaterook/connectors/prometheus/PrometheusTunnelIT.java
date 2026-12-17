package com.gaterook.connectors.prometheus;

import static com.gaterook.connectors.prometheus.FakePrometheus.json;
import static com.gaterook.connectors.prometheus.FakePrometheus.param;
import static com.gaterook.connectors.prometheus.FakePrometheus.success;
import static com.gaterook.connectors.prometheus.FakePrometheus.vector;
import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.ssh.testing.FakeDocker;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Prometheus through an SSH tunnel (docs/ssh-tunnels.md): on the SSH server's own computer, which plain http reaches
 * inside the tunnel; the proxy's authorization stays with the proxy.
 */
class PrometheusTunnelIT {

  private FakePrometheus prom;
  private TunnelSshd sshd;
  private PrometheusConnector connector;

  @BeforeEach
  void start() throws Exception {
    prom = new FakePrometheus();
    prom.on("/api/v1/status/buildinfo", success("{\"version\":\"3.15.1\"}"))
        .on("/api/v1/query", r -> "count(up)".equals(param(r, "query")) ? json(200, vector("1700000000", "{}", "3"))
            : json(200, vector("1700000000", "{}", "1")));
    sshd = TunnelSshd.start();
    connector = new PrometheusConnector(java.time.Clock.systemUTC());
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
    prom.close();
  }

  private ConnectionConfig cfg(String host, boolean pinned) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", "http://" + host + ":" + prom.port());
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig("conn-prom-tunnel", "dev-prom", "prometheus", Env.DEV, 1, c,
        Set.of("/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void testConnectionAndHealthGoThroughTheTunnel() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg("localhost", false), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(prom.requests).isEmpty();

    TestResult r = connector.test(cfg("localhost", true), secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.serverVersion()).isEqualTo("Prometheus 3.15.1");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key", "ssh tunnel sign-in",
        "server");
    assertThat(prom.requests).allSatisfy(q -> assertThat(q.getHeaders().get("Proxy-Authorization")).isNull());
    assertThat(sshd.requests()).contains("localhost:" + prom.port());
    assertThat(connector.health(cfg("localhost", true), secrets(), TestCtx.of()).state())
        .isEqualTo(HealthResult.State.HEALTHY);
  }

  @Test
  void plainHttpToAnotherHostBehindTheTunnelNeedsHttps() {
    TestResult r = connector.test(cfg(TunnelSshd.NAME, true), secrets(), TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().message()).contains("SSH server's own computer");
  }

  @Test
  void plainHttpGoesToAPrometheusContainerInADockerNetworkByItsName() throws Exception {
    // A Docker network doesn't leave the SSH server's computer: plain http to a container there crosses no network.
    try (FakeDocker docker = new FakeDocker().network("metrics_net", "172.30.1.0/24")
            .compose("metrics", "prometheus", "prom/prometheus:v3.5.0", "metrics_net", "172.30.1.5", 9090);
        TunnelSshd host = TunnelSshd.start(docker)) {
      host.map("172.30.1.5", "127.0.0.1");
      ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", "http://prometheus:" + prom.port());
      ObjectNode tunnel = host.section(true);
      tunnel.putObject("docker").put("mode", "cli").put("network", "metrics_net");
      c.set("sshTunnel", tunnel);
      ConnectionConfig cfg = new ConnectionConfig("conn-prom-docker", "dev-prom", "prometheus", Env.DEV, 1, c,
          Set.of("/sshTunnel/credentials/password"), null);
      TestResult r = connector.test(cfg, secrets(), TestCtx.of());
      assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
      assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
          "ssh tunnel sign-in", "ssh tunnel docker", "ssh tunnel docker container");
      assertThat(host.requests()).contains("172.30.1.5:" + prom.port());
    }
  }
}
