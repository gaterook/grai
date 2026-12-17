package com.gaterook.connectors.influxdb;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.net.URI;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * InfluxDB through an SSH tunnel (docs/ssh-tunnels.md): its {@code java.net.http} client goes through the route's HTTP
 * proxy on loopback to a URL whose host only the SSH server resolves; the token reaches InfluxDB, the proxy's own
 * authorization doesn't.
 */
class InfluxTunnelIT {

  private static final String TOKEN = "apiv3_test-only-token-cnry";
  private FakeInflux influx;
  private TunnelSshd sshd;
  private InfluxDbConnector connector;

  @BeforeEach
  void start() throws Exception {
    influx = new FakeInflux();
    influx.on("GET /ping", r -> FakeInflux.ping("3.12.1", "Core"))
        .on("GET /health", 200, "{\"status\":\"pass\"}")
        .on("GET /api/v3/configure/database", 200, "[{\"iox::database\":\"metrics\"}]");
    sshd = TunnelSshd.start();
    connector = new InfluxDbConnector();
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
    influx.close();
  }

  private ConnectionConfig cfg(long version, boolean pinned) {
    int port = URI.create(influx.url()).getPort();
    // InfluxDB on the SSH server's own computer: its localhost, which plain http may reach inside the tunnel.
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", "http://localhost:" + port).put("version", "3");
    c.putObject("auth").put("method", "token");
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig("conn-influx-tunnel", "dev-influx", "influxdb", Env.DEV, version, c,
        Set.of("/auth/token", "/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with("/auth/token", TOKEN).with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void testConnectionTrustsTheSshServerFirstThenAsksInfluxThroughIt() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg(1, false), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(influx.requests).isEmpty();

    TestResult r = connector.test(cfg(1, true), secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.serverVersion()).isEqualTo("InfluxDB 3.12.1 Core");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key", "ssh tunnel sign-in",
        "server");
    var ping = influx.to("GET /ping").getFirst();
    assertThat(ping.getHeaders().get("Authorization")).isEqualTo("Bearer " + TOKEN);
    assertThat(ping.getHeaders().get("Proxy-Authorization")).isNull();
    assertThat(ping.getHeaders().get("Host")).isEqualTo("localhost:" + URI.create(influx.url()).getPort());
    assertThat(sshd.requests()).contains("localhost:" + URI.create(influx.url()).getPort());
  }

  @Test
  void plainHttpToAnotherHostOfTheSshServersNetworkNeedsHttps() {
    ObjectNode c = (ObjectNode) cfg(2, true).config().deepCopy();
    c.put("url", "http://" + TunnelSshd.NAME + ":8086");
    TestResult r = connector.test(new ConnectionConfig("conn-influx-tunnel", "dev-influx", "influxdb", Env.DEV, 2, c,
        Set.of("/auth/token", "/sshTunnel/credentials/password"), null), secrets(), TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().message()).contains("SSH server's own computer");
  }

  @Test
  void callsAndHealthGoThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg(5, true);
    ToolResult databases = connector.execute(new ToolCall("tc_tunnel", "influxdb_list_databases", "dev-influx",
        JsonNodeFactory.instance.objectNode(), null), cfg, secrets(), TestCtx.of());
    assertThat(databases.isError()).isFalse();
    assertThat(databases.structuredContent().toString()).contains("metrics");
    assertThat(connector.health(cfg, secrets(), TestCtx.of()).state()).isEqualTo(HealthResult.State.HEALTHY);
  }
}
