package com.gaterook.connectors.trino;

import static com.gaterook.connectors.trino.FakeTrino.column;
import static com.gaterook.connectors.trino.FakeTrino.rows;
import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Trino through an SSH tunnel (docs/ssh-tunnels.md): the statement and every page its {@code nextUri} names go
 * through the route's HTTP proxy, which reaches only the coordinator's host and port.
 */
class TrinoTunnelIT {

  private FakeTrino trino;
  private TunnelSshd sshd;
  private TrinoConnector connector;

  @BeforeEach
  void start() throws Exception {
    trino = new FakeTrino();
    trino.on("SELECT current_user", rows("[" + column("_col0", "varchar") + "]", "[\"gaterook_reader\"]"))
        .on("SHOW CATALOGS", rows("[" + column("Catalog", "varchar") + "]", "[\"tpch\"]"));
    sshd = TunnelSshd.start();
    connector = new TrinoConnector();
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
    trino.close();
  }

  private ConnectionConfig cfg(boolean pinned) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", trino.url()).put("catalog", "tpch")
        .put("schema", "tiny");
    c.putObject("auth").put("mode", "basic").put("user", "gaterook_reader");
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig("conn-trino-tunnel", "dev-trino", "trino", Env.DEV, 1, c,
        Set.of("/auth/password", "/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with("/auth/password", "reader-pw-0001")
        .with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void testConnectionAndHealthGoThroughTheTunnel() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg(false), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();

    TestResult r = connector.test(cfg(true), secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("gaterook_reader");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key", "ssh tunnel sign-in",
        "coordinator", "sign-in", "catalogs");
    assertThat(sshd.requests()).isNotEmpty().allMatch(t -> t.equals("127.0.0.1:" + trino.port()));
    assertThat(connector.health(cfg(true), secrets(), TestCtx.of()).state()).isEqualTo(HealthResult.State.HEALTHY);
  }
}
