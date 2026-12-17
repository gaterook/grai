package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import tools.jackson.databind.node.ObjectNode;

/**
 * Oracle Database through an SSH tunnel (docs/ssh-tunnels.md). The Oracle driver's SOCKS client can't send a password
 * of its own, so each connect gets a window: a listener on loopback for one client, to the connection's target only,
 * open only while the driver connects.
 */
@EnabledIf("configured")
class OracleTunnelIT {

  private static final Path WORK = Path.of("target", "oracle-tunnel-work").toAbsolutePath();
  private static OracleTestSettings settings;
  private static JdbcSqlConnector connector;
  private static TunnelSshd sshd;

  static boolean configured() {
    return OracleTestSettings.configured();
  }

  @BeforeAll
  static void start() throws Exception {
    settings = OracleTestSettings.current();
    sshd = TunnelSshd.start();
    connector = new JdbcSqlConnector(new OracleDialect());
  }

  @AfterAll
  static void stop() throws Exception {
    connector.close();
    sshd.close();
  }

  private static ConnectionConfig cfg(long version) {
    ConnectionConfig base = Fixtures.config("oracle", Env.DEV, TunnelSshd.NAME, settings.port(), settings.service(),
        settings.user(), null, null);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    sshd.map(TunnelSshd.NAME, settings.host());
    c.set("sshTunnel", sshd.section(true));
    return new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), version, c, base.secretFields(),
        base.metadata());
  }

  private static Fixtures.Secrets secrets() {
    return Fixtures.Secrets.password(settings.password()).with("/sshTunnel/credentials/password",
        TunnelSshd.PASSWORD);
  }

  private static Fixtures.Context ctx() {
    return Fixtures.Context.of(Env.DEV, WORK);
  }

  @Test
  void testConnectionReadsAndHealthGoThroughTheTunnel() throws Exception {
    TestResult r = connector.test(cfg(1), secrets(), ctx());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.serverVersion()).contains("Oracle");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    ToolResult rows = connector.execute(Fixtures.sql("sql_query", "SELECT 41 + 1 FROM DUAL"), cfg(2), secrets(),
        ctx());
    assertThat(rows.table().rows().get(0).get(0).asLong()).isEqualTo(42);
    assertThat(connector.health(cfg(2), secrets(), ctx()).state()).isEqualTo(HealthResult.State.HEALTHY);
    // The driver asked for the name; only the SSH server resolved it.
    assertThat(sshd.requests()).isNotEmpty().allMatch(t -> t.equals(TunnelSshd.NAME + ":" + settings.port()));
  }
}
