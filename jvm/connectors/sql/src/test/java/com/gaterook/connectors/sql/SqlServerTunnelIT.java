package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * SQL Server through an SSH tunnel (docs/ssh-tunnels.md). Its driver resolves the server's name on this computer
 * before it connects; a name only the SSH server knows gets a stand-in there, and the tunnel still connects to Host.
 */
@Tag("sqlserver-it")
class SqlServerTunnelIT {

  private static final Path WORK = Path.of("target", "sqlserver-tunnel-work").toAbsolutePath();
  private static JdbcSqlConnector connector;
  private static TunnelSshd sshd;

  @BeforeAll
  static void start() throws Exception {
    assumeTrue(TestServices.enabled(), "SQL Server integration tests need the Compose test services");
    try (Connection c = SqlServerIT.admin("master"); Statement st = c.createStatement()) {
      st.execute("IF DB_ID('gaterook_tunnel_it') IS NULL CREATE DATABASE [gaterook_tunnel_it]");
    }
    sshd = TunnelSshd.start();
    connector = new JdbcSqlConnector(new SqlServerDialect());
  }

  @AfterAll
  static void stop() throws Exception {
    if (connector != null) {
      connector.close();
    }
    if (sshd != null) {
      sshd.close();
    }
  }

  private static ConnectionConfig cfg(long version, String host) {
    ConnectionConfig base = Fixtures.config("sqlserver", Env.DEV, host, TestServices.port("GW_SQLSERVER_PORT"),
        "gaterook_tunnel_it", "sa", null, null);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    ((ObjectNode) c.path("connection")).put("sslMode", "require");
    c.set("sshTunnel", sshd.section(true));
    return new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), version, c, base.secretFields(),
        base.metadata());
  }

  private static Fixtures.Secrets secrets() {
    return Fixtures.Secrets.password(TestServices.value("GW_SQLSERVER_PASSWORD"))
        .with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void aNameOnlyTheSshServerKnowsReachesSqlServerThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg(1, TunnelSshd.NAME);
    TestResult r = connector.test(cfg, secrets(), Fixtures.Context.of(Env.DEV, WORK));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.serverVersion()).contains("SQL Server");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    ToolResult rows = connector.execute(Fixtures.sql("sql_query", "SELECT DB_NAME() AS db"), cfg(2, TunnelSshd.NAME),
        secrets(), Fixtures.Context.of(Env.DEV, WORK));
    assertThat(rows.table().rows().get(0).get(0).asString()).isEqualTo("gaterook_tunnel_it");
    // The driver was given a stand-in; the SSH server was asked for the name.
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + TestServices.port("GW_SQLSERVER_PORT"))
        .doesNotContain(SqlTunnel.SQL_SERVER_STAND_IN + ":" + TestServices.port("GW_SQLSERVER_PORT"));
  }

  @Test
  void aNameThisComputerResolvesKeepsItsName() {
    TestResult r = connector.test(cfg(3, "localhost"), secrets(), Fixtures.Context.of(Env.DEV, WORK));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(sshd.requests()).contains("localhost:" + TestServices.port("GW_SQLSERVER_PORT"));
  }
}
