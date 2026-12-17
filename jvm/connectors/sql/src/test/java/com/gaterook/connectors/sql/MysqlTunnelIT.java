package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.node.ObjectNode;

/**
 * MySQL through an SSH tunnel (docs/ssh-tunnels.md), with a host only the SSH server resolves: Test connection with the
 * SSH server's trust first and TLS negotiated inside the tunnel, pooled reads, and a cancelled statement, whose
 * {@code KILL QUERY} Connector/J sends on a session of its own from another thread.
 */
@Tag("mysql-it")
class MysqlTunnelIT {

  @RegisterExtension
  static final LocalMysql MYSQL = LocalMysql.mysql();

  private static final Path WORK = Path.of("target", "mysql-tunnel-work").toAbsolutePath();
  private static JdbcSqlConnector connector;
  private static TunnelSshd sshd;

  @BeforeAll
  static void start() throws Exception {
    sshd = TunnelSshd.start();
    connector = new JdbcSqlConnector(new MySqlDialect());
  }

  @AfterAll
  static void stop() throws Exception {
    connector.close();
    sshd.close();
  }

  private static ConnectionConfig cfg(long version, boolean pinned) {
    ConnectionConfig base = Fixtures.config("mysql", Env.DEV, TunnelSshd.NAME, MYSQL.port(), "app", "ro", null, null);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    ((ObjectNode) c.path("connection")).put("sslMode", "auto");
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), version, c, base.secretFields(),
        base.metadata());
  }

  private static Fixtures.Secrets secrets() {
    return Fixtures.Secrets.password(LocalMysql.password("ro")).with("/sshTunnel/credentials/password",
        TunnelSshd.PASSWORD);
  }

  private static Fixtures.Context ctx() {
    return Fixtures.Context.of(Env.DEV, WORK);
  }

  @Test
  void testConnectionTrustsTheSshServerThenSignsInToMysqlThroughIt() {
    TestResult first = connector.test(cfg(1, false), secrets(), ctx());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().configPatch().at("/sshTunnel/hostKeys/pinned/0").asString())
        .isEqualTo(sshd.hostKeyLine());

    TestResult r = connector.test(cfg(1, true), secrets(), ctx());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("ro@%");
    assertThat(r.details().at("/tls/enabled").asBoolean()).as("TLS inside the tunnel").isTrue();
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + MYSQL.port());
  }

  @Test
  void readsGoThroughThePoolOfTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg(10, true);
    for (int i = 0; i < 2; i++) {
      ToolResult r = connector.execute(Fixtures.sql("sql_query", "SELECT count(*) AS n FROM orders"), cfg, secrets(),
          ctx());
      assertThat(r.isError()).isFalse();
      assertThat(r.table().rows().get(0).get(0).asLong()).isPositive();
    }
  }

  @Test
  void cancellingACallKillsTheQueryThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg(20, true);
    ToolCall call = Fixtures.sql("sql_query", "SELECT SLEEP(20)");
    Fixtures.Context ctx = ctx().with(Fixtures.limits(100, Duration.ofSeconds(30))).timeout(Duration.ofSeconds(60));
    try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
      Future<ToolResult> running = pool.submit(() -> connector.execute(call, cfg, secrets(), ctx));
      Thread.sleep(1_000);
      long before = sshd.requests().size();
      ctx.cancel();
      assertThatThrownBy(() -> running.get(10, TimeUnit.SECONDS)).cause().isInstanceOf(ConnectorException.class);
      // KILL QUERY went on a session of its own, through the tunnel too.
      assertThat(sshd.requests().size()).isGreaterThan((int) before);
    }
  }
}
