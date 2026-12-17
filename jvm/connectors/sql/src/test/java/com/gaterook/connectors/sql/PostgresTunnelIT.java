package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.FakeDocker;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.node.ObjectNode;

/**
 * PostgreSQL through an SSH tunnel (docs/ssh-tunnels.md): the connection's host is a name only the SSH server resolves,
 * so every byte that reaches the database went through the tunnel — Test connection with the SSH server's trust and
 * sign-in first, a pooled read, Auto's TLS question, the cancel request pgjdbc sends from another thread, health, and
 * an SSH server that refuses to forward.
 */
class PostgresTunnelIT {

  @RegisterExtension
  static final LocalPostgres PG = new LocalPostgres();

  private static final Path WORK = Path.of("target", "pg-tunnel-work").toAbsolutePath();
  private static JdbcSqlConnector connector;
  private static TunnelSshd sshd;

  @BeforeAll
  static void start() throws Exception {
    sshd = TunnelSshd.start();
    connector = new JdbcSqlConnector(new PostgresDialect());
  }

  @AfterAll
  static void stop() throws Exception {
    connector.close();
    sshd.close();
  }

  private static ConnectionConfig cfg(String user, long version, boolean pinned, String sslMode) {
    ConnectionConfig base = Fixtures.config("postgres", Env.DEV, TunnelSshd.NAME, PG.port(), "app", user, null, null);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    ((ObjectNode) c.path("connection")).put("sslMode", sslMode);
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), version, c, base.secretFields(),
        base.metadata());
  }

  private static Fixtures.Secrets secrets(String user) {
    return Fixtures.Secrets.password(LocalPostgres.password(user)).with("/sshTunnel/credentials/password",
        TunnelSshd.PASSWORD);
  }

  private static Fixtures.Context ctx() {
    return Fixtures.Context.of(Env.DEV, WORK);
  }

  @Test
  void theFormHasTheTunnelSectionAndTestConnectionTrustsTheSshServerFirst() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg("ro", 1, false, "disable"), secrets("ro"), ctx());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().kind()).isEqualTo("host-key");
    assertThat(first.needsConfirmation().configPatch().at("/sshTunnel/hostKeys/pinned/0").asString())
        .isEqualTo(sshd.hostKeyLine());

    TestResult trusted = connector.test(cfg("ro", 1, true, "disable"), secrets("ro"), ctx());
    assertThat(trusted.ok()).as(String.valueOf(trusted.error())).isTrue();
    assertThat(trusted.identity()).isEqualTo("ro");
    assertThat(trusted.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + PG.port());
  }

  @Test
  void withoutTheTunnelTheNameIsUnknownHere() {
    ConnectionConfig direct = Fixtures.config("postgres", Env.DEV, TunnelSshd.NAME, PG.port(), "app", "ro", null,
        null);
    TestResult r = connector.test(direct, Fixtures.Secrets.password(LocalPostgres.password("ro")), ctx());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("sql.unknown-host");
  }

  @Test
  void readsGoThroughThePoolOfTheTunnelAndShareItsSession() throws Exception {
    ConnectionConfig cfg = cfg("ro", 10, true, "disable");
    int before = sshd.sessions();
    for (int i = 0; i < 3; i++) {
      ToolResult r = connector.execute(Fixtures.sql("sql_query", "SELECT count(*) AS n FROM orders"), cfg,
          secrets("ro"), ctx());
      assertThat(r.isError()).isFalse();
      assertThat(r.table().rows().get(0).get(0).asLong()).isPositive();
    }
    assertThat(sshd.sessions() - before).as("one SSH session for the version's calls").isEqualTo(1);
  }

  /** The server's certificate names localhost: through the tunnel TLS checks it against Host, as without one. */
  private static ConnectionConfig tls(String host, String sslMode) throws Exception {
    ConnectionConfig base = cfg("ro", 60, true, sslMode);
    ObjectNode c = (ObjectNode) base.config().deepCopy();
    ((ObjectNode) c.path("connection")).put("host", host).put("caCertificate", PG.certificatePem());
    return new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), base.version(), c,
        base.secretFields(), base.metadata());
  }

  @Test
  void autoAsksAboutTlsThroughTheTunnelAndVerifiesTheDatabasesName() throws Exception {
    long before = sshd.requests().stream().filter(t -> t.equals("localhost:" + PG.port())).count();
    TestResult r = connector.test(tls("localhost", "auto"), secrets("ro"), ctx());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks()).extracting(TestResult.Check::name).contains("tls");
    // The SSLRequest and the connection: two channels to the database, none from this computer.
    assertThat(sshd.requests().stream().filter(t -> t.equals("localhost:" + PG.port())).count() - before)
        .isGreaterThanOrEqualTo(2);

    // A name the certificate doesn't have fails, through the tunnel as without it.
    TestResult mismatch = connector.test(tls(TunnelSshd.NAME, "verify-full"), secrets("ro"), ctx());
    assertThat(mismatch.ok()).isFalse();
    assertThat(mismatch.error().code()).isEqualTo("sql.tls");
  }

  @Test
  void cancellingACallCancelsTheStatementThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg("ro", 20, true, "disable");
    ToolCall call = Fixtures.sql("sql_query", "SELECT pg_sleep(20)");
    Fixtures.Context ctx = ctx().with(Fixtures.limits(100, Duration.ofSeconds(30))).timeout(Duration.ofSeconds(60));
    try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
      Future<ToolResult> running = pool.submit(() -> connector.execute(call, cfg, secrets("ro"), ctx));
      Thread.sleep(1_000);
      ctx.cancel();
      assertThatThrownBy(() -> running.get(10, TimeUnit.SECONDS)).cause()
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.getMessage()).isEqualTo("The call was cancelled: the statement was stopped and "
                  + "rolled back."));
    }
  }

  @Test
  void healthGoesThroughTheTunnel() {
    HealthResult h = connector.health(cfg("ro", 30, true, "disable"), secrets("ro"), ctx());
    assertThat(h.state()).as(h.message()).isEqualTo(HealthResult.State.HEALTHY);
  }

  @Test
  void approversSeeTheTunnelInTheTarget() {
    ActionPreview p = connector.describeAction(Fixtures.sql("sql_execute", "UPDATE orders SET note = 'x' WHERE id = 1"),
        cfg("rw", 40, true, "disable"));
    assertThat(p.target()).endsWith(TunnelSshd.NAME + ":" + PG.port() + "/app via 127.0.0.1:" + sshd.port());
  }

  @Test
  void anSshServerThatDoesntForwardSaysSo() throws Exception {
    try (TunnelSshd closed = TunnelSshd.start(false)) {
      ConnectionConfig base = cfg("ro", 1, true, "disable");
      ObjectNode c = (ObjectNode) base.config().deepCopy();
      c.set("sshTunnel", closed.section(true));
      ConnectionConfig cfg = new ConnectionConfig(base.id(), base.name(), base.type(), base.env(), 50, c,
          base.secretFields(), base.metadata());
      TestResult r = connector.test(cfg, secrets("ro"), ctx());
      assertThat(r.ok()).isFalse();
      assertThat(r.error().code()).isEqualTo("ssh-tunnel.forwarding");
      assertThat(r.error().message()).contains("AllowTcpForwarding");
    }
  }

  @Test
  void aPostgresInADockerNetworkIsReachedByItsComposeServiceWithoutAPublishedPort() throws Exception {
    // As on a Docker host: the SSH server can't resolve the service's name, only reach its container's address.
    try (FakeDocker docker = new FakeDocker().network("shop_db", "172.30.0.0/16")
            .compose("shop", "db", "postgres:16.13", "shop_db", "172.30.0.5", 5432);
        TunnelSshd host = TunnelSshd.start(docker)) {
      host.map("172.30.0.5", "127.0.0.1");
      ConnectionConfig base = Fixtures.config("postgres", Env.DEV, "db", PG.port(), "app", "ro", null, null);
      ObjectNode c = (ObjectNode) base.config().deepCopy();
      ((ObjectNode) c.path("connection")).put("sslMode", "disable");
      ObjectNode tunnel = host.section(true);
      tunnel.putObject("docker").put("mode", "cli").put("network", "shop_db");
      c.set("sshTunnel", tunnel);
      ConnectionConfig cfg = new ConnectionConfig(base.id() + "-docker", base.name(), base.type(), base.env(), 50, c,
          base.secretFields(), base.metadata());

      TestResult r = connector.test(cfg, secrets("ro"), ctx());
      assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
      assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
          "ssh tunnel sign-in", "ssh tunnel docker", "ssh tunnel docker container");
      ToolResult read = connector.execute(Fixtures.sql("sql_query", "SELECT count(*) AS n FROM orders"), cfg,
          secrets("ro"), ctx());
      assertThat(read.isError()).isFalse();
      assertThat(host.requests()).contains("172.30.0.5:" + PG.port()).doesNotContain("db:" + PG.port());
      assertThat(docker.commands()).containsOnly(FakeDocker.CLI);
    }
  }
}
