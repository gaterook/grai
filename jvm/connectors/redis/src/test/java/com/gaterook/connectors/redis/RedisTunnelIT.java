package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.file.Path;
import java.time.Clock;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import redis.clients.jedis.Jedis;

/**
 * Redis through an SSH tunnel (docs/ssh-tunnels.md), to a host only the SSH server resolves: Test connection with the
 * SSH server's trust first, reads of the tunnel's pool, health, Auto's question through the tunnel, and TLS inside it
 * with the name checked.
 */
class RedisTunnelIT {

  private static LocalRedis redis;
  private static LocalRedis.Certificates certs;
  private static TunnelSshd sshd;
  private static RedisConnector connector;

  @BeforeAll
  static void start() throws Exception {
    certs = LocalRedis.Certificates.create(Path.of("target", "redis-it", "tunnel-" + ProcessHandle.current().pid())
        .toAbsolutePath());
    redis = LocalRedis.start("tunnel", LocalRedis.Options.defaults().withTls(certs));
    try (Jedis j = redis.admin()) {
      j.set("cache:tunnel", "through the tunnel");
    }
    sshd = TunnelSshd.start();
    connector = new RedisConnector(Clock.systemUTC());
  }

  @AfterAll
  static void stop() throws Exception {
    if (connector != null) {
      connector.close();
    }
    if (sshd != null) {
      sshd.close();
    }
    if (redis != null) {
      redis.close();
    }
  }

  private static Configs.Cfg cfg(String host, int port, long version, boolean pinned) {
    Configs.Cfg c = Configs.redis(host, port).user("ro").version(version).tls(false, null, null);
    c.root.set("sshTunnel", sshd.section(pinned));
    return c;
  }

  private static TestSecrets secrets() {
    return TestSecrets.password("ro-pass").with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void testConnectionTrustsTheSshServerFirstThenSignsInToRedisThroughIt() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg(TunnelSshd.NAME, redis.port, 1, false).build(), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().configPatch().at("/sshTunnel/hostKeys/pinned/0").asString())
        .isEqualTo(sshd.hostKeyLine());

    TestResult r = connector.test(cfg(TunnelSshd.NAME, redis.port, 1, true).build(), secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + redis.port);
  }

  @Test
  void readsAndHealthGoThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg(TunnelSshd.NAME, redis.port, 10, true).build();
    for (int i = 0; i < 2; i++) {
      ToolResult r = connector.execute(Configs.call("redis_get", "{\"connection\":\"cache-redis\","
          + "\"key\":\"cache:tunnel\"}"), cfg, secrets(), TestCtx.of());
      assertThat(r.isError()).isFalse();
      assertThat(r.structuredContent().toString()).contains("through the tunnel");
    }
    assertThat(connector.health(cfg, secrets(), TestCtx.of()).state()).isNotEqualTo(HealthResult.State.UNREACHABLE);
  }

  @Test
  void autoFindsTheTransportThroughTheTunnel() {
    Configs.Cfg plain = cfg(TunnelSshd.NAME, redis.port, 20, true).auto(null);
    TestResult r = connector.test(plain.build(), secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks().stream().filter(c -> c.name().equals("connect")).findFirst().orElseThrow().detail())
        .startsWith("Without TLS (Auto)");
  }

  @Test
  void tlsInsideTheTunnelChecksTheServersName() {
    // The certificate names localhost: that's the host the SSH server is asked for, and the name TLS checks.
    Configs.Cfg tls = cfg("localhost", redis.tlsPort, 30, true).tls(true, "full", certs.caPem());
    TestResult ok = connector.test(tls.build(), secrets(), TestCtx.of());
    assertThat(ok.ok()).as(String.valueOf(ok.error())).isTrue();
    assertThat(sshd.requests()).contains("localhost:" + redis.tlsPort);

    Configs.Cfg mismatch = cfg(TunnelSshd.NAME, redis.tlsPort, 31, true).tls(true, "full", certs.caPem());
    TestResult refused = connector.test(mismatch.build(), secrets(), TestCtx.of());
    assertThat(refused.ok()).isFalse();
  }
}
