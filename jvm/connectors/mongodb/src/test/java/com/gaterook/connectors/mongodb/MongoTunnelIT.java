package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.SecretUnavailableException;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * MongoDB through an SSH tunnel (docs/ssh-tunnels.md): the driver connects through the route's SOCKS5 proxy on
 * loopback, with its own user name and password, to a host only the SSH server resolves — Test connection with the SSH
 * server's trust first, a find, Auto's question through the tunnel, health, and the connection string's own proxy
 * refused.
 */
class MongoTunnelIT {

  static LocalMongod mongod;
  static TunnelSshd sshd;
  static MongoConnector connector;

  @BeforeAll
  static void start() throws Exception {
    mongod = LocalMongod.start(LocalMongod.defaultBinary(), true, false);
    sshd = TunnelSshd.start();
    connector = new MongoConnector(new java.net.InetSocketAddress("127.0.0.1", 53));
  }

  @AfterAll
  static void stop() throws Exception {
    connector.close();
    sshd.close();
    mongod.close();
  }

  private static ConnectionConfig cfg(long version, boolean pinned, Object tls) {
    ObjectNode config = Fixtures.json("""
        {"connection":{"mode":"host","databases":["orders"]},"credentials":{"user":"gw_ro"}}""");
    ObjectNode connection = (ObjectNode) config.path("connection");
    connection.put("host", TunnelSshd.NAME).put("port", mongod.port);
    if (tls instanceof Boolean b) {
      connection.put("tls", b);
    } else {
      connection.put("tls", String.valueOf(tls));
    }
    config.set("sshTunnel", sshd.section(pinned));
    return Fixtures.config("tunnel-" + version, Env.DEV, config.toString(), version);
  }

  /** The database user's password and the SSH tunnel's. */
  private static SecretResolver secrets() {
    Fixtures.Secrets db = Fixtures.Secrets.password(LocalMongod.password("gw_ro"));
    return new SecretResolver() {
      @Override
      public Secret secret(String field) throws SecretUnavailableException {
        if (!"/sshTunnel/credentials/password".equals(field)) {
          return db.secret(field);
        }
        char[] chars = TunnelSshd.PASSWORD.toCharArray();
        return new Secret() {
          @Override
          public char[] chars() {
            return chars;
          }

          @Override
          public byte[] bytes() {
            return TunnelSshd.PASSWORD.getBytes(StandardCharsets.UTF_8);
          }

          @Override
          public String unsafeString() {
            return TunnelSshd.PASSWORD;
          }

          @Override
          public String version() {
            return "1";
          }

          @Override
          public Optional<Instant> notAfter() {
            return Optional.empty();
          }

          @Override
          public void close() {}
        };
      }

      @Override
      public Login login(String field) throws SecretUnavailableException {
        return db.login(field);
      }

      @Override
      public boolean isSet(String field) {
        return "/sshTunnel/credentials/password".equals(field) || db.isSet(field);
      }

      @Override
      public Meta meta(String field) {
        return db.meta(field);
      }

      @Override
      public SshCertificate sshCertificate(String field, PublicKey key, SshCertRequest request) {
        throw new UnsupportedOperationException();
      }
    };
  }

  @Test
  void testConnectionTrustsTheSshServerFirstThenSignsInToMongoThroughIt() {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg(1, false, false), secrets(), Fixtures.Context.of(Env.DEV));
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().configPatch().at("/sshTunnel/hostKeys/pinned/0").asString())
        .isEqualTo(sshd.hostKeyLine());

    TestResult r = connector.test(cfg(1, true, false), secrets(), Fixtures.Context.of(Env.DEV));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("gw_ro@admin");
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in", "connect");
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + mongod.port);
  }

  @Test
  void aFindGoesThroughTheTunnelsProxy() throws Exception {
    ConnectionConfig cfg = cfg(10, true, false);
    for (int i = 0; i < 2; i++) {
      ToolResult found = connector.execute(Fixtures.call("mongo_find", "{\"collection\":\"orders\",\"limit\":1}"),
          cfg, secrets(), Fixtures.Context.of(Env.DEV));
      assertThat(found.isError()).isFalse();
      assertThat(found.structuredContent().path("returned").asInt()).isEqualTo(1);
    }
    assertThat(connector.health(cfg, secrets(), Fixtures.Context.of(Env.DEV)).state())
        .isEqualTo(HealthResult.State.HEALTHY);
  }

  @Test
  void autoAsksAboutTlsThroughTheTunnel() {
    long before = sshd.requests().size();
    TestResult r = connector.test(cfg(20, true, "auto"), secrets(), Fixtures.Context.of(Env.DEV));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.details().at("/tls/enabled").asBoolean()).isFalse();
    // The TLS handshake, the hello that confirms plain MongoDB, then the client: all channels of the tunnel.
    assertThat(sshd.requests().size() - before).isGreaterThanOrEqualTo(3);
  }

  @Test
  void theConnectionStringsOwnProxyIsRefusedWithATunnel() {
    ObjectNode config = Fixtures.json("""
        {"connection":{"mode":"uri","uri":"mongodb://db.tunnel.test:27017/?proxyHost=proxy.example.test"},
         "credentials":{"user":"gw_ro"}}""");
    config.set("sshTunnel", sshd.section(true));
    TestResult r = connector.test(Fixtures.config("proxy", Env.DEV, config.toString(), 1), secrets(),
        Fixtures.Context.of(Env.DEV));
    assertThat(r.ok()).isFalse();
    assertThat(r.error().message()).contains("remove proxyHost");
  }

  @Test
  void approversSeeTheTunnelInTheTarget() {
    var p = connector.describeAction(Fixtures.call("mongo_find", "{\"collection\":\"orders\",\"limit\":1}"),
        cfg(30, true, false));
    assertThat(p.target()).endsWith(" via 127.0.0.1:" + sshd.port());
  }
}
