package com.gaterook.connectors.mongodb;

import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.Pem;
import com.gaterook.connectors.support.TrustStores;
import com.mongodb.ConnectionString;
import com.mongodb.MongoClientSettings;
import com.mongodb.MongoCredential;
import com.mongodb.MongoSocketException;
import com.mongodb.MongoTimeoutException;
import com.mongodb.ReadPreference;
import com.mongodb.ServerAddress;
import com.mongodb.spi.dns.DnsClient;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import org.bson.UuidRepresentation;

/**
 * The driver's settings of one client (report 05 §7): the connection string without user information, then what the
 * gateway decides on top of it — its application name, the read preference of the form, standard UUIDs, no
 * retryable writes, its own DNS client for {@code mongodb+srv://} (also when the string is parsed: the TXT lookup
 * happens there), bounded server selection, socket and pool waits, at most {@code poolSize} connections, and TLS
 * with the form's CA in memory (never a JVM-wide default).
 */
final class ClientSettings {

  static final String APPLICATION = "gaterook";
  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
  static final Duration POOL_WAIT = Duration.ofSeconds(2);

  private ClientSettings() {}

  /**
   * @param serverSelection how long a call waits for a suitable server
   * @param readTimeout     the socket's read timeout: longer than any {@code maxTimeMS} the client runs
   */
  static MongoClientSettings build(MongoSettings s, MongoLogin login, DnsClient dns, Duration serverSelection,
      Duration readTimeout) {
    return build(s, login, dns, serverSelection, readTimeout, null);
  }

  /**
   * The same through the connection's SSH tunnel ({@code route}, {@code null} without one): every connection of the
   * driver, the members a replica set names among them, goes through the route's SOCKS5 proxy on loopback with its
   * own user name and password, and the SSH server resolves the names (docs/ssh-tunnels.md). Auto's question goes
   * through the tunnel too. SRV and TXT records are still looked up on this computer.
   */
  static MongoClientSettings build(MongoSettings s, MongoLogin login, DnsClient dns, Duration serverSelection,
      Duration readTimeout, SshTunnels.Route route) {
    long started = System.nanoTime();
    ConnectionString cs = new ConnectionString(s.uri(), dns);
    SshTunnels.Socks socks = socks(route);
    MongoSettings resolved = AutoTls.resolve(s, serverSelection, route);
    Duration selectionBudget = s.autoTls() ? serverSelection.minusNanos(System.nanoTime() - started) : serverSelection;
    if (selectionBudget.isNegative() || selectionBudget.isZero()) {
      throw new MongoTimeoutException("No time remained to connect after determining the MongoDB connection type.");
    }
    MongoClientSettings.Builder b = MongoClientSettings.builder()
        .applyConnectionString(cs)
        .applicationName(APPLICATION)
        .readPreference(ReadPreference.valueOf(s.readPreference()))
        .uuidRepresentation(UuidRepresentation.STANDARD)
        .retryWrites(false)
        .dnsClient(dns)
        .applyToClusterSettings(c -> c.serverSelectionTimeout(Math.max(1, selectionBudget.toMillis()), TimeUnit.MILLISECONDS))
        .applyToSocketSettings(c -> {
          c.connectTimeout((int) CONNECT_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)
              .readTimeout((int) readTimeout.toMillis(), TimeUnit.MILLISECONDS);
          if (socks != null) {
            c.applyToProxySettings(proxy -> proxy.host(socks.host()).port(socks.port()).username(socks.username())
                .password(socks.password()));
          }
        })
        .applyToConnectionPoolSettings(p -> p.maxSize(s.poolSize()).minSize(0)
            .maxConnectionIdleTime(60, TimeUnit.SECONDS).maxWaitTime(POOL_WAIT.toMillis(), TimeUnit.MILLISECONDS))
        .applyToSslSettings(t -> {
          t.enabled(resolved.tls());
          if (resolved.tls()) {
            t.context(sslContext(s)).invalidHostNameAllowed(s.allowInvalidHostnames());
          }
        });
    MongoCredential credential = login.credential(s);
    if (credential != null) {
      b.credential(credential);
    }
    return b.build();
  }

  /** The route's SOCKS5 proxy, started at the first client; {@code null} without a tunnel. */
  static SshTunnels.Socks socks(SshTunnels.Route route) {
    if (route == null) {
      return null;
    }
    try {
      return route.socks();
    } catch (IOException e) {
      throw new MongoSocketException("The SSH tunnel to " + route.address() + " couldn't start its proxy: "
          + e.getMessage(), new ServerAddress(), e);
    }
  }

  static SSLContext sslContext(MongoSettings s) {
    return TrustStores.sslContext(s.caCertificate() == null ? TrustStores.platform()
        : TrustStores.of(Pem.certificates(s.caCertificate()), false));
  }
}
