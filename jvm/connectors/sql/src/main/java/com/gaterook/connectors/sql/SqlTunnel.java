package com.gaterook.connectors.sql;

import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.egress.AddressPolicy;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.SQLException;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A database server reached through the connection's SSH tunnel (docs/ssh-tunnels.md): the driver's own socket
 * factory opens each TCP connection as a channel of the tunnel, so no port on this computer carries it. Each driver
 * names its factory by class ({@code socketFactory} of pgjdbc and MySQL Connector/J, {@code socketFactoryClass} of the
 * SQL Server driver); the factory finds its dialer in {@link SshTunnels.Dialer#CURRENT}, which {@link #connect} binds
 * around {@code Driver.connect}, and keeps it for the connection's later sockets (pgjdbc's cancel request opens one).
 *
 * <p>{@link #ROUTE} carries the route of a call that connects outside the pool: Test connection, database discovery,
 * setup suggestions, health and Rotate at the source.
 */
final class SqlTunnel {

  /** The route of a direct connection's call (test, discovery, suggestions, health, rotation). */
  static final ScopedValue<SshTunnels.Route> ROUTE = ScopedValue.newInstance();

  /**
   * What the SQL Server driver is given as its server when the database's name only resolves on the SSH server's
   * side: the driver resolves every name on this computer first. The tunnel still connects to Host, and TLS checks the
   * certificate against Host ({@code hostNameInCertificate}).
   */
  static final String SQL_SERVER_STAND_IN = "127.0.0.1";

  /**
   * The property that names the dialer of a connect in progress ({@link #connecting}): pgjdbc connects on a thread of
   * its own ({@code loginTimeout}), where {@link SshTunnels.Dialer#CURRENT} isn't bound, and hands its socket factory
   * the connection's properties; the SQL Server driver passes {@code socketFactoryConstructorArg}.
   */
  static final String DIALER_PROPERTY = "gaterookTunnel";

  /** Dialers of the connects in progress, by a random id that only the connect's own properties carry. */
  private static final ConcurrentHashMap<String, SshTunnels.Dialer> CONNECTING = new ConcurrentHashMap<>();

  private SqlTunnel() {}

  /** The dialer of the connect in progress that {@code id} names, or {@code null}. */
  static SshTunnels.Dialer connecting(String id) {
    return id == null ? null : CONNECTING.get(id);
  }

  /** The dialer to {@code s}'s server through the route of the call that is connecting directly, or {@code null}. */
  static SshTunnels.Dialer dialer(SqlDialect dialect, ConnectionSettings s) {
    return ROUTE.isBound() ? dialer(dialect, ROUTE.get(), s) : null;
  }

  /** The dialer to {@code s}'s server through {@code route}, or {@code null} without one. */
  static SshTunnels.Dialer dialer(SqlDialect dialect, SshTunnels.Route route, ConnectionSettings s) {
    if (route == null) {
      return null;
    }
    SshTunnels.Dialer d = route.dialer(unbracket(s.host()), s.port());
    return dialect.sqlServer() ? d.alias(SQL_SERVER_STAND_IN) : d;
  }

  /**
   * {@code Driver.connect} through {@code dialer}, or directly without one. Through a tunnel the driver's socket
   * factory takes the tunnel's channels ({@link #apply}); Oracle's driver, whose SOCKS client can't send a password of
   * its own, gets a one-connection window ({@link SshTunnels.Dialer#window}) that is open only while it connects.
   */
  static Connection connect(SqlDialect dialect, SshTunnels.Dialer dialer, Driver driver, String url, Properties props)
      throws SQLException {
    if (dialer == null) {
      return driver.connect(url, props);
    }
    if (dialect.syntax() == SqlSyntax.ORACLE) {
      try (SshTunnels.Window window = dialer.window()) {
        Properties p = new Properties();
        p.putAll(props);
        p.setProperty("oracle.net.socksProxyHost", window.host());
        p.setProperty("oracle.net.socksProxyPort", Integer.toString(window.port()));
        // The name goes to the SSH server as it is: only it may know it.
        p.setProperty("oracle.net.socksRemoteDNS", "true");
        return driver.connect(url, p);
      } catch (IOException e) {
        throw new SQLException("The SSH tunnel to " + dialer.host() + ":" + dialer.port() + " couldn't open: "
            + e.getMessage(), "08001", e);
      }
    }
    Properties p = new Properties();
    p.putAll(props);
    apply(dialect, p);
    String id = UUID.randomUUID().toString();
    p.setProperty(DIALER_PROPERTY, id);
    if (dialect.sqlServer()) {
      p.setProperty("socketFactoryConstructorArg", id);
    }
    CONNECTING.put(id, dialer);
    try {
      return dialer.around(() -> driver.connect(url, p));
    } finally {
      CONNECTING.remove(id);
    }
  }

  /**
   * The driver properties that hand its sockets to the tunnel: the dialect's socket factory by name, and for SQL
   * Server a stand-in for a name this computer can't resolve, with the certificate still checked against the name.
   */
  static void apply(SqlDialect dialect, Properties p) {
    switch (dialect.type()) {
      case "postgres" -> p.setProperty("socketFactory", TunnelSocketFactory.class.getName());
      case "mysql" -> p.setProperty("socketFactory", MysqlTunnelSocketFactory.class.getName());
      case "sqlserver" -> {
        p.setProperty("socketFactoryClass", TunnelSocketFactory.class.getName());
        String host = p.getProperty("serverName");
        if (host != null && !resolvesHere(host)) {
          p.setProperty("serverName", SQL_SERVER_STAND_IN);
          if (!"false".equals(p.getProperty("encrypt"))) {
            p.setProperty("hostNameInCertificate", host);
          }
        }
      }
      default -> throw new IllegalStateException("No SSH tunnel for " + dialect.type());
    }
  }

  /** {@code work} with {@code dialer} bound: Auto's question to a PostgreSQL server goes through the tunnel too. */
  static <T> T within(SshTunnels.Dialer dialer, SqlCall<T> work) throws SQLException {
    return dialer == null ? work.call() : dialer.around(work::call);
  }

  /** Work that may fail as JDBC does. */
  @FunctionalInterface
  interface SqlCall<T> {
    T call() throws SQLException;
  }

  private static boolean resolvesHere(String host) {
    if (AddressPolicy.canonicalIp(host).isPresent()) {
      return true;
    }
    try {
      InetAddress.getAllByName(host);
      return true;
    } catch (UnknownHostException e) {
      return false;
    }
  }

  private static String unbracket(String host) {
    return host != null && host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
  }
}
