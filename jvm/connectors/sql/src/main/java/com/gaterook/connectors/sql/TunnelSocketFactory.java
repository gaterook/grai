package com.gaterook.connectors.sql;

import com.gaterook.connectors.ssh.SshTunnels;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.util.Properties;
import javax.net.SocketFactory;

/**
 * The socket factory pgjdbc ({@code socketFactory}) and the SQL Server driver ({@code socketFactoryClass}) make by
 * name when a connection goes through an SSH tunnel ({@link SqlTunnel}): its sockets are channels of the tunnel to the
 * connection's server. It takes its dialer from the {@code Driver.connect} that makes it — bound on the connecting
 * thread, or named by the connect's properties when the driver connects on a thread of its own — and keeps it, so
 * pgjdbc's cancel request, which opens a socket from another thread later, goes the same way. Made outside such a
 * connect, it refuses: a connection never falls back to a direct one.
 */
public final class TunnelSocketFactory extends SocketFactory {

  private final SshTunnels.Dialer dialer;

  public TunnelSocketFactory() {
    this.dialer = dialer(null);
  }

  /** pgjdbc's choice of constructor, on its own connect thread: the properties name the connect's dialer. */
  public TunnelSocketFactory(Properties info) {
    this.dialer = dialer(info == null ? null : info.getProperty(SqlTunnel.DIALER_PROPERTY));
  }

  /** The SQL Server driver's, with {@code socketFactoryConstructorArg}: the connect's dialer. */
  public TunnelSocketFactory(String id) {
    this.dialer = dialer(id);
  }

  private static SshTunnels.Dialer dialer(String id) {
    if (SshTunnels.Dialer.CURRENT.isBound()) {
      return SshTunnels.Dialer.CURRENT.get();
    }
    SshTunnels.Dialer connecting = SqlTunnel.connecting(id);
    if (connecting == null) {
      throw new IllegalStateException("A connection through an SSH tunnel is made by GateRook only");
    }
    return connecting;
  }

  @Override
  public Socket createSocket() {
    return dialer.socket();
  }

  @Override
  public Socket createSocket(String host, int port) throws IOException {
    return dialer.sockets().createSocket(host, port);
  }

  @Override
  public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
    return dialer.sockets().createSocket(host, port);
  }

  @Override
  public Socket createSocket(InetAddress host, int port) throws IOException {
    return dialer.sockets().createSocket(host, port);
  }

  @Override
  public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
      throws IOException {
    return dialer.sockets().createSocket(address, port);
  }
}
