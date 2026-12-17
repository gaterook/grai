package com.gaterook.connectors.ssh;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import javax.net.SocketFactory;

/**
 * The sockets of one {@link SshTunnels.Dialer} as a {@link SocketFactory}: each one a channel of the tunnel to the
 * dialer's target. An overload that names a host or an address connects at once and only to the target; a local
 * address to bind to means nothing for a channel.
 */
final class DialerSocketFactory extends SocketFactory {

  private final SshTunnels.Dialer dialer;

  DialerSocketFactory(SshTunnels.Dialer dialer) {
    this.dialer = dialer;
  }

  @Override
  public Socket createSocket() {
    return dialer.socket();
  }

  @Override
  public Socket createSocket(String host, int port) throws IOException {
    Socket s = dialer.socket();
    s.connect(InetSocketAddress.createUnresolved(host, port));
    return s;
  }

  @Override
  public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
    return createSocket(host, port);
  }

  @Override
  public Socket createSocket(InetAddress host, int port) throws IOException {
    Socket s = dialer.socket();
    s.connect(new InetSocketAddress(host, port));
    return s;
  }

  @Override
  public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
      throws IOException {
    return createSocket(address, port);
  }

  @Override
  public String toString() {
    return "DialerSocketFactory[" + dialer + "]";
  }
}
