package com.gaterook.connectors.sql;

import com.gaterook.connectors.ssh.SshTunnels;
import com.mysql.cj.conf.PropertyKey;
import com.mysql.cj.conf.PropertySet;
import com.mysql.cj.protocol.StandardSocketFactory;
import java.io.Closeable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * MySQL Connector/J's {@code socketFactory} for a connection through an SSH tunnel ({@link SqlTunnel}): the socket is a
 * channel of the tunnel to the connection's server, and the TLS handshake, the timeouts and the rest stay
 * Connector/J's own. The driver names the host; it is resolved by the SSH server, never here.
 *
 * <p>Connector/J makes a factory for every session, the session that cancels a statement ({@code KILL QUERY})
 * included, which it opens from another thread with the first session's properties. A dialer is therefore kept per
 * property set, weakly: the cancel finds the tunnel of the connection it cancels, and a factory made by anything but
 * GateRook's connect finds none and refuses.
 */
public final class MysqlTunnelSocketFactory extends StandardSocketFactory {

  private static final Map<PropertySet, SshTunnels.Dialer> DIALERS =
      Collections.synchronizedMap(new WeakHashMap<>());

  @Override
  @SuppressWarnings("unchecked")
  public <T extends Closeable> T connect(String hostname, int portNumber, PropertySet pset, int loginTimeout)
      throws IOException {
    SshTunnels.Dialer dialer = dialer(pset);
    this.loginTimeoutCountdown = loginTimeout;
    this.host = hostname;
    this.port = portNumber;
    int connectTimeout = pset.getIntegerProperty(PropertyKey.connectTimeout).getValue();
    Socket socket = dialer.socket();
    configureSocket(socket, pset);
    socket.connect(InetSocketAddress.createUnresolved(hostname, portNumber), getRealTimeout(connectTimeout));
    resetLoginTimeCountdown();
    this.rawSocket = socket;
    this.sslSocket = socket;
    return (T) socket;
  }

  private static SshTunnels.Dialer dialer(PropertySet pset) throws SocketException {
    if (SshTunnels.Dialer.CURRENT.isBound()) {
      SshTunnels.Dialer dialer = SshTunnels.Dialer.CURRENT.get();
      DIALERS.put(pset, dialer);
      return dialer;
    }
    SshTunnels.Dialer known = pset == null ? null : DIALERS.get(pset);
    if (known == null) {
      throw new SocketException("A connection through an SSH tunnel is made by GateRook only");
    }
    return known;
  }
}
