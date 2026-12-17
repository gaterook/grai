package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connectors.support.egress.HostDeniedException;
import com.gaterook.connectors.support.egress.ServiceAddresses;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;

/**
 * Where the API server a person configured, and the HTTPS proxy in front of it, may be reached, by the rules of
 * {@link ServiceAddresses}: clusters live on private networks and on this computer (kind, minikube), so every private
 * range stays allowed; link-local, cloud metadata and reserved addresses and the core's own listeners on loopback never
 * are, also when a name resolves there.
 */
final class K8sAddresses {

  private final ServiceAddresses addresses;

  private K8sAddresses(ServiceAddresses addresses) {
    this.addresses = addresses;
  }

  /** The rules of a call; without the core's egress guard (a test), no port of the core is known. */
  static K8sAddresses of(ExecContext ctx) {
    return new K8sAddresses(ServiceAddresses.of(ctx));
  }

  /**
   * Judges every address of the API server's host at its port, right before a request is sent there. The JDK's HTTP
   * client resolves the name again and offers no hook for the egress guard, so this judges the name's answer rather
   * than each connection; the JVM's address cache normally gives both the same answer.
   *
   * <p>A name without an answer is refused when the client connects by itself: it would ask again, and nobody would
   * judge what it was told then. Behind a proxy the name is the proxy's to resolve: what it resolves to here is judged
   * all the same, and a name this computer can't resolve goes to the proxy as it is.
   *
   * @param viaProxy whether the connection's HTTPS proxy carries the request
   * @throws ConnectorException {@code DENIED} with the reason; {@code RESOURCE_UNAVAILABLE} when the name doesn't
   *     resolve and no proxy resolves it instead
   */
  void check(URI server, boolean viaProxy) throws ConnectorException {
    try {
      addresses.judged(server.getHost(), server.getPort() >= 0 ? server.getPort() : 443);
    } catch (HostDeniedException e) {
      throw ConnectorException.denied(e.getMessage());
    } catch (UnknownHostException e) {
      if (!viaProxy) {
        throw ConnectorException.unavailable("The API server " + server.getHost() + " can't be resolved. Check the "
            + "server address of the connection and the VPN.", e);
      }
    }
  }

  /**
   * The address of the HTTPS proxy for the client to connect to: the first one its name resolves to, once every one of
   * them was judged at the proxy's port. The client gets this address instead of the name, so the address that was
   * judged is the one it uses for as long as it lives.
   *
   * @throws ConnectorException {@code DENIED} with the reason; {@code RESOURCE_UNAVAILABLE} when the name doesn't
   *     resolve
   */
  InetSocketAddress proxy(URI proxy) throws ConnectorException {
    int port = proxy.getPort() >= 0 ? proxy.getPort() : 80;
    try {
      return new InetSocketAddress(addresses.judged(proxy.getHost(), port).getFirst(), port);
    } catch (HostDeniedException e) {
      throw ConnectorException.denied("The HTTPS proxy can't be used: " + e.getMessage());
    } catch (UnknownHostException e) {
      throw ConnectorException.unavailable("The HTTPS proxy " + proxy.getHost() + " can't be resolved. Check the "
          + "proxy of the connection and the VPN.", null);
    }
  }
}
