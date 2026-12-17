package com.gaterook.connectors.support.egress;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Where a server a person configured may be reached (a metrics or log backend, a coordinator, a workspace, an API
 * server): a fixed human-configured service client with its own allowlist (ARCHITECTURE.md §9). Such servers usually
 * live on private networks, so every private range stays allowed whatever the environment's HTTP policy says;
 * link-local, cloud metadata and reserved addresses and the core's own listeners on loopback never are, also when a
 * name resolves there. The core's ports and its resolver are those of the call's egress guard.
 */
public final class ServiceAddresses {

  /** Every private range of {@link AddressPolicy}. */
  private static final List<Cidr> PRIVATE = Stream.of("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
      "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "fc00::/7", "fec0::/10", "64:ff9b:1::/48")
      .map(Cidr::parse).toList();

  private final AddressPolicy policy;
  private final HostResolver resolver;

  private ServiceAddresses(AddressPolicy policy, HostResolver resolver) {
    this.policy = policy;
    this.resolver = resolver;
  }

  /** The rules of a call; without the core's egress guard (a test), no port of the core is known. */
  public static ServiceAddresses of(ExecContext ctx) {
    Optional<GuardedEgress> guard = GuardedEgress.of(ctx);
    Set<Integer> corePorts = guard.map(g -> g.policy().corePorts()).orElse(Set.of());
    return new ServiceAddresses(AddressPolicy.builder().allowPrivate(PRIVATE).corePorts(corePorts).build(),
        guard.map(GuardedEgress::resolver).orElse(HostResolver.SYSTEM));
  }

  /**
   * Judges every address of {@code uri}'s host at its port, right before {@code java.net.http} sends a request there.
   * That client resolves the name again and offers no hook for the egress guard, so this judges the name's answer
   * rather than each connection; the JVM's address cache normally gives both the same answer. A name that doesn't
   * resolve is left to the client, which reports it.
   *
   * @return the addresses the name resolves to, every one allowed; empty when it doesn't resolve
   * @throws ConnectorException {@code DENIED} with the reason
   */
  public List<InetAddress> check(URI uri) throws ConnectorException {
    int port = uri.getPort() >= 0 ? uri.getPort() : "http".equalsIgnoreCase(uri.getScheme()) ? 80 : 443;
    try {
      return judged(uri.getHost(), port);
    } catch (HostDeniedException e) {
      String text = e.getMessage();
      throw ConnectorException.denied(text.endsWith(".") ? text : text + ".");
    } catch (UnknownHostException e) {
      return List.of();
    }
  }

  /**
   * Every address of {@code host}, each allowed at {@code port} ({@code -1}: any port); one refused refuses all.
   *
   * @throws HostDeniedException when the host or one of its addresses is refused
   * @throws UnknownHostException when the name has no address
   */
  public List<InetAddress> judged(String host, int port) throws UnknownHostException {
    Optional<AddressPolicy.Verdict> syntax = AddressPolicy.checkHostSyntax(host);
    if (syntax.isPresent()) {
      throw new HostDeniedException(host, syntax.get());
    }
    Optional<InetAddress> literal = AddressPolicy.canonicalIp(host);
    List<InetAddress> all = literal.isPresent() ? List.of(literal.get()) : resolver.resolve(host);
    if (all == null || all.isEmpty()) {
      throw new UnknownHostException(host + " doesn't resolve");
    }
    for (InetAddress address : all) {
      AddressPolicy.Verdict verdict = policy.check(host, address, port);
      if (!verdict.allowed()) {
        throw new HostDeniedException(host, verdict);
      }
    }
    return List.copyOf(all);
  }
}
