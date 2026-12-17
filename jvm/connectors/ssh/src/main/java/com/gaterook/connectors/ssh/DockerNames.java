package com.gaterook.connectors.ssh;

import com.gaterook.connectors.ssh.SshTunnels.TunnelException;
import com.gaterook.connectors.support.egress.AddressPolicy;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * The container that a Docker-mode tunnel's server name stands for (docs/ssh-tunnels.md, "A server in Docker on the
 * SSH server"): among the running containers of the connection's Docker network, the one whose name, Compose service
 * or short ID the name is, and that container's address in the network. Docker's embedded DNS answers these names only
 * inside containers, and an address changes when a container is recreated, so GateRook asks Docker itself
 * ({@link DockerApi}) and opens the channel to the address it gives.
 *
 * <p>One per SSH session of a route. A lookup is reused for at most {@link #REUSE} and made once at a time per name, so
 * a pool that opens several connections at once asks once; {@link #forget} drops one whose address didn't answer.
 * Other network aliases ({@code aliases:} in Compose, {@code --network-alias}) aren't matched: only
 * {@code GET /containers/{id}/json} returns them, and it also returns the container's environment with its passwords.
 */
final class DockerNames {

  static final Duration REUSE = Duration.ofSeconds(30);
  /** A container's name, Compose service or short ID as Docker allows them, lower case. */
  private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9_.-]{0,254}");
  /** How many names a message lists. */
  private static final int LISTED = 10;

  /**
   * Where a name led.
   *
   * @param name      the server's host as the connection names it, lower case
   * @param container the container's name
   * @param shortId   the first 12 characters of its ID
   * @param address   its address in the network
   * @param status    Docker's status text, such as {@code Up 3 days (healthy)}
   * @param network   the network's name
   */
  record Found(String name, String container, String shortId, String address, String status, String network) {

    /** {@code db → shop-db-1 · 172.19.0.2 in shop_db}. */
    String shown() {
      return name + " → " + container + " · " + address + " in " + network;
    }

    /** {@code unhealthy} or {@code starting} when Docker's healthcheck says so, else {@code null}. */
    String health() {
      String s = status.toLowerCase(Locale.ROOT);
      return s.contains("(unhealthy)") ? "unhealthy" : s.contains("health: starting") ? "starting" : null;
    }
  }

  private record Entry(Found found, long atNanos) {}

  private final DockerApi api;
  private final SshTunnelSettings.Docker docker;
  private final String where;
  private final Map<String, Entry> found = new ConcurrentHashMap<>();
  private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

  DockerNames(DockerApi api, SshTunnelSettings.Docker docker, String where) {
    this.api = api;
    this.docker = docker;
    this.where = where;
  }

  DockerApi api() {
    return api;
  }

  /**
   * Test connection's part: Docker answers, and the connection's network is a local bridge network there. The detail
   * of the check, such as {@code Docker 29.5.2 · bridge network shop_db · Docker CLI}. A network not chosen yet passes
   * here: the lookup of the server's name then says where it answers.
   */
  String check(Duration budget) throws TunnelException {
    long deadline = System.nanoTime() + budget.toNanos();
    DockerApi.Engine engine = api.engine(left(deadline));
    String how = docker.access() == SshTunnelSettings.Docker.Access.API
        ? "Docker API at " + docker.apiAddress() : docker.access().title;
    String version = "Docker " + (engine.version().isEmpty() ? "" : engine.version() + " ");
    if (docker.network() == null) {
      return version + "· no network chosen yet · " + how;
    }
    DockerApi.Network n = network(left(deadline));
    return version + "· bridge network " + n.name() + " · " + how;
  }

  /**
   * The running container in the connection's network that answers to {@code host}, and its address there: the
   * lookup of the last {@link #REUSE}, else Docker's answer now.
   */
  Found lookup(String host, Duration budget) throws TunnelException {
    String h = SshTunnels.normalize(host);
    refuseAddress(h);
    Entry e = found.get(h);
    if (fresh(e)) {
      return e.found();
    }
    ReentrantLock lock = locks.computeIfAbsent(h, k -> new ReentrantLock());
    try {
      if (!lock.tryLock(Math.max(1, budget.toMillis()), TimeUnit.MILLISECONDS)) {
        throw new TunnelException("ssh-tunnel.docker-api", "Docker on " + where + " is still being asked about " + h
            + " for another connection. Try again.", null);
      }
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new TunnelException("ssh-tunnel.closed", "The call was stopped while GateRook asked Docker on " + where
          + ".", ex);
    }
    try {
      e = found.get(h);
      if (fresh(e)) {
        return e.found();
      }
      Found f = resolve(h, budget);
      found.put(h, new Entry(f, System.nanoTime()));
      return f;
    } finally {
      lock.unlock();
    }
  }

  /** {@code f} no longer answered: the next lookup of its name asks Docker again. */
  void forget(Found f) {
    found.computeIfPresent(f.name(), (k, e) -> e.found().equals(f) ? null : e);
  }

  private static boolean fresh(Entry e) {
    return e != null && System.nanoTime() - e.atNanos() < REUSE.toNanos();
  }

  private Found resolve(String h, Duration budget) throws TunnelException {
    long deadline = System.nanoTime() + budget.toNanos();
    if (docker.network() == null) {
      throw unchosen(h, deadline);
    }
    DockerApi.Network n = network(left(deadline));
    List<DockerApi.Container> running = api.running(n.id().isEmpty() ? n.name() : n.id(), left(deadline));
    List<DockerApi.Container> matches = running.stream().filter(c -> answers(c, h)).toList();
    if (matches.isEmpty()) {
      List<String> names = names(running);
      throw new TunnelException("ssh-tunnel.docker-name", running.isEmpty()
          ? "The Docker network " + n.name() + " on " + where + " has no running container, so none answers to "
              + h + "."
          : "No running container in the Docker network " + n.name() + " on " + where + " answers to " + h
              + ". Names there: " + String.join(", ", names.subList(0, Math.min(LISTED, names.size())))
              + (names.size() > LISTED ? ", …" : "") + ".", null);
    }
    if (matches.size() > 1) {
      List<String> containers = matches.stream().map(DockerApi.Container::name).sorted().toList();
      throw new TunnelException("ssh-tunnel.docker-ambiguous", "Several running containers in the Docker network "
          + n.name() + " on " + where + " answer to " + h + ": " + String.join(", ", containers.subList(0,
              Math.min(LISTED, containers.size()))) + ". Enter one of their names as the server's host.", null);
    }
    DockerApi.Container c = matches.get(0);
    DockerApi.Endpoint ep = c.networks().get(n.name());
    String address = ep == null ? "" : !ep.ipv4().isEmpty() ? ep.ipv4() : ep.ipv6();
    if (address.isEmpty()) {
      throw new TunnelException("ssh-tunnel.docker-address", "The container " + c.name() + " has no address in the "
          + "Docker network " + n.name() + " on " + where + ".", null);
    }
    Optional<InetAddress> ip = AddressPolicy.canonicalIp(address);
    if (ip.isEmpty()) {
      throw new TunnelException("ssh-tunnel.docker-address", "Docker on " + where + " gave the container " + c.name()
          + " an address GateRook can't read.", null);
    }
    if (!n.subnets().isEmpty() && n.subnets().stream().noneMatch(s -> contains(s, ip.get()))) {
      throw new TunnelException("ssh-tunnel.docker-address", "The address " + ip.get().getHostAddress() + " of the "
          + "container " + c.name() + " isn't in the subnets of the Docker network " + n.name() + " ("
          + String.join(", ", n.subnets()) + ").", null);
    }
    return new Found(h, c.name(), shortId(c.id()), ip.get().getHostAddress(), c.status(), n.name());
  }

  /** No network is chosen yet: where {@code h} answers, so that the person can choose. */
  private TunnelException unchosen(String h, long deadline) throws TunnelException {
    List<DockerApi.Network> bridges = api.bridgeNetworks(left(deadline));
    List<DockerApi.Container> running = api.running(left(deadline));
    List<String> answering = bridges.stream().filter(n -> running.stream().anyMatch(c ->
        c.networks().containsKey(n.name()) && answers(c, h))).map(DockerApi.Network::name).sorted().toList();
    if (!answering.isEmpty()) {
      return new TunnelException("ssh-tunnel.docker-network", "Choose the Docker network of the server's container "
          + "under SSH tunnel: " + h + " answers in " + listed(answering) + " on " + where + ".", null);
    }
    List<String> names = bridges.stream().map(DockerApi.Network::name).sorted().toList();
    return new TunnelException("ssh-tunnel.docker-network", "Choose the Docker network of the server's container "
        + "under SSH tunnel. No running container of a bridge network on " + where + " answers to " + h
        + (names.isEmpty() ? "." : "; the bridge networks there: " + listed(names) + "."), null);
  }

  /** Up to {@link #LISTED} names, then an ellipsis. */
  private static String listed(List<String> names) {
    return String.join(", ", names.subList(0, Math.min(LISTED, names.size()))) + (names.size() > LISTED ? ", …" : "");
  }

  /** The connection's network, which must be a local bridge network: the SSH server reaches no other one itself. */
  private DockerApi.Network network(Duration budget) throws TunnelException {
    long deadline = System.nanoTime() + budget.toNanos();
    DockerApi.Network n = api.network(left(deadline));
    if (n == null) {
      String bridges = "";
      try {
        List<String> names = api.bridgeNetworks(left(deadline)).stream().map(DockerApi.Network::name).sorted()
            .toList();
        bridges = String.join(", ", names.subList(0, Math.min(LISTED, names.size())))
            + (names.size() > LISTED ? ", …" : "");
      } catch (TunnelException ignored) {
        // The message names no networks then.
      }
      throw new TunnelException("ssh-tunnel.docker-network", "There is no Docker network " + docker.network()
          + " on " + where + "." + (bridges.isEmpty() ? "" : " Its bridge networks: " + bridges + "."), null);
    }
    if (!"bridge".equals(n.driver()) || !(n.scope().isEmpty() || "local".equals(n.scope()))) {
      throw new TunnelException("ssh-tunnel.docker-network", "The Docker network " + n.name() + " on " + where
          + " is a" + (n.driver().matches("^[aeiou].*") ? "n " : " ") + (n.driver().isEmpty() ? "network" : n.driver()
          + " network") + (n.scope().isEmpty() ? "" : " of scope " + n.scope()) + ": the SSH server can't reach its "
          + "containers itself. GateRook reaches containers of local bridge networks.", null);
    }
    return n;
  }

  /** Whether {@code c} answers to {@code h} (lower case): its name, its Compose service, or its short ID. */
  static boolean answers(DockerApi.Container c, String h) {
    if (c.name().equalsIgnoreCase(h)) {
      return true;
    }
    // `docker compose run` doesn't give a one-off container the service's alias.
    if (!c.oneOff() && !c.service().isEmpty() && c.service().equalsIgnoreCase(h)) {
      return true;
    }
    return h.length() == 12 && c.id().toLowerCase(Locale.ROOT).startsWith(h);
  }

  /** The names the containers answer to, Compose services first. */
  static List<String> names(List<DockerApi.Container> running) {
    Set<String> out = new LinkedHashSet<>();
    for (DockerApi.Container c : running) {
      if (!c.oneOff() && !c.service().isEmpty()) {
        out.add(c.service());
      }
    }
    for (DockerApi.Container c : running) {
      out.add(c.name());
    }
    return new ArrayList<>(out);
  }

  /**
   * An address isn't a container's name: in Docker mode the server's host is a name in the network, never an address
   * or {@code localhost}, so a connection can't reach the SSH server's own services or another network by mistake.
   */
  private void refuseAddress(String h) throws TunnelException {
    boolean literal = AddressPolicy.canonicalIp(h).isPresent();
    if (literal || h.equals("localhost") || h.endsWith(".localhost")) {
      throw new TunnelException("ssh-tunnel.docker-name", "In Docker mode the server's host is a container's name or "
          + "Compose service, such as db, and " + h + " is " + (literal ? "an address" : "the SSH server's own name")
          + ". To connect to an address, set Server runs in Docker there to No.", null);
    }
    if (!NAME.matcher(h).matches()) {
      throw new TunnelException("ssh-tunnel.docker-name", h + " isn't the name of a container: in Docker mode the "
          + "server's host is a container's name or Compose service.", null);
    }
  }

  static String shortId(String id) {
    return id.length() > 12 ? id.substring(0, 12) : id;
  }

  /** Whether {@code cidr} ({@code 172.19.0.0/16}, {@code fd00:1::/64}) holds {@code ip}. */
  static boolean contains(String cidr, InetAddress ip) {
    int slash = cidr.indexOf('/');
    if (slash <= 0) {
      return false;
    }
    Optional<InetAddress> base = AddressPolicy.canonicalIp(cidr.substring(0, slash));
    int bits;
    try {
      bits = Integer.parseInt(cidr.substring(slash + 1).strip());
    } catch (NumberFormatException e) {
      return false;
    }
    if (base.isEmpty()) {
      return false;
    }
    byte[] a = base.get().getAddress();
    byte[] b = ip.getAddress();
    if (a.length != b.length || bits < 0 || bits > a.length * 8) {
      return false;
    }
    for (int i = 0; i < bits; i++) {
      int mask = 0x80 >>> (i % 8);
      if ((a[i / 8] & mask) != (b[i / 8] & mask)) {
        return false;
      }
    }
    return true;
  }

  private static Duration left(long deadline) {
    return Duration.ofNanos(Math.max(deadline - System.nanoTime(), 1_000_000));
  }
}
