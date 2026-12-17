package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.SchemaResources;
import com.gaterook.connectors.support.egress.AddressPolicy;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.SocketFactory;
import org.apache.sshd.client.channel.ChannelDirectTcpip;
import org.apache.sshd.client.channel.ClientChannel;
import org.apache.sshd.client.future.OpenFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.channel.exception.SshChannelOpenException;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.util.net.SshdSocketAddress;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * SSH tunnels of database connections (docs/ssh-tunnels.md): a connection whose {@code sshTunnel} section names an
 * SSH server reaches its database through that server, as {@code ssh -L} would, with the SSH connector's own client:
 * a pinned host key, a private key, a password or a fresh Vault SSH CA certificate with
 * {@code permit-port-forwarding}, nothing read from {@code ~/.ssh} or an agent (report 06, ARCHITECTURE.md A23).
 *
 * <p>No port on this computer carries a tunnel: a database driver's TCP connection is one {@code direct-tcpip} channel
 * of the SSH session, handed to the driver as a {@link Socket} ({@link Dialer}). A driver that can only use a proxy
 * gets one on loopback that asks for credentials made for this route and known to nothing else
 * ({@link #socks}, {@link #httpProxy}). So another program on this computer, an AI app's shell among them, can't
 * reach the database through GateRook's tunnel.
 *
 * <p>One manager per connector. A {@link Route} is one version of one connection: its SSH session is opened in a call,
 * with that call's secrets, and is then shared by the pool's connections; it lives at most ten minutes and never past
 * its certificate's end minus 30 s for new channels, and closes after five idle minutes. A new version of the
 * connection (an edit, a secret, a policy) gets a new route; the old one closes once its channels have ended.
 *
 * <p>With Docker mode on ({@code sshTunnel.docker}), the server's host is a container's name or Compose service in a
 * Docker network on the SSH server: before each channel the session asks that server's Docker which running container
 * answers to the name there ({@link DockerNames}), and the channel goes to that container's current address.
 */
public final class SshTunnels implements AutoCloseable {

  /** Where the section lives in a connection's config. */
  public static final String POINTER = SshTunnelSettings.POINTER;

  static final Duration MAX_AGE = Duration.ofMinutes(10);
  static final Duration IDLE = Duration.ofMinutes(5);
  static final Duration CERTIFICATE_MARGIN = Duration.ofSeconds(30);
  /** A replaced session closes when its last channel does, at the latest this long after it was replaced. */
  static final Duration DRAIN = Duration.ofMinutes(15);
  /** How long a channel may take to open when the driver gives no timeout. */
  static final int CHANNEL_TIMEOUT_MS = 10_000;
  /** The originator of every channel: the SSH server logs it, and it is no address of this computer's network. */
  private static final SshdSocketAddress ORIGIN = new SshdSocketAddress("127.0.0.1", 0);
  /** The addresses no connection ever reaches, as the egress guard: a tunnel isn't a way to them. */
  private static final AddressPolicy ALWAYS = AddressPolicy.builder().build();

  private static final JsonNode FRAGMENT = SchemaResources.of(SshTunnels.class, "ssh").load("tunnel");

  private final String version;
  private final SshClients clients;
  private final SshSessions sessions;
  private final Map<String, Route> routes = new ConcurrentHashMap<>();
  /** Routes a newer version replaced, until their last channel ends. */
  private final Set<Route> draining = ConcurrentHashMap.newKeySet();
  private ScheduledFuture<?> sweeper;
  private volatile boolean closed;

  public SshTunnels() {
    this(BuiltIn.VERSION);
  }

  SshTunnels(String version) {
    // Before any MINA class picks its providers (A23: BouncyCastle is not MINA's JCE provider).
    MinaSecurity.install();
    this.version = version;
    this.clients = new SshClients(version);
    this.sessions = new SshSessions(clients);
  }

  // ── The form ──────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * {@code schema} with the SSH tunnel section ({@code tunnel.schema.json}): {@code sshTunnel} before the schema's
   * {@code advanced} section (at the end without one), its sign-in fields in {@code $defs}. The tree is a copy.
   */
  public static JsonNode withTunnel(JsonNode schema) {
    if (schema == null || !schema.isObject() || !schema.path("properties").isObject()) {
      throw new IllegalArgumentException("A connection schema with properties is needed for the SSH tunnel section");
    }
    ObjectNode out = ((ObjectNode) schema).deepCopy();
    if (out.path("properties").has("sshTunnel")) {
      throw new IllegalArgumentException("The schema has an sshTunnel property of its own");
    }
    ObjectNode reordered = JsonNodeFactory.instance.objectNode();
    boolean added = false;
    for (Map.Entry<String, JsonNode> p : out.path("properties").properties()) {
      if (!added && "advanced".equals(p.getKey())) {
        reordered.set("sshTunnel", FRAGMENT.path("property").deepCopy());
        added = true;
      }
      reordered.set(p.getKey(), p.getValue());
    }
    if (!added) {
      reordered.set("sshTunnel", FRAGMENT.path("property").deepCopy());
    }
    out.set("properties", reordered);
    ObjectNode defs = out.path("$defs").isObject() ? (ObjectNode) out.get("$defs") : out.putObject("$defs");
    for (Map.Entry<String, JsonNode> d : FRAGMENT.path("defs").properties()) {
      if (defs.has(d.getKey())) {
        throw new IllegalArgumentException("The schema defines " + d.getKey() + " itself");
      }
      defs.set(d.getKey(), d.getValue().deepCopy());
    }
    return out;
  }

  /** Whether the connection reaches its database through an SSH server. No I/O, no secrets. */
  public static boolean configured(ConnectionConfig cfg) {
    return cfg != null && SshTunnelSettings.configured(cfg);
  }

  /**
   * " via bastion.example.com:22" for a connection with a tunnel, "" without one: the end of the target that
   * approvers and Activity read ({@code db.internal:5432/app via bastion.example.com:22}); in Docker mode
   * " in Docker network shop_db via bastion.example.com:22". No I/O; a section that isn't valid still names its host.
   */
  public static String via(ConnectionConfig cfg) {
    if (!configured(cfg)) {
      return "";
    }
    try {
      SshTunnelSettings s = SshTunnelSettings.of(cfg);
      String docker = s.docker() == null ? "" : s.docker().network() == null ? " in Docker"
          : " in Docker network " + s.docker().network();
      return docker + " via " + s.target().address();
    } catch (ConnectorException e) {
      return " via " + cfg.config().path("sshTunnel").path("host").asString("?").strip();
    }
  }

  /**
   * Whether the connection reaches a container in Docker on the SSH server (Docker mode): its host is then a name in
   * a Docker network there, on the SSH server's own computer, so plain {@code http://} to it crosses no network. No
   * I/O, no secrets; a section that isn't valid says no.
   */
  public static boolean docker(ConnectionConfig cfg) {
    if (!configured(cfg)) {
      return false;
    }
    try {
      return SshTunnelSettings.of(cfg).docker() != null;
    } catch (ConnectorException e) {
      return false;
    }
  }

  // ── Routes ────────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The route of this version of the connection for calls, shared by its pools; {@code null} without a tunnel. Checks
   * the section (no I/O): a section that isn't valid is the person's to fix.
   */
  public Route route(ConnectionConfig cfg) throws ConnectorException {
    if (!configured(cfg)) {
      return null;
    }
    if (closed) {
      throw ConnectorException.unavailable("The connector is closing. Try again.", null);
    }
    SshTunnelSettings settings = SshTunnelSettings.of(cfg);
    // The version names the config, its secrets and its policy; the section's own text guards a draft's ids.
    String key = cfg.id() + "@" + cfg.version() + "#" + cfg.config().path("sshTunnel").toString().hashCode();
    Route route = routes.compute(key, (k, existing) -> existing == null || existing.closed() || existing.retired()
        ? new Route(k, cfg.id(), cfg.name(), settings) : existing);
    for (Route old : routes.values()) {
      if (old != route && java.util.Objects.equals(old.connectionId, cfg.id())) {
        old.retire();
      }
    }
    return route;
  }

  /**
   * A route of its own for a test, a discovery or a suggestion: nothing of it outlives the caller's
   * {@link Route#close}. {@code null} without a tunnel.
   */
  public Route ephemeral(ConnectionConfig cfg) throws ConnectorException {
    if (!configured(cfg)) {
      return null;
    }
    return new Route(null, cfg.id(), cfg.name(), SshTunnelSettings.of(cfg));
  }

  /**
   * Test connection, or database discovery, of a connection that may go through a tunnel: the tunnel's own checks
   * first (the SSH server's host key, the sign-in, in Docker mode Docker and its network), on a route of the test's
   * own, then {@code through} with that route ({@code null} without a tunnel), its checks after the tunnel's. A host
   * key nobody trusted yet stops here as a confirmation, before anything runs on the SSH server. Nothing of the route
   * outlives the test.
   */
  public <X extends Exception> TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx,
      Through<TestResult, X> through) throws X {
    Route route;
    try {
      route = ephemeral(cfg);
    } catch (ConnectorException e) {
      return TestResult.failure("ssh-tunnel.config", e.getMessage(), null);
    }
    if (route == null) {
      return through.run(null);
    }
    try (route) {
      List<TestResult.Check> checks = new ArrayList<>();
      TestResult stop = route.test(secrets, ctx, checks);
      if (stop != null) {
        return stop;
      }
      stop = route.testDocker(ctx, checks);
      if (stop != null) {
        return stop;
      }
      TestResult result = through.run(route);
      checks.addAll(route.lookups());
      checks.addAll(result.checks());
      return route.dockerHints(cfg, result.withChecks(checks));
    }
  }

  /**
   * Setup suggestions of the service through the tunnel ({@code Suggestions.Scope.SERVICE}): never a question of
   * trust — a host key nobody trusted yet, like a refused sign-in, is a note.
   */
  public <X extends Exception> com.gaterook.connector.api.Suggestions suggest(ConnectionConfig cfg,
      SecretResolver secrets, ExecContext ctx, Through<com.gaterook.connector.api.Suggestions, X> through) throws X {
    Route route;
    try {
      route = ephemeral(cfg);
    } catch (ConnectorException e) {
      return com.gaterook.connector.api.Suggestions.builder().note(e.getMessage()).build();
    }
    if (route == null) {
      return through.run(null);
    }
    try (route) {
      TestResult stop = route.test(secrets, ctx, new ArrayList<>());
      if (stop != null) {
        String note = stop.needsConfirmation() != null
            ? "The host key of the SSH server " + route.address() + " isn't trusted yet: Test connection shows its "
                + "fingerprint."
            : stop.error() == null ? "The SSH tunnel to " + route.address() + " didn't open." : stop.error().message();
        return com.gaterook.connector.api.Suggestions.builder().note(note).build();
      }
      // Docker is asked only in Docker mode: GateRook runs nothing on a server the person didn't turn it on for.
      com.gaterook.connector.api.Suggestions docker = route.dockerSuggestions(cfg, ctx);
      return docker.merge(through.run(route));
    }
  }

  /** Work on a connection through its route, {@code null} without a tunnel. */
  @FunctionalInterface
  public interface Through<T, X extends Exception> {
    T run(Route route) throws X;
  }

  /** The connection changed or went away: its routes close once their channels end. */
  public void forget(String connectionId) {
    for (Route r : routes.values()) {
      if (java.util.Objects.equals(r.connectionId, connectionId)) {
        r.retire();
      }
    }
  }

  /** How many routes are kept (tests). */
  int routes() {
    return routes.size();
  }

  @Override
  public void close() {
    closed = true;
    synchronized (this) {
      if (sweeper != null) {
        sweeper.cancel(false);
        sweeper = null;
      }
    }
    for (Route r : new ArrayList<>(routes.values())) {
      r.close();
    }
    for (Route r : new ArrayList<>(draining)) {
      r.close();
    }
    routes.clear();
    draining.clear();
    clients.close();
  }

  private synchronized void startSweeper() {
    if (sweeper == null && !closed) {
      // MINA's own scheduler: the connector starts no threads of its own.
      sweeper = clients.client(false).getScheduledExecutorService().scheduleWithFixedDelay(this::sweep, 30, 30,
          TimeUnit.SECONDS);
    }
  }

  void sweep() {
    for (Route r : new ArrayList<>(routes.values())) {
      r.sweep();
    }
    for (Route r : new ArrayList<>(draining)) {
      r.sweep();
    }
  }

  // ── One route ─────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * One version of one connection's tunnel: the SSH session its channels share, and the proxies of drivers that
   * need one. Thread-safe; a driver's pool opens channels from its own threads.
   *
   * <p>Two locks: {@link #opening} lets one call at a time connect and sign in, and is never taken by MINA's threads;
   * {@link #lock} guards the fields and is held only for a moment, never while anything connects or closes, so a
   * channel's close (on MINA's I/O threads) never waits for a sign-in that needs those threads.
   */
  public final class Route implements AutoCloseable {

    private final String key;
    private final String connectionId;
    private final String connectionName;
    private final SshTunnelSettings settings;
    private final ReentrantLock opening = new ReentrantLock();
    private final Object lock = new Object();
    private volatile Live live;
    private final List<Live> replaced = new ArrayList<>();
    private SocksFront socks;
    private final Map<String, HttpProxyFront> proxies = new HashMap<>();
    /** One dialer per target: a client that caches by its socket factory (OkHttp's) keeps its pooled connections. */
    private final Map<String, Dialer> dialers = new ConcurrentHashMap<>();
    /** When a newer version took over, {@code 0} while none did. */
    private volatile long retiredAtNanos;
    /** The last channel that didn't open, and when: what a driver behind a proxy can't say itself. */
    private volatile TunnelException lastFailure;
    private volatile long lastFailureNanos;
    private volatile boolean closed;
    /** Docker mode: the names this route looked up and where they led, for Test connection (at most a few). */
    private final Map<String, DockerNames.Found> lookups = new java.util.LinkedHashMap<>();
    /** Docker mode: Test connection's Docker check passed, so the SSH user can ask Docker. */
    private volatile boolean dockerAnswered;

    private Route(String key, String connectionId, String connectionName, SshTunnelSettings settings) {
      this.key = key;
      this.connectionId = connectionId;
      this.connectionName = connectionName == null ? "draft" : connectionName;
      this.settings = settings;
    }

    /** {@code bastion.example.com:22}. */
    public String address() {
      return settings.target().address();
    }

    /** {@code deploy@bastion.example.com:22}. */
    public String label() {
      return settings.label();
    }

    /**
     * An open, signed-in SSH session for this call and the channels after it: the one this route has while it is
     * young enough, else a new one with the call's secrets. A host key nobody trusted yet is refused before any
     * credential is resolved. The passwords it signed in with go into the call's taint.
     */
    public void open(SecretResolver secrets, ExecContext ctx) throws ConnectorException {
      Duration budget = ctx == null ? SshTunnelSettings.CONNECT_TIMEOUT : ctx.remaining();
      if (budget.isZero()) {
        throw ConnectorException.timeout("The call reached its deadline before the SSH tunnel to " + address()
            + " opened.");
      }
      if (reuse(ctx)) {
        return;
      }
      long deadline = System.nanoTime() + budget.toNanos();
      try {
        if (!opening.tryLock(budget.toMillis(), TimeUnit.MILLISECONDS)) {
          throw ConnectorException.timeout("The SSH tunnel to " + address() + " is still opening for another call. "
              + "Try again.");
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw ConnectorException.timeout("The call was stopped while the SSH tunnel to " + address() + " opened.");
      }
      try {
        if (reuse(ctx)) {
          return;
        }
        Live fresh = connect(secrets, ctx, left(deadline));
        install(fresh);
        fresh.taint(ctx);
      } finally {
        opening.unlock();
      }
      if (key != null) {
        startSweeper();
      }
    }

    /** The open session, when it is young enough for this call. */
    private boolean reuse(ExecContext ctx) throws ConnectorException {
      if (closed) {
        throw ConnectorException.unavailable("The connection changed while the call started. Try again.", null);
      }
      Live current = live;
      if (current != null && current.usable(Instant.now())) {
        current.taint(ctx);
        current.touch();
        return true;
      }
      return false;
    }

    /**
     * Test connection's part: the SSH server's host key, then the sign-in, each a check. {@code null} when both pass:
     * the route then holds the session for the test's own connection. Otherwise the result to return: a host key
     * nobody trusted yet as a confirmation (Trust pins it at {@code /sshTunnel/hostKeys}), a changed or revoked key,
     * or what failed. Saves nothing.
     */
    public TestResult test(SecretResolver secrets, ExecContext ctx, List<TestResult.Check> checks) {
      long deadline = System.nanoTime() + (ctx == null ? SshTunnelSettings.CONNECT_TIMEOUT : ctx.remaining())
          .toNanos();
      SshSettings.Target t = settings.target();
      HostKeys.Check check;
      try {
        check = HostKeys.check(t, settings.hostKeys());
      } catch (ConnectorException e) {
        return TestResult.failure("ssh-tunnel.config", e.getMessage(), null).withChecks(checks);
      }
      ClientSession session = null;
      try {
        long t0 = System.nanoTime();
        session = sessions.connect(settings.legacyAlgorithms(), SshTunnelSettings.CONNECT_TIMEOUT, t, t.host(),
            t.port(), check, left(deadline));
        checks.add(new TestResult.Check("ssh tunnel host key", true, ms(t0), keyLabel(check)));
        long ta = System.nanoTime();
        SshLogins.Login login = SshLogins.login(settings.credentials(), t, secrets, keyId(ctx), true, ctx);
        sessions.authenticate(session, login, left(deadline), t, check);
        checks.add(new TestResult.Check("ssh tunnel sign-in", true, ms(ta), settings.signIn() + " at "
            + address()));
        Live fresh = new Live(session, login, expiry(login), names(session));
        session = null;
        install(fresh);
        fresh.taint(ctx);
        return null;
      } catch (ConnectorException e) {
        if (check.verdict() == HostKeys.Verdict.UNKNOWN && check.seen() != null) {
          return TestResult.confirm(trust(check), checks);
        }
        if ((check.verdict() == HostKeys.Verdict.CHANGED || check.verdict() == HostKeys.Verdict.REVOKED)
            && check.seen() != null) {
          return SshProbe.changed(check, t, e, checks);
        }
        return TestResult.failure(code(e), e.getMessage(), technical(e)).withChecks(checks);
      } finally {
        if (session != null) {
          session.close(true);
        }
      }
    }

    /** A connection to {@code host:port} as the SSH server sees it, through this route's open session. */
    public Socket connect(String host, int port, int timeoutMs) throws IOException {
      return dialer(host, port).connect(timeoutMs);
    }

    /**
     * What a driver's socket factory connects through: {@code host:port} and nothing else, via this route. The same
     * target gets the same dialer for as long as the route lives.
     */
    public Dialer dialer(String host, int port) {
      String h = normalize(host);
      return dialers.computeIfAbsent(target(h, port), k -> new Dialer(this, h, port, Set.of()));
    }

    /**
     * A SOCKS5 proxy on loopback for a driver that can only use one (MongoDB's): it asks for a user name and
     * password made for this route (RFC 1929) and opens each connection the driver asks for as a channel. Started at
     * the first call, closed with the route.
     */
    public Socks socks() throws IOException {
      synchronized (lock) {
        if (closed) {
          throw closedTunnel(null);
        }
        if (socks == null) {
          socks = new SocksFront(this);
        }
        return socks.socks();
      }
    }

    /**
     * An HTTP proxy on loopback for a {@code java.net.http} client: CONNECT for https, a single forwarded request for
     * http, both only to {@code host:port} and only with the {@code Proxy-Authorization} it gives.
     */
    public HttpProxy httpProxy(String host, int port) throws IOException {
      String target = target(normalize(host), port);
      synchronized (lock) {
        if (closed) {
          throw closedTunnel(null);
        }
        HttpProxyFront front = proxies.get(target);
        if (front == null) {
          front = new HttpProxyFront(dialer(host, port));
          proxies.put(target, front);
        }
        return front.proxy();
      }
    }

    /**
     * One channel to {@code host:port} on the open session. The session is the route's, opened by a call
     * ({@link #open}); a driver opening a connection outside one finds it closed and says so.
     */
    ChannelDirectTcpip openChannel(String host, int port, int timeoutMs) throws IOException {
      refuseBlocked(host, port);
      int wait = timeoutMs <= 0 ? CHANNEL_TIMEOUT_MS : timeoutMs;
      Live l = hold();
      try {
        if (l.docker == null) {
          return channel(l, host, host, port, wait, null);
        }
        DockerNames.Found found = lookup(l, host, port, wait);
        try {
          return channel(l, host, found.address(), port, wait, found);
        } catch (TunnelException e) {
          if (!"ssh-tunnel.target".equals(e.code())) {
            throw e;
          }
          // The container may have been recreated at another address since the lookup: ask once more.
          l.docker.forget(found);
          DockerNames.Found again = lookup(l, host, port, wait);
          if (again.address().equals(found.address())) {
            throw e;
          }
          return channel(l, host, again.address(), port, wait, again);
        }
      } finally {
        release(l);
      }
    }

    /**
     * The route's open session, counted as in use until {@link #release}: an idle sweep, or the close of a replaced
     * session, never ends a session a lookup or a channel is about to use.
     */
    private Live hold() throws TunnelException {
      synchronized (lock) {
        if (closed) {
          throw closedTunnel(null);
        }
        Live l = live;
        if (l == null || !l.session.isOpen()) {
          throw failed(new TunnelException("ssh-tunnel.closed", "The SSH tunnel to " + address() + " isn't open. "
              + "Run the call again.", null));
        }
        l.channels.incrementAndGet();
        l.touch();
        return l;
      }
    }

    private void release(Live l) {
      l.channels.decrementAndGet();
      l.touch();
      settle(l);
    }

    /** Docker mode: where {@code host} leads now, the address checked as every target is. */
    private DockerNames.Found lookup(Live l, String host, int port, int waitMs) throws TunnelException {
      DockerNames.Found found;
      try {
        found = l.docker.lookup(host, Duration.ofMillis(Math.max(waitMs, DockerApi.REQUEST_TIMEOUT.toMillis())));
      } catch (TunnelException e) {
        throw failed(e);
      }
      refuseBlocked(found.address(), port);
      synchronized (lock) {
        if (lookups.size() < 8 || lookups.containsKey(found.name())) {
          lookups.put(found.name(), found);
        }
      }
      return found;
    }

    /**
     * One channel to {@code to:port} on {@code l} for the target {@code host:port}: {@code to} is {@code host}, or in
     * Docker mode the address {@code found} gives.
     */
    private ChannelDirectTcpip channel(Live l, String host, String to, int port, int wait, DockerNames.Found found)
        throws IOException {
      synchronized (lock) {
        // Counted before the channel exists, and until it closes.
        l.channels.incrementAndGet();
      }
      ChannelDirectTcpip channel;
      try {
        channel = l.session.createDirectTcpipChannel(ORIGIN, new SshdSocketAddress(to, port));
      } catch (IOException | RuntimeException e) {
        l.channels.decrementAndGet();
        settle(l);
        throw closedTunnel(e);
      }
      channel.setStreaming(ClientChannel.Streaming.Sync);
      channel.addCloseFutureListener(f -> {
        l.channels.decrementAndGet();
        l.touch();
        settle(l);
      });
      OpenFuture opened;
      try {
        opened = channel.open();
        if (!opened.await(wait, TimeUnit.MILLISECONDS)) {
          channel.close(true);
          throw new SocketTimeoutException("The SSH server " + address() + " didn't connect to " + where(host, port,
              found) + " within " + Math.max(1, wait / 1000) + " s.");
        }
      } catch (InterruptedIOException e) {
        channel.close(true);
        throw e;
      } catch (IOException e) {
        channel.close(true);
        throw failed(channelFailure(host, port, found, e));
      }
      if (!opened.isOpened()) {
        channel.close(true);
        throw failed(channelFailure(host, port, found, opened.getException()));
      }
      return channel;
    }

    /** Docker mode: the lookups of this session, created with it ({@code null} without Docker mode). */
    private DockerNames names(ClientSession session) {
      SshTunnelSettings.Docker docker = settings.docker();
      return docker == null ? null : new DockerNames(new DockerApi(session, docker, address(),
          settings.target().username(), version), docker, address());
    }

    /**
     * Test connection's Docker part, after the sign-in: Docker answers the SSH user, and the network is a local bridge
     * network there. {@code null} when it passes or without Docker mode, else the failure.
     */
    TestResult testDocker(ExecContext ctx, List<TestResult.Check> checks) {
      Live l = live;
      if (settings.docker() == null) {
        return null;
      }
      if (l == null || l.docker == null) {
        return TestResult.failure("ssh-tunnel.closed", "The SSH tunnel to " + address() + " closed. Test again.",
            null).withChecks(checks);
      }
      long t0 = System.nanoTime();
      try {
        String detail = l.docker.check(ctx == null ? SshTunnelSettings.CONNECT_TIMEOUT : ctx.remaining());
        checks.add(new TestResult.Check("ssh tunnel docker", true, ms(t0), detail));
        dockerAnswered = true;
        return null;
      } catch (TunnelException e) {
        return TestResult.failure(e.code(), e.getMessage(), null).withChecks(checks);
      }
    }

    /** Docker mode: one check per name the test looked up, such as {@code db → shop-db-1 · 172.19.0.2 in shop_db}. */
    List<TestResult.Check> lookups() {
      synchronized (lock) {
        return lookups.values().stream().map(f -> new TestResult.Check("ssh tunnel docker container", true, 0,
            f.shown())).toList();
      }
    }

    /**
     * Docker mode: what the person should know after Test connection. The Docker CLI and sudo need the SSH user to use
     * Docker, which is close to root; a container whose healthcheck isn't healthy says so.
     */
    TestResult dockerHints(ConnectionConfig cfg, TestResult result) {
      SshTunnelSettings.Docker docker = settings.docker();
      if (docker == null || !dockerAnswered) {
        return result;
      }
      TestResult out = result;
      if (docker.access() != SshTunnelSettings.Docker.Access.API) {
        boolean prod = cfg.env() == com.gaterook.connector.api.Env.PROD;
        out = out.withHint(new TestResult.Hint(prod ? TestResult.Severity.WARNING : TestResult.Severity.INFO,
            "ssh-tunnel.docker-privilege", POINTER + "/docker/mode", settings.target().username() + " can use "
                + "Docker on " + address() + ": whoever holds this connection's SSH credential controls every "
                + "container there, which is close to root. With a read-only Docker API proxy (Docker API address) "
                + "the SSH user needs no Docker access."));
      }
      List<DockerNames.Found> found;
      synchronized (lock) {
        found = List.copyOf(lookups.values());
      }
      for (DockerNames.Found f : found) {
        String health = f.health();
        if (health != null) {
          out = out.withHint(new TestResult.Hint("unhealthy".equals(health) ? TestResult.Severity.WARNING
              : TestResult.Severity.INFO, "ssh-tunnel.docker-health", null, "unhealthy".equals(health)
                  ? "Docker's healthcheck says the container " + f.container() + " is unhealthy (" + f.status() + ")."
                  : "Docker's healthcheck of the container " + f.container() + " is still starting."));
        }
      }
      return out;
    }

    /**
     * Docker mode's setup help ({@link DockerSuggestions}): the bridge networks and the names and ports in the chosen
     * one. None without Docker mode; Docker's refusal becomes a note.
     */
    com.gaterook.connector.api.Suggestions dockerSuggestions(ConnectionConfig cfg, ExecContext ctx) {
      SshTunnelSettings.Docker docker = settings.docker();
      Live l = live;
      if (docker == null || l == null || l.docker == null) {
        return com.gaterook.connector.api.Suggestions.none();
      }
      return DockerSuggestions.suggest(cfg, l.docker.api(), docker, address(),
          ctx == null ? SshTunnelSettings.CONNECT_TIMEOUT : ctx.remaining());
    }

    /**
     * Why the last channel of the last minute didn't open, or {@code null}: a driver that connects through a proxy
     * ({@link #socks}) hears only a reply code.
     */
    public TunnelException lastFailure() {
      TunnelException f = lastFailure;
      return f != null && System.nanoTime() - lastFailureNanos < TimeUnit.MINUTES.toNanos(1) ? f : null;
    }

    private TunnelException failed(TunnelException e) {
      lastFailure = e;
      lastFailureNanos = System.nanoTime();
      return e;
    }

    private TunnelException closedTunnel(Throwable cause) {
      return new TunnelException("ssh-tunnel.closed", "The SSH tunnel to " + address() + " closed. Run the call "
          + "again.", cause);
    }

    /** {@code db.internal:5432}, in Docker mode {@code db:5432 (shop-db-1 at 172.19.0.2 in shop_db)}. */
    private static String where(String host, int port, DockerNames.Found found) {
      return target(host, port) + (found == null ? "" : " (" + found.container() + " at " + target(found.address(),
          port) + " in " + found.network() + ")");
    }

    private TunnelException channelFailure(String host, int port, DockerNames.Found found, Throwable cause) {
      String where = where(host, port, found);
      Throwable root = cause;
      while (root != null && !(root instanceof SshChannelOpenException) && root.getCause() != null
          && root.getCause() != root) {
        root = root.getCause();
      }
      if (root instanceof SshChannelOpenException open) {
        String said = open.getMessage() == null ? "" : open.getMessage().strip();
        return switch (open.getReasonCode()) {
          case SshConstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED -> new TunnelException("ssh-tunnel.forwarding",
              "The SSH server " + address() + " refused to forward to " + where + ". It needs AllowTcpForwarding "
                  + "for " + settings.target().username() + (found == null ? ", and a PermitOpen that names "
                  + target(host, port) + " if it has one." : ", and a PermitOpen that allows port " + port + " at "
                  + "the network's addresses if it has one (PermitOpen *:" + port + "): they change when a container "
                  + "is recreated."), cause);
          case SshConstants.SSH_OPEN_CONNECT_FAILED -> new TunnelException("ssh-tunnel.target", "The SSH server "
              + address() + " couldn't connect to " + where + (said.isEmpty() ? "" : ": " + said) + ". "
              + (found != null ? "Is the container listening on port " + port + "? With rootless Docker or Podman, "
                  + "containers' addresses aren't reachable from the SSH server."
                  : "Host and Port are as the SSH server sees them." + dockerHint(host)), cause);
          case SshConstants.SSH_OPEN_RESOURCE_SHORTAGE -> new TunnelException("ssh-tunnel.busy", "The SSH server "
              + address() + " has no channel left for " + where + ". Try again.", cause);
          default -> new TunnelException("ssh-tunnel.target", "The SSH server " + address() + " didn't open a "
              + "channel to " + where + (said.isEmpty() ? "" : ": " + said) + ".", cause);
        };
      }
      return new TunnelException("ssh-tunnel.closed", "The SSH tunnel to " + address() + " closed while it "
          + "connected to " + where + ". Run the call again.", cause);
    }

    /**
     * Without Docker mode, a single-label name the SSH server couldn't reach may be a container's: Docker's names
     * resolve only inside its networks.
     */
    private String dockerHint(String host) {
      String h = normalize(host);
      if (h.isEmpty() || h.contains(".") || h.equals("localhost") || AddressPolicy.canonicalIp(h).isPresent()) {
        return "";
      }
      return " If " + h + " is a container in Docker on " + address() + ", set Server runs in Docker there under SSH "
          + "tunnel: Docker's names resolve only inside its networks.";
    }

    /**
     * The egress guard's fixed list holds behind a tunnel too: a literal in it (link-local, cloud metadata, reserved)
     * and a cloud metadata name are refused before the SSH server is asked.
     */
    private void refuseBlocked(String host, int port) throws TunnelException {
      Optional<InetAddress> literal = AddressPolicy.canonicalIp(host);
      AddressPolicy.Verdict v = literal.isPresent() ? ALWAYS.check(host, literal.get(), port)
          : AddressPolicy.checkHostSyntax(host).orElse(null);
      if (v != null && (v.reason() == AddressPolicy.Reason.ALWAYS_BLOCKED
          || v.reason() == AddressPolicy.Reason.BLOCKED_NAME || v.reason() == AddressPolicy.Reason.NON_CANONICAL)) {
        throw failed(new TunnelException("ssh-tunnel.blocked", "GateRook doesn't connect to " + target(host, port)
            + " through an SSH tunnel: " + v.text(), null));
      }
    }

    private Live connect(SecretResolver secrets, ExecContext ctx, Duration budget) throws ConnectorException {
      long deadline = System.nanoTime() + budget.toNanos();
      SshSettings.Target t = settings.target();
      HostKeys.Check check = HostKeys.check(t, settings.hostKeys());
      ClientSession session = sessions.connect(settings.legacyAlgorithms(), SshTunnelSettings.CONNECT_TIMEOUT, t,
          t.host(), t.port(), check, left(deadline));
      try {
        SshLogins.Login login = SshLogins.login(settings.credentials(), t, secrets, keyId(ctx), true, ctx);
        sessions.authenticate(session, login, left(deadline), t, check);
        return new Live(session, login, expiry(login), names(session));
      } catch (ConnectorException | RuntimeException e) {
        session.close(true);
        throw e;
      }
    }

    private Instant expiry(SshLogins.Login login) {
      Instant expires = Instant.now().plus(MAX_AGE);
      if (login.notAfter() != null && login.notAfter().minus(CERTIFICATE_MARGIN).isBefore(expires)) {
        expires = login.notAfter().minus(CERTIFICATE_MARGIN);
      }
      return expires;
    }

    /** {@code gw:<connection>:tunnel:<call>}: sshd writes a certificate's key id next to the login. */
    private String keyId(ExecContext ctx) {
      return "gw:" + connectionName + ":tunnel:" + (ctx == null ? "test" : ctx.callId());
    }

    /** {@code fresh} becomes the route's session; the one before closes when its last channel does. */
    private void install(Live fresh) throws ConnectorException {
      Live old;
      synchronized (lock) {
        if (!closed) {
          old = live;
          live = fresh;
          if (old != null) {
            old.replacedAtNanos = System.nanoTime();
            replaced.add(old);
          }
        } else {
          old = null;
        }
      }
      if (closed && live != fresh) {
        fresh.session.close(true);
        throw ConnectorException.unavailable("The connection changed while the call started. Try again.", null);
      }
      if (old != null) {
        settle(old);
      }
    }

    /** Closes {@code l} once nothing needs it: replaced, or the route retired, and no channel open on it. */
    private void settle(Live l) {
      boolean close;
      synchronized (lock) {
        boolean current = l == live && !closed && retiredAtNanos == 0;
        close = !current && l.channels.get() <= 0;
        if (close) {
          replaced.remove(l);
          if (l == live) {
            live = null;
          }
        }
      }
      if (close) {
        l.session.close(false);
      }
      if (retiredAtNanos != 0 && !closed && idle()) {
        close();
      }
    }

    private boolean idle() {
      synchronized (lock) {
        Live l = live;
        return (l == null || l.channels.get() <= 0) && replaced.stream().allMatch(r -> r.channels.get() <= 0);
      }
    }

    /** A newer version of the connection took over, or it went away: the route closes once its channels end. */
    void retire() {
      if (retiredAtNanos == 0) {
        retiredAtNanos = System.nanoTime() | 1;
      }
      if (key != null) {
        routes.remove(key, this);
        draining.add(this);
      }
      Live l = live;
      if (l != null) {
        settle(l);
      }
      if (idle()) {
        close();
      }
    }

    /**
     * Closes an idle session, a replaced one whose channels ended or that drained too long, and a retired route once
     * it is idle or drained too long.
     */
    void sweep() {
      long now = System.nanoTime();
      List<Live> done = new ArrayList<>();
      synchronized (lock) {
        Live l = live;
        if (l != null && (!l.session.isOpen() || (l.channels.get() <= 0 && now - l.lastUsedNanos > IDLE.toNanos()))) {
          done.add(l);
          live = null;
        }
        for (Live old : new ArrayList<>(replaced)) {
          if (old.channels.get() <= 0 || !old.session.isOpen() || now - old.replacedAtNanos > DRAIN.toNanos()) {
            done.add(old);
            replaced.remove(old);
          }
        }
      }
      done.forEach(d -> d.session.close(d.channels.get() > 0));
      long retiredAt = retiredAtNanos;
      if (retiredAt != 0 && (idle() || now - retiredAt > DRAIN.toNanos())) {
        close();
      }
    }

    boolean closed() {
      return closed;
    }

    boolean retired() {
      return retiredAtNanos != 0;
    }

    /** Closes the session, every channel on it and the proxies. */
    @Override
    public void close() {
      List<Live> sessionsToClose = new ArrayList<>();
      List<AutoCloseable> fronts = new ArrayList<>();
      synchronized (lock) {
        if (closed) {
          return;
        }
        closed = true;
        if (live != null) {
          sessionsToClose.add(live);
          live = null;
        }
        sessionsToClose.addAll(replaced);
        replaced.clear();
        if (socks != null) {
          fronts.add(socks);
          socks = null;
        }
        fronts.addAll(proxies.values());
        proxies.clear();
      }
      sessionsToClose.forEach(l -> l.session.close(true));
      for (AutoCloseable f : fronts) {
        try {
          f.close();
        } catch (Exception ignored) {
          // A loopback listener that is already gone.
        }
      }
      if (key != null) {
        routes.remove(key, this);
        draining.remove(this);
      }
    }

    /** "First connection to …": the person compares the fingerprint, then Trust pins the key. */
    private TestResult.Confirmation trust(HostKeys.Check check) {
      PublicKey key = check.seen();
      String type = KeyUtils.getKeyType(key);
      String file = type.contains("ed25519") ? "ed25519" : type.contains("ecdsa") ? "ecdsa" : "rsa";
      String text = "First connection to the SSH server " + address() + " of this tunnel. Compare the fingerprint "
          + "with ssh-keygen -lf /etc/ssh/ssh_host_" + file + "_key.pub on it, then trust it.";
      ObjectNode data = JsonNodeFactory.instance.objectNode();
      data.put("kind", "host-key");
      data.put("host", settings.target().host());
      data.put("port", settings.target().port());
      data.put("bastion", false);
      data.put("tunnel", true);
      data.put("keyType", type);
      data.put("fingerprint", HostKeys.fingerprint(key));
      data.put("publicKey", HostKeys.line(key));
      return new TestResult.Confirmation("host-key", text, data, SshProbe.patch(check, key));
    }

    @Override
    public String toString() {
      return "Route[" + label() + "]";
    }
  }

  /**
   * An SSH session of a route, the login it signed in with and the channels it carries; in Docker mode also its Docker
   * lookups, which live and die with it.
   */
  private static final class Live {
    final ClientSession session;
    final SshLogins.Login login;
    final Instant expires;
    final DockerNames docker;
    final AtomicInteger channels = new AtomicInteger();
    volatile long lastUsedNanos = System.nanoTime();
    volatile long replacedAtNanos;

    Live(ClientSession session, SshLogins.Login login, Instant expires, DockerNames docker) {
      this.session = session;
      this.login = login;
      this.expires = expires;
      this.docker = docker;
    }

    boolean usable(Instant now) {
      return session.isOpen() && now.isBefore(expires);
    }

    void touch() {
      lastUsedNanos = System.nanoTime();
    }

    /** A pooled session signed in for an earlier call: an echo of its password must still be masked in this one. */
    void taint(ExecContext ctx) {
      if (ctx != null) {
        login.taint(ctx);
      }
    }
  }

  // ── Drivers ───────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * One target through one route: the sockets a database driver connects with. A driver whose socket factory is
   * made by name (pgjdbc, MySQL Connector/J, the SQL Server driver) finds its dialer in {@link #CURRENT}, which the
   * connector binds around {@code Driver.connect} ({@link #around}); the factory keeps it for the connection's later
   * sockets, such as pgjdbc's cancel request.
   */
  public static final class Dialer {

    /** The dialer of the {@code Driver.connect} running on this thread. */
    public static final ScopedValue<Dialer> CURRENT = ScopedValue.newInstance();

    private final Route route;
    private final String host;
    private final int port;
    private final Set<String> aliases;
    private final SocketFactory sockets;

    private Dialer(Route route, String host, int port, Set<String> aliases) {
      if (host == null || host.isBlank() || port < 1 || port > 65535) {
        throw new IllegalArgumentException("A tunnel's target is a host and a port");
      }
      this.route = route;
      this.host = host;
      this.port = port;
      this.aliases = aliases;
      this.sockets = new DialerSocketFactory(this);
    }

    /** The database's host as the SSH server sees it. */
    public String host() {
      return host;
    }

    public int port() {
      return port;
    }

    Route route() {
      return route;
    }

    /**
     * The same target, also when a driver names it {@code name}: an address a driver has to resolve on this
     * computer stands in for a name only the SSH server knows (the SQL Server driver resolves every name itself).
     */
    public Dialer alias(String name) {
      Set<String> more = new java.util.HashSet<>(aliases);
      more.add(normalize(name));
      return new Dialer(route, host, port, Set.copyOf(more));
    }

    /** An unconnected socket whose {@code connect} opens a channel to the target. */
    public Socket socket() {
      return new ChannelSocket(this);
    }

    /**
     * The same, its input read through {@code watch}: a probe that counts what the server sent, as a plain socket of
     * the probe's own would.
     */
    public Socket socket(java.util.function.UnaryOperator<java.io.InputStream> watch) {
      return new ChannelSocket(this, watch);
    }

    /** A socket connected to the target. */
    public Socket connect(int timeoutMs) throws IOException {
      Socket s = socket();
      s.connect(InetSocketAddress.createUnresolved(host, port), Math.max(0, timeoutMs));
      return s;
    }

    /**
     * The target's sockets as a {@link SocketFactory} (OkHttp, Jedis): one per dialer, so a client cached by its
     * factory stays the same client for every call through the same route.
     */
    public SocketFactory sockets() {
      return sockets;
    }

    /**
     * A SOCKS5 window to the target for a driver that can't send a proxy password of its own (Oracle's): a listener
     * on loopback that takes one client without a password, opens a channel to the target only, and stops listening
     * at once; closing the window ends any listening left, never the connection it carried. Keep it open only around
     * the driver's connect.
     */
    public Window window() throws IOException {
      return new Window(new SocksFront(route, this));
    }

    /** Runs {@code op} with this dialer as {@link #CURRENT}: a driver's {@code connect}. */
    public <T, X extends Throwable> T around(ScopedValue.CallableOp<? extends T, X> op) throws X {
      return ScopedValue.where(CURRENT, this).call(op);
    }

    /** What the driver asked for must be the target: the tunnel reaches nothing else. */
    void check(String askedHost, int askedPort) throws TunnelException {
      String asked = normalize(askedHost);
      if (askedPort == port && (asked.equals(host) || aliases.contains(asked) || sameAddress(asked, host))) {
        return;
      }
      throw new TunnelException("ssh-tunnel.target", "The SSH tunnel of this connection reaches only "
          + target(host, port) + "; the driver asked for " + target(asked, askedPort) + ".", null);
    }

    @Override
    public String toString() {
      return "Dialer[" + target(host, port) + " via " + route.address() + "]";
    }
  }

  /** A SOCKS5 window of a dialer ({@link Dialer#window}): {@code 127.0.0.1} and the port, for one connect. */
  public static final class Window implements AutoCloseable {
    private final SocksFront front;

    private Window(SocksFront front) {
      this.front = front;
    }

    public String host() {
      return InetAddress.getLoopbackAddress().getHostAddress();
    }

    public int port() {
      return front.port();
    }

    @Override
    public void close() {
      front.stopListening();
    }
  }

  /** A SOCKS5 proxy of a route ({@link Route#socks}); {@code toString} never shows the password. */
  public record Socks(String host, int port, String username, String password) {
    @Override
    public String toString() {
      return "Socks[" + host + ":" + port + "]";
    }
  }

  /**
   * An HTTP proxy of a route ({@link Route#httpProxy}): the client's proxy selector, and the
   * {@code Proxy-Authorization} value every request must carry ({@code Bearer …}: the JDK sends a Basic value to no
   * CONNECT proxy). {@code toString} never shows it.
   */
  public record HttpProxy(ProxySelector selector, String authorization) {
    public static final String HEADER = "Proxy-Authorization";

    /**
     * {@code builder}'s client through this proxy: its selector replaces the builder's, and every request it sends
     * carries {@link #authorization}, so the connector's requests stay as they are written.
     */
    public java.net.http.HttpClient client(java.net.http.HttpClient.Builder builder) {
      return new ProxiedHttpClient(builder.proxy(selector).build(), authorization);
    }

    /** Whether {@code client} goes through an SSH tunnel's proxy ({@link #client}). */
    public static boolean tunneled(java.net.http.HttpClient client) {
      return client instanceof ProxiedHttpClient;
    }

    @Override
    public String toString() {
      return "HttpProxy[" + selector + "]";
    }
  }

  /**
   * Why a channel didn't open, in the kit's words: the SSH server refused to forward, couldn't reach the target, has
   * no session, or the target isn't the connection's. A {@link ConnectException}, as drivers expect of a refused
   * connection; {@link #code} for a connector's own messages. Not final: Docker's change that got no answer
   * ({@code DockerApi.NoAnswer}) is one too.
   */
  public static class TunnelException extends ConnectException {
    private static final long serialVersionUID = 1L;
    private final String code;

    TunnelException(String code, String message, Throwable cause) {
      super(message);
      this.code = code;
      if (cause != null) {
        initCause(cause);
      }
    }

    /** {@code ssh-tunnel.forwarding}, {@code ssh-tunnel.target}, {@code ssh-tunnel.closed}, … */
    public String code() {
      return code;
    }

    /** The first tunnel failure in {@code e}'s causes, or {@code null}: a driver wraps it its own way. */
    public static TunnelException in(Throwable e) {
      for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
        if (t instanceof TunnelException te) {
          return te;
        }
        if (t instanceof java.sql.SQLException sql && sql.getNextException() != null) {
          TunnelException next = in(sql.getNextException());
          if (next != null) {
            return next;
          }
        }
      }
      return null;
    }
  }

  // ── Helpers ───────────────────────────────────────────────────────────────────────────────────────────────────

  /** {@code db.internal}, {@code 10.0.0.5} or {@code ::1}: brackets, case and a final dot don't matter. */
  static String normalize(String host) {
    String h = host == null ? "" : host.strip();
    if (h.startsWith("[") && h.endsWith("]") && h.length() > 2) {
      h = h.substring(1, h.length() - 1);
    }
    if (h.endsWith(".") && h.length() > 1) {
      h = h.substring(0, h.length() - 1);
    }
    return h.toLowerCase(Locale.ROOT);
  }

  private static boolean sameAddress(String a, String b) {
    Optional<InetAddress> x = AddressPolicy.canonicalIp(a);
    Optional<InetAddress> y = AddressPolicy.canonicalIp(b);
    return x.isPresent() && y.isPresent() && x.get().equals(y.get());
  }

  /** {@code db.internal:5432}, {@code [::1]:5432}. */
  static String target(String host, int port) {
    return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
  }

  private static String keyLabel(HostKeys.Check check) {
    PublicKey seen = check.seen();
    String how = check.verdict() == HostKeys.Verdict.KNOWN_HOSTS ? "known_hosts" : "pinned";
    return seen == null ? how : KeyUtils.getKeyType(seen) + " " + HostKeys.fingerprint(seen) + " (" + how + ")";
  }

  private static String code(ConnectorException e) {
    return switch (e.kind()) {
      case BAD_INPUT -> "ssh-tunnel.config";
      case DENIED -> "ssh-tunnel.denied";
      case TIMEOUT -> "ssh-tunnel.timeout";
      case RESOURCE_UNAVAILABLE -> "ssh-tunnel.unreachable";
      case RESOURCE_ERROR -> "ssh-tunnel.auth";
      default -> "ssh-tunnel.error";
    };
  }

  private static String technical(ConnectorException e) {
    Throwable root = SshErrors.root(e);
    return root == e || root.getMessage() == null ? null : root.getClass().getSimpleName() + ": " + root.getMessage();
  }

  private static long ms(long since) {
    return (System.nanoTime() - since) / 1_000_000;
  }

  private static Duration left(long deadline) {
    long nanos = deadline - System.nanoTime();
    return Duration.ofNanos(Math.max(nanos, 1_000_000));
  }
}
