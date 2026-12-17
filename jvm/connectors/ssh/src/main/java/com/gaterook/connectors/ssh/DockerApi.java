package com.gaterook.connectors.ssh;

import com.gaterook.connectors.ssh.SshTunnels.TunnelException;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannel;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.future.OpenFuture;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.channel.exception.SshChannelOpenException;
import org.apache.sshd.common.channel.ChannelPipedInputStream;
import org.apache.sshd.common.util.net.SshdSocketAddress;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Docker on an SSH server: the few GET requests of the Docker Engine API that say where a container is, for a tunnel
 * (docs/ssh-tunnels.md, "A server in Docker on the SSH server"), and the requests of the SSH connector's Docker tools
 * (docs/ssh.md, "Docker"), both sent over the connection's own SSH session.
 *
 * <p>Docker is reached one of three ways ({@link SshTunnelSettings.Docker.Access}): an exec channel that runs exactly
 * {@value #CLI}, which the Docker CLI itself runs on a {@code DOCKER_HOST=ssh://} host; the same with {@code sudo -n};
 * or a {@code direct-tcpip} channel to a Docker API address on the SSH server's loopback, meant for a proxy. The
 * command is a constant: nothing from a call, an agent or another setting reaches it, and the channel asks for no
 * PTY, no environment and no agent forwarding.
 *
 * <p>Only the requests of {@link Request} exist: reads, and the start, stop and restart of one container by its full
 * ID. An answer is read with limits; a tunnel reduces it at once to the few fields it uses: Docker's answers carry
 * command lines and labels that can hold secrets ({@code redis-server --requirepass …}), so nothing else of them is
 * kept, logged or shown. Paths carry no version prefix: the engine answers in its own API version. Nothing is sent
 * twice: a change whose answer doesn't come back is {@link NoAnswer}.
 */
final class DockerApi {

  static final String CLI = "docker system dial-stdio";
  static final String SUDO = "sudo -n docker system dial-stdio";
  static final int MAX_HEADERS = 64 * 1024;
  static final int MAX_BODY = 4 * 1024 * 1024;
  static final int MAX_STDERR = 4 * 1024;
  /** How long one request of a tunnel may take, within the call's own deadline. */
  static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
  /** How long an ended exec may take to report its exit status. */
  private static final long EXIT_WAIT_MS = 1_000;
  private static final SshdSocketAddress ORIGIN = new SshdSocketAddress("127.0.0.1", 0);
  private static final JsonMapper JSON = JsonMapper.builder().build();
  /** A container's name or ID as Docker allows them in a path, with Docker's leading slash of a name. */
  private static final java.util.regex.Pattern CONTAINER = java.util.regex.Pattern.compile(
      "/?[A-Za-z0-9][A-Za-z0-9_.-]{0,254}");
  private static final java.util.regex.Pattern FULL_ID = java.util.regex.Pattern.compile("[0-9a-f]{64}");

  /** Who asks Docker, for the words of a refusal: a tunnel's lookups, or the SSH connector's Docker tools. */
  enum Use { TUNNEL, TOOLS }

  private final ClientSession session;
  private final SshTunnelSettings.Docker docker;
  /** {@code bastion.example.com:22}, for messages. */
  private final String where;
  private final String user;
  private final String userAgent;
  private final Use use;

  DockerApi(ClientSession session, SshTunnelSettings.Docker docker, String where, String user, String version) {
    this(session, docker, where, user, version, Use.TUNNEL);
  }

  DockerApi(ClientSession session, SshTunnelSettings.Docker docker, String where, String user, String version,
      Use use) {
    this.session = session;
    this.docker = docker;
    this.where = where;
    this.user = user;
    this.userAgent = "GateRook/" + (version == null || version.isBlank() ? "dev" : version.strip());
    this.use = use;
  }

  // ── The requests ──────────────────────────────────────────────────────────────────────────────────────────────

  /** One request GateRook may send to Docker: the factories below are the only ones there are. */
  static final class Request {
    final String method;
    final String path;

    private Request(String path) {
      this("GET", path);
    }

    private Request(String method, String path) {
      this.method = method;
      this.path = path;
    }

    /** The engine's version: whether Docker answers at all, and which. */
    static Request version() {
      return new Request("/version");
    }

    /** One network by name or ID. */
    static Request network(String network) {
      return new Request("/networks/" + URLEncoder.encode(network, StandardCharsets.UTF_8));
    }

    /** The bridge networks (the setup helper, and the networks a missing one's message names). */
    static Request bridgeNetworks() {
      return new Request("/networks?filters=" + filters("{\"driver\":[\"bridge\"]}"));
    }

    /** The running containers of one network, by its ID. */
    static Request running(String networkId) {
      return new Request("/containers/json?filters=" + filters("{\"network\":[" + JSON.writeValueAsString(networkId)
          + "],\"status\":[\"running\"]}"));
    }

    /** Every running container (the setup helper). */
    static Request running() {
      return new Request("/containers/json?filters=" + filters("{\"status\":[\"running\"]}"));
    }

    /**
     * The containers, stopped ones too when {@code all} ({@code docker ps}): Docker filters by a name's regular
     * expression and a label's key, the tools compare values themselves.
     *
     * @param nameRegex a Go regular expression of a name, or {@code null}
     * @param labelKey  a label every container listed has, or {@code null}
     */
    static Request containers(boolean all, String nameRegex, String labelKey) {
      StringBuilder f = new StringBuilder();
      if (nameRegex != null) {
        f.append("\"name\":[").append(JSON.writeValueAsString(nameRegex)).append(']');
      }
      if (labelKey != null) {
        f.append(f.isEmpty() ? "" : ",").append("\"label\":[").append(JSON.writeValueAsString(labelKey)).append(']');
      }
      String query = (all ? "all=1" : "") + (f.isEmpty() ? "" : (all ? "&" : "") + "filters=" + filters("{" + f
          + "}"));
      return new Request("/containers/json" + (query.isEmpty() ? "" : "?" + query));
    }

    /** One container's whole description ({@code docker inspect}) by its name or ID. */
    static Request inspect(String container) {
      return new Request("/containers/" + container(container) + "/json");
    }

    /**
     * The last {@code tail} lines of one container's stdout and stderr ({@code docker logs}), by its full ID.
     *
     * @param since seconds since the epoch, or {@code null}
     */
    static Request logs(String id, int tail, Long since, boolean timestamps) {
      return new Request("/containers/" + fullId(id) + "/logs?stdout=1&stderr=1&tail=" + tail
          + (since == null ? "" : "&since=" + since) + (timestamps ? "&timestamps=1" : ""));
    }

    /** {@code POST /containers/{id}/start}, {@code /stop} or {@code /restart}: one container by its full ID. */
    static Request action(String id, String action) {
      if (!List.of("start", "stop", "restart").contains(action)) {
        throw new IllegalArgumentException("No Docker action " + action);
      }
      return new Request("POST", "/containers/" + fullId(id) + "/" + action);
    }

    /** Whether the request changes something: then it is sent once, and an answer it didn't get is unknown. */
    boolean changes() {
      return !"GET".equals(method);
    }

    private static String container(String ref) {
      if (ref == null || !CONTAINER.matcher(ref).matches()) {
        throw new IllegalArgumentException("Not a container's name or ID");
      }
      return ref.startsWith("/") ? ref.substring(1) : ref;
    }

    private static String fullId(String id) {
      if (id == null || !FULL_ID.matcher(id).matches()) {
        throw new IllegalArgumentException("Not a container's full ID");
      }
      return id;
    }

    private static String filters(String json) {
      return URLEncoder.encode(json, StandardCharsets.UTF_8);
    }

    /** {@code GET /containers/json?all=1}: the request line as it is sent, without the HTTP version. */
    @Override
    public String toString() {
      return method + " " + path;
    }
  }

  /** What Docker says it is. */
  record Engine(String version, String apiVersion) {}

  /** A network as GateRook uses it. */
  record Network(String id, String name, String driver, String scope, boolean internal, List<String> subnets) {}

  /** A container's addresses in one network, {@code ""} when it has none of a family. */
  record Endpoint(String ipv4, String ipv6) {}

  /**
   * A running container as GateRook uses it: its name without the leading slash, its image without a digest, Docker's
   * status text ({@code Up 3 days (healthy)}), its Compose project and service, its addresses by network name, and the
   * TCP ports its image exposes.
   */
  record Container(String id, String name, String image, String status, String project, String service,
      boolean oneOff, Map<String, Endpoint> networks, List<Integer> tcpPorts) {}

  /** The engine, or a {@link TunnelException} that says why Docker can't be asked. */
  Engine engine(Duration budget) throws TunnelException {
    Response a = get(Request.version(), budget);
    JsonNode v = a.json(this, Request.version());
    return new Engine(v.path("Version").asString(""), v.path("ApiVersion").asString(""));
  }

  /** The network by the connection's name or ID, {@code null} when Docker has none by it. */
  Network network(Duration budget) throws TunnelException {
    Request r = Request.network(docker.network());
    Response a = get(r, budget);
    if (a.status == 404) {
      return null;
    }
    return network(a.json(this, r));
  }

  List<Network> bridgeNetworks(Duration budget) throws TunnelException {
    Request r = Request.bridgeNetworks();
    JsonNode list = get(r, budget).json(this, r);
    List<Network> out = new ArrayList<>();
    for (JsonNode n : list) {
      out.add(network(n));
    }
    return out;
  }

  List<Container> running(String networkId, Duration budget) throws TunnelException {
    return containers(Request.running(networkId), budget);
  }

  List<Container> running(Duration budget) throws TunnelException {
    return containers(Request.running(), budget);
  }

  private List<Container> containers(Request r, Duration budget) throws TunnelException {
    JsonNode list = get(r, budget).json(this, r);
    List<Container> out = new ArrayList<>();
    for (JsonNode c : list) {
      out.add(container(c));
    }
    return out;
  }

  private static Network network(JsonNode n) {
    List<String> subnets = new ArrayList<>();
    for (JsonNode c : n.path("IPAM").path("Config")) {
      String s = c.path("Subnet").asString("").strip();
      if (!s.isEmpty()) {
        subnets.add(s);
      }
    }
    return new Network(n.path("Id").asString(""), n.path("Name").asString(""),
        n.path("Driver").asString("").toLowerCase(Locale.ROOT), n.path("Scope").asString("").toLowerCase(Locale.ROOT),
        n.path("Internal").asBoolean(false), List.copyOf(subnets));
  }

  /** Only these fields of a container are read; its command, mounts and other labels never leave the parse. */
  private static Container container(JsonNode c) {
    String name = "";
    for (JsonNode n : c.path("Names")) {
      String s = n.asString("");
      if (name.isEmpty() && !s.isEmpty()) {
        name = s.startsWith("/") ? s.substring(1) : s;
      }
    }
    String image = c.path("Image").asString("");
    int at = image.indexOf('@');
    if (at > 0) {
      image = image.substring(0, at);
    }
    JsonNode labels = c.path("Labels");
    Map<String, Endpoint> networks = new LinkedHashMap<>();
    for (Map.Entry<String, JsonNode> e : c.path("NetworkSettings").path("Networks").properties()) {
      networks.put(e.getKey(), new Endpoint(e.getValue().path("IPAddress").asString("").strip(),
          e.getValue().path("GlobalIPv6Address").asString("").strip()));
    }
    TreeSet<Integer> ports = new TreeSet<>();
    for (JsonNode p : c.path("Ports")) {
      int port = p.path("PrivatePort").asInt(0);
      if (port > 0 && port <= 65535 && "tcp".equalsIgnoreCase(p.path("Type").asString("tcp"))) {
        ports.add(port);
      }
    }
    return new Container(c.path("Id").asString(""), name, image, c.path("Status").asString(""),
        labels.path("com.docker.compose.project").asString(""), labels.path("com.docker.compose.service").asString(""),
        "true".equalsIgnoreCase(labels.path("com.docker.compose.oneoff").asString("")), Map.copyOf(networks),
        List.copyOf(ports));
  }

  // ── One request on one channel ────────────────────────────────────────────────────────────────────────────────

  /**
   * An answer: its status, its body (all of it, or its head when the request allowed a cut), and its type.
   *
   * @param cut the body went on past the limit, and only its head is here
   */
  record Response(int status, byte[] body, String contentType, boolean cut) {

    /** The body as JSON, or why it isn't Docker's answer. */
    JsonNode json(DockerApi api, Request r) throws TunnelException {
      if (status / 100 != 2) {
        throw api.refused(r, status, body);
      }
      try {
        return JSON.readTree(body);
      } catch (JacksonException e) {
        throw new TunnelException("ssh-tunnel.docker-api", "Docker on " + api.where + " answered " + r
            + " with something other than JSON.", null);
      }
    }

    /** Docker's {@code message} of an error, one line of at most 200 characters, {@code ""} without one. */
    String message() {
      return DockerApi.message(body);
    }
  }

  /**
   * The request was sent but no whole answer came back (the stream ended, the channel closed, the time ran out):
   * whether Docker carried out a change is unknown.
   */
  static final class NoAnswer extends TunnelException {
    private static final long serialVersionUID = 1L;

    NoAnswer(TunnelException cause) {
      super(cause.code(), cause.getMessage(), cause);
    }
  }

  /** {@code r} within {@link #REQUEST_TIMEOUT} and the call's budget, its whole answer up to {@link #MAX_BODY}. */
  private Response get(Request r, Duration budget) throws TunnelException {
    return send(r, budget.compareTo(REQUEST_TIMEOUT) < 0 ? budget : REQUEST_TIMEOUT, MAX_BODY, false);
  }

  /**
   * {@code r} on a channel of its own: the exec of the Docker CLI, or a channel to the Docker API address. The request
   * says {@code Connection: close}, so Docker ends the stream after its answer; the channel then closes. Nothing is
   * retried.
   *
   * @param timeout how long the whole request may take
   * @param maxBody the most of the body that is read
   * @param cut     a longer body is cut at {@code maxBody} ({@link Response#cut}); otherwise it is refused
   * @throws NoAnswer when a change was sent and its answer didn't arrive whole
   */
  Response send(Request r, Duration timeout, long maxBody, boolean cut) throws TunnelException {
    long deadline = System.nanoTime() + Math.max(1, timeout.toNanos());
    Capped stderr = new Capped(MAX_STDERR);
    ClientChannel ch;
    try {
      ch = channel(stderr);
    } catch (IOException | RuntimeException e) {
      throw new TunnelException("ssh-tunnel.closed", "The " + sshName() + " to " + where + " closed. Run the call "
          + "again.", e);
    }
    boolean sent = false;
    // What the CLI's own end says: Docker was never reached (a plain refusal), or a change may have run (NoAnswer).
    TunnelException decided = null;
    try {
      ch.setStreaming(ClientChannel.Streaming.Sync);
      OpenFuture opened = ch.open();
      if (!opened.await(left(deadline), TimeUnit.MILLISECONDS)) {
        throw late(r, timeout);
      }
      if (!opened.isOpened()) {
        throw unopened(opened.getException());
      }
      OutputStream out = ch.getInvertedIn();
      out.write((r.method + " " + r.path + " HTTP/1.1\r\nHost: docker\r\nUser-Agent: " + userAgent
          + "\r\nAccept: application/json\r\n" + (r.changes() ? "Content-Length: 0\r\n" : "")
          + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
      out.flush();
      sent = true;
      ChannelPipedInputStream pipe = (ChannelPipedInputStream) ch.getInvertedOut();
      InputStream in = new BufferedInputStream(new Timed(pipe, deadline), 8192);
      String status;
      try {
        status = line(in, true);
      } catch (EOFException e) {
        decided = ended(ch, stderr, r, null);
        throw decided;
      }
      if (!status.startsWith("HTTP/1.")) {
        if (docker.access() == SshTunnelSettings.Docker.Access.API) {
          throw new TunnelException("ssh-tunnel.docker-api", how() + " answered " + r + " with something other than "
              + "HTTP: is it a Docker API?", null);
        }
        decided = ended(ch, stderr, r, status);
        throw decided;
      }
      try {
        return read(status, in, r, maxBody, cut);
      } catch (EOFException e) {
        throw new TunnelException("ssh-tunnel.docker-api", how() + "'s answer to " + r + " ended early.", null);
      }
    } catch (InterruptedIOException e) {
      if (!(e instanceof java.net.SocketTimeoutException)) {
        Thread.currentThread().interrupt();
      }
      throw unanswered(r, sent, late(r, timeout));
    } catch (TunnelException e) {
      throw e == decided ? e : unanswered(r, sent, e);
    } catch (IOException e) {
      if (!sent && SshErrors.root(e) instanceof SshChannelOpenException open) {
        throw unopened(open);
      }
      throw unanswered(r, sent, new TunnelException("ssh-tunnel.closed", "The " + sshName() + " to " + where
          + " closed while GateRook asked Docker. Run the call again.", e));
    } finally {
      ch.close(true);
    }
  }

  /** A change that was sent and got no whole answer is {@link NoAnswer}; anything else stays as it is. */
  private static TunnelException unanswered(Request r, boolean sent, TunnelException e) {
    return sent && r.changes() && !(e instanceof NoAnswer) ? new NoAnswer(e) : e;
  }

  private ClientChannel channel(Capped stderr) throws IOException {
    if (docker.access() == SshTunnelSettings.Docker.Access.API) {
      return session.createDirectTcpipChannel(ORIGIN, new SshdSocketAddress(docker.apiHost(), docker.apiPort()));
    }
    ChannelExec exec = session.createExecChannel(docker.access() == SshTunnelSettings.Docker.Access.SUDO ? SUDO : CLI);
    exec.setUsePty(false);
    exec.setErr(stderr);
    return exec;
  }

  /**
   * The rest of an HTTP/1.1 answer after its status line: headers within {@link #MAX_HEADERS}, a body within
   * {@code maxBody}, which a longer one is refused at or, with {@code cut}, cut at.
   */
  private Response read(String status, InputStream in, Request r, long maxBody, boolean cut) throws IOException {
    int code;
    try {
      code = Integer.parseInt(status.substring(9, 12));
    } catch (IndexOutOfBoundsException | NumberFormatException e) {
      throw new TunnelException("ssh-tunnel.docker-api", how() + " answered " + r + " with a broken status line.",
          null);
    }
    long length = -1;
    boolean chunked = false;
    String type = null;
    int headers = status.length();
    while (true) {
      String h = line(in, false);
      headers += h.length() + 2;
      if (headers > MAX_HEADERS) {
        throw tooLarge(r, maxBody);
      }
      if (h.isEmpty()) {
        break;
      }
      int colon = h.indexOf(':');
      if (colon <= 0) {
        continue;
      }
      String name = h.substring(0, colon).strip().toLowerCase(Locale.ROOT);
      String value = h.substring(colon + 1).strip();
      if (name.equals("content-length")) {
        try {
          length = Long.parseLong(value);
        } catch (NumberFormatException e) {
          throw new TunnelException("ssh-tunnel.docker-api", how() + " sent a broken Content-Length.", null);
        }
      } else if (name.equals("transfer-encoding") && value.toLowerCase(Locale.ROOT).contains("chunked")) {
        chunked = true;
      } else if (name.equals("content-type")) {
        type = value.toLowerCase(Locale.ROOT);
      }
    }
    if (code == 204 || code == 304) {
      // These answers never have a body (RFC 9112 §6.3), and Docker sends them with no Content-Length: waiting for
      // the stream's end would wait for the channel to close, which a forwarded channel may not do before the call's
      // time is up, and turn a done start, stop or restart into an unknown outcome.
      return new Response(code, new byte[0], type, false);
    }
    ByteArrayOutputStream body = new ByteArrayOutputStream();
    if (chunked) {
      while (true) {
        String size = line(in, false);
        int semi = size.indexOf(';');
        long n;
        try {
          n = Long.parseLong((semi >= 0 ? size.substring(0, semi) : size).strip(), 16);
        } catch (NumberFormatException e) {
          throw new TunnelException("ssh-tunnel.docker-api", how() + " sent a broken chunk.", null);
        }
        if (n == 0) {
          while (!line(in, false).isEmpty()) {
            // Trailers: none matter.
          }
          break;
        }
        if (n < 0 || body.size() + n > maxBody) {
          if (cut && n > 0) {
            copy(in, body, maxBody - body.size());
            return new Response(code, body.toByteArray(), type, true);
          }
          throw tooLarge(r, maxBody);
        }
        copy(in, body, n);
        line(in, false);
      }
    } else if (length >= 0) {
      if (length > maxBody) {
        if (cut) {
          copy(in, body, maxBody);
          return new Response(code, body.toByteArray(), type, true);
        }
        throw tooLarge(r, maxBody);
      }
      copy(in, body, length);
    } else {
      byte[] buf = new byte[8192];
      int n;
      while ((n = in.read(buf)) >= 0) {
        if (body.size() + n > maxBody) {
          if (cut) {
            body.write(buf, 0, (int) (maxBody - body.size()));
            return new Response(code, body.toByteArray(), type, true);
          }
          throw tooLarge(r, maxBody);
        }
        body.write(buf, 0, n);
      }
    }
    return new Response(code, body.toByteArray(), type, false);
  }

  /** One line without its CRLF; {@code first}: an end of stream before any byte is an {@link EOFException}. */
  private static String line(InputStream in, boolean first) throws IOException {
    StringBuilder s = new StringBuilder();
    while (true) {
      int b = in.read();
      if (b < 0) {
        if (first && s.isEmpty()) {
          throw new EOFException();
        }
        throw new EOFException("The answer ended in the middle of a line");
      }
      if (b == '\n') {
        int end = s.length();
        if (end > 0 && s.charAt(end - 1) == '\r') {
          s.setLength(end - 1);
        }
        return s.toString();
      }
      if (s.length() >= MAX_HEADERS) {
        throw new IOException("A line of Docker's answer is too long");
      }
      s.append((char) b);
    }
  }

  private static void copy(InputStream in, ByteArrayOutputStream body, long n) throws IOException {
    byte[] buf = new byte[8192];
    long left = n;
    while (left > 0) {
      int read = in.read(buf, 0, (int) Math.min(buf.length, left));
      if (read < 0) {
        throw new EOFException("The answer ended early");
      }
      body.write(buf, 0, read);
      left -= read;
    }
  }

  // ── Why Docker didn't answer ──────────────────────────────────────────────────────────────────────────────────

  /** "Docker on bastion.example.com:22" or "The Docker API at 127.0.0.1:2375 on bastion.example.com:22". */
  private String how() {
    return docker.access() == SshTunnelSettings.Docker.Access.API
        ? "The Docker API at " + docker.apiAddress() + " on " + where : "Docker on " + where;
  }

  private String command() {
    return docker.access() == SshTunnelSettings.Docker.Access.SUDO ? SUDO : CLI;
  }

  /** "SSH tunnel" or "SSH session": what carries the requests, in a message. */
  private String sshName() {
    return use == Use.TUNNEL ? "SSH tunnel" : "SSH session";
  }

  private TunnelException late(Request r, Duration timeout) {
    long s = Math.max(1, (timeout.toMillis() + 500) / 1000);
    return new TunnelException("ssh-tunnel.docker-api", how() + " didn't answer " + r + " within " + s + " s.", null);
  }

  private TunnelException tooLarge(Request r, long maxBody) {
    return new TunnelException("ssh-tunnel.docker-api", how() + " answered " + r + " with more than GateRook reads "
        + "(" + (maxBody >= 1024 * 1024 ? maxBody / (1024 * 1024) + " MB" : maxBody / 1024 + " KB") + ").", null);
  }

  /** Docker's {@code message} of an error, one line of at most 200 characters, {@code ""} without one. */
  static String message(byte[] body) {
    String said = "";
    try {
      said = JSON.readTree(body).path("message").asString("");
    } catch (JacksonException ignored) {
      // A proxy's own page: its status says enough.
    }
    said = com.gaterook.connectors.support.OutputSanitizer.sanitize(said.strip().replaceAll("\\s+", " "));
    return said.length() > 200 ? said.substring(0, 200) + "…" : said;
  }

  /** A status other than 2xx: a proxy that forbids the request, or Docker's own error. */
  TunnelException refused(Request r, int status, byte[] body) {
    String said = message(body);
    if (status == 401 || status == 403 || status == 405) {
      String proxy = use == Use.TUNNEL ? "A read-only proxy must allow GET on /version, /networks and /containers."
          : r.changes() ? "A read-only proxy allows no changes: ssh_docker_action needs the Docker CLI, or a Docker "
              + "API address that allows POST on /containers/{id}/start, /stop and /restart."
          : "A read-only proxy must allow GET on /version and /containers for the Docker tools.";
      return new TunnelException("ssh-tunnel.docker-access", how() + " refused " + r + " (" + status + ")"
          + (said.isEmpty() ? "" : ": " + said) + ". " + proxy, null);
    }
    return new TunnelException("ssh-tunnel.docker-api", how() + " answered " + r + " with " + status
        + (said.isEmpty() ? "" : ": " + said) + ".", null);
  }

  /** The SSH server didn't open the channel to Docker. */
  private TunnelException unopened(Throwable cause) {
    Throwable root = cause;
    while (root != null && !(root instanceof SshChannelOpenException) && root.getCause() != null
        && root.getCause() != root) {
      root = root.getCause();
    }
    int reason = root instanceof SshChannelOpenException open ? open.getReasonCode() : -1;
    if (docker.access() == SshTunnelSettings.Docker.Access.API) {
      String api = docker.apiAddress();
      return switch (reason) {
        case SshConstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED -> new TunnelException("ssh-tunnel.docker-access",
            "The SSH server " + where + " refused to forward to the Docker API at " + api + ": it needs "
                + "AllowTcpForwarding for " + user + ", and a PermitOpen that names " + api + " if it has one.",
            cause);
        case SshConstants.SSH_OPEN_CONNECT_FAILED -> new TunnelException("ssh-tunnel.docker-access", "The SSH "
            + "server " + where + " couldn't connect to the Docker API at " + api + ". Is the Docker API proxy "
            + "running there?", cause);
        default -> new TunnelException("ssh-tunnel.docker-access", "The SSH server " + where + " didn't open a "
            + "channel to the Docker API at " + api + ".", cause);
      };
    }
    return new TunnelException("ssh-tunnel.docker-access", "The SSH server " + where + " refused a session channel "
        + "for " + command() + ", which GateRook runs to " + (use == Use.TUNNEL ? "ask Docker where the container is"
            : "reach Docker") + ". Its MaxSessions may be used up: run the call again.", cause);
  }

  /**
   * The stream ended before an answer, or the command printed something else ({@code printed}): for the CLI, its exit
   * status and stderr say why. When they say that the CLI never reached Docker (sudo refused, no socket access, no
   * daemon, no docker command), a change wasn't carried out and the refusal is plain; otherwise it may have been.
   */
  private TunnelException ended(ClientChannel ch, Capped stderr, Request r, String printed) {
    if (docker.access() == SshTunnelSettings.Docker.Access.API) {
      TunnelException e = new TunnelException("ssh-tunnel.docker-access", how() + " closed the connection without "
          + "answering " + r + ": is it a Docker API?", null);
      return r.changes() ? new NoAnswer(e) : e;
    }
    ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED, ClientChannelEvent.EXIT_STATUS), EXIT_WAIT_MS);
    Integer exit = ch.getExitStatus();
    String err = stderr.text();
    String lower = err.toLowerCase(Locale.ROOT);
    String first = printed != null && !printed.isBlank() ? printed.strip()
        : err.lines().map(String::strip).filter(l -> !l.isEmpty()).findFirst().orElse("");
    if (first.length() > 200) {
      first = first.substring(0, 200) + "…";
    }
    boolean sudo = docker.access() == SshTunnelSettings.Docker.Access.SUDO;
    String why;
    boolean reached = false;
    if (sudo && lower.contains("password is required")) {
      why = "sudo asked " + user + " for a password. Allow exactly /usr/bin/docker system dial-stdio without one in "
          + "sudoers (NOPASSWD).";
    } else if (sudo && (lower.contains("terminal is required") || lower.contains("must have a tty"))) {
      why = "sudo wants a terminal (requiretty). Add Defaults:" + user + " !requiretty in sudoers.";
    } else if (sudo && (lower.contains("not allowed to execute") || lower.contains("not in the sudoers")
        || lower.contains("may not run sudo"))) {
      why = "sudo doesn't let " + user + " run /usr/bin/docker system dial-stdio. Add a sudoers rule for exactly "
          + "that command.";
    } else if (lower.contains("permission denied") && lower.contains("docker")) {
      why = user + " may not use Docker: the Docker socket refused it. Add the user to the docker group, or use sudo "
          + "or a Docker API address.";
    } else if (lower.contains("cannot connect to the docker daemon")
        || lower.contains("is the docker daemon running")) {
      why = "Docker isn't running there: the Docker CLI couldn't reach its daemon.";
    } else if ((exit != null && exit == 127) || lower.contains("command not found")
        || (lower.contains("not found") && lower.contains("docker"))) {
      why = (sudo ? "sudo found no docker command" : "There is no docker command on the PATH of " + user
          + "'s non-interactive sessions") + ".";
    } else if (printed != null) {
      why = command() + " printed something other than Docker's answer: " + first + " The user needs a shell that "
          + "runs docker, and no ForceCommand may replace the command.";
      reached = true;
    } else {
      why = command() + " ended" + (exit == null ? "" : " with exit status " + exit) + " without an answer"
          + (first.isEmpty() ? "." : ": " + first);
      reached = true;
    }
    TunnelException e = new TunnelException("ssh-tunnel.docker-access", "GateRook couldn't ask Docker on " + where
        + ". " + why, null);
    return reached && r.changes() ? new NoAnswer(e) : e;
  }

  private static long left(long deadline) {
    return Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
  }

  /** Stderr of the exec, kept within its limit. */
  private static final class Capped extends OutputStream {
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    private final int max;

    Capped(int max) {
      this.max = max;
    }

    @Override
    public synchronized void write(int b) {
      if (bytes.size() < max) {
        bytes.write(b);
      }
    }

    @Override
    public synchronized void write(byte[] b, int off, int len) {
      int room = max - bytes.size();
      if (room > 0) {
        bytes.write(b, off, Math.min(room, len));
      }
    }

    synchronized String text() {
      return bytes.toString(StandardCharsets.UTF_8);
    }
  }

  /** The channel's output with the request's deadline: MINA's pipe times out with a plain {@link SocketException}. */
  private static final class Timed extends InputStream {
    private final ChannelPipedInputStream pipe;
    private final long deadline;

    Timed(ChannelPipedInputStream pipe, long deadline) {
      this.pipe = pipe;
      this.deadline = deadline;
    }

    @Override
    public int read() throws IOException {
      byte[] one = new byte[1];
      int n = read(one, 0, 1);
      return n < 0 ? -1 : one[0] & 0xff;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      long ms = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
      if (ms <= 0) {
        throw new java.net.SocketTimeoutException("Docker didn't answer in time");
      }
      pipe.setTimeout(ms);
      try {
        return pipe.read(b, off, len);
      } catch (SocketException e) {
        if (String.valueOf(e.getMessage()).startsWith("Timeout (")) {
          throw new java.net.SocketTimeoutException("Docker didn't answer in time");
        }
        throw e;
      }
    }
  }
}
