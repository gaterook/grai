package com.gaterook.connectors.ssh.testing;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A Docker Engine API for the tests of Docker mode (docs/ssh-tunnels.md, "A server in Docker on the SSH server") and
 * of the SSH connector's Docker tools (docs/ssh.md, "Docker"): what {@code docker system dial-stdio} answers on the
 * exec channels of {@link TunnelSshd} (and of the module's own test sshd), and what a Docker API address on the SSH
 * server's loopback answers ({@link #apiPort}). It knows networks and containers the test adds, answers the requests
 * GateRook sends — the lists, a container's inspection and logs, and its start, stop and restart — and records every
 * request and command, so a test can show nothing else was asked.
 *
 * <p>Its containers carry a command line with a secret ({@link #SECRET}), an environment variable with another
 * ({@link #ENV_SECRET}) and other labels, as real ones do: a test can show that none of it leaves GateRook's parse.
 */
public final class FakeDocker implements AutoCloseable {

  /** In every container's command line, as {@code redis-server --requirepass …} would be. */
  public static final String SECRET = "fake-docker-secret-0001";
  /** The value of every container's {@code DB_PASSWORD}, which only a container's inspection carries. */
  public static final String ENV_SECRET = "fake-docker-env-secret-0002";
  public static final String CLI = "docker system dial-stdio";
  public static final String SUDO = "sudo -n docker system dial-stdio";

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Pattern ACTION = Pattern.compile("/containers/([^/]+)/(start|stop|restart)");
  private static final Pattern INSPECT = Pattern.compile("/containers/([^/]+)/json");
  private static final Pattern LOGS = Pattern.compile("/containers/([^/]+)/logs\\?(.*)");

  /** One line of a container's log. */
  private record Line(int stream, Instant time, String text) {}

  private final Map<String, ObjectNode> networks = new LinkedHashMap<>();
  private final Map<String, ObjectNode> containers = new LinkedHashMap<>();
  private final Map<String, List<Line>> logs = new LinkedHashMap<>();
  private final List<String> requests = new CopyOnWriteArrayList<>();
  private final List<String> commands = new CopyOnWriteArrayList<>();
  private volatile String deny;
  private volatile int denyExit = 1;
  private volatile boolean chunked;
  private volatile boolean readOnly;
  private volatile boolean dropChanges;
  private volatile String version = "29.5.2";
  private HttpServer api;

  /** A local bridge network, unless {@link #network(String, String, String, String)} says otherwise. */
  public synchronized FakeDocker network(String name, String subnet) {
    return network(name, "bridge", "local", subnet);
  }

  public synchronized FakeDocker network(String name, String driver, String scope, String subnet) {
    ObjectNode n = F.objectNode();
    n.put("Name", name).put("Id", id(name)).put("Driver", driver).put("Scope", scope).put("Internal", false);
    n.putObject("IPAM").put("Driver", "default").putArray("Config").addObject().put("Subnet", subnet);
    n.putObject("Labels").put("com.docker.compose.network", name);
    networks.put(name, n);
    return this;
  }

  /**
   * A running container of a Compose project in {@code network} at {@code ip}, exposing {@code ports}; its name is
   * {@code <project>-<service>-1}.
   */
  public FakeDocker compose(String project, String service, String image, String network, String ip, int... ports) {
    return container(project + "-" + service + "-1", project, service, image, network, ip, ports);
  }

  public synchronized FakeDocker container(String name, String project, String service, String image, String network,
      String ip, int... ports) {
    ObjectNode c = F.objectNode();
    c.put("Id", id(name)).putArray("Names").add("/" + name);
    c.put("Image", image + "@sha256:" + "0".repeat(64)).put("ImageID", "sha256:" + "1".repeat(64));
    c.put("Command", "docker-entrypoint.sh --requirepass " + SECRET);
    c.put("Created", 1_795_000_000L);
    c.put("State", "running").put("Status", "Up 3 days (healthy)");
    ObjectNode labels = c.putObject("Labels");
    if (project != null) {
      labels.put("com.docker.compose.project", project).put("com.docker.compose.service", service)
          .put("com.docker.compose.oneoff", "False");
    }
    labels.put("traefik.http.middlewares.auth.basicauth.users", "admin:" + SECRET);
    ArrayNode p = c.putArray("Ports");
    for (int port : ports) {
      p.addObject().put("PrivatePort", port).put("Type", "tcp");
    }
    c.putObject("HostConfig").put("NetworkMode", network);
    ObjectNode endpoint = c.putObject("NetworkSettings").putObject("Networks").putObject(network);
    endpoint.putNull("Aliases").putNull("DNSNames").put("IPAddress", ip).put("IPPrefixLen", 16)
        .put("GlobalIPv6Address", "").put("NetworkID", id(network));
    c.putArray("Mounts").addObject().put("Source", "/srv/" + SECRET);
    containers.put(name, c);
    return this;
  }

  /** The container moves to {@code ip}, as a recreated one does. */
  public synchronized FakeDocker move(String name, String ip) {
    ObjectNode c = containers.get(name);
    for (JsonNode endpoint : c.path("NetworkSettings").path("Networks")) {
      ((ObjectNode) endpoint).put("IPAddress", ip);
    }
    return this;
  }

  /** Docker's status text of the container, such as {@code Up 2 minutes (unhealthy)}. */
  public synchronized FakeDocker status(String name, String status) {
    containers.get(name).put("Status", status);
    return this;
  }

  /** The container has stopped: {@code exited} with {@code code}, as {@code docker ps -a} lists it. */
  public synchronized FakeDocker exited(String name, int code) {
    containers.get(name).put("State", "exited").put("Status", "Exited (" + code + ") 2 hours ago").put("ExitCode",
        code);
    return this;
  }

  /** The container's port {@code privatePort} is published on the host at {@code ip:publicPort}. */
  public synchronized FakeDocker publish(String name, String ip, int publicPort, int privatePort) {
    ((ArrayNode) containers.get(name).path("Ports")).addObject().put("IP", ip).put("PrivatePort", privatePort)
        .put("PublicPort", publicPort).put("Type", "tcp");
    return this;
  }

  /** The container runs with a TTY: its logs are one raw stream. */
  public synchronized FakeDocker tty(String name) {
    containers.get(name).put("Tty", true);
    return this;
  }

  /** The container is removed and created again under its name: a new ID, as {@code docker compose up} does. */
  public synchronized FakeDocker recreate(String name) {
    containers.get(name).put("Id", id(name + "#" + System.nanoTime()));
    return this;
  }

  /** A line of the container's log: {@code stream} 1 is stdout, 2 stderr. */
  public synchronized FakeDocker log(String name, int stream, Instant time, String text) {
    logs.computeIfAbsent(name, k -> new ArrayList<>()).add(new Line(stream, time, text));
    return this;
  }

  /** The container becomes a one-off ({@code docker compose run}). */
  public synchronized FakeDocker oneOff(String name) {
    ((ObjectNode) containers.get(name).path("Labels")).put("com.docker.compose.oneoff", "True");
    return this;
  }

  public synchronized FakeDocker remove(String name) {
    containers.remove(name);
    return this;
  }

  /** The container's state as the fake keeps it: {@code running}, {@code exited}. */
  public synchronized String state(String name) {
    return containers.get(name).path("State").asString();
  }

  /** The container's full ID now. */
  public synchronized String idOf(String name) {
    return containers.get(name).path("Id").asString();
  }

  /** Every exec ends at once with {@code stderr} and exit status {@code exit}, as a refusal of the CLI does. */
  public FakeDocker deny(String stderr, int exit) {
    this.deny = stderr;
    this.denyExit = exit;
    return this;
  }

  /** Answers with chunked bodies, as Docker does for some of them. */
  public FakeDocker chunked(boolean on) {
    this.chunked = on;
    return this;
  }

  /** Refuses every change with 403, as a read-only proxy of the Docker socket does. */
  public FakeDocker readOnly(boolean on) {
    this.readOnly = on;
    return this;
  }

  /** Carries out a change but answers nothing: the stream ends, as when the connection breaks after the request. */
  public FakeDocker dropChanges(boolean on) {
    this.dropChanges = on;
    return this;
  }

  /** {@code GET /networks/shop_db}, {@code GET /containers/json?filters=…}: every request, decoded. */
  public List<String> requests() {
    return List.copyOf(requests);
  }

  /** Every command an exec channel asked to run. */
  public List<String> commands() {
    return List.copyOf(commands);
  }

  public void clear() {
    requests.clear();
    commands.clear();
  }

  /** A Docker API on loopback that answers as the exec does: what a proxy would serve. */
  public synchronized int apiPort() throws IOException {
    if (api == null) {
      api = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      api.createContext("/", exchange -> {
        String path = exchange.getRequestURI().getRawPath()
            + (exchange.getRequestURI().getRawQuery() == null ? "" : "?" + exchange.getRequestURI().getRawQuery());
        Answer a = answer(exchange.getRequestMethod(), path);
        if (a == null) {
          exchange.close(); // a change carried out, its answer lost
          return;
        }
        exchange.getResponseHeaders().add("Content-Type", a.type);
        exchange.sendResponseHeaders(a.status, a.body.length == 0 ? -1 : a.body.length);
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(a.body);
        }
      });
      api.start();
    }
    return api.getAddress().getPort();
  }

  @Override
  public synchronized void close() {
    if (api != null) {
      api.stop(0);
    }
  }

  /** One answer as a unit test sees it: its status, body and content type. */
  public record Exchange(int status, byte[] body, String type) {}

  /** The answer to one request in this JVM, without a channel; {@code null} for a change whose answer is dropped. */
  public Exchange exchange(String method, String rawPath) {
    Answer a = answer(method, rawPath);
    return a == null ? null : new Exchange(a.status, a.body, a.type);
  }

  // ── Answers ───────────────────────────────────────────────────────────────────────────────────────────────────

  private record Answer(int status, byte[] body, String type) {
    Answer(int status, byte[] body) {
      this(status, body, "application/json");
    }
  }

  /** The answer to {@code method rawPath}; {@code null} for a change whose answer is dropped. */
  private synchronized Answer answer(String method, String rawPath) {
    String path = URLDecoder.decode(rawPath, StandardCharsets.UTF_8);
    requests.add(method + " " + path);
    if ("POST".equals(method)) {
      var m = ACTION.matcher(rawPath);
      if (!m.matches()) {
        return error(405, "method not allowed");
      }
      if (readOnly) {
        return error(403, "Forbidden");
      }
      Answer a = action(m.group(1), m.group(2));
      return dropChanges ? null : a;
    }
    if (!"GET".equals(method)) {
      return error(405, "method not allowed");
    }
    if (path.equals("/version")) {
      return ok(F.objectNode().put("Version", version).put("ApiVersion", "1.52").put("Os", "linux"));
    }
    if (path.startsWith("/networks/")) {
      String name = path.substring("/networks/".length());
      ObjectNode n = network(name);
      return n == null ? error(404, "network " + name + " not found") : ok(n);
    }
    if (path.startsWith("/networks?")) {
      ArrayNode list = F.arrayNode();
      networks.values().stream().filter(n -> "bridge".equals(n.path("Driver").asString())).forEach(list::add);
      return ok(list);
    }
    if (path.startsWith("/containers/json")) {
      return ok(list(path));
    }
    var logsPath = LOGS.matcher(rawPath);
    if (logsPath.matches()) {
      ObjectNode c = find(logsPath.group(1));
      return c == null ? error(404, "No such container: " + logsPath.group(1)) : logs(c, logsPath.group(2));
    }
    var inspect = INSPECT.matcher(rawPath);
    if (inspect.matches()) {
      ObjectNode c = find(inspect.group(1));
      return c == null ? error(404, "No such container: " + inspect.group(1)) : ok(inspection(c));
    }
    return error(404, "page not found");
  }

  /** {@code /containers/json}: running containers unless {@code all=1}, by network, status, name or label key. */
  private ArrayNode list(String path) {
    boolean all = path.contains("all=1");
    String network = null;
    String status = null;
    String name = null;
    String label = null;
    int at = path.indexOf("filters=");
    if (at >= 0) {
      JsonNode filters = JSON.readTree(path.substring(at + "filters=".length()));
      network = first(filters, "network");
      status = first(filters, "status");
      name = first(filters, "name");
      label = first(filters, "label");
    }
    ObjectNode n = network == null ? null : network(network);
    ArrayNode list = F.arrayNode();
    for (ObjectNode c : containers.values()) {
      String state = c.path("State").asString();
      if (!all && !"running".equals(state) || status != null && !status.equals(state)) {
        continue;
      }
      if (network != null && (n == null || !c.path("NetworkSettings").path("Networks").has(n.path("Name")
          .asString()))) {
        continue;
      }
      if (name != null && !Pattern.compile(name).matcher(c.path("Names").get(0).asString()).find()) {
        continue;
      }
      if (label != null && !c.path("Labels").has(label)) {
        continue;
      }
      list.add(c);
    }
    return list;
  }

  private static String first(JsonNode filters, String key) {
    JsonNode v = filters.path(key);
    return v.isArray() && !v.isEmpty() ? v.get(0).asString() : null;
  }

  /** A container by its name, with or without Docker's slash, its full ID or a prefix of it that is unique. */
  private ObjectNode find(String ref) {
    String r = ref.startsWith("/") ? ref.substring(1) : ref;
    ObjectNode byName = containers.get(r);
    if (byName != null) {
      return byName;
    }
    ObjectNode found = null;
    for (ObjectNode c : containers.values()) {
      if (c.path("Id").asString().startsWith(r)) {
        if (found != null) {
          return null;
        }
        found = c;
      }
    }
    return found;
  }

  /** {@code GET /containers/{id}/json}: Docker's whole description, environment values and all. */
  private static ObjectNode inspection(ObjectNode c) {
    ObjectNode o = F.objectNode();
    String name = c.path("Names").get(0).asString();
    boolean running = "running".equals(c.path("State").asString());
    o.put("Id", c.path("Id").asString());
    o.put("Name", name);
    o.put("Created", "2026-11-18T08:00:00.123456789Z");
    o.put("Path", "docker-entrypoint.sh");
    o.putArray("Args").add("--requirepass").add(SECRET).add("--port").add("6379");
    ObjectNode state = o.putObject("State");
    state.put("Status", c.path("State").asString()).put("Running", running).put("Paused", false)
        .put("Restarting", false).put("OOMKilled", false).put("Dead", false).put("Pid", running ? 4242 : 0)
        .put("ExitCode", c.path("ExitCode").asInt(0)).put("Error", "")
        .put("StartedAt", "2026-11-19T08:00:00.123456789Z")
        .put("FinishedAt", running ? "0001-01-01T00:00:00Z" : "2026-11-20T08:00:00.123456789Z");
    String status = c.path("Status").asString();
    if (status.contains("health")) {
      ObjectNode health = state.putObject("Health");
      health.put("Status", status.contains("unhealthy") ? "unhealthy" : "healthy").put("FailingStreak", 0);
      ArrayNode log = health.putArray("Log");
      for (int i = 0; i < 7; i++) {
        log.addObject().put("Start", "2026-11-20T08:0" + i + ":00Z").put("End", "2026-11-20T08:0" + i + ":01Z")
            .put("ExitCode", 0).put("Output", "check " + i + " ok\n");
      }
    }
    o.put("Image", c.path("ImageID").asString());
    o.put("RestartCount", 0);
    ObjectNode host = o.putObject("HostConfig");
    host.put("NetworkMode", c.path("HostConfig").path("NetworkMode").asString());
    host.putObject("RestartPolicy").put("Name", "unless-stopped").put("MaximumRetryCount", 0);
    o.putArray("Mounts").addObject().put("Type", "bind").put("Source", "/srv/data").put("Destination", "/data")
        .put("Mode", "").put("RW", true);
    ObjectNode config = o.putObject("Config");
    config.put("Hostname", "4242").put("Image", c.path("Image").asString().replaceAll("@.*", ""));
    config.putArray("Env").add("PATH=/usr/local/sbin:/usr/local/bin:/usr/bin").add("DB_PASSWORD=" + ENV_SECRET)
        .add("API_URL=https://app:" + ENV_SECRET + "@api.internal/v1");
    config.putArray("Cmd").add("redis-server").add("--requirepass").add(SECRET);
    config.putArray("Entrypoint").add("docker-entrypoint.sh");
    config.put("WorkingDir", "/data").put("User", "");
    config.set("Labels", c.path("Labels").deepCopy());
    config.put("Tty", c.path("Tty").asBoolean(false));
    ObjectNode settings = o.putObject("NetworkSettings");
    settings.set("Networks", c.path("NetworkSettings").path("Networks").deepCopy());
    ObjectNode ports = settings.putObject("Ports");
    for (JsonNode p : c.path("Ports")) {
      String key = p.path("PrivatePort").asInt() + "/" + p.path("Type").asString("tcp");
      if (p.has("PublicPort")) {
        ArrayNode bindings = ports.has(key) && ports.get(key).isArray() ? (ArrayNode) ports.get(key)
            : ports.putArray(key);
        bindings.addObject().put("HostIp", p.path("IP").asString("")).put("HostPort",
            Integer.toString(p.path("PublicPort").asInt()));
      } else if (!ports.has(key)) {
        ports.putNull(key);
      }
    }
    return o;
  }

  /** {@code GET /containers/{id}/logs?…}: the multiplexed stream, or a TTY's raw one. */
  private Answer logs(ObjectNode c, String query) {
    Map<String, String> q = new LinkedHashMap<>();
    for (String part : query.split("&")) {
      int eq = part.indexOf('=');
      q.put(eq < 0 ? part : part.substring(0, eq), eq < 0 ? "" : part.substring(eq + 1));
    }
    List<Line> lines = new ArrayList<>(logs.getOrDefault(c.path("Names").get(0).asString().substring(1), List.of()));
    if (q.containsKey("since")) {
      long since = Long.parseLong(q.get("since"));
      lines.removeIf(l -> l.time().getEpochSecond() < since);
    }
    int tail = Integer.parseInt(q.getOrDefault("tail", "all").equals("all") ? "100000" : q.get("tail"));
    lines = lines.subList(Math.max(0, lines.size() - tail), lines.size());
    boolean timestamps = "1".equals(q.get("timestamps"));
    boolean tty = c.path("Tty").asBoolean(false);
    ByteArrayOutputStream body = new ByteArrayOutputStream();
    for (Line l : lines) {
      byte[] text = ((timestamps ? l.time() + " " : "") + l.text() + "\n").getBytes(StandardCharsets.UTF_8);
      if (!tty) {
        body.write(l.stream());
        body.write(0);
        body.write(0);
        body.write(0);
        body.write((text.length >>> 24) & 0xFF);
        body.write((text.length >>> 16) & 0xFF);
        body.write((text.length >>> 8) & 0xFF);
        body.write(text.length & 0xFF);
      }
      body.writeBytes(text);
    }
    return new Answer(200, body.toByteArray(), tty ? "application/vnd.docker.raw-stream"
        : "application/vnd.docker.multiplexed-stream");
  }

  /** {@code POST /containers/{id}/start|stop|restart}: 204, 304 when it is in that state already, 404. */
  private Answer action(String ref, String action) {
    ObjectNode c = find(ref);
    if (c == null) {
      return error(404, "No such container: " + ref);
    }
    boolean running = "running".equals(c.path("State").asString());
    switch (action) {
      case "start" -> {
        if (running) {
          return new Answer(304, new byte[0]);
        }
        c.put("State", "running").put("Status", "Up Less than a second");
      }
      case "stop" -> {
        if (!running) {
          return new Answer(304, new byte[0]);
        }
        c.put("State", "exited").put("Status", "Exited (0) Less than a second ago").put("ExitCode", 0);
      }
      default -> c.put("State", "running").put("Status", "Up Less than a second");
    }
    return new Answer(204, new byte[0]);
  }

  private ObjectNode network(String nameOrId) {
    for (ObjectNode n : networks.values()) {
      if (n.path("Name").asString().equals(nameOrId) || n.path("Id").asString().startsWith(nameOrId)) {
        return n;
      }
    }
    return null;
  }

  private static Answer ok(JsonNode body) {
    return new Answer(200, JSON.writeValueAsBytes(body));
  }

  private static Answer error(int status, String message) {
    return new Answer(status, JSON.writeValueAsBytes(F.objectNode().put("message", message)));
  }

  /** A 64-digit hexadecimal ID made from the name (its SHA-256), so its short form is stable. */
  public static String id(String name) {
    try {
      return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
          .digest(name.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  // ── The exec channel ──────────────────────────────────────────────────────────────────────────────────────────

  /** What an SSH server runs for an exec channel: the two commands of Docker mode, nothing else. */
  public Command command(String line) {
    commands.add(line);
    return new DialStdio(line);
  }

  private final class DialStdio implements Command {
    private final String line;
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private ExitCallback exit;

    DialStdio(String line) {
      this.line = line;
    }

    @Override
    public void setInputStream(InputStream in) {
      this.in = in;
    }

    @Override
    public void setOutputStream(OutputStream out) {
      this.out = out;
    }

    @Override
    public void setErrorStream(OutputStream err) {
      this.err = err;
    }

    @Override
    public void setExitCallback(ExitCallback callback) {
      this.exit = callback;
    }

    @Override
    public void start(ChannelSession channel, Environment env) {
      Thread.ofVirtual().name("fake-docker").start(this::run);
    }

    private void run() {
      try {
        if (!line.equals(CLI) && !line.equals(SUDO)) {
          err.write(("sh: 1: " + line.split(" ")[0] + ": not found\n").getBytes(StandardCharsets.UTF_8));
          err.flush();
          exit.onExit(127);
          return;
        }
        String refusal = deny;
        if (refusal != null) {
          err.write((refusal + "\n").getBytes(StandardCharsets.UTF_8));
          err.flush();
          exit.onExit(denyExit);
          return;
        }
        String head = head(in);
        String[] first = head.split("\r\n", 2)[0].split(" ");
        Answer a = first.length >= 2 ? answer(first[0], first[1]) : error(400, "bad request");
        if (a == null) {
          out.close(); // a change carried out, its answer lost
          exit.onExit(0);
          return;
        }
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        response.write(("HTTP/1.1 " + a.status + " " + (a.status == 200 ? "OK" : "Error") + "\r\n"
            + "Content-Type: " + a.type + "\r\nApi-Version: 1.52\r\nServer: Docker/" + version + " (linux)\r\n")
            .getBytes(StandardCharsets.US_ASCII));
        if (a.status == 204 || a.status == 304) {
          // As Docker answers them: no Content-Length, no body, and the stream stays open until the client is done,
          // so a client that waits for the stream's end waits for its own time to run out.
          response.write("\r\n".getBytes(StandardCharsets.US_ASCII));
          out.write(response.toByteArray());
          out.flush();
          while (in.read() >= 0) {
            // Until the client closes the channel.
          }
          exit.onExit(0);
          return;
        }
        if (chunked) {
          response.write("Transfer-Encoding: chunked\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
          int half = a.body.length / 2;
          for (int[] part : new int[][] {{0, half}, {half, a.body.length}}) {
            int n = part[1] - part[0];
            if (n > 0) {
              response.write((Integer.toHexString(n) + "\r\n").getBytes(StandardCharsets.US_ASCII));
              response.write(a.body, part[0], n);
              response.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            }
          }
          response.write("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        } else {
          response.write(("Content-Length: " + a.body.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
          response.write(a.body);
        }
        out.write(response.toByteArray());
        out.flush();
        out.close();
        exit.onExit(0);
      } catch (IOException e) {
        exit.onExit(1, e.getMessage());
      }
    }

    @Override
    public void destroy(ChannelSession channel) {
      // The virtual thread ends with its streams.
    }
  }

  /** A request's head, up to the empty line. */
  private static String head(InputStream in) throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    int last = 0;
    while (true) {
      int c = in.read();
      if (c < 0) {
        break;
      }
      b.write(c);
      last = (last << 8 | c) & 0xffffffff;
      if (last == 0x0d0a0d0a) {
        break;
      }
    }
    return b.toString(StandardCharsets.US_ASCII);
  }

  /** The names the containers in it answer to (for messages a test expects). */
  public synchronized List<String> names() {
    return new ArrayList<>(containers.keySet());
  }
}
