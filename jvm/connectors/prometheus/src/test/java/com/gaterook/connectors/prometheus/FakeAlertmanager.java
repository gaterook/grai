package com.gaterook.connectors.prometheus;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Alertmanager's API v2 on this computer, with state: alerts a test adds, silences made and expired through the API
 * (their state from their times, the alerts they silence from their matchers), receivers, and a status whose
 * configuration holds fixture secrets, unmasked, as an older or a foreign server might show them. The answers have the
 * shapes of Alertmanager 0.35.0, its refusals included: a JSON string for a silence it won't take, {@code {"code",
 * "message"}} for what its API layer refuses. A test may answer a method and path itself ({@link #on}).
 */
final class FakeAlertmanager implements AutoCloseable {

  static final JsonMapper JSON = JsonMapper.builder().build();
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  /** The fixture secrets of the configuration: none may reach an answer of the connector. */
  static final List<String> SECRETS = List.of("am-smtp-password-0001", "am-slack-secret-0001",
      "am-pagerduty-key-0001", "am-webhook-secret-0001");
  static final String CONFIG = """
      global:
        resolve_timeout: 5m
        smtp_smarthost: smtp.example.com:587
        smtp_auth_username: alerts
        smtp_auth_password: am-smtp-password-0001
        slack_api_url: https://hooks.slack.com/services/T000/B000/am-slack-secret-0001
      route:
        receiver: team-webhook
        routes:
        - receiver: team-pager
          matchers:
          - severity="page"
      receivers:
      - name: team-pager
        pagerduty_configs:
        - routing_key: am-pagerduty-key-0001
      - name: team-webhook
        webhook_configs:
        - url: https://hooks.example.com/am-webhook-secret-0001
      """;
  private static final Pattern UUID_PATH = Pattern.compile(
      "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
  private static final Pattern FILTER = Pattern.compile(
      "([a-zA-Z_][a-zA-Z0-9_]*)(=~|!~|!=|=)\"((?:[^\"\\\\]|\\\\.)*)\"");

  final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  final List<ObjectNode> alerts = new CopyOnWriteArrayList<>();
  final Map<String, ObjectNode> silences = new ConcurrentHashMap<>();
  final List<String> receivers = new CopyOnWriteArrayList<>(List.of("team-pager", "team-webhook"));
  volatile String version = "0.35.0";
  volatile String clusterStatus = "ready";
  private final Map<String, Function<RecordedRequest, MockResponse>> overrides = new ConcurrentHashMap<>();
  private final MockWebServer server = new MockWebServer();

  FakeAlertmanager() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        String key = request.getMethod() + " " + request.getUrl().encodedPath();
        for (Map.Entry<String, Function<RecordedRequest, MockResponse>> o : overrides.entrySet()) {
          if (key.startsWith(o.getKey())) {
            return o.getValue().apply(request);
          }
        }
        return answer(request);
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
  }

  /** {@code http://127.0.0.1:<port>}: plain http to this computer. */
  String url() {
    String url = server.url("/").toString();
    return url.substring(0, url.length() - 1);
  }

  int port() {
    return server.getPort();
  }

  /** Answers the requests whose method and path start with {@code methodAndPath} ({@code POST /api/v2/silences}). */
  FakeAlertmanager on(String methodAndPath, Function<RecordedRequest, MockResponse> answer) {
    overrides.put(methodAndPath, answer);
    return this;
  }

  void clearOverrides() {
    overrides.clear();
  }

  /** The requests whose method and path start with {@code methodAndPath}. */
  List<RecordedRequest> to(String methodAndPath) {
    return requests.stream().filter(r -> (r.getMethod() + " " + r.getUrl().encodedPath()).startsWith(methodAndPath))
        .toList();
  }

  /** Adds a firing alert with {@code labels} (names and values in turn), routed to {@code receiver}. */
  ObjectNode alert(String receiver, String... labels) {
    ObjectNode a = F.objectNode();
    ObjectNode l = a.putObject("labels");
    for (int i = 0; i + 1 < labels.length; i += 2) {
      l.put(labels[i], labels[i + 1]);
    }
    a.putObject("annotations").put("summary", "Summary of " + l.path("alertname").asString(""));
    Instant now = Instant.now();
    a.put("startsAt", now.minusSeconds(600).toString());
    a.put("endsAt", now.plusSeconds(3_600).toString());
    a.put("updatedAt", now.toString());
    a.put("fingerprint", String.format("%016x", l.toString().hashCode() & 0xffffffffL));
    a.putArray("receivers").addObject().put("name", receiver);
    a.put("generatorURL", "http://prometheus:9090/graph?g0.expr=up");
    a.putArray("inhibitedBy");
    alerts.add(a);
    return a;
  }

  /** Adds a silence of equality matchers (names and values in turn), as another person or program made it. */
  ObjectNode silence(String createdBy, String comment, Instant start, Instant end, String... matchers) {
    ObjectNode s = F.objectNode();
    s.put("id", UUID.randomUUID().toString());
    ArrayNode ms = s.putArray("matchers");
    for (int i = 0; i + 1 < matchers.length; i += 2) {
      ms.addObject().put("isEqual", true).put("isRegex", false).put("name", matchers[i]).put("value", matchers[i + 1]);
    }
    s.put("startsAt", start.toString());
    s.put("endsAt", end.toString());
    s.put("createdBy", createdBy);
    s.put("comment", comment);
    s.put("updatedAt", Instant.now().toString());
    silences.put(s.path("id").asString(), s);
    return s;
  }

  // ── The API ───────────────────────────────────────────────────────────────────────────────────────────────

  private MockResponse answer(RecordedRequest r) {
    String path = r.getUrl().encodedPath();
    String method = r.getMethod();
    Instant now = Instant.now();
    if (method.equals("GET") && path.equals("/api/v2/status")) {
      return json(200, status().toString());
    }
    if (method.equals("GET") && path.equals("/api/v2/receivers")) {
      ArrayNode out = F.arrayNode();
      receivers.forEach(n -> out.addObject().put("name", n).set("labels", F.objectNode().put("name", n)));
      return json(200, out.toString());
    }
    if (method.equals("GET") && (path.equals("/api/v2/alerts") || path.equals("/api/v2/alerts/groups"))) {
      List<String[]> filters = filters(r);
      if (filters == null) {
        return json(400, "\"bad matcher format\"");
      }
      List<ObjectNode> matched = alerts(r, filters, now, path.equals("/api/v2/alerts"));
      ArrayNode out = F.arrayNode();
      if (path.equals("/api/v2/alerts")) {
        matched.forEach(out::add);
      } else {
        groups(matched).forEach(out::add);
      }
      return json(200, out.toString());
    }
    if (method.equals("GET") && path.equals("/api/v2/silences")) {
      List<String[]> filters = filters(r);
      if (filters == null) {
        return json(400, "\"bad matcher format\"");
      }
      ArrayNode out = F.arrayNode();
      for (ObjectNode s : silences.values()) {
        if (silenceHas(s, filters)) {
          out.add(gettableSilence(s, now));
        }
      }
      return json(200, out.toString());
    }
    if (path.startsWith("/api/v2/silence/")) {
      String id = path.substring("/api/v2/silence/".length());
      if (!UUID_PATH.matcher(id).matches()) {
        return json(422, "{\"code\":601,\"message\":\"silenceID in path must be of type uuid: \\\"" + id + "\\\"\"}");
      }
      ObjectNode s = silences.get(id);
      if (s == null) {
        return new MockResponse.Builder().code(404).build();
      }
      if (method.equals("GET")) {
        return json(200, gettableSilence(s, now).toString());
      }
      if (method.equals("DELETE")) {
        String state = state(s, now);
        if (state.equals("pending")) {
          s.put("startsAt", now.toString());
        }
        if (!state.equals("expired")) {
          s.put("endsAt", now.toString());
          s.put("updatedAt", now.toString());
        }
        return new MockResponse.Builder().code(200).build();
      }
    }
    if (method.equals("POST") && path.equals("/api/v2/silences")) {
      return create(JSON.readTree(r.getBody().string(StandardCharsets.UTF_8)), now);
    }
    return json(404, "{\"code\":404,\"message\":\"path " + path + " was not found\"}");
  }

  private ObjectNode status() {
    ObjectNode s = F.objectNode();
    ObjectNode cluster = s.putObject("cluster");
    ArrayNode peers = cluster.putArray("peers");
    if (!clusterStatus.equals("disabled")) {
      cluster.put("name", "01JCLUSTERNAME");
      peers.addObject().put("name", "01JPEERA").put("address", "10.0.0.5:9094");
    }
    cluster.put("status", clusterStatus);
    s.putObject("config").put("original", CONFIG);
    s.put("uptime", "2026-11-20T08:00:00.000Z");
    s.putObject("versionInfo").put("branch", "HEAD").put("buildDate", "20261109-16:42:51")
        .put("buildUser", "root@builder").put("goVersion", "go1.27.3").put("revision", "8cf67a8e")
        .put("version", version);
    return s;
  }

  /** The alerts the request asks for, with their status now, as Alertmanager's alert filter reads its flags. */
  private List<ObjectNode> alerts(RecordedRequest r, List<String[]> filters, Instant now, boolean unprocessedParam) {
    boolean active = flag(r, "active");
    boolean silenced = flag(r, "silenced");
    boolean inhibited = flag(r, "inhibited");
    boolean unprocessed = !unprocessedParam || flag(r, "unprocessed");
    String receiver = r.getUrl().queryParameter("receiver");
    List<ObjectNode> out = new ArrayList<>();
    for (ObjectNode a : alerts) {
      ObjectNode g = gettableAlert(a, now);
      JsonNode status = g.path("status");
      String state = status.path("state").asString();
      if (!active && state.equals("active") || !silenced && !status.path("silencedBy").isEmpty()
          || !inhibited && !status.path("inhibitedBy").isEmpty() || !unprocessed && state.equals("unprocessed")) {
        continue;
      }
      boolean all = true;
      for (String[] f : filters) {
        all &= matches(f[1], f[2], a.path("labels").path(f[0]).asString(""));
      }
      if (receiver != null) {
        Pattern p = Pattern.compile("^(?:" + receiver + ")$");
        boolean any = false;
        for (JsonNode rc : a.path("receivers")) {
          any |= p.matcher(rc.path("name").asString("")).matches();
        }
        all &= any;
      }
      if (all) {
        out.add(g);
      }
    }
    return out;
  }

  /** Groups by alert name and receiver, as a route that groups by alertname gives them. */
  private static List<ObjectNode> groups(List<ObjectNode> alerts) {
    Map<String, ObjectNode> groups = new LinkedHashMap<>();
    for (ObjectNode a : alerts) {
      String name = a.path("labels").path("alertname").asString("");
      String receiver = a.path("receivers").path(0).path("name").asString("");
      ObjectNode g = groups.computeIfAbsent(name + "|" + receiver, k -> {
        ObjectNode n = F.objectNode();
        n.set("alerts", F.arrayNode());
        n.putObject("labels").put("alertname", name);
        n.putObject("receiver").put("name", receiver);
        n.putObject("routeLabels");
        return n;
      });
      ((ArrayNode) g.get("alerts")).add(a);
    }
    return new ArrayList<>(groups.values());
  }

  /** An alert as the API gives it: its status from the silences active now and its own inhibitions. */
  private ObjectNode gettableAlert(ObjectNode a, Instant now) {
    ObjectNode g = a.deepCopy();
    g.remove("inhibitedBy");
    g.remove("unprocessed");
    ArrayNode silencedBy = F.arrayNode();
    for (ObjectNode s : silences.values()) {
      if (state(s, now).equals("active") && silences(s, a.path("labels"))) {
        silencedBy.add(s.path("id").asString());
      }
    }
    ArrayNode inhibitedBy = a.path("inhibitedBy").isArray() ? (ArrayNode) a.get("inhibitedBy").deepCopy()
        : F.arrayNode();
    ObjectNode status = g.putObject("status");
    status.set("inhibitedBy", inhibitedBy);
    status.putArray("mutedBy");
    status.set("silencedBy", silencedBy);
    status.put("state", a.path("unprocessed").asBoolean(false) ? "unprocessed"
        : silencedBy.isEmpty() && inhibitedBy.isEmpty() ? "active" : "suppressed");
    return g;
  }

  /** A silence as the API gives it, its state from its times. */
  private static ObjectNode gettableSilence(ObjectNode s, Instant now) {
    ObjectNode g = F.objectNode();
    g.put("id", s.path("id").asString());
    g.putObject("status").put("state", state(s, now));
    g.put("updatedAt", s.path("updatedAt").asString());
    g.put("comment", s.path("comment").asString());
    g.put("createdBy", s.path("createdBy").asString());
    g.put("endsAt", s.path("endsAt").asString());
    g.set("matchers", s.path("matchers").deepCopy());
    g.put("startsAt", s.path("startsAt").asString());
    return g;
  }

  /** {@code POST /api/v2/silences} as Alertmanager takes it, its refusals included. */
  private MockResponse create(JsonNode body, Instant now) {
    if (!body.path("matchers").isArray() || body.path("matchers").isEmpty()) {
      return json(422, "{\"code\":612,\"message\":\"matchers in body should have at least 1 items\"}");
    }
    if (!body.has("comment")) {
      return json(422, "{\"code\":602,\"message\":\"comment in body is required\"}");
    }
    Instant start = Instant.parse(body.path("startsAt").asString());
    Instant end = Instant.parse(body.path("endsAt").asString());
    if (!start.isBefore(end)) {
      return json(400, "\"Failed to create silence: start time must be before end time\"");
    }
    if (end.isBefore(now)) {
      return json(400, "\"Failed to create silence: end time can't be in the past\"");
    }
    boolean allEmpty = true;
    for (JsonNode m : body.path("matchers")) {
      allEmpty &= m.path("isEqual").asBoolean(true) && matches(op(m), m.path("value").asString(), "");
    }
    if (allEmpty) {
      return json(400, "\"invalid silence: matcher set 0: at least one matcher must not match the empty string\"");
    }
    String id = UUID.randomUUID().toString();
    ObjectNode s = F.objectNode();
    s.put("id", id);
    s.set("matchers", body.path("matchers").deepCopy());
    s.put("startsAt", (start.isBefore(now) ? now : start).toString());
    s.put("endsAt", end.toString());
    s.put("createdBy", body.path("createdBy").asString());
    s.put("comment", body.path("comment").asString());
    s.put("updatedAt", now.toString());
    silences.put(id, s);
    return json(200, "{\"silenceID\":\"" + id + "\"}\n");
  }

  static String state(ObjectNode s, Instant now) {
    Instant start = Instant.parse(s.path("startsAt").asString());
    Instant end = Instant.parse(s.path("endsAt").asString());
    return now.isBefore(start) ? "pending" : now.isBefore(end) ? "active" : "expired";
  }

  /** Whether silence {@code s} matches an alert's labels: every matcher, a missing label being the empty value. */
  private static boolean silences(ObjectNode s, JsonNode labels) {
    for (JsonNode m : s.path("matchers")) {
      if (!matches(op(m), m.path("value").asString(), labels.path(m.path("name").asString()).asString(""))) {
        return false;
      }
    }
    return true;
  }

  private static String op(JsonNode m) {
    boolean regex = m.path("isRegex").asBoolean(false);
    return m.path("isEqual").asBoolean(true) ? (regex ? "=~" : "=") : (regex ? "!~" : "!=");
  }

  private static boolean matches(String op, String value, String actual) {
    return switch (op) {
      case "=" -> value.equals(actual);
      case "!=" -> !value.equals(actual);
      case "=~" -> Pattern.compile("^(?:" + value + ")$").matcher(actual).matches();
      default -> !Pattern.compile("^(?:" + value + ")$").matcher(actual).matches();
    };
  }

  /** Whether silence {@code s} has every filter exactly, as Alertmanager's silences filter reads it. */
  private static boolean silenceHas(ObjectNode s, List<String[]> filters) {
    for (String[] f : filters) {
      boolean found = false;
      for (JsonNode m : s.path("matchers")) {
        found |= m.path("name").asString().equals(f[0]) && op(m).equals(f[1])
            && m.path("value").asString().equals(f[2]);
      }
      if (!found) {
        return false;
      }
    }
    return true;
  }

  /** The request's filters as {name, operator, value}, {@code null} when one isn't a matcher. */
  private static List<String[]> filters(RecordedRequest r) {
    List<String[]> out = new ArrayList<>();
    for (String f : r.getUrl().queryParameterValues("filter")) {
      Matcher m = FILTER.matcher(f == null ? "" : f);
      if (!m.matches()) {
        return null;
      }
      out.add(new String[] {m.group(1), m.group(2), m.group(3).replace("\\\"", "\"").replace("\\\\", "\\")});
    }
    return out;
  }

  private static boolean flag(RecordedRequest r, String name) {
    String v = r.getUrl().queryParameter(name);
    return v == null || Boolean.parseBoolean(v);
  }

  static MockResponse json(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").body(body).build();
  }

  private boolean closed;

  @Override
  public synchronized void close() {
    if (!closed) {
      closed = true;
      server.close();
    }
  }
}
