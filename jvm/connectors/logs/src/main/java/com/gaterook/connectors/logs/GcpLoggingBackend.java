package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.GcpSpec;
import com.google.auth.oauth2.GoogleCredentials;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * GCP Cloud Logging over REST ({@code POST v2/entries:list}, report 07 §3.4): google-auth only for the token
 * (impersonation 900 s by default), the request itself on {@code java.net.http}. The projects or log views are the
 * connection's; the filter always adds the connection's scope filter with {@code AND}. Every request spends one of
 * the project's 60 {@code entries.list} calls per minute, which people share: the gateway takes its configured share
 * through {@code ExecContext.acquire} and never retries a {@code 429}.
 */
final class GcpLoggingBackend implements Backend {

  static final String LOGGING_READ = "https://www.googleapis.com/auth/logging.read";
  static final String PLATFORM_READ_ONLY = "https://www.googleapis.com/auth/cloud-platform.read-only";
  static final URI LOGGING = URI.create("https://logging.googleapis.com");
  static final URI RESOURCE_MANAGER = URI.create("https://cloudresourcemanager.googleapis.com");
  /** Pages per call: an empty page with a token means "keep looking", but each one costs quota. */
  static final int MAX_PAGES = 3;
  static final int MAX_PAGE_SIZE = 1_000;
  private static final JsonMapper JSON = JsonMapper.builder().build();
  /** Permissions Test connection asks about; the last four mean the account can change logs. */
  private static final List<String> PERMISSIONS = List.of("logging.logEntries.list",
      "logging.privateLogEntries.list", "logging.logEntries.create", "logging.logs.delete", "logging.buckets.update",
      "logging.sinks.update");

  private final Settings.Gcp s;
  private final Call call;

  GcpLoggingBackend(Settings.Gcp s, Call call) {
    this.s = s;
    this.call = call;
  }

  @Override
  public Page newest(String query, String source, long fromNs, long toNs, int want, String continuation)
      throws ConnectorException {
    return list(query, source, fromNs, toNs, want, continuation, "timestamp desc");
  }

  @Override
  public Page oldest(String query, String source, long fromNs, long toNs, int want) throws ConnectorException {
    return list(query, source, fromNs, toNs, want, null, "timestamp asc");
  }

  @Override
  public Duration pollEvery() {
    return Duration.ofSeconds(5);
  }

  @Override
  public Duration delay() {
    return Duration.ofSeconds(10);
  }

  /**
   * {@code (scope) AND (query) AND timestamp>="…" AND timestamp<="…"}: what goes to Cloud Logging, one part per line.
   * Comments are removed outside quoted values and expression boundaries are checked before grouping. Neither a
   * comment nor an unmatched quote or parenthesis can consume a clause the gateway adds. {@code AND} binds weakest
   * in this language (NOT, then OR, then AND), so no {@code OR} inside a part reaches past it.
   */
  static String filter(Settings.Gcp s, String query, long fromNs, long toNs) {
    List<String> parts = new ArrayList<>();
    String expression = filterExpression(s, query);
    if (!expression.isBlank()) parts.add(expression);
    parts.add("timestamp>=\"" + instant(fromNs) + "\"");
    parts.add("timestamp<=\"" + instant(toNs) + "\"");
    return String.join("\nAND ", parts);
  }

  /** The exact scope and query clauses, without time bounds supplied by a verified cursor at execution. */
  static String filterExpression(Settings.Gcp s, String query) {
    List<String> parts = new ArrayList<>();
    String scope = s.scopeFilter() == null ? "" : GcpLoggingFilter.expression(s.scopeFilter());
    String expression = GcpLoggingFilter.expression(query);
    if (!scope.isBlank()) parts.add("(" + scope + ")");
    if (!expression.isBlank()) parts.add("(" + expression + ")");
    return String.join("\nAND ", parts);
  }

  private Page list(String query, String source, long fromNs, long toNs, int want, String continuation,
      String orderBy) throws ConnectorException {
    List<String> resources = source != null ? List.of(source) : s.resourceNames();
    String filter = filter(s, query, fromNs, toNs);
    List<LogEntry> entries = new ArrayList<>();
    Paging paging = Paging.open(continuation, Math.min(MAX_PAGE_SIZE, Math.max(1, want)));
    String token = paging.token();
    int requests = 0;
    String partial = null;
    while (requests < MAX_PAGES) {
      if (!call.ctx().acquire(s.quotaKey(), s.quotaPerMinute())) {
        if (requests == 0) {
          throw ConnectorException.resourceError("GateRook's share of Cloud Logging reads for "
              + s.resourceNames().get(0) + " (" + s.quotaPerMinute() + " per minute) is used up. Try again in a "
              + "minute.", null);
        }
        partial = "partial";
        break;
      }
      ObjectNode body = JsonNodeFactory.instance.objectNode();
      ArrayNode names = body.putArray("resourceNames");
      resources.forEach(names::add);
      body.put("filter", filter);
      body.put("orderBy", orderBy);
      // Google requires the same request parameters when pageToken is present, even after a short page.
      body.put("pageSize", paging.pageSize());
      if (token != null) {
        body.put("pageToken", token);
      }
      JsonNode page = post(logging().resolve("/v2/entries:list"), body, "Cloud Logging");
      requests++;
      for (JsonNode e : page.path("entries")) {
        entries.add(entry(e));
      }
      token = page.path("nextPageToken").asString(null);
      if (token != null && token.isBlank()) {
        token = null;
      }
      if (entries.size() >= want || token == null) {
        break;
      }
      if (call.ctx().remaining().compareTo(Duration.ofSeconds(1)) < 0) {
        partial = "timeout";
        break;
      }
    }
    Page p = Page.of(entries, token != null || entries.size() >= want, paging.seal(token), Page.Stats.requests(requests));
    return partial == null ? p : p.withPartial(partial);
  }

  /** Stored inside the gateway's signed cursor, keeping pageSize stable if the next tool call changes limit. */
  private record Paging(String token, int pageSize) {
    private static final String PREFIX = "gcp1:";

    static Paging open(String continuation, int pageSize) throws ConnectorException {
      if (continuation == null || !continuation.startsWith(PREFIX)) return new Paging(continuation, pageSize);
      int separator = continuation.indexOf(':', PREFIX.length());
      try {
        if (separator < 0) throw new IllegalArgumentException();
        int savedSize = Integer.parseInt(continuation.substring(PREFIX.length(), separator));
        String token = continuation.substring(separator + 1);
        if (savedSize < 1 || savedSize > MAX_PAGE_SIZE || token.isBlank()) throw new IllegalArgumentException();
        return new Paging(token, savedSize);
      } catch (IllegalArgumentException e) {
        throw ConnectorException.badInput("The Cloud Logging cursor is invalid. Search again without cursor.");
      }
    }

    String seal(String nextToken) {
      return nextToken == null ? null : PREFIX + pageSize + ":" + nextToken;
    }
  }

  private LogEntry entry(JsonNode e) {
    long ns = nanos(e.path("timestamp").asString(null), e.path("receiveTimestamp").asString(null));
    Map<String, String> labels = new LinkedHashMap<>();
    e.at("/resource/labels").properties().forEach(l -> labels.put(l.getKey(), l.getValue().asString()));
    e.path("labels").properties().forEach(l -> labels.putIfAbsent(l.getKey(), l.getValue().asString()));
    String type = e.at("/resource/type").asString(null);
    if (type != null) {
      labels.put("resource_type", type);
    }
    String logName = e.path("logName").asString("");
    if (!logName.isEmpty()) {
      int slash = logName.lastIndexOf('/');
      labels.put("log", URLDecoder.decode(logName.substring(slash + 1), StandardCharsets.UTF_8));
    }
    String trace = e.path("trace").asString(null);
    if (trace != null) {
      labels.put("trace", trace);
    }
    String message;
    ObjectNode fields = null;
    if (e.path("textPayload").isString()) {
      message = e.path("textPayload").asString();
    } else if (e.path("jsonPayload").isObject()) {
      fields = (ObjectNode) e.path("jsonPayload");
      JsonNode m = fields.get("message");
      message = m != null && m.isString() ? m.asString() : fields.toString();
    } else if (e.path("protoPayload").isObject()) {
      fields = (ObjectNode) e.path("protoPayload");
      message = (fields.path("methodName").asString("") + " " + fields.path("resourceName").asString("") + " by "
          + fields.at("/authenticationInfo/principalEmail").asString("unknown")).strip();
    } else {
      message = "";
    }
    String insertId = e.path("insertId").asString(null);
    String id = insertId != null ? insertId : LogEntry.hashId(Long.toString(ns), logName, message);
    LogEntry entry = LogEntry.of(ns, Severity.of(e.path("severity").asString(null)), message, labels, fields, id,
        call.maxChars());
    // insertId is unique only within a project at a timestamp. Different projects can reuse it in the same page.
    int logs = logName.indexOf("/logs/");
    String namespace = logs < 0 ? logName : logName.substring(0, logs);
    return namespace.isEmpty() ? entry : entry.withCursorNamespace(namespace);
  }

  static long nanos(String timestamp, String fallback) {
    String t = timestamp != null ? timestamp : fallback;
    if (t == null) {
      return 0;
    }
    Instant i;
    try {
      i = Instant.parse(t);
    } catch (DateTimeParseException e) {
      i = OffsetDateTime.parse(t).toInstant();
    }
    return Math.addExact(Math.multiplyExact(i.getEpochSecond(), 1_000_000_000L), i.getNano());
  }

  static String instant(long ns) {
    return Instant.ofEpochSecond(Math.floorDiv(ns, 1_000_000_000L), Math.floorMod(ns, 1_000_000_000L)).toString();
  }

  // ── Test, health, describe ──────────────────────────────────────────────────────────────────────────────────

  @Override
  public TestResult test() {
    Probe probe = new Probe(call.ctx());
    List<TestResult.Hint> hints = new ArrayList<>();
    String identity = s.credentials().identity();
    long dataMs;
    TestResult.Level level = TestResult.Level.UNKNOWN;
    List<String> admin = new ArrayList<>();
    try {
      probe.step("token", () -> {
        headers(logging(), List.of(LOGGING_READ));
        return s.credentials().impersonate() != null ? "impersonating " + s.credentials().impersonate()
            + " for " + s.credentials().lifetimeSeconds() / 60 + " min" : identity;
      });
      long started = System.nanoTime();
      JsonNode newest = probe.step("read", () -> {
        if (!call.ctx().acquire(s.quotaKey(), s.quotaPerMinute())) {
          throw ConnectorException.resourceError("GateRook's share of Cloud Logging reads is used up. Test again "
              + "in a minute.", null);
        }
        long now = call.ctx().clock().instant().toEpochMilli() * 1_000_000L;
        ObjectNode body = JsonNodeFactory.instance.objectNode();
        ArrayNode names = body.putArray("resourceNames");
        s.resourceNames().forEach(names::add);
        body.put("filter", filter(s, "", now - Duration.ofHours(1).toNanos(), now));
        body.put("orderBy", "timestamp desc");
        body.put("pageSize", 1);
        return post(logging().resolve("/v2/entries:list"), body, "Cloud Logging");
      }, r -> r.path("entries").isEmpty() ? "no entries in the last hour"
          : "newest entry " + age(r.path("entries").get(0)));
      dataMs = (System.nanoTime() - started) / 1_000_000;
      if (newest.path("entries").isEmpty()) {
        hints.add(new TestResult.Hint(TestResult.Severity.INFO, "logs.empty", "/scopeFilter",
            "No logs in the last hour. Check the projects and the scope filter."));
      }
      for (String resource : s.resourceNames()) {
        if (!resource.startsWith("projects/") || resource.contains("/locations/")) {
          continue;
        }
        String project = resource.substring("projects/".length());
        JsonNode granted = probe.optional("permissions on " + project, () -> {
          ObjectNode body = JsonNodeFactory.instance.objectNode();
          ArrayNode p = body.putArray("permissions");
          PERMISSIONS.forEach(p::add);
          return post(resourceManager().resolve("/v3/projects/" + project + ":testIamPermissions"), body,
              PLATFORM_READ_ONLY, "Cloud Resource Manager");
        }, r -> r.path("permissions").size() + " of " + PERMISSIONS.size() + " permissions");
        if (granted == null) {
          continue;
        }
        List<String> have = new ArrayList<>();
        granted.path("permissions").forEach(p -> have.add(p.asString()));
        level = level == TestResult.Level.WRITE ? level : TestResult.Level.READ;
        List<String> writes = have.stream().filter(p -> !p.endsWith(".list")).toList();
        if (!writes.isEmpty()) {
          level = TestResult.Level.WRITE;
          admin.addAll(writes);
          hints.add(new TestResult.Hint(call.cfg().env() == Env.PROD ? TestResult.Severity.WARNING
              : TestResult.Severity.INFO, "logs.can-write", "/credentials",
              "This account can write or delete logs in " + project + " (" + String.join(", ", writes)
                  + "). Use roles/logging.viewer for prod."));
        }
        if (have.contains("logging.privateLogEntries.list")) {
          hints.add(new TestResult.Hint(TestResult.Severity.INFO, "logs.private-logs", null,
              "Can read Data Access audit logs in " + project + "."));
        }
      }
    } catch (ConnectorException e) {
      return probe.failure(e);
    }
    if (s.credentials().source() == GcpSpec.Source.SERVICE_ACCOUNT_KEY && s.credentials().impersonate() == null
        && call.cfg().env() == Env.PROD) {
      hints.add(new TestResult.Hint(TestResult.Severity.WARNING, "logs.long-lived-key", "/credentials/impersonate",
          "Use impersonation on prod: a stored key doesn't expire, a borrowed token lasts 15 min."));
    }
    TestResult result = TestResult.success(dataMs, "Cloud Logging API v2", identity,
        new TestResult.Permissions(level, "Reads " + String.join(", ", s.resourceNames()),
            level == TestResult.Level.WRITE ? "Can write or delete logs" : level == TestResult.Level.READ ? "None"
                : "Unknown", List.copyOf(admin), null))
        .withChecks(probe.checks())
        .withMetadata(JsonNodeFactory.instance.objectNode().put("serverVersion", "Cloud Logging"));
    for (TestResult.Hint h : hints) {
      result = result.withHint(h);
    }
    return result;
  }

  @Override
  public HealthResult health() {
    // A token is enough: reading entries would spend the project's shared quota every few minutes.
    long started = System.nanoTime();
    try {
      headers(logging(), List.of(LOGGING_READ));
      return HealthResult.healthy((System.nanoTime() - started) / 1_000_000);
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    }
  }

  @Override
  public ObjectNode describe(String object) {
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    ArrayNode names = out.putArray("resourceNames");
    s.resourceNames().forEach(names::add);
    if (s.scopeFilter() != null) {
      out.put("scopeFilter", s.scopeFilter());
    }
    out.put("quotaPerMinute", s.quotaPerMinute());
    ArrayNode examples = out.putArray("examples");
    examples.add("severity>=ERROR");
    examples.add("resource.type=\"k8s_container\" AND resource.labels.namespace_name=\"app\"");
    examples.add("jsonPayload.message:\"timeout\"");
    return out;
  }

  // ── Discovery ───────────────────────────────────────────────────────────────────────────────────────────────

  /** Entries a names call samples, and a values call. One {@code entries.list} request each. */
  static final int SAMPLE_NAMES = 100;
  static final int SAMPLE_VALUES = 300;
  /** Resources whose log names one call lists with {@code logs.list}, one request each. */
  static final int MAX_LOG_LISTS = 5;
  /** Distinct names one sample collects, whatever its entries hold. */
  private static final int MAX_SAMPLED_NAMES = 5_000;
  /** Fields every entry has: a presence test would only cost filter length. */
  private static final Set<String> ALWAYS = Set.of("severity", "logName", "resource.type", "insertId", "timestamp",
      "receiveTimestamp");
  /** Top-level fields whose own keys are what a filter names: {@code httpRequest.status}. */
  private static final Set<String> NESTED = Set.of("jsonPayload", "protoPayload", "httpRequest", "operation",
      "sourceLocation", "split");

  /**
   * Log names ({@code logs.list}, complete) of the projects, folders, organizations and billing accounts the call
   * reads, and from the newest {@value #SAMPLE_NAMES} entries of the range (with the connection's scope filter) the
   * resource types, the resource's and the entry's label keys and the payload's keys, which the API doesn't list.
   * With a scope filter or a log view, log names come from the sample too: a project's whole list would name logs
   * outside the scope.
   */
  @Override
  public Discovered fields(Discovery d) throws ConnectorException {
    List<String> resources = d.source() != null ? List.of(d.source()) : s.resourceNames();
    List<String> notes = new ArrayList<>();
    Map<String, Discovered.Item> listed = new LinkedHashMap<>();
    int requests = 0;
    boolean more = false;
    boolean logsListed = s.scopeFilter() == null && resources.size() <= MAX_LOG_LISTS
        && resources.stream().noneMatch(r -> r.contains("/locations/"));
    if (logsListed) {
      try {
        for (String resource : resources) {
          JsonNode page = get("/v2/" + resource + "/logs?pageSize=1000", "Cloud Logging");
          requests++;
          for (JsonNode name : page.path("logNames")) {
            String id = logId(name.asString(""));
            if (!id.isEmpty()) {
              listed.putIfAbsent(id, Discovered.Item.of(id, "log"));
            }
          }
          more |= !page.path("nextPageToken").asString("").isEmpty();
        }
      } catch (ConnectorException e) {
        logsListed = false;
        listed.clear();
        notes.add("Listing log names was refused (" + e.getMessage() + "); they come from the sample.");
      }
    } else {
      notes.add(s.scopeFilter() != null ? "Log names come from the sample: the connection's scope filter keeps the "
          + "whole list out of reach." : "Log names come from the sample.");
    }
    Sample sample = sample("", resources, Search.nanos(d.from()), Search.nanos(d.to()), SAMPLE_NAMES);
    requests++;
    Map<String, long[]> seen = new LinkedHashMap<>();
    Map<String, String> kinds = new HashMap<>();
    for (JsonNode e : sample.entries()) {
      Set<String> names = new LinkedHashSet<>();
      collect(e, names, kinds, logsListed);
      for (String name : names) {
        if (seen.containsKey(name) || seen.size() < MAX_SAMPLED_NAMES) {
          seen.computeIfAbsent(name, k -> new long[1])[0]++;
        } else {
          more = true;
        }
      }
    }
    List<Discovered.Item> items = new ArrayList<>(listed.values());
    List<Map.Entry<String, long[]>> counted = new ArrayList<>(seen.entrySet());
    counted.sort(Comparator.comparing((Map.Entry<String, long[]> x) -> order(kinds.get(x.getKey())))
        .thenComparing(x -> -x.getValue()[0]).thenComparing(Map.Entry::getKey));
    for (Map.Entry<String, long[]> x : counted) {
      items.add(Discovered.Item.counted(x.getKey(), kinds.get(x.getKey()), x.getValue()[0]));
    }
    notes.add("Cloud Logging's API doesn't list label or payload keys: resource types, labels and fields come from "
        + "the newest " + sample.entries().size() + " entries of the range, counted by the entries that have them. "
        + "Filter a log with log_id(\"<log>\").");
    return new Discovered(items, more, null, null, true, sample.entries().size(), Page.Stats.requests(requests),
        notes);
  }

  /**
   * The values of one field in the newest {@value #SAMPLE_VALUES} entries of the range that have it (with the
   * connection's scope filter), counted: a sample, which the answer says, not a count over the whole range. The field
   * path is validated and quoted ({@link GcpLoggingFilter#path}); the presence test is the only clause it adds.
   */
  @Override
  public Discovered values(Discovery d) throws ConnectorException {
    GcpLoggingFilter.FieldPath path = GcpLoggingFilter.path(d.field());
    List<String> resources = d.source() != null ? List.of(d.source()) : s.resourceNames();
    Sample sample = sample(presence(path), resources, Search.nanos(d.from()), Search.nanos(d.to()), SAMPLE_VALUES);
    Map<String, long[]> counts = new HashMap<>();
    for (JsonNode e : sample.entries()) {
      JsonNode v = path.in(e);
      if (v.isMissingNode() || v.isNull()) {
        continue;
      }
      String text = v.isValueNode() ? v.asString() : v.toString();
      counts.computeIfAbsent(text, k -> new long[1])[0]++;
    }
    List<Map.Entry<String, long[]>> sorted = new ArrayList<>(counts.entrySet());
    sorted.sort(Comparator.comparing((Map.Entry<String, long[]> x) -> -x.getValue()[0])
        .thenComparing(Map.Entry::getKey));
    List<Discovered.Item> items = new ArrayList<>();
    sorted.forEach(x -> items.add(Discovered.Item.counted(x.getKey(), "value", x.getValue()[0])));
    String note = "Counts are of the newest " + sample.entries().size() + " entries of the range that have "
        + path.filter() + " (a sample, not the whole range)" + (sample.more() ? "; older entries weren't read." : ".");
    return new Discovered(items, false, null, null, true, sample.entries().size(), Page.Stats.requests(1),
        List.of(note));
  }

  /** The clause that keeps the entries that have the field; none for a field every entry has. */
  static String presence(GcpLoggingFilter.FieldPath path) {
    String filter = path.filter();
    return ALWAYS.contains(filter) ? "" : filter + ":*";
  }

  /** The newest entries of one request, and whether the range holds more. */
  private record Sample(List<JsonNode> entries, boolean more) {}

  /** One {@code entries.list} request: the connection's scope filter, {@code expression}, the range, newest first. */
  private Sample sample(String expression, List<String> resources, long fromNs, long toNs, int size)
      throws ConnectorException {
    if (!call.ctx().acquire(s.quotaKey(), s.quotaPerMinute())) {
      throw ConnectorException.resourceError("GateRook's share of Cloud Logging reads for " + s.resourceNames().get(0)
          + " (" + s.quotaPerMinute() + " per minute) is used up. Try again in a minute.", null);
    }
    ObjectNode body = JsonNodeFactory.instance.objectNode();
    ArrayNode names = body.putArray("resourceNames");
    resources.forEach(names::add);
    body.put("filter", filter(s, expression, fromNs, toNs));
    body.put("orderBy", "timestamp desc");
    body.put("pageSize", size);
    JsonNode page = post(logging().resolve("/v2/entries:list"), body, "Cloud Logging");
    List<JsonNode> entries = new ArrayList<>();
    page.path("entries").forEach(entries::add);
    return new Sample(entries, !page.path("nextPageToken").asString("").isEmpty());
  }

  /** The names one entry has, as a filter writes them, each with its kind. */
  private static void collect(JsonNode e, Set<String> names, Map<String, String> kinds,
      boolean logsListed) {
    for (var top : e.properties()) {
      String key = top.getKey();
      JsonNode value = top.getValue();
      switch (key) {
        case "resource" -> {
          if (value.path("type").isString()) {
            add(names, kinds, value.path("type").asString(), "resourceType");
          }
          value.path("labels").propertyNames().forEach(k -> add(names, kinds, "resource.labels." + segment(k),
              "label"));
        }
        case "labels" -> value.propertyNames().forEach(k -> add(names, kinds, "labels." + segment(k), "label"));
        case "logName" -> {
          if (!logsListed && !logId(value.asString("")).isEmpty()) {
            add(names, kinds, logId(value.asString("")), "log");
          }
        }
        case "timestamp", "receiveTimestamp", "insertId" -> { }
        default -> {
          if (NESTED.contains(key) && value.isObject()) {
            value.propertyNames().forEach(k -> add(names, kinds, key + "." + segment(k), "field"));
          } else {
            add(names, kinds, key, "field");
          }
        }
      }
    }
  }

  private static void add(Set<String> names, Map<String, String> kinds, String name,
      String kind) {
    names.add(name);
    kinds.putIfAbsent(name, kind);
  }

  /** A key as a segment of a filter's field path: quoted unless it is letters, digits and underscores. */
  private static String segment(String key) {
    return new GcpLoggingFilter.FieldPath(List.of("x", key)).filter().substring(2);
  }

  /** Logs, resource types, labels, then fields. */
  private static int order(String kind) {
    return switch (kind == null ? "" : kind) {
      case "log" -> 0;
      case "resourceType" -> 1;
      case "label" -> 2;
      default -> 3;
    };
  }

  /** {@code projects/p/logs/cloudaudit.googleapis.com%2Factivity} → {@code cloudaudit.googleapis.com/activity}. */
  static String logId(String logName) {
    int at = logName.indexOf("/logs/");
    if (at < 0) {
      return "";
    }
    try {
      return URLDecoder.decode(logName.substring(at + "/logs/".length()), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException e) {
      return logName.substring(at + "/logs/".length());
    }
  }

  // ── HTTP ────────────────────────────────────────────────────────────────────────────────────────────────────

  private URI logging() {
    URI test = call.cloud().endpoints().service("gcp.logging");
    return test != null ? test : LOGGING;
  }

  private URI resourceManager() {
    URI test = call.cloud().endpoints().service("gcp.cloudresourcemanager");
    return test != null ? test : RESOURCE_MANAGER;
  }

  private Map<String, List<String>> headers(URI uri, List<String> scopes) throws ConnectorException {
    GoogleCredentials credentials = call.cloud().gcp(owner(), s.credentials(), scopes, call.secrets());
    return CloudCredentials.requestMetadata(credentials, uri, call.ctx()::taint);
  }

  private CloudCredentials.Owner owner() {
    return new CloudCredentials.Owner(call.cfg().id(), call.cfg().version(), call.cfg().name());
  }

  private JsonNode post(URI uri, ObjectNode body, String what) throws ConnectorException {
    return post(uri, body, LOGGING_READ, what);
  }

  private JsonNode post(URI uri, ObjectNode body, String scope, String what) throws ConnectorException {
    HttpRequest.Builder b = HttpRequest.newBuilder(uri).header("Content-Type", "application/json")
        .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofString(body.toString()));
    for (Map.Entry<String, List<String>> h : headers(uri, List.of(scope)).entrySet()) {
      for (String v : h.getValue()) {
        b.header(h.getKey(), v);
      }
    }
    return answer(Http.send(call.clients().google(), b, call.ctx(), what), what);
  }

  /**
   * A read of the Logging API ({@code /v2/projects/<id>/locations/-/buckets}) with the connection's read token: the
   * setup helpers' list of log buckets and views.
   */
  JsonNode get(String pathAndQuery, String what) throws ConnectorException {
    URI uri = logging().resolve(pathAndQuery);
    HttpRequest.Builder b = HttpRequest.newBuilder(uri).header("Accept", "application/json").GET();
    for (Map.Entry<String, List<String>> h : headers(uri, List.of(LOGGING_READ)).entrySet()) {
      for (String v : h.getValue()) {
        b.header(h.getKey(), v);
      }
    }
    return answer(Http.send(call.clients().google(), b, call.ctx(), what), what);
  }

  private JsonNode answer(Http.Response r, String what) throws ConnectorException {
    JsonNode tree;
    try {
      tree = JSON.readTree(r.body().isBlank() ? "{}" : r.body());
    } catch (JacksonException e) {
      throw ConnectorException.resourceError(what + " answered " + r.status() + " with something that isn't JSON: "
          + Http.excerpt(r.body()), null);
    }
    if (!r.ok()) {
      throw error(r.status(), tree, what);
    }
    return tree;
  }

  private ConnectorException error(int status, JsonNode tree, String what) {
    String message = Http.excerpt(tree.at("/error/message").asString(""));
    String code = tree.at("/error/status").asString("");
    return switch (status) {
      case 400 -> ConnectorException.badInput(what + " refused the filter: " + message);
      case 401 -> ConnectorException.unavailable(what + " refused the token: " + message
          + ". Sign in again with gcloud auth application-default login, then test again.", null);
      case 403 -> ConnectorException.resourceError(what + " denied access: " + message + ". Grant roles/logging.viewer"
          + " on the project (or roles/logging.viewAccessor on the log view) to " + s.credentials().identity()
          + ".", null);
      case 404 -> ConnectorException.resourceError(what + ": " + message + ". Check the resource names.", null);
      case 429 -> ConnectorException.resourceError("Cloud Logging's read quota for this project is used up ("
          + code + "): it allows 60 reads per minute, shared with people and other tools. Try again in a minute.",
          null);
      default -> status >= 500 ? ConnectorException.unavailable(what + " failed (" + status + "): " + message, null)
          : ConnectorException.resourceError(what + " answered " + status + ": " + message, null);
    };
  }

  private String age(JsonNode entry) {
    long ns = nanos(entry.path("timestamp").asString(null), entry.path("receiveTimestamp").asString(null));
    long seconds = Math.max(0, call.ctx().clock().instant().getEpochSecond() - ns / 1_000_000_000L);
    return seconds < 120 ? seconds + " s ago" : seconds / 60 + " min ago";
  }
}
