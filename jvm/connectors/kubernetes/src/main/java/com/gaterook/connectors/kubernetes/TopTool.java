package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.Top;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code k8s_top}: what {@code kubectl top} shows — the CPU and memory pods and nodes use now, from the metrics API
 * ({@code metrics.k8s.io}, which metrics-server serves) — as numbers: millicores and bytes. Pods come with their
 * requests and limits, nodes with what they can allocate, when those answer within a share of the call's time: the
 * usage always gets its answer.
 *
 * <p>As for {@code k8s_get}, a listing across namespaces asks each allowed namespace on its own, or the whole
 * collection when the policy allows every namespace. A cluster without the metrics API is told so in a sentence.
 */
final class TopTool {

  static final String METRICS = "apis/metrics.k8s.io/v1beta1";
  static final String NO_METRICS = "metrics-server is not installed or not ready";

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
  /** At most this much of the call's time for each read of requests, limits or allocatable resources. */
  private static final Duration EXTRA_READ = Duration.ofSeconds(2);
  /** Requests and limits are read one namespace at a time, for at most this many namespaces of the answer. */
  private static final int EXTRA_NAMESPACES = 5;
  private static final int EXTRA_LIMIT = 500;

  private TopTool() {}

  /** The policy's {@code listMax} was checked by {@code classify}; the call's row limit cuts here. */
  static ToolResult run(Top plan, K8sApi api, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    boolean pods = plan.kind().namespaced();
    List<String> notes = new ArrayList<>();
    List<ObjectNode> rows = new ArrayList<>();
    for (JsonNode item : metrics(plan, api, ctx, notes)) {
      JsonNode meta = item.path("metadata");
      if (!pods) {
        rows.add(row(null, meta.path("name").asString(""), null, Quantities.millicores(item.path("usage")
            .path("cpu").asString(null)), Quantities.bytes(item.path("usage").path("memory").asString(null))));
        continue;
      }
      String ns = meta.path("namespace").asString(null);
      String name = meta.path("name").asString("");
      Long cpu = 0L;
      Long memory = 0L;
      for (JsonNode c : item.path("containers")) {
        Long cc = Quantities.millicores(c.path("usage").path("cpu").asString(null));
        Long cm = Quantities.bytes(c.path("usage").path("memory").asString(null));
        if (plan.containers()) {
          rows.add(row(ns, name, c.path("name").asString(""), cc, cm));
        }
        cpu = cc == null || cpu == null ? null : cpu + cc;
        memory = cm == null || memory == null ? null : memory + cm;
      }
      if (!plan.containers()) {
        rows.add(row(ns, name, null, cpu, memory));
      }
    }
    rows.sort(order(plan.sortBy()));
    int total = rows.size();
    int limit = Math.max(1, Math.min(plan.limit(), Math.max(1, ctx.limits().maxRows())));
    List<ObjectNode> shown = rows.subList(0, Math.min(limit, total));
    if (pods) {
      requests(plan, shown, api, ctx, notes);
    } else {
      allocatable(plan, shown, api, ctx, notes);
    }
    ObjectNode out = NODES.objectNode();
    out.put("connection", cfg.name());
    out.put("kind", plan.kind().plural());
    out.put("namespace", pods && !plan.allNamespaces() ? plan.namespaces().get(0) : null);
    out.put("sortBy", plan.sortBy());
    ArrayNode list = out.putArray("rows");
    shown.forEach(list::add);
    out.put("total", total);
    out.put("truncated", shown.size() < total);
    if (!notes.isEmpty()) {
      ArrayNode n = out.putArray("notes");
      notes.forEach(n::add);
    }
    ToolResult result = ToolResult.json(out, text(plan, cfg, shown, total, notes));
    return shown.size() < total ? result.truncated("row_limit") : result;
  }

  // ── the metrics API ─────────────────────────────────────────────────────────────────────────────────────────

  private static List<JsonNode> metrics(Top plan, K8sApi api, ExecContext ctx, List<String> notes)
      throws ConnectorException {
    String resource = plan.kind().plural();
    if (plan.name() != null) {
      String ns = plan.kind().namespaced() ? plan.namespaces().get(0) : null;
      String what = plan.kind().display(plan.name()) + (ns == null ? "" : " in " + ns);
      try {
        return List.of(api.get(METRICS + where(ns) + "/" + resource + "/" + K8sApi.segment(plan.name()),
            K8sApi.query(), K8sApi.ACCEPT_JSON, ctx));
      } catch (StatusException e) {
        if (missing(e)) {
          throw noMetrics(e);
        }
        if (e.code == 404) {
          throw ConnectorException.resourceError(what + " has no metrics: it doesn't exist, isn't running, or "
              + "metrics-server hasn't measured it yet.", null);
        }
        throw K8sErrors.of(e, "the metrics of " + what);
      }
    }
    List<JsonNode> out = new ArrayList<>();
    for (String ns : scope(plan)) {
      JsonNode answer;
      try {
        answer = api.get(METRICS + where(ns) + "/" + resource, K8sApi.query().put("labelSelector",
            plan.labelSelector()), K8sApi.ACCEPT_JSON, ctx);
      } catch (StatusException e) {
        if (e.code == 404 || missing(e)) {
          throw noMetrics(e);
        }
        if (plan.allNamespaces() && ns != null && e.code == 403) {
          notes.add("Skipped " + ns + ": forbidden by RBAC.");
          continue;
        }
        throw K8sErrors.of(e, "the metrics of " + resource + (ns == null ? "" : " in " + ns));
      }
      answer.path("items").forEach(out::add);
    }
    return out;
  }

  /**
   * The namespaces to ask: {@code [null]} (the whole collection) for nodes, and for pods across every namespace
   * ({@link K8sPolicy#ALL}); otherwise each one on its own.
   */
  private static List<String> scope(Top plan) throws ConnectorException {
    if (!plan.kind().namespaced() || everyNamespace(plan)) {
      return java.util.Collections.singletonList(null);
    }
    if (plan.namespaces().isEmpty()) {
      throw ConnectorException.denied("No namespace is allowed for pods on this connection.");
    }
    return plan.namespaces();
  }

  private static boolean everyNamespace(Top plan) {
    return plan.allNamespaces() && plan.namespaces().equals(List.of(K8sPolicy.ALL));
  }

  private static String where(String ns) {
    return ns == null ? "" : "/namespaces/" + K8sApi.segment(ns);
  }

  /**
   * The API group isn't served (the generic 404 of a path nobody serves), or its server doesn't answer (503 of an
   * aggregated API whose service is down).
   */
  private static boolean missing(StatusException e) {
    return e.code == 503 || e.code == 404 && e.getMessage() != null
        && e.getMessage().contains("could not find the requested resource");
  }

  private static ConnectorException noMetrics(StatusException e) {
    return ConnectorException.resourceError(NO_METRICS + ": the cluster doesn't serve metrics.k8s.io (HTTP " + e.code
        + "). Install metrics-server, or wait until it is ready, then call k8s_top again.", null);
  }

  // ── requests, limits, allocatable ───────────────────────────────────────────────────────────────────────────

  /** The pods' requests and limits beside their usage, from a list of the pods per namespace of the answer. */
  private static void requests(Top plan, List<ObjectNode> rows, K8sApi api, ExecContext ctx, List<String> notes) {
    if (rows.isEmpty()) {
      return;
    }
    Map<String, JsonNode> pods = new HashMap<>();
    try {
      if (plan.name() != null) {
        String ns = plan.namespaces().get(0);
        Duration budget = budget(ctx);
        if (budget == null) {
          notes.add("Requests and limits: not read, no time was left.");
          return;
        }
        JsonNode pod = api.get("api/v1/namespaces/" + K8sApi.segment(ns) + "/pods/" + K8sApi.segment(plan.name()),
            K8sApi.query(), K8sApi.ACCEPT_JSON, ctx, budget);
        pods.put(ns + "/" + plan.name(), pod);
      } else {
        Set<String> namespaces = new LinkedHashSet<>();
        rows.forEach(r -> namespaces.add(r.path("namespace").asString("")));
        List<String> lists = everyNamespace(plan) && namespaces.size() > 1 ? java.util.Collections.singletonList(null)
            : new ArrayList<>(namespaces);
        if (lists.size() > EXTRA_NAMESPACES) {
          notes.add("Requests and limits: not read for pods of more than " + EXTRA_NAMESPACES + " namespaces.");
          return;
        }
        for (String ns : lists) {
          Duration budget = budget(ctx);
          if (budget == null) {
            notes.add("Requests and limits: not read for every pod, no time was left.");
            break;
          }
          JsonNode list = api.get(ns == null ? "api/v1/pods" : "api/v1/namespaces/" + K8sApi.segment(ns) + "/pods",
              K8sApi.query().put("labelSelector", plan.labelSelector()).put("limit", EXTRA_LIMIT), K8sApi.ACCEPT_JSON,
              ctx, budget);
          for (JsonNode p : list.path("items")) {
            JsonNode meta = p.path("metadata");
            pods.put(meta.path("namespace").asString("") + "/" + meta.path("name").asString(""), p);
          }
          if (!list.path("metadata").path("continue").asString("").isEmpty()) {
            notes.add("Requests and limits: read for the first " + EXTRA_LIMIT + " pods" + (ns == null ? ""
                : " of " + ns) + " only.");
          }
        }
      }
    } catch (StatusException e) {
      notes.add("Requests and limits: not read (" + (e.code == 403 ? "forbidden by RBAC" : "HTTP " + e.code) + ").");
    } catch (ConnectorException e) {
      notes.add("Requests and limits: not read (no answer in time).");
    }
    for (ObjectNode row : rows) {
      JsonNode pod = pods.get(row.path("namespace").asString("") + "/" + row.path("name").asString(""));
      if (pod != null) {
        resources(row, pod.path("spec"), row.path("container").asString(null));
      }
    }
  }

  /**
   * One row's requests and limits: its container's, or the pod's — its own pod-level resources when it sets them,
   * else the sum over its containers and sidecars (init containers that keep running). A limit any of them leaves out
   * makes the pod's limit {@code null}: it has none.
   */
  static void resources(ObjectNode row, JsonNode spec, String container) {
    List<JsonNode> counted = new ArrayList<>();
    for (JsonNode c : spec.path("containers")) {
      if (container == null || container.equals(c.path("name").asString())) {
        counted.add(c);
      }
    }
    for (JsonNode c : spec.path("initContainers")) {
      if ("Always".equals(c.path("restartPolicy").asString()) && (container == null
          || container.equals(c.path("name").asString()))) {
        counted.add(c);
      }
    }
    JsonNode own = spec.path("resources");
    boolean podLevel = container == null && (own.path("requests").isObject() || own.path("limits").isObject());
    for (String which : new String[] {"requests", "limits"}) {
      boolean limits = which.equals("limits");
      String suffix = limits ? "Limit" : "Request";
      row.put("cpu" + suffix + "Millicores", podLevel ? podLevel(own, which, "cpu")
          : sum(counted, which, "cpu", limits));
      row.put("memory" + suffix + "Bytes", podLevel ? podLevel(own, which, "memory")
          : sum(counted, which, "memory", limits));
    }
  }

  private static Long podLevel(JsonNode resources, String which, String resource) {
    String q = resources.path(which).path(resource).asString(null);
    return resource.equals("cpu") ? Quantities.millicores(q) : Quantities.bytes(q);
  }

  /** @param all whether every container must set it (a limit) or the ones that do add up (a request) */
  private static Long sum(List<JsonNode> containers, String which, String resource, boolean all) {
    long total = 0;
    boolean any = false;
    for (JsonNode c : containers) {
      String q = c.path("resources").path(which).path(resource).asString(null);
      Long v = resource.equals("cpu") ? Quantities.millicores(q) : Quantities.bytes(q);
      if (v == null) {
        if (all) {
          return null;
        }
        continue;
      }
      total += v;
      any = true;
    }
    return any ? total : null;
  }

  /** The nodes' allocatable CPU and memory, and how much of it the usage is, as kubectl top node shows it. */
  private static void allocatable(Top plan, List<ObjectNode> rows, K8sApi api, ExecContext ctx,
      List<String> notes) {
    if (rows.isEmpty()) {
      return;
    }
    Duration budget = budget(ctx);
    if (budget == null) {
      notes.add("Allocatable resources: not read, no time was left.");
      return;
    }
    Map<String, JsonNode> nodes = new HashMap<>();
    try {
      if (plan.name() != null) {
        JsonNode n = api.get("api/v1/nodes/" + K8sApi.segment(plan.name()), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx,
            budget);
        nodes.put(plan.name(), n);
      } else {
        JsonNode list = api.get("api/v1/nodes", K8sApi.query().put("labelSelector", plan.labelSelector())
            .put("limit", EXTRA_LIMIT), K8sApi.ACCEPT_JSON, ctx, budget);
        list.path("items").forEach(n -> nodes.put(n.path("metadata").path("name").asString(""), n));
      }
    } catch (StatusException e) {
      notes.add("Allocatable resources: not read (" + (e.code == 403 ? "forbidden by RBAC" : "HTTP " + e.code)
          + ").");
    } catch (ConnectorException e) {
      notes.add("Allocatable resources: not read (no answer in time).");
    }
    for (ObjectNode row : rows) {
      JsonNode alloc = nodes.getOrDefault(row.path("name").asString(""), NODES.objectNode()).path("status")
          .path("allocatable");
      Long cpu = Quantities.millicores(alloc.path("cpu").asString(null));
      Long memory = Quantities.bytes(alloc.path("memory").asString(null));
      row.put("cpuAllocatableMillicores", cpu);
      row.put("memoryAllocatableBytes", memory);
      row.put("cpuPercent", percent(row.path("cpuMillicores"), cpu));
      row.put("memoryPercent", percent(row.path("memoryBytes"), memory));
    }
  }

  private static Long percent(JsonNode used, Long of) {
    return used.isIntegralNumber() && of != null && of > 0 ? used.asLong() * 100 / of : null;
  }

  /** Half of what is left of the call, at most {@link #EXTRA_READ}; {@code null} when that is too little. */
  private static Duration budget(ExecContext ctx) {
    Duration share = ctx.remaining().dividedBy(2);
    if (share.toMillis() < 200) {
      return null;
    }
    return share.compareTo(EXTRA_READ) < 0 ? share : EXTRA_READ;
  }

  // ── rows and text ───────────────────────────────────────────────────────────────────────────────────────────

  private static ObjectNode row(String ns, String name, String container, Long cpu, Long memory) {
    ObjectNode r = NODES.objectNode();
    if (ns != null) {
      r.put("namespace", ns);
    }
    r.put("name", name);
    if (container != null) {
      r.put("container", container);
    }
    r.put("cpuMillicores", cpu);
    r.put("memoryBytes", memory);
    return r;
  }

  /** The most first for cpu or memory, as {@code kubectl top --sort-by}; else by namespace and name. */
  private static Comparator<ObjectNode> order(String sortBy) {
    Comparator<ObjectNode> byName = Comparator.comparing((ObjectNode r) -> r.path("namespace").asString(""))
        .thenComparing(r -> r.path("name").asString("")).thenComparing(r -> r.path("container").asString(""));
    if (sortBy == null) {
      return byName;
    }
    String field = sortBy.equals("cpu") ? "cpuMillicores" : "memoryBytes";
    return Comparator.comparing((ObjectNode r) -> r.path(field).isIntegralNumber() ? r.path(field).asLong() : -1L,
        Comparator.reverseOrder()).thenComparing(byName);
  }

  private static String text(Top plan, ConnectionConfig cfg, List<ObjectNode> rows, int total, List<String> notes) {
    boolean pods = plan.kind().namespaced();
    boolean across = pods && plan.allNamespaces();
    StringBuilder out = new StringBuilder(plan.kind().plural());
    if (pods) {
      out.append(everyNamespace(plan) ? " in all namespaces" : plan.allNamespaces() ? " in "
          + String.join(", ", plan.namespaces()) : " in " + plan.namespaces().get(0));
    }
    out.append(" on ").append(cfg.name()).append(" · ").append(plan.containers()
        ? K8sText.plural(total, "container", "containers") : pods ? K8sText.plural(total, "pod", "pods")
        : K8sText.plural(total, "node", "nodes"));
    if (plan.sortBy() != null) {
      out.append(" · by ").append(plan.sortBy());
    }
    if (rows.size() < total) {
      out.append(" · the first ").append(rows.size()).append(": raise limit or narrow with labelSelector");
    }
    out.append('\n');
    if (rows.isEmpty()) {
      out.append("No metrics found.\n");
    } else {
      List<String> columns = new ArrayList<>();
      if (across) {
        columns.add("Namespace");
      }
      columns.add("Name");
      if (plan.containers()) {
        columns.add("Container");
      }
      columns.addAll(pods ? List.of("CPU(cores)", "Memory(bytes)", "CPU req/lim", "Memory req/lim")
          : List.of("CPU(cores)", "CPU%", "Memory(bytes)", "Memory%"));
      List<List<String>> cells = new ArrayList<>();
      for (ObjectNode r : rows) {
        List<String> line = new ArrayList<>();
        if (across) {
          line.add(r.path("namespace").asString(""));
        }
        line.add(r.path("name").asString(""));
        if (plan.containers()) {
          line.add(r.path("container").asString(""));
        }
        Long cpu = number(r, "cpuMillicores");
        Long memory = number(r, "memoryBytes");
        if (pods) {
          line.addAll(List.of(Quantities.cpu(cpu), Quantities.memory(memory),
              pair(Quantities::cpu, number(r, "cpuRequestMillicores"), number(r, "cpuLimitMillicores")),
              pair(Quantities::memory, number(r, "memoryRequestBytes"), number(r, "memoryLimitBytes"))));
        } else {
          line.addAll(List.of(Quantities.cpu(cpu), percentText(number(r, "cpuPercent")), Quantities.memory(memory),
              percentText(number(r, "memoryPercent"))));
        }
        cells.add(line);
      }
      out.append(K8sText.table(columns, cells));
    }
    notes.forEach(n -> out.append(n).append('\n'));
    return out.toString().stripTrailing();
  }

  private static Long number(ObjectNode r, String field) {
    return r.path(field).isIntegralNumber() ? r.path(field).asLong() : null;
  }

  private static String pair(java.util.function.Function<Long, String> format, Long request, Long limit) {
    return (request == null ? "-" : format.apply(request)) + "/" + (limit == null ? "-" : format.apply(limit));
  }

  private static String percentText(Long percent) {
    return percent == null ? "<unknown>" : percent + "%";
  }
}
