package com.gaterook.connectors.spanner;

import com.gaterook.connectors.support.OutputSanitizer;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Spanner's query plan ({@code ResultSetStats.queryPlan}) in a few fields: the relational operators in pre-order from
 * the root, each named as Spanner's own tools name it ({@code Local Distributed Union}, {@code Table Scan},
 * {@code Hash Join}), with the operators it reads from, a scan's type, target and whether it scans everything, the
 * rows it was estimated or (profiled) counted to return, and its other plain attributes; how often each operator
 * occurs, the table and index scans, the distributed unions and the indexes Spanner recommends. Scalar nodes
 * (expressions, variables) are counted, not listed: their text is in the plan itself.
 *
 * <p>Spanner documents the nodes' shape ({@code PlanNode}) but not the keys of their {@code metadata} and
 * {@code executionStats}: the summary reads the keys Spanner's plans carry ({@code call_type}, {@code iterator_type},
 * {@code scan_type}, {@code scan_target}, {@code Full scan}; {@code rows}, {@code execution_summary},
 * {@code scanned_rows}, {@code latency}, {@code cpu_time}) and leaves out what it doesn't find. Every list and text is
 * bounded, whatever the plan holds.
 */
final class QueryPlans {

  static final int MAX_OPERATORS = 200;
  static final int MAX_SCANS = 200;
  static final int MAX_PROPERTIES = 12;
  static final int MAX_STATS = 50;
  static final int MAX_ADVICE = 10;
  static final int MAX_TEXT = 300;
  private static final Pattern DISTRIBUTED_UNION = Pattern.compile("(?i)\\bdistributed\\b.*\\bunion\\b");
  /** Attributes the summary shows in fields of their own, lower case. */
  private static final Set<String> SHOWN = Set.of("call_type", "iterator_type", "scan_type", "scan_target",
      "full scan", "subquery_cluster_node");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private QueryPlans() {}

  /** The summary of a plan; a missing plan sums up to no operators. */
  static ObjectNode summary(JsonNode queryPlan) {
    ObjectNode out = F.objectNode();
    JsonNode nodes = queryPlan.path("planNodes");
    out.put("nodes", nodes.size());
    ArrayNode operators = out.putArray("operators");
    ArrayNode scans = out.putArray("scans");
    Map<String, Integer> counts = new LinkedHashMap<>();
    int unions = 0;
    int more = 0;
    for (int i = 0; i < nodes.size(); i++) {
      JsonNode n = nodes.get(i);
      if ("SCALAR".equals(text(n.path("kind")))) {
        continue;
      }
      String name = name(n);
      counts.merge(name, 1, Integer::sum);
      if (DISTRIBUTED_UNION.matcher(text(n.path("displayName"))).find()) {
        unions++;
      }
      JsonNode metadata = n.path("metadata");
      ObjectNode scan = scan(metadata);
      if (scan != null && scans.size() < MAX_SCANS) {
        scans.add(scan.deepCopy());
      }
      if (operators.size() >= MAX_OPERATORS) {
        more++;
        continue;
      }
      // Each node's index is its place in planNodes; proto3's JSON may leave the root's 0 out.
      ObjectNode o = operators.addObject().put("index", n.path("index").isIntegralNumber() ? n.get("index").asInt() : i)
          .put("operator", name);
      ArrayNode children = o.putArray("children");
      for (JsonNode link : n.path("childLinks")) {
        JsonNode child = link.path("childIndex");
        if (child.isIntegralNumber() && child.asInt() >= 0 && child.asInt() < nodes.size()
            && !"SCALAR".equals(text(nodes.get(child.asInt()).path("kind")))) {
          children.add(child.asInt());
        }
      }
      if (scan != null) {
        o.set("scan", scan);
      }
      Double estimate = estimate(metadata);
      if (estimate != null) {
        o.put("estimatedRows", estimate);
      }
      JsonNode stats = n.path("executionStats");
      putCount(o, "rows", stats.path("rows").path("total"));
      putCount(o, "executions", stats.path("execution_summary").path("num_executions"));
      putCount(o, "scannedRows", stats.path("scanned_rows").path("total"));
      putTime(o, "latency", stats.path("latency"));
      putTime(o, "cpuTime", stats.path("cpu_time"));
      ObjectNode properties = F.objectNode();
      for (Map.Entry<String, JsonNode> e : metadata.properties()) {
        if (properties.size() >= MAX_PROPERTIES) {
          break;
        }
        if (!SHOWN.contains(e.getKey().toLowerCase(Locale.ROOT)) && !estimates(e.getKey())
            && e.getValue().isValueNode() && !e.getValue().isNull()) {
          properties.put(clip(e.getKey()), clip(e.getValue().isString() ? e.getValue().asString()
              : e.getValue().toString()));
        }
      }
      if (!properties.isEmpty()) {
        o.set("properties", properties);
      }
    }
    if (more > 0) {
      out.put("moreOperators", more);
    }
    ObjectNode byOperator = out.putObject("operatorCounts");
    counts.forEach((operator, n) -> byOperator.put(operator, n.intValue()));
    out.put("distributedUnions", unions);
    JsonNode advice = queryPlan.path("queryAdvice").path("indexAdvice");
    if (advice.isArray() && !advice.isEmpty()) {
      ArrayNode listed = out.putArray("indexAdvice");
      for (JsonNode a : advice) {
        if (listed.size() >= MAX_ADVICE) {
          break;
        }
        ObjectNode one = listed.addObject();
        ArrayNode ddl = one.putArray("ddl");
        a.path("ddl").forEach(d -> ddl.add(Values.text(OutputSanitizer.sanitize(text(d)), 2_000)));
        if (a.path("improvementFactor").isNumber()) {
          one.put("improvementFactor", a.get("improvementFactor").asDouble());
        } else {
          one.putNull("improvementFactor");
        }
      }
    }
    return out;
  }

  /** A profiled query's statistics ({@code queryStats}) as text, its own text left out. */
  static ObjectNode stats(JsonNode queryStats) {
    ObjectNode out = F.objectNode();
    for (Map.Entry<String, JsonNode> e : queryStats.properties()) {
      if (out.size() >= MAX_STATS) {
        break;
      }
      if (!e.getKey().equals("query_text") && !e.getValue().isNull()) {
        out.put(clip(e.getKey()), clip(e.getValue().isString() ? e.getValue().asString() : e.getValue().toString()));
      }
    }
    return out;
  }

  /**
   * An operator's name as Spanner's tools write it: its call type ({@code Local}, {@code Remote}), its iterator type
   * ({@code Hash}, {@code Cross Apply}) and its scan type ({@code Table}, {@code Index}) before its display name.
   */
  static String name(JsonNode node) {
    JsonNode metadata = node.path("metadata");
    List<String> parts = new ArrayList<>();
    for (String key : List.of("call_type", "iterator_type")) {
      String v = text(metadata.path(key));
      if (!v.isBlank()) {
        parts.add(v);
      }
    }
    String scanType = text(metadata.path("scan_type"));
    if (scanType.length() > 4 && scanType.endsWith("Scan")) {
      parts.add(scanType.substring(0, scanType.length() - 4));
    }
    String display = text(node.path("displayName"));
    parts.add(display.isBlank() ? "Operator" : display);
    return clip(String.join(" ", parts));
  }

  /** A scan's type, target and whether it is a full scan; {@code null} for an operator that isn't one. */
  private static ObjectNode scan(JsonNode metadata) {
    String type = text(metadata.path("scan_type"));
    String target = text(metadata.path("scan_target"));
    if (type.isBlank() && target.isBlank()) {
      return null;
    }
    ObjectNode scan = F.objectNode().put("type", type.isBlank() ? "Scan" : clip(type));
    if (target.isBlank()) {
      scan.putNull("target");
    } else {
      scan.put("target", clip(target));
    }
    boolean full = false;
    for (Map.Entry<String, JsonNode> e : metadata.properties()) {
      if (e.getKey().equalsIgnoreCase("Full scan") || e.getKey().equalsIgnoreCase("full_scan")) {
        full = e.getValue().isBoolean() ? e.getValue().asBoolean() : "true".equalsIgnoreCase(text(e.getValue()));
      }
    }
    return scan.put("fullScan", full);
  }

  /** Whether an attribute's name says it estimates rows ({@code estimated_rows} and the like). */
  private static boolean estimates(String key) {
    String k = key.toLowerCase(Locale.ROOT);
    return k.contains("estimat") && k.contains("row");
  }

  /** The rows an attribute of the operator estimates it returns, or null. */
  private static Double estimate(JsonNode metadata) {
    for (Map.Entry<String, JsonNode> e : metadata.properties()) {
      if (estimates(e.getKey())) {
        JsonNode v = e.getValue().isObject() ? e.getValue().path("total") : e.getValue();
        Double d = number(v);
        if (d != null) {
          return d;
        }
      }
    }
    return null;
  }

  private static Double number(JsonNode v) {
    if (v.isNumber()) {
      return v.asDouble();
    }
    try {
      return v.isString() ? new BigDecimal(v.asString().strip()).doubleValue() : null;
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** A whole number Spanner wrote as text or as a number; left out when it is neither. */
  private static void putCount(ObjectNode o, String key, JsonNode v) {
    try {
      if (v.isIntegralNumber()) {
        o.put(key, v.asLong());
      } else if (v.isString()) {
        o.put(key, new BigDecimal(v.asString().strip()).longValueExact());
      }
    } catch (NumberFormatException | ArithmeticException e) {
      // Not a count GateRook can show exactly.
    }
  }

  /** {@code {"total": "0.12", "unit": "msecs"}} as {@code 0.12 msecs}; left out without a total. */
  private static void putTime(ObjectNode o, String key, JsonNode v) {
    String total = text(v.path("total"));
    if (!total.isBlank()) {
      String unit = text(v.path("unit"));
      o.put(key, clip(total + (unit.isBlank() ? "" : " " + unit)));
    }
  }

  private static String text(JsonNode n) {
    return n != null && n.isString() ? n.asString() : "";
  }

  /** Text of the plan, sanitized and cut to {@link #MAX_TEXT} characters. */
  private static String clip(String s) {
    return Values.text(OutputSanitizer.sanitize(s), MAX_TEXT).asString();
  }
}
