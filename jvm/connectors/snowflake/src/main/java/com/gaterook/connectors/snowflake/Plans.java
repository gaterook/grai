package com.gaterook.connectors.snowflake;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * What {@code EXPLAIN USING JSON} says Snowflake would do: {@code {"GlobalStats": {…}, "Operations": [[{"id": 0,
 * "operation": "Result", …}, {"operation": "TableScan", "objects": ["DB.SCHEMA.TABLE"], …}]]}}. Snowflake compiles
 * the statement without running it, and names every table it would read with its full name. A read runs only after
 * its plan was read, holds no operation that changes data, and, with a table list, names only listed tables.
 */
final class Plans {

  /** Words of operations that change data or objects: an operation whose name holds one is refused in a read. */
  static final List<String> CHANGING = List.of("insert", "update", "delete", "merge", "unload", "copy", "create",
      "drop", "alter", "truncate", "grant", "revoke");
  /** What a summary lists: operations, tables, and expressions of one operation with their length. */
  static final int MAX_LISTED_OPERATIONS = 200;
  static final int MAX_LISTED_TABLES = 200;
  static final int MAX_EXPRESSIONS = 5;
  static final int MAX_EXPRESSION_CHARS = 300;
  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final int MAX_OPERATIONS = 100_000;

  private Plans() {}

  /**
   * A plan read.
   *
   * @param operations the name of every operation
   * @param objects    every object an operation names, as Snowflake wrote it
   * @param problem    why the plan can't be read; {@code null} when it can
   * @param root       the plan as Snowflake wrote it; {@code null} when it can't be read
   */
  record Plan(List<String> operations, List<String> objects, String problem, JsonNode root) {

    boolean readable() {
      return problem == null;
    }

    /** The operations that would change data. */
    List<String> changing() {
      List<String> out = new ArrayList<>();
      for (String op : operations) {
        String lower = op.toLowerCase(Locale.ROOT);
        if (CHANGING.stream().anyMatch(lower::contains) && !out.contains(op)) {
          out.add(op);
        }
      }
      return out;
    }
  }

  static Plan read(String json) {
    if (json == null || json.isBlank()) {
      return unreadable("Snowflake returned no plan.");
    }
    JsonNode root;
    try {
      root = JSON.readTree(json);
    } catch (JacksonException e) {
      return unreadable("Snowflake's plan isn't JSON.");
    }
    JsonNode steps = root == null ? null : root.get("Operations");
    if (steps == null || !steps.isArray() || steps.isEmpty()) {
      return unreadable("Snowflake's plan has no operations.");
    }
    List<String> operations = new ArrayList<>();
    List<String> objects = new ArrayList<>();
    for (JsonNode step : steps) {
      for (JsonNode op : step.isArray() ? step : List.of(step)) {
        if (!op.isObject() || !op.path("operation").isString() || op.get("operation").asString().isBlank()) {
          return unreadable("An operation of Snowflake's plan has no name.");
        }
        operations.add(op.get("operation").asString());
        JsonNode named = op.path("objects");
        if (!named.isMissingNode() && !named.isNull()) {
          if (!named.isArray()) {
            return unreadable("Snowflake's plan names its objects in a way GateRook doesn't read.");
          }
          for (JsonNode o : named) {
            if (!o.isString()) {
              return unreadable("Snowflake's plan names its objects in a way GateRook doesn't read.");
            }
            objects.add(o.asString());
          }
        }
        if (operations.size() > MAX_OPERATIONS) {
          return unreadable("Snowflake's plan is too large to read.");
        }
      }
    }
    if (operations.isEmpty()) {
      return unreadable("Snowflake's plan has no operations.");
    }
    return new Plan(List.copyOf(operations), List.copyOf(objects), null, root);
  }

  private static Plan unreadable(String problem) {
    return new Plan(List.of(), List.of(), problem, null);
  }

  /**
   * A readable plan as a bounded summary: its global statistics, every operation with its step, id, parents, objects,
   * alias, partitions and bytes and its first expressions (at most {@link #MAX_LISTED_OPERATIONS}), how often each
   * kind of operation occurs, the tables it reads and the operations that would change data.
   */
  static ObjectNode summary(Plan plan) {
    ObjectNode out = F.objectNode();
    JsonNode stats = plan.root().path("GlobalStats");
    putCount(out, "partitionsTotal", stats.path("partitionsTotal"));
    putCount(out, "partitionsAssigned", stats.path("partitionsAssigned"));
    putCount(out, "bytesAssigned", stats.path("bytesAssigned"));
    ArrayNode operations = out.putArray("operations");
    Map<String, Integer> counts = new LinkedHashMap<>();
    Set<String> tables = new LinkedHashSet<>();
    int step = 0;
    int more = 0;
    for (JsonNode s : plan.root().path("Operations")) {
      step++;
      for (JsonNode op : s.isArray() ? s : List.of(s)) {
        String name = op.path("operation").asString("");
        counts.merge(name, 1, Integer::sum);
        op.path("objects").forEach(t -> tables.add(t.asString()));
        if (operations.size() >= MAX_LISTED_OPERATIONS) {
          more++;
          continue;
        }
        ObjectNode o = operations.addObject().put("step", step);
        if (op.path("id").isIntegralNumber()) {
          o.put("id", op.get("id").asLong());
        } else {
          o.putNull("id");
        }
        o.put("operation", name);
        ArrayNode parents = o.putArray("parents");
        op.path("parentOperators").forEach(p -> {
          if (p.isIntegralNumber()) {
            parents.add(p.asLong());
          }
        });
        if (op.path("objects").isArray()) {
          ArrayNode objects = o.putArray("objects");
          op.get("objects").forEach(objects::add);
        }
        if (op.path("alias").isString()) {
          o.put("alias", op.get("alias").asString());
        }
        for (String key : List.of("partitionsTotal", "partitionsAssigned", "bytesAssigned")) {
          if (op.has(key)) {
            putCount(o, key, op.get(key));
          }
        }
        if (op.path("expressions").isArray() && !op.get("expressions").isEmpty()) {
          ArrayNode expressions = o.putArray("expressions");
          for (JsonNode e : op.get("expressions")) {
            if (expressions.size() >= MAX_EXPRESSIONS) {
              break;
            }
            expressions.add(Values.text(e.isString() ? e.asString() : e.toString(), MAX_EXPRESSION_CHARS));
          }
        }
      }
    }
    out.put("steps", step);
    if (more > 0) {
      out.put("moreOperations", more);
    }
    ObjectNode byKind = out.putObject("operationCounts");
    counts.forEach((kind, n) -> byKind.put(kind, n.intValue()));
    ArrayNode listed = out.putArray("tables");
    tables.stream().limit(MAX_LISTED_TABLES).forEach(listed::add);
    if (tables.size() > MAX_LISTED_TABLES) {
      out.put("moreTables", tables.size() - MAX_LISTED_TABLES);
    }
    ArrayNode changing = out.putArray("changesData");
    plan.changing().forEach(changing::add);
    return out;
  }

  /** A count Snowflake wrote as a number (or as its text), or null. */
  private static void putCount(ObjectNode o, String key, JsonNode n) {
    if (n.isIntegralNumber()) {
      o.put(key, n.asLong());
      return;
    }
    try {
      if (n.isString()) {
        o.put(key, new java.math.BigDecimal(n.asString().strip()).longValueExact());
        return;
      }
    } catch (NumberFormatException | ArithmeticException e) {
      // Not a count GateRook can show exactly.
    }
    o.putNull(key);
  }
}
