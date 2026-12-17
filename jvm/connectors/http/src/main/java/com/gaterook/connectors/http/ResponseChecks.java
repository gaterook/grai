package com.gaterook.connectors.http;

import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Optional postconditions on the answer a caller can see. A failed check never repeats the request. */
final class ResponseChecks {
  private static final Set<String> FIELDS = Set.of("status", "maxElapsedMs", "headers", "json");
  private static final Pattern SEGMENT = Pattern.compile("\\.([a-zA-Z_][a-zA-Z0-9_-]*)|\\[(0|[1-9][0-9]{0,8})\\]");

  private ResponseChecks() {}

  static JsonNode validate(ToolCall call) throws Refusal {
    JsonNode spec = call.template() == null ? call.arguments().get("expect") : null;
    if (spec == null) {
      return null;
    }
    if (HttpTools.GRAPHQL_SCHEMA.equals(call.tool()) || !spec.isObject() || spec.isEmpty()
        || !FIELDS.containsAll(spec.propertyNames())) {
      throw invalid();
    }
    integer(spec.get("status"), 100, 599);
    integer(spec.get("maxElapsedMs"), 0, 600_000);
    JsonNode headers = spec.get("headers");
    if (headers != null) {
      if (!headers.isObject() || headers.isEmpty() || headers.size() > 16) {
        throw invalid();
      }
      for (var header : headers.properties()) {
        String name = header.getKey().toLowerCase(Locale.ROOT);
        if (!Headers.validName(name) || !Headers.shownToAgent(name) || !header.getValue().isString()
            || !Headers.validValue(header.getValue().asString())) {
          throw invalid();
        }
      }
    }
    JsonNode json = spec.get("json");
    if (json != null) {
      if (!json.isArray() || json.isEmpty() || json.size() > 16) {
        throw invalid();
      }
      for (JsonNode check : json) {
        JsonNode value = check.get("equals");
        String path = check.path("path").asString("");
        if (!check.isObject() || check.size() != 2 || !check.path("path").isString() || path.length() > 256
            || select(path, JsonNodeFactory.instance.missingNode()) == null || value == null || (value.isObject() || value.isArray())
            || (value.isString() && value.asString().length() > 1024)) {
          throw invalid();
        }
      }
    }
    return spec;
  }

  private static void integer(JsonNode n, int min, int max) throws Refusal {
    if (n != null && (!n.isIntegralNumber() || !n.canConvertToInt() || n.intValue() < min || n.intValue() > max)) {
      throw invalid();
    }
  }

  private static Refusal invalid() {
    return Refusal.of("invalid-request", "Invalid response checks. Use an HTTP status, a maximum elapsed time, "
        + "visible response headers, or scalar comparisons at simple JSON paths such as $.items[0].id.");
  }

  /** A null return indicates an invalid path. A valid path can select a missing value. */
  private static JsonNode select(String path, JsonNode node) {
    if (!path.startsWith("$")) {
      return null;
    }
    Matcher segment = SEGMENT.matcher(path);
    int offset = 1;
    while (offset < path.length()) {
      if (!segment.region(offset, path.length()).lookingAt()) {
        return null;
      }
      node = segment.group(1) == null ? node.path(Integer.parseInt(segment.group(2))) : node.path(segment.group(1));
      offset = segment.end();
    }
    return node;
  }

  static ToolResult apply(JsonNode spec, ToolResult result, ExecContext ctx) {
    if (spec == null) {
      return result;
    }
    // Comparing the wire bytes would reveal a masked field a guess at a time. Compare the public shape instead.
    JsonNode visible = ctx.masked(result.structuredContent());
    ArrayNode checks = JsonNodeFactory.instance.arrayNode();
    if (spec.has("status")) {
      add(checks, "status", visible.path("status").isIntegralNumber() && visible.get("status").asInt() == spec.get("status").asInt());
    }
    if (spec.has("maxElapsedMs")) {
      JsonNode elapsed = visible.path("elapsedMs");
      add(checks, "maxElapsedMs", elapsed.isIntegralNumber() && elapsed.asLong() <= spec.get("maxElapsedMs").asLong());
    }
    for (var header : spec.path("headers").properties()) {
      JsonNode value = visible.path("headers").path(header.getKey().toLowerCase(Locale.ROOT));
      add(checks, "header", value.equals(header.getValue()));
    }
    JsonNode body = visible.path("json");
    boolean parsed = !body.isMissingNode() && (!body.isNull() || visible.path("bytes").asLong() > 0
        && visible.path("text").isNull() && !visible.path("binary").isObject());
    for (JsonNode check : spec.path("json")) {
      JsonNode expected = check.get("equals");
      JsonNode value = select(check.get("path").asString(), body);
      boolean equal = value.isNumber() && expected.isNumber()
          ? value.decimalValue().compareTo(expected.decimalValue()) == 0 : value.equals(expected);
      add(checks, "json", !visible.path("truncated").asBoolean() && parsed && equal);
    }
    ObjectNode structured = (ObjectNode) result.structuredContent();
    structured.set("checks", checks);
    long passed = checks.valueStream().filter(v -> v.path("passed").asBoolean()).count();
    String text = result.content().getFirst().text() + "\nResponse checks: " + passed + "/" + checks.size() + " passed.";
    return ToolResult.json(structured, text);
  }

  private static void add(ArrayNode checks, String kind, boolean passed) {
    checks.addObject().put("kind", kind).put("passed", passed);
  }
}
