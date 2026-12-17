package com.gaterook.connectors.http;

import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.http.GraphqlDocument.Operation;
import com.gaterook.connectors.support.OutputSanitizer;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.NullNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * What a GraphQL answer becomes for the agent: the answer {@link ResponseReader} makes of any HTTP answer (status,
 * the allowlisted headers, a body bounded by the size limit, text sanitized, binary named), with a GraphQL response's
 * {@code data}, {@code errors} and {@code extensions} lifted to the top. Any status is data, and a 200 with
 * {@code errors} is an answer like any other, never a failure of the call. A JSON body that isn't a GraphQL response
 * (neither {@code data} nor {@code errors}, or {@code errors} that isn't a list) stays in {@code json}, a body that
 * isn't JSON in {@code text} or {@code binary}, as {@code http_get} reports it. Everything in it is the server's,
 * untrusted data.
 */
final class GraphqlAnswer {

  private static final List<String> REST = List.of("text", "binary", "bytes", "truncated", "truncatedReason",
      "redirect", "redirects", "headersRemoved", "elapsedMs", "checks");

  private GraphqlAnswer() {}

  static ToolResult read(String shownUrl, ResponseReader.Answer a, long maxBytes, Operation op) {
    return read(shownUrl, a, maxBytes, op, null, null);
  }

  static ToolResult read(String shownUrl, ResponseReader.Answer a, long maxBytes, Operation op, JsonNode checks,
      ExecContext ctx) {
    ToolResult base = ResponseChecks.apply(checks, ResponseReader.read("POST", shownUrl, a, maxBytes), ctx);
    ObjectNode b = (ObjectNode) base.structuredContent();
    ObjectNode s = JsonNodeFactory.instance.objectNode();
    s.set("status", b.get("status"));
    s.set("ok", b.get("ok"));
    s.set("method", b.get("method"));
    s.set("url", b.get("url"));
    ObjectNode operation = s.putObject("operation");
    operation.put("type", op.type().keyword);
    operation.put("name", op.name());
    s.set("headers", b.get("headers"));
    s.set("contentType", b.get("contentType"));
    JsonNode json = b.get("json");
    String line;
    if (response(json)) {
      JsonNode data = json.get("data");
      JsonNode errors = json.get("errors");
      s.set("data", data == null ? NullNode.getInstance() : data);
      s.set("errors", errors == null ? NullNode.getInstance() : errors);
      if (json.has("extensions")) {
        s.set("extensions", json.get("extensions"));
      }
      s.putNull("json");
      line = summary(op, data, errors);
    } else {
      s.putNull("data");
      s.putNull("errors");
      s.set("json", json == null ? NullNode.getInstance() : json);
      line = json != null && !json.isNull() ? "The answer is JSON but not a GraphQL response: it has neither data "
          + "nor a list of errors." : null;
    }
    for (String key : REST) {
      if (b.has(key)) {
        s.set(key, b.get(key));
      }
    }
    String text = base.content().isEmpty() ? "" : base.content().getFirst().text();
    if (line != null) {
      int end = text.indexOf('\n');
      text = end < 0 ? text + "\n" + line : text.substring(0, end) + "\n" + line + text.substring(end);
    }
    return ToolResult.json(s, text);
  }

  /**
   * Whether a JSON body is a GraphQL response: an object with {@code data} (an object or null) or {@code errors} (a
   * list or null), or both.
   */
  static boolean response(JsonNode json) {
    if (json == null || !json.isObject()) {
      return false;
    }
    JsonNode data = json.get("data");
    JsonNode errors = json.get("errors");
    if (data == null && errors == null) {
      return false;
    }
    return (data == null || data.isObject() || data.isNull()) && (errors == null || errors.isArray()
        || errors.isNull());
  }

  /** "GraphQL query Orders: data, 1 error. First: Cannot query field …" */
  private static String summary(Operation op, JsonNode data, JsonNode errors) {
    StringBuilder out = new StringBuilder("GraphQL ").append(op.label()).append(": ")
        .append(data == null || data.isNull() ? "no data" : "data");
    int n = errors != null && errors.isArray() ? errors.size() : 0;
    out.append(", ").append(n == 0 ? "no errors" : n == 1 ? "1 error" : n + " errors").append('.');
    if (n > 0) {
      JsonNode message = errors.get(0).path("message");
      if (message.isString() && !message.asString().isBlank()) {
        out.append(" First: ").append(cut(OutputSanitizer.sanitize(message.asString()), 300));
      }
    }
    return out.toString();
  }

  static String cut(String text, int max) {
    if (text.length() <= max) {
      return text;
    }
    int end = Character.isHighSurrogate(text.charAt(max - 1)) ? max - 1 : max;
    return text.substring(0, end) + "…";
  }
}
