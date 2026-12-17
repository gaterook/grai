package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sRequests.Resources;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Policy-filtered discovery and documentation from the cluster's group/version OpenAPI v3 document. */
final class ResourceSchema {

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
  private static final Pattern GROUP = Pattern.compile("[a-z0-9-]+(?:\\.[a-z0-9-]+)*");
  private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_-]*");
  private static final String PREFIX = "#/components/schemas/";

  private ResourceSchema() {}

  static boolean validKind(KindInfo kind) {
    return (kind.group().isEmpty() || (kind.group().length() <= 253 && GROUP.matcher(kind.group()).matches()))
        && K8sNames.namespace(kind.version()) && K8sNames.namespace(kind.plural())
        && kind.kind().length() <= 253 && NAME.matcher(kind.kind()).matches();
  }

  static boolean validField(String path) {
    if (path.isEmpty() || path.length() > 256) {
      return false;
    }
    for (String segment : path.split("\\.", -1)) {
      if (!NAME.matcher(segment).matches()) {
        return false;
      }
    }
    return true;
  }

  static String key(KindInfo kind) {
    return kind.apiVersion() + "/" + kind.plural();
  }

  static ToolResult inventory(Kinds kinds, List<String> allowed, int requested, ExecContext ctx) {
    Set<String> remaining = new HashSet<>(allowed);
    int limit = Math.min(requested, ctx.limits().maxRows());
    ObjectNode out = NODES.objectNode().put("source", kinds.discovered() ? "discovery" : "built-in");
    ArrayNode entries = out.putArray("resources");
    long bytes = 128;
    boolean cut = false;
    for (KindInfo kind : kinds.all()) {
      if (!validKind(kind) || !remaining.remove(key(kind))) {
        continue;
      }
      ObjectNode row = NODES.objectNode().put("kind", kind.kind()).put("resource", kind.rbacName())
          .put("apiVersion", kind.apiVersion()).put("namespaced", kind.namespaced());
      bytes += size(row);
      if (entries.size() >= limit || bytes > ctx.limits().maxResponseBytes()) {
        cut = true;
        break;
      }
      entries.add(row);
    }
    return result(out, entries.size() + " API resources", cut);
  }

  static ToolResult describe(Resources plan, K8sApi api, ExecContext ctx) throws ConnectorException {
    KindInfo kind = plan.kind();
    String path = "openapi/v3/" + (kind.group().isEmpty() ? "api/" : "apis/") + kind.apiVersion();
    JsonNode doc;
    try {
      doc = api.get(path, K8sApi.query(), K8sApi.ACCEPT_JSON, ctx);
    } catch (K8sApi.StatusException e) {
      throw K8sErrors.of(e, "The OpenAPI v3 document for " + kind.apiVersion());
    }
    JsonNode schemas = doc.path("components").path("schemas");
    JsonNode node = find(schemas, kind);
    if (plan.field() != null) {
      for (String name : plan.field().split("\\.")) {
        node = children(schemas, node).path("properties").path(name);
        if (!node.isObject()) {
          throw ConnectorException.badInput("The selected kind does not document field " + plan.field() + ".");
        }
      }
    }
    ObjectNode out = NODES.objectNode().put("source", "openapi-v3").put("kind", kind.kind())
        .put("apiVersion", kind.apiVersion());
    if (plan.field() != null) {
      out.put("field", plan.field());
    }
    summarize(schemas, node, out, ctx);
    ArrayNode fields = out.putArray("fields");
    long bytes = size(out) + 128L;
    int limit = Math.min(plan.limit(), ctx.limits().maxRows());
    JsonNode object = children(schemas, node);
    Set<String> required = new HashSet<>();
    object.path("required").forEach(v -> required.add(v.asString()));
    boolean cut = false;
    for (var entry : object.path("properties").properties()) {
      String name = entry.getKey();
      if (name.length() > 253 || !NAME.matcher(name).matches()) {
        continue;
      }
      if (fields.size() >= limit) {
        cut = true;
        break;
      }
      ObjectNode row = NODES.objectNode().put("name", name).put("required", required.contains(name));
      summarize(schemas, entry.getValue(), row, ctx);
      bytes += size(row);
      if (bytes > ctx.limits().maxResponseBytes()) {
        cut = true;
        break;
      }
      fields.add(row);
    }
    return result(out, kind.kind() + (plan.field() == null ? "" : "." + plan.field())
        + " · " + fields.size() + " documented fields", cut);
  }

  private static ToolResult result(ObjectNode out, String text, boolean cut) {
    out.put("truncated", cut);
    ToolResult result = ToolResult.json(out, text + (cut ? " (truncated)" : ""));
    return cut ? result.truncated("limit") : result;
  }

  private static int size(JsonNode node) {
    return node.toString().getBytes(StandardCharsets.UTF_8).length + 1;
  }

  private static JsonNode find(JsonNode schemas, KindInfo wanted) throws ConnectorException {
    for (var entry : schemas.properties()) {
      JsonNode node = entry.getValue();
      for (JsonNode gvk : node.path("x-kubernetes-group-version-kind")) {
        if (wanted.kind().equals(gvk.path("kind").asString(null))
            && wanted.version().equals(gvk.path("version").asString(null))
            && wanted.group().equals(gvk.path("group").asString(null))) {
          return node;
        }
      }
    }
    throw ConnectorException.resourceError("The cluster has no schema for " + wanted.kind() + " in "
        + wanted.apiVersion() + ".", null);
  }

  private static void summarize(JsonNode schemas, JsonNode node, ObjectNode out, ExecContext ctx)
      throws ConnectorException {
    JsonNode resolved = resolve(schemas, node);
    String type = resolved.path("type").asString("");
    if (Set.of("array", "object", "string", "number", "integer", "boolean", "null").contains(type)) {
      out.put("type", type);
    }
    String description = node.path("description").asString(resolved.path("description").asString(""));
    int length = (int) Math.min(1024L, Math.min(ctx.limits().maxCellChars(), ctx.limits().maxResponseBytes() / 16));
    if (!description.isEmpty() && length > 0) {
      out.put("description", OutputSanitizer.sanitize(K8sText.cut(description, length)));
    }
  }

  private static JsonNode children(JsonNode schemas, JsonNode node) throws ConnectorException {
    JsonNode resolved = resolve(schemas, node);
    return "array".equals(resolved.path("type").asString()) ? resolve(schemas, resolved.path("items")) : resolved;
  }

  /** Follow only references within this document, including the single-ref allOf emitted by Kubernetes. */
  private static JsonNode resolve(JsonNode schemas, JsonNode node) throws ConnectorException {
    Set<String> visited = new HashSet<>();
    while (node.isObject()) {
      String ref = node.path("$ref").asString(null);
      if (ref == null && node.path("allOf").isArray() && node.path("allOf").size() == 1) {
        ref = node.path("allOf").get(0).path("$ref").asString(null);
      }
      if (ref == null) {
        return node;
      }
      if (!ref.startsWith(PREFIX) || ref.length() > 512 || ref.substring(PREFIX.length()).contains("/")
          || visited.size() >= 20 || !visited.add(ref)) {
        break;
      }
      node = schemas.path(ref.substring(PREFIX.length()));
    }
    throw ConnectorException.resourceError("The cluster returned an unsupported or unresolved schema reference.", null);
  }
}
