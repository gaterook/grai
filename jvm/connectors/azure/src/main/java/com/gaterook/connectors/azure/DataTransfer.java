package com.gaterook.connectors.azure;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.AzureCloud;
import com.gaterook.connectors.cloudauth.AzureCloud.Audience;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** Verifies an exact ARM resource then prepares and sends the data request for that resource. */
final class DataTransfer {
  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String FLAG_TYPE = "application/vnd.microsoft.appconfig.ff+json;charset=utf-8";
  private DataTransfer() {}

  static ObjectNode resolve(DataRequest r, Call c) throws ConnectorException {
    List<String> parts = r.id().segments();
    String parentId = "/" + String.join("/", parts.subList(0, 8));
    String api = switch (r.tool()) {
      case DataRequest.QUEUE, DataRequest.TABLE -> Storage.ACCOUNTS_API;
      case DataRequest.BUS -> "2024-01-01";
      default -> "2024-05-01";
    };
    JsonNode parent = metadata(c, parentId, api);
    if (!c.policy().regionAllowed(parent.path("location").asString(""))) {
      throw ConnectorException.denied("The target resource is outside the permitted Azure regions.");
    }
    JsonNode child = r.resource().equalsIgnoreCase(parentId) ? parent : metadata(c, r.resource(), api);
    ObjectNode plan = DataRequest.F.objectNode();
    String created = parent.at("/properties/creationTime").asString(parent.at("/properties/createdAt")
        .asString(parent.at("/systemData/createdAt").asString("")));
    if (!created.isBlank()) {
      plan.put("parentCreatedAt", created);
    }
    if (child.at("/properties/createdAt").isString()) {
      plan.put("resourceCreatedAt", child.at("/properties/createdAt").asString());
    }
    String owner = parts.get(7).toLowerCase(Locale.ROOT);
    String entity = parts.getLast();
    AzureCloud cloud = c.settings().credentials().cloud();
    boolean queue = r.tool().equals(DataRequest.QUEUE);
    ObjectNode headers = plan.putObject("headers");
    String host;
    String path;
    String method;
    switch (r.tool()) {
      case DataRequest.QUEUE, DataRequest.TABLE -> {
        String service = queue ? "queue" : "table";
        host = cloud.storageHost(owner, service);
        checkEndpoint(parent.at("/properties/primaryEndpoints/" + service).asString(""), host);
        headers.put("x-ms-version", queue ? Storage.VERSION : Storage.TABLE_VERSION);
        if (queue) {
          String text = r.args().path("body").asString("");
          if (!text.codePoints().allMatch(cp -> cp == 9 || cp == 10 || cp == 13 || cp >= 32 && cp <= 0xd7ff
              || cp >= 0xe000 && cp <= 0xfffd || cp >= 0x10000 && cp <= 0x10ffff)) {
            throw ConnectorException.badInput("The queue message contains a character outside the Azure XML format.");
          }
          String xml = "<QueueMessage><MessageText>" + text.replace("&", "&amp;").replace("<", "&lt;")
              .replace(">", "&gt;").replace("\r", "&#13;") + "</MessageText></QueueMessage>";
          if (xml.getBytes(StandardCharsets.UTF_8).length > 65536) {
            throw ConnectorException.badInput("The encoded queue message exceeds 64 KiB.");
          }
          path = "/" + entity + "/messages";
          method = "POST";
          headers.put("Content-Type", "application/xml; charset=utf-8");
          plan.put("body", xml);
        } else {
          String pk = r.args().path("partitionKey").asString();
          String rk = r.args().path("rowKey").asString();
          path = "/" + entity;
          method = r.op().equals("create") ? "POST" : r.op().equals("replace") ? "PUT" : "DELETE";
          if (!r.op().equals("create")) {
            path += "(PartitionKey='" + Arm.encode(pk.replace("'", "''")) + "',RowKey='" + Arm.encode(rk.replace("'", "''")) + "')";
            headers.put("If-Match", r.args().path("ifMatch").asString());
          }
          headers.put("Accept", "application/json;odata=nometadata");
          if (!r.op().equals("delete")) {
            ObjectNode item = (ObjectNode) r.args().path("properties").deepCopy();
            item.put("PartitionKey", pk).put("RowKey", rk);
            headers.put("Content-Type", "application/json").put("Prefer", "return-no-content");
            plan.put("body", item.toString());
          }
        }
      }
      case DataRequest.BUS -> {
        host = cloud.serviceBusHost(owner);
        checkEndpoint(parent.at("/properties/serviceBusEndpoint").asString(""), host);
        path = "/" + ResourceIds.encode(entity) + "/messages";
        method = "POST";
        plan.put("body", r.args().path("body").asString());
        headers.put("Content-Type", "text/plain; charset=utf-8");
      }
      default -> {
        host = owner + "." + cloud.configurationSuffix();
        checkEndpoint(parent.at("/properties/endpoint").asString(""), host);
        String key = r.args().path("key").asString();
        path = "/kv/" + Arm.encode(key) + "?api-version=1.0";
        if (r.args().has("label")) {
          path += "&label=" + Arm.encode(r.args().path("label").asString());
        }
        method = r.read() ? "GET" : r.op().equals("delete") ? "DELETE" : "PUT";
        if (!r.read()) {
          if (r.op().equals("create")) {
            headers.put("If-None-Match", "*");
          } else {
            headers.put("If-Match", r.args().path("ifMatch").asString());
          }
          if (method.equals("PUT")) {
            ObjectNode item = DataRequest.F.objectNode();
            if (r.args().has("flag")) {
              item.put("content_type", FLAG_TYPE).put("value", r.args().path("flag").toString());
            } else {
              item.put("content_type", "text/plain").put("value", r.args().path("value").asString());
            }
            headers.put("Content-Type", "application/vnd.microsoft.appconfig.kv+json");
            plan.put("body", item.toString());
          }
        }
      }
    }
    return plan.put("host", host).put("path", path).put("method", method);
  }

  static JsonNode metadata(Call c, String id, String version) throws ConnectorException {
    ResourceIds.Parsed parsed = ResourceIds.parse(id);
    c.quota(parsed.subscription(), "Resource Manager", Call.ARM_PER_MINUTE);
    JsonNode result = c.arm().get(c.arm().url(ResourceIds.encodedPath(parsed), Arm.query(version)), "Azure resource metadata");
    if (!id.equalsIgnoreCase(result.path("id").asString(""))) {
      throw ConnectorException.denied("Azure did not confirm the requested resource ID.");
    }
    return result;
  }

  private static void checkEndpoint(String reported, String host) throws ConnectorException {
    URI uri;
    try {
      uri = URI.create(reported);
    } catch (IllegalArgumentException e) {
      throw ConnectorException.denied("Azure reported an invalid service endpoint.");
    }
    if (!"https".equalsIgnoreCase(uri.getScheme()) || !host.equalsIgnoreCase(uri.getHost())
        || uri.getUserInfo() != null || (uri.getPort() != -1 && uri.getPort() != 443)
        || uri.getRawQuery() != null || uri.getRawFragment() != null
        || !(uri.getRawPath().isEmpty() || uri.getRawPath().equals("/"))) {
      throw ConnectorException.denied("Azure did not confirm the standard service host for this resource.");
    }
  }

  private static JsonNode readJson(byte[] bytes) throws ConnectorException {
    try {
      return JSON.readTree(bytes);
    } catch (tools.jackson.core.JacksonException e) {
      throw ConnectorException.resourceError("The Azure service returned malformed JSON.", null);
    }
  }

  static ToolResult run(DataRequest r, Call c, JsonNode approved) throws ConnectorException {
    ObjectNode plan = resolve(r, c);
    if (!r.read() && !plan.equals(approved.path("target"))) {
      throw ConnectorException.denied("The Azure target or request changed after approval. Prepare it again.");
    }
    c.quota(r.id().subscription(), "Azure data plane", 300);
    Audience audience = switch (r.tool()) {
      case DataRequest.TABLE, DataRequest.QUEUE -> Audience.STORAGE;
      case DataRequest.BUS -> Audience.SERVICE_BUS;
      default -> Audience.APP_CONFIG;
    };
    URI uri = URI.create(c.arm().dataPlane(audience, plan.path("host").asString()) + plan.path("path").asString());
    Map<String, String> headers = new LinkedHashMap<>();
    plan.path("headers").properties().forEach(e -> headers.put(e.getKey(), e.getValue().asString()));
    if (audience == Audience.STORAGE) {
      headers.put("x-ms-date", DateTimeFormatter.RFC_1123_DATE_TIME.format(c.ctx().clock().instant().atZone(ZoneOffset.UTC)));
    }
    byte[] body = plan.has("body") ? plan.path("body").asString().getBytes(StandardCharsets.UTF_8) : null;
    Arm.Raw result = c.arm().raw(audience, plan.path("method").asString(), uri, headers, body, 64 * 1024, "Azure data plane");
    if (!result.ok()) {
      throw ConnectorException.resourceError("The Azure service returned HTTP " + result.status() + ".", null);
    }
    ObjectNode out = DataRequest.F.objectNode().put("resource", r.resource()).put("httpStatus", result.status());
    if (r.read()) {
      JsonNode item = readJson(result.body());
      String key = r.args().path("key").asString();
      if (result.truncated() || item == null || !key.equals(item.path("key").asString(""))
          || !java.util.Objects.equals(r.args().path("label").asString(null), item.path("label").asString(null))) {
        throw ConnectorException.denied("App Configuration did not confirm the complete requested key and label.");
      }
      String value = item.path("value").asString("");
      out.put("key", key).put("contentType", item.path("content_type").asString("text/plain"));
      if (result.header("etag") != null) {
        out.put("etag", result.header("etag"));
      }
      if (Redactor.sensitiveKey(key) || Redactor.looksSecret(value) || item.path("content_type").asString("").contains("keyvaultref")) {
        out.put("value", Redactor.MASK);
      } else if (key.startsWith(".appconfig.featureflag/")) {
        JsonNode flag = readJson(value.getBytes(StandardCharsets.UTF_8));
        if (flag == null || !flag.isObject() || !key.substring(".appconfig.featureflag/".length()).equals(flag.path("id").asString(""))) {
          throw ConnectorException.resourceError("App Configuration returned an invalid feature flag.", null);
        }
        Redactor.redact(flag);
        out.set("flag", flag);
      } else {
        out.put("value", value);
      }
    }
    return ToolResult.json(out, r.read() ? "Read the App Configuration setting." : "Azure applied the approved request.");
  }
}
