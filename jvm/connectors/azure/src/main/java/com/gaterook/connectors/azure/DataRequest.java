package com.gaterook.connectors.azure;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** A typed request to one named Azure resource. The provider determines the destination host. */
record DataRequest(String tool, String resource, ResourceIds.Parsed id, ObjectNode args) {
  static final String QUEUE = "azure_queue_send";
  static final String TABLE = "azure_table_change";
  static final String BUS = "azure_servicebus_send";
  static final String CONFIG_READ = "azure_appconfig_read";
  static final String CONFIG_CHANGE = "azure_appconfig_change";
  static final List<String> TOOLS = List.of(QUEUE, TABLE, BUS, CONFIG_READ, CONFIG_CHANGE);
  static final JsonNodeFactory F = JsonNodeFactory.instance;

  static DataRequest of(String tool, JsonNode args, Settings s, AzurePolicy p) throws Refusal {
    String resource = args.path("resource").asString("");
    ResourceIds.Parsed id = ResourceIds.parse(resource);
    if (id == null || id.resourceGroup() == null || !s.hasSubscription(id.subscription()) || id.namespaces().size() != 1) {
      throw new Refusal("subscription", "Provide the full ARM resource ID in a configured subscription.", null);
    }
    String suffix = switch (tool) {
      case QUEUE -> "microsoft.storage/storageaccounts/[a-z0-9]{3,24}/queueservices/default/queues/[a-z0-9-]{3,63}";
      case TABLE -> "microsoft.storage/storageaccounts/[a-z0-9]{3,24}/tableservices/default/tables/[a-z][a-z0-9]{2,62}";
      case BUS -> "microsoft.servicebus/namespaces/[a-z0-9-]{6,50}/(queues|topics)/[a-z0-9._-]{1,260}";
      case CONFIG_READ, CONFIG_CHANGE -> "microsoft.appconfiguration/configurationstores/[a-z][a-z0-9-]{3,48}[a-z0-9]";
      default -> throw bad("Unknown Azure data operation.");
    };
    List<String> parts = id.segments();
    if (parts.size() < 8 || !parts.get(4).equalsIgnoreCase("providers")
        || !String.join("/", parts.subList(5, parts.size())).toLowerCase(Locale.ROOT).matches(suffix)) {
      throw bad("Provide the exact ARM resource ID of the target entity for this tool.");
    }
    String service = Services.ofType(id.type());
    if (!p.serviceAllowed(service) || !p.resourceAllowed(id)) {
      throw new Refusal("resource_not_allowed", "The target service or resource is outside the endpoint policy.", null);
    }
    ObjectNode canonical = F.objectNode().put("resource", resource);
    switch (tool) {
      case BUS, QUEUE -> canonical.put("body", text(args, "body", tool.equals(QUEUE) ? 48 * 1024 : 256 * 1024, true));
      case TABLE -> {
        String op = operation(args);
        canonical.put("operation", op);
        String pk = key(args, "partitionKey");
        String rk = key(args, "rowKey");
        canonical.put("partitionKey", pk).put("rowKey", rk);
        if (!op.equals("create")) {
          canonical.put("ifMatch", etag(args));
        }
        if (!op.equals("delete")) {
          JsonNode props = args.path("properties");
          if (!props.isObject() || props.size() > 249 || !props.propertyNames().stream().allMatch(n ->
              n.matches("[A-Za-z_][A-Za-z0-9_]{0,247}") && !List.of("partitionkey", "rowkey", "timestamp").contains(n.toLowerCase(Locale.ROOT)))) {
            throw bad("Provide plain, non-reserved entity property names.");
          }
          for (JsonNode v : props) {
            if (!v.isString() && !v.isNumber() && !v.isBoolean()) {
              throw bad("Entity properties must be strings, numbers or booleans.");
            }
          }
          canonical.set("properties", props.deepCopy());
        }
      }
      case CONFIG_READ, CONFIG_CHANGE -> {
        String key = text(args, "key", 512, false);
        if (key.contains("%") || key.contains("?") || key.contains("#") || key.contains("\\") || key.startsWith("$")
            || key.chars().anyMatch(ch -> ch < 32 || ch == 127) || key.equals(".") || key.equals("..")) {
          throw bad("Provide a plain, exact App Configuration key.");
        }
        canonical.put("key", key);
        if (args.has("label")) {
          canonical.put("label", text(args, "label", 256, true));
        }
        if (tool.equals(CONFIG_CHANGE)) {
          String op = operation(args);
          canonical.put("operation", op);
          if (!op.equals("create")) {
            canonical.put("ifMatch", etag(args));
          }
          if (!op.equals("delete")) {
            if (key.startsWith(".appconfig.featureflag/")) {
              JsonNode flag = args.path("flag");
              String flagId = key.substring(".appconfig.featureflag/".length());
              if (flagId.isBlank() || !flag.isObject() || !flagId.equals(flag.path("id").asString(""))
                  || !flag.path("enabled").isBoolean() || !flag.path("conditions").isObject() || args.has("value")) {
                throw bad("Provide a feature flag with the matching id, enabled and conditions fields.");
              }
              canonical.set("flag", flag.deepCopy());
            } else {
              canonical.put("value", text(args, "value", 10 * 1024, true));
            }
          }
        }
      }
      default -> throw bad("Unknown data operation.");
    }
    if (canonical.toString().getBytes(StandardCharsets.UTF_8).length > 512 * 1024) {
      throw bad("The request exceeds the connector's 512 KiB limit.");
    }
    return new DataRequest(tool, resource, id, canonical);
  }

  boolean read() {
    return tool.equals(CONFIG_READ);
  }

  String op() {
    return args.path("operation").asString("");
  }

  private static String operation(JsonNode args) throws Refusal {
    String op = args.path("operation").asString("");
    if (!List.of("create", "replace", "delete").contains(op)) {
      throw bad("Choose create, replace or delete.");
    }
    return op;
  }

  private static String etag(JsonNode args) throws Refusal {
    String tag = text(args, "ifMatch", 256, false);
    if (!tag.matches("(W/)?\"[^\\s\"*]{1,248}\"")) {
      throw bad("Supply the exact quoted ETag of the item. Read it again if it has changed.");
    }
    return tag;
  }

  private static String key(JsonNode args, String name) throws Refusal {
    String v = text(args, name, 1024, false);
    if (v.chars().anyMatch(c -> c < 32 || c >= 127 && c <= 159 || "/\\#?".indexOf(c) >= 0)) {
      throw bad("The entity keys contain a character Azure Tables does not allow.");
    }
    return v;
  }

  private static String text(JsonNode args, String name, int max, boolean empty) throws Refusal {
    String v = args.path(name).asString("");
    if (!args.path(name).isString() || (!empty && v.isEmpty()) || v.getBytes(StandardCharsets.UTF_8).length > max) {
      throw bad("Provide " + name + " as UTF-8 text within " + max + " bytes.");
    }
    return v;
  }

  private static Refusal bad(String message) {
    return new Refusal("bad_input", message, null);
  }

  ActionPreview preview(ConnectionConfig cfg, ObjectNode verified) {
    ObjectNode payload = F.objectNode().put("tool", tool).put("connectionId", cfg.id()).put("version", cfg.version());
    payload.set("arguments", args);
    if (verified != null) {
      payload.set("target", verified);
    }
    String content = args.toPrettyString() + (verified == null ? "" : "\n" + verified.toPrettyString());
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", content, resource, tool + " on " + cfg.name())
        .withPayload(payload);
  }
}
