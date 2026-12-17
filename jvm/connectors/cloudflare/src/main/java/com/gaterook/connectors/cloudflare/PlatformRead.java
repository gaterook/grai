package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Fixed account and zone metadata endpoints. Project only scalar fields, never origin credentials or request headers. */
record PlatformRead(String tool, String view, String id, String cursor, int page, Zones.Ref zone) {
  static final Set<String> SETTINGS = Set.of("ssl", "min_tls_version", "tls_1_3", "always_use_https",
      "automatic_https_rewrites", "security_level", "browser_check", "challenge_ttl", "ipv6", "http2", "http3");
  static final Set<String> PHASES = Set.of("http_request_firewall_custom", "http_request_firewall_managed", "http_ratelimit");

  static PlatformRead parse(String tool, ObjectNode args, CloudflareSettings settings, ConnectionConfig cfg) throws Refusal {
    String view = tool;
    String id = null;
    String cursor = null;
    int page = 1;
    Zones.Ref zone = null;
    switch (tool) {
      case CloudflareTools.ZONE_SECURITY -> {
        Args.only(args, tool, Set.of("zone","view","setting","phase","connection"));
        zone = Zones.Ref.parse(Args.string(args, "zone", 253));
        Zones.allowed(zone, settings, cfg.name(), cfg.metadata());
        view = Args.choice(args, "view", Set.of("setting","waf"), "setting");
        if (view.equals("waf")) {
          Args.notFor(args, view, "setting");
          id = Args.choice(args, "phase", PHASES, "http_request_firewall_custom");
        } else {
          Args.notFor(args, view, "phase");
          id = Args.choice(args, "setting", SETTINGS, "ssl");
        }
      }
      case CloudflareTools.DURABLE_OBJECTS -> {
        Args.only(args, tool, Set.of("namespace","cursor","connection"));
        id = Args.string(args, "namespace", Args.HEX32, "a namespace ID");
        cursor = Args.string(args, "cursor", 1024);
        view = id == null ? "namespaces" : "objects";
      }
      case CloudflareTools.QUEUES, CloudflareTools.HYPERDRIVE -> {
        Args.only(args, tool, Set.of("page","connection"));
        Integer selected = Args.integer(args, "page", 1, 10000);
        page = selected == null ? 1 : selected;
      }
      default -> throw Refusal.badInput("Unknown resource.", null);
    }
    return new PlatformRead(tool, view, id, cursor, page, zone);
  }

  ToolResult run(Call c) throws ConnectorException {
    ObjectNode out = Answers.envelope(c, view);
    List<String> path = new ArrayList<>(List.of("accounts", c.settings().accountId()));
    Map<String,String> query = new LinkedHashMap<>();
    String[] fields;
    switch (tool) {
      case CloudflareTools.QUEUES -> {
        path.add("queues");
        fields = new String[]{"queue_id","queue_name","created_on","modified_on","producers_total_count","consumers_total_count"};
      }
      case CloudflareTools.HYPERDRIVE -> {
        path.addAll(List.of("hyperdrive","configs"));
        fields = new String[]{"id","name","created_on","modified_on","origin_connection_limit"};
      }
      case CloudflareTools.DURABLE_OBJECTS -> {
        path.addAll(List.of("workers","durable_objects","namespaces"));
        if (id != null) path.addAll(List.of(id,"objects"));
        if (cursor != null) query.put("cursor", cursor);
        fields = id == null ? new String[]{"id","name","script","class","use_sqlite"}
            : new String[]{"id","hasStoredData"};
      }
      case CloudflareTools.ZONE_SECURITY -> {
        var resolved = c.zones().resolve(c, zone);
        out.set("zone", resolved.node());
        path = new ArrayList<>(List.of("zones", resolved.id()));
        if (view.equals("setting")) {
          path.addAll(List.of("settings", id));
          fields = new String[]{"id","value","modified_on","editable"};
        } else {
          path.addAll(List.of("rulesets","phases",id,"entrypoint"));
          fields = new String[]{"id","ref","action","description","enabled","version","last_updated"};
        }
      }
      default -> throw ConnectorException.badInput("Unknown Cloudflare resource.");
    }
    if (tool.equals(CloudflareTools.QUEUES) || tool.equals(CloudflareTools.HYPERDRIVE)) {
      query.put("page", String.valueOf(page));
      query.put("per_page", "50");
    }
    var response = c.api().get(c, c.api().uri(path, query), tool);
    JsonNode data = response.result();
    if (view.equals("setting")) {
      if (!id.equals(data.path("id").asString(""))) throw ConnectorException.resourceError("Unexpected zone setting identity.", null);
      out.set("item", scalars(data, fields));
    } else {
      if (view.equals("waf")) {
        if (!id.equals(data.path("phase").asString(""))) throw ConnectorException.resourceError("Unexpected WAF phase.", null);
        data = data.path("rules");
      }
      if (!data.isArray()) throw ConnectorException.resourceError("The provider returned an invalid resource list.", null);
      var items = out.putArray("items");
      for (JsonNode entry : data) {
        if (items.size() == 1000) {
          out.put("truncated", true);
          break;
        }
        items.add(scalars(entry, fields));
      }
      Answers.paging(out, response.info());
      String next = response.info().path("cursor").asString("");
      if (!next.isBlank() && next.length() <= 1024) out.put("nextCursor", next);
    }
    return Answers.answer(c, "Cloudflare " + view + " · " + c.cfg().name(), out, List.of());
  }

  private static ObjectNode scalars(JsonNode source, String... fields) {
    ObjectNode result = Answers.F.objectNode();
    for (String field : fields) {
      JsonNode value = source.get(field);
      if (value != null && (value.isString() || value.isBoolean() || value.isNumber())) result.set(field, value);
    }
    return result;
  }
}
