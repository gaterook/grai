package com.gaterook.connectors.cosmosdb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SealedCursors;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Container creation, conditional deletion, and the incremental change feed of a permitted container. */
final class ContainerOperations {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Pattern ETAG = Pattern.compile("\"[!#-~]{1,126}\"");

  private ContainerOperations() {}

  static boolean changes(String tool) {
    return CosmosTools.CREATE.equals(tool) || CosmosTools.DELETE.equals(tool);
  }

  static CosmosTarget target(String tool, JsonNode args, CosmosSettings s) throws Refusal {
    CosmosTarget t = CosmosTarget.of(args, s);
    if (changes(tool) && s.readOnlyKey()) {
      throw new Refusal(Refusal.READ_ONLY_KEY, "This connection uses a read-only key.", null);
    }
    if (CosmosTools.CREATE.equals(tool)
        && !args.path("partitionKeyPath").asString("").matches("(/[A-Za-z_][A-Za-z0-9_-]{0,127}){1,8}")) {
      throw Refusal.bad("Use a partition key path such as /tenant or /customer/id.", null);
    }
    if (CosmosTools.FEED.equals(tool)) {
      if (!s.crossPartition()) {
        throw new Refusal(Refusal.CROSS_PARTITION, "Reading physical partition ranges needs cross-partition reads.", null);
      }
      if (args.has("range") && !args.path("range").asString("").matches("[0-9]{1,12}")) {
        throw Refusal.bad("Choose a numeric partition range from this container.", null);
      }
    }
    return t;
  }

  private static ObjectNode body(CosmosTarget target, JsonNode args) {
    ObjectNode body = F.objectNode().put("id", target.container());
    body.putObject("partitionKey").put("kind", "Hash").put("version", 2).putArray("paths")
        .add(args.path("partitionKeyPath").asString());
    return body;
  }

  static ActionPreview preview(String tool, JsonNode args, ConnectionConfig cfg, CosmosSettings s, String etag)
      throws Refusal {
    CosmosTarget t = target(tool, args, s);
    boolean create = CosmosTools.CREATE.equals(tool);
    ObjectNode payload = F.objectNode().put("tool", tool).put("connection", cfg.id()).put("version", cfg.version());
    payload.set("arguments", args.deepCopy());
    if (etag != null) {
      payload.put("etag", etag);
    }
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", create ? body(t, args).toString() : "DELETE " + t.path(),
        cfg.name() + " · " + s.endpoint().label(), (create ? "Create " : "Delete ") + t.shown())
        .withImpact(List.of(new ActionPreview.Field("Effect", create ? "Creates a container. Azure may bill throughput."
            : "Permanently deletes this container and every item in it."))).withPayload(payload);
  }

  static PreparedAction prepare(String tool, JsonNode args, CosmosHttp http, CosmosHttp.Call c)
      throws Refusal, ConnectorException {
    CosmosTarget t = target(tool, args, c.settings());
    String etag = null;
    if (CosmosTools.DELETE.equals(tool)) {
      CosmosHttp.Answer current = http.send(c, CosmosHttp.Request.get(t.path(), "colls", t.link(), t.shown()));
      etag = current.body().path("_etag").asString("");
      if (!t.container().equals(current.body().path("id").asString("")) || !ETAG.matcher(etag).matches()) {
        throw ConnectorException.denied("Cosmos DB did not confirm this container's ID and version.");
      }
    }
    return PreparedAction.approval(preview(tool, args, c.cfg(), c.settings(), etag), null);
  }

  static ToolResult change(String tool, CosmosHttp http, CosmosHttp.Call c) throws ConnectorException, Refusal {
    JsonNode p = c.ctx().approvedPayload().orElse(null);
    if (!c.ctx().approved() || c.ctx().approvalId().isEmpty() || p == null || !tool.equals(p.path("tool").asString(""))
        || !c.cfg().id().equals(p.path("connection").asString("")) || c.cfg().version() != p.path("version").asLong(-1)) {
      throw ConnectorException.denied("A current approval for this container and connection is required.");
    }
    JsonNode args = p.path("arguments");
    CosmosTarget t = target(tool, args, c.settings());
    CosmosHttp.Request request;
    if (CosmosTools.CREATE.equals(tool)) {
      request = new CosmosHttp.Request("POST", "/dbs/" + CosmosIds.encode(t.database()) + "/colls", "colls",
          "dbs/" + t.database(), Map.of(), body(t, args).toString().getBytes(StandardCharsets.UTF_8),
          "application/json", true, "container creation");
    } else {
      String etag = p.path("etag").asString("");
      if (!ETAG.matcher(etag).matches()) {
        throw ConnectorException.denied("The container approval has no specific version.");
      }
      request = new CosmosHttp.Request("DELETE", t.path(), "colls", t.link(), Map.of("If-Match", etag),
          null, null, true, "container deletion");
    }
    CosmosHttp.Answer answer = http.send(c, request);
    return ToolResult.json(F.objectNode().put("database", t.database()).put("container", t.container())
        .put("status", answer.status()), "Cosmos DB accepted " + request.verb() + " for " + t.shown() + ".");
  }

  static ToolResult feed(JsonNode args, CosmosHttp http, CosmosHttp.Call c) throws Refusal, ConnectorException {
    CosmosTarget t = target(CosmosTools.FEED, args, c.settings());
    String range = args.path("range").asString(null);
    boolean list = range == null;
    String hash = SealedCursors.hash(F.arrayNode().add(c.cfg().version()).add(t.link()).add(range));
    String cursor = args.path("cursor").asString(null);
    String token = cursor == null ? null : Cursors.open(c.ctx(), CosmosTools.FEED, cursor, c.cfg().id(), hash);
    int limit = Math.clamp(args.path("limit").asInt(25), 1, Math.max(1, Math.min(100, c.ctx().limits().maxRows())));
    String resource = list ? "pkranges" : "docs";
    CosmosHttp.Request request = CosmosHttp.Request.get(t.path() + "/" + resource, resource, t.link(), "the change feed")
        .with("x-ms-max-item-count", Integer.toString(limit));
    if (!list) {
      request = request.with("A-IM", "Incremental feed").with("x-ms-documentdb-partitionkeyrangeid", range);
    }
    if (token != null) {
      request = request.with(list ? "x-ms-continuation" : "If-None-Match", token);
    }
    CosmosHttp.Answer page = http.send(c, request, 304);
    ObjectNode out = F.objectNode().put("requestCharge", page.charge());
    ArrayNode entries = out.putArray(list ? "ranges" : "changes");
    long budget = CosmosDbConnector.budget(c.ctx());
    for (JsonNode raw : page.body().path(list ? "PartitionKeyRanges" : "Documents")) {
      JsonNode value = list ? raw.path("id") : CosmosValues.shown(raw, c.ctx().limits().maxCellChars());
      long size = value.toString().getBytes(StandardCharsets.UTF_8).length;
      if (entries.size() == limit || size > budget) {
        throw ConnectorException.badInput("The feed page exceeded the endpoint's response limit. Retry with a smaller limit.");
      }
      entries.add(value);
      budget -= size;
    }
    String next = list ? page.continuation() : page.header("etag");
    if (next == null && !list && page.status() == 304) {
      next = token;
    }
    if (next != null) {
      String sealed = Cursors.seal(c.ctx(), CosmosTools.FEED, c.cfg().id(), hash, next);
      if (sealed == null) {
        throw ConnectorException.resourceError("Cosmos DB returned an unusable change feed continuation.", null);
      }
      out.put("nextCursor", sealed);
    }
    return ToolResult.json(out, entries.size() + (list ? " partition ranges." : " changed items."));
  }
}
