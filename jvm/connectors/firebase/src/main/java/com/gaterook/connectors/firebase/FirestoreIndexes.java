package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SealedCursors;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Composite indexes belong to a whole collection group, including its nested collections. */
record FirestoreIndexes(String group, String id, ObjectNode definition) {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  static boolean change(String tool) {
    return FirestoreTools.CREATE_INDEX.equals(tool) || FirestoreTools.DELETE_INDEX.equals(tool);
  }

  static FirestoreIndexes parse(String tool, JsonNode args, FirestoreSettings settings) throws Refusal {
    String group = args.path("collectionGroup").asString("");
    if (group.isEmpty() || group.contains("/") || group.equals("-") || FirestorePath.problem(group) != null) {
      throw Refusal.bad("Provide a specific collection group ID.", null);
    }
    if (!settings.allowsGroup(group)) {
      throw new Refusal(Refusal.NOT_ALLOWED_COLLECTION, "This connection must allow the entire collection group.", null);
    }
    if (FirestoreTools.DELETE_INDEX.equals(tool)) {
      String id = args.path("indexId").asString("");
      if (!id.matches("[A-Za-z0-9_-]{1,256}")) {
        throw Refusal.bad("Use an index ID from this collection group's listing.", null);
      }
      return new FirestoreIndexes(group, id, null);
    }
    if (!FirestoreTools.CREATE_INDEX.equals(tool)) {
      return new FirestoreIndexes(group, null, null);
    }
    String scope = args.path("queryScope").asString("COLLECTION");
    JsonNode fields = args.path("fields");
    if (!Set.of("COLLECTION", "COLLECTION_GROUP").contains(scope) || !fields.isArray() || fields.size() < 2
        || fields.size() > 100) {
      throw Refusal.bad("Choose the query scope and between 2 and 100 index fields.", null);
    }
    ObjectNode definition = F.objectNode().put("queryScope", scope);
    ArrayNode entries = definition.putArray("fields");
    Set<String> names = new HashSet<>();
    for (JsonNode f : fields) {
      String path = FieldPaths.canonical(f.path("fieldPath").asString(""));
      String mode = f.path("mode").asString("");
      if (!names.add(path) || !Set.of("ASCENDING", "DESCENDING", "CONTAINS").contains(mode)) {
        throw Refusal.bad("Each indexed field needs one distinct path and a supported mode.", null);
      }
      entries.addObject().put("fieldPath", path).put(mode.equals("CONTAINS") ? "arrayConfig" : "order", mode);
    }
    return new FirestoreIndexes(group, null, definition);
  }

  ActionPreview preview(String tool, JsonNode args, ConnectionConfig cfg, FirestoreSettings s) {
    ObjectNode payload = F.objectNode().put("tool", tool).put("connection", cfg.id()).put("version", cfg.version());
    payload.set("arguments", args.deepCopy());
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", id == null ? definition.toString() : "DELETE " + id,
        s.target() + " · " + group, (id == null ? "Create" : "Delete") + " composite index on " + group)
        .withImpact(List.of(new ActionPreview.Field("Effect", id == null ? "Starts an index build and may incur storage charges."
            : "Queries that depend on this index can fail."))).withPayload(payload);
  }

  static ToolResult run(String tool, JsonNode args, FirestoreApi api, FirestoreSettings s, GoogleHttp.Caller c)
      throws Refusal, ConnectorException {
    if (change(tool)) {
      JsonNode p = c.ctx().approvedPayload().orElse(null);
      if (!c.ctx().approved() || c.ctx().approvalId().isEmpty() || p == null || !tool.equals(p.path("tool").asString(""))
          || !c.cfg().id().equals(p.path("connection").asString("")) || c.cfg().version() != p.path("version").asLong(-1)) {
        throw ConnectorException.denied("A current approval for this index and connection is required.");
      }
      args = p.path("arguments");
    }
    FirestoreIndexes index = parse(tool, args, s);
    String root = s.databaseName() + "/collectionGroups/";
    String parent = root + index.group() + "/indexes/";
    String url = api.base(s).toString().replaceAll("/$", "") + "/v1/" + root + Names.encode(index.group()) + "/indexes";
    if (change(tool)) {
      boolean create = FirestoreTools.CREATE_INDEX.equals(tool);
      if (create) {
        api.post(c, URI.create(url), index.definition(), true);
      } else {
        api.delete(c, URI.create(url + "/" + index.id()));
      }
      return ToolResult.json(F.objectNode().put("accepted", true).put("collectionGroup", index.group()),
          create ? "Firestore accepted the index build. List indexes to check its state." : "Firestore accepted index deletion.");
    }
    int limit = Math.clamp(args.path("limit").asInt(25), 1, Math.max(1, Math.min(100, c.ctx().limits().maxRows())));
    url += "?pageSize=" + limit;
    String hash = SealedCursors.hash(F.arrayNode().add(c.cfg().version()).add(parent));
    if (args.has("cursor")) {
      String token = FirestoreConnector.CURSORS.open(c.ctx(), tool, args.path("cursor").asString(""), c.cfg().id(),
          hash).asString("");
      url += "&pageToken=" + Names.encode(token);
    }
    JsonNode page = api.get(c, URI.create(url));
    ObjectNode out = F.objectNode();
    ArrayNode indexes = out.putArray("indexes");
    long budget = FirestoreConnector.budget(c.ctx());
    for (JsonNode entry : page.path("indexes")) {
      String name = entry.path("name").asString("");
      if (!name.startsWith(parent) || !name.substring(parent.length()).matches("[A-Za-z0-9_-]{1,256}")) {
        throw ConnectorException.denied("Firestore returned an index outside this collection group.");
      }
      ObjectNode item = F.objectNode().put("indexId", name.substring(parent.length()))
          .put("queryScope", entry.path("queryScope").asString("")).put("state", entry.path("state").asString(""));
      item.set("fields", entry.path("fields"));
      budget -= Names.utf8Length(item.toString());
      if (budget < 0 || indexes.size() == limit) {
        throw ConnectorException.badInput("The index page exceeds the response limit. Request fewer indexes.");
      }
      indexes.add(item);
    }
    String next = page.path("nextPageToken").asString("");
    if (!next.isEmpty() && next.length() <= 4096) {
      out.put("nextCursor", FirestoreConnector.CURSORS.seal(c.ctx(), tool, c.cfg().id(), hash, F.stringNode(next)));
    }
    return ToolResult.json(out, indexes.size() + " composite indexes.");
  }
}
