package com.gaterook.connectors.search;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The same bounded request is validated for classification, human review and execution. */
record SharedRelevanceAction(String family, String name, String action, JsonNode value) {
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final int MAX_BYTES = 64 * 1024;
  private static final Set<String> INPUT = Set.of("connection", "family", "name", "action", "value", "note");

  static SharedRelevanceAction parse(SearchBackend backend, JsonNode args, boolean mutation) throws Args.Refused {
    if (!(backend instanceof SharedRelevance resource)) {
      throw new Args.Refused("unsupported", "This engine has no shared relevance tools.", null);
    }
    if (!args.isObject() || !INPUT.containsAll(args.propertyNames())) throw invalid();
    String family = Args.text(args, "family");
    String name = Args.text(args, "name");
    String action = Args.text(args, "action");
    JsonNode value = args.get("value");
    if (family == null || name == null || name.isBlank() || name.length() > 255
        || mutation && !("set".equals(action) || "delete".equals(action))
        || !mutation && (args.has("action") || args.has("note"))
        || "set".equals(action) != (value != null)
        || value != null && (!value.isObject() || ServiceHttp.bytes(value).length > MAX_BYTES)) {
      throw invalid();
    }
    resource.validateShared(family, name, value);
    return new SharedRelevanceAction(family, name, action, value);
  }

  private static Args.Refused invalid() {
    return new Args.Refused("bad-argument", "Specify one shared resource by family and name. Set requires its "
        + "complete value, up to 64 KiB. Delete and read take no value.", null);
  }

  ObjectNode request() {
    ObjectNode out = F.objectNode().put("family", family).put("name", name);
    if (action != null) out.put("action", action);
    if (value != null) out.set("value", value);
    return out;
  }

  String summary() {
    return ("delete".equals(action) ? "Delete " : "Set ") + family + " resource " + name;
  }

  private SharedRelevance.State inspect(Call c, SearchBackend backend) throws ConnectorException {
    if (!SharedRelevance.validIndexScope(c.cfg())) {
      throw ConnectorException.denied("The connection has an invalid index scope.");
    }
    boolean mutation = action != null;
    if (mutation && !SharedRelevance.allIndexes(c.cfg())) {
      throw ConnectorException.denied("This engine can attach another index during a shared change. "
          + "The connection must allow all indexes.");
    }
    SharedRelevance.State state = ((SharedRelevance) backend).inspectShared(c, family, name, mutation);
    for (String index : state.indexes()) {
      if (backend.nameProblem(index) != null || !backend.allows(c.cfg(), index)) {
        throw ConnectorException.denied("The connection does not cover every index using this shared resource.");
      }
    }
    if (state.indexes().isEmpty() && !SharedRelevance.allIndexes(c.cfg())) {
      throw ConnectorException.denied("The shared resource cannot be associated with an allowed index.");
    }
    if (!fitsReview(state)) {
      throw ConnectorException.denied("The complete resource and its index references exceed 64 KiB.");
    }
    return state;
  }

  static boolean fitsReview(SharedRelevance.State state) {
    return ServiceHttp.bytes(snapshot(state)).length <= MAX_BYTES;
  }

  private static ObjectNode snapshot(SharedRelevance.State state) {
    ObjectNode result = F.objectNode().put("revision", state.revision());
    result.set("previous", state.value());
    state.indexes().forEach(result.putArray("indexes")::add);
    return result;
  }

  private ObjectNode payload(ConnectionConfig cfg, SharedRelevance.State state) {
    ObjectNode payload = F.objectNode().put("tool", SearchTools.CHANGE_SHARED).put("connectionId", cfg.id())
        .put("connectionVersion", cfg.version()).put("engine", cfg.type());
    payload.set("request", request());
    payload.set("snapshot", snapshot(state));
    return payload;
  }

  ActionPreview preview(String target, SharedRelevance.State state) {
    ObjectNode details = request();
    if (state != null) {
      details.set("previous", state.value());
      state.indexes().forEach(details.putArray("affectedIndexes")::add);
    }
    String warning = "All indexes referencing this service-wide resource are affected, including any attached "
        + "concurrently by another administrator.";
    if ("delete".equals(action)) warning += " Queries that depend on the deleted resource may fail.";
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", details.toPrettyString(), target,
        StoreBackend.shorten(summary(), 120)).withWarnings(List.of(warning));
  }

  PreparedAction prepare(Call c, SearchBackend backend, String target) throws ConnectorException {
    SharedRelevance.State state = inspect(c, backend);
    if (value == null ? state.value().isNull() : value.equals(state.value())) {
      return PreparedAction.noChange("The shared relevance resource already has the requested state.");
    }
    ((SharedRelevance) backend).beforeSharedChange(value, state);
    return PreparedAction.approval(preview(target, state).withPayload(payload(c.cfg(), state)), null);
  }

  ToolResult read(Call c, SearchBackend backend) throws ConnectorException {
    SharedRelevance.State state = inspect(c, backend);
    ObjectNode out = request();
    out.set("value", state.value());
    state.indexes().forEach(out.putArray("affectedIndexes")::add);
    return ToolResult.json(out, "Shared relevance resource " + name + ".");
  }

  static ToolResult execute(Call c, SearchBackend backend) throws ConnectorException, Args.Refused {
    JsonNode approved = c.ctx().approvedPayload().orElse(F.nullNode());
    if (!c.ctx().approved() || c.ctx().approvalId().filter(id -> !id.isBlank()).isEmpty()
        || !SearchTools.CHANGE_SHARED.equals(approved.path("tool").asString(""))
        || !c.cfg().type().equals(approved.path("engine").asString(""))
        || !c.cfg().id().equals(approved.path("connectionId").asString(""))
        || !approved.path("connectionVersion").isIntegralNumber()
        || c.cfg().version() != approved.path("connectionVersion").asLong(-1)) {
      throw ConnectorException.denied("A person must review this shared change for the current connection.");
    }
    SharedRelevanceAction change = parse(backend, approved.path("request"), true);
    SharedRelevance.State current = change.inspect(c, backend);
    if (!change.payload(c.cfg(), current).equals(approved)) {
      throw ConnectorException.denied("The shared resource or its affected indexes changed. Request a new review.");
    }
    ((SharedRelevance) backend).beforeSharedChange(change.value, current);
    ObjectNode out = ((SharedRelevance) backend).writeShared(c, change.family, change.name, change.value, current);
    return ToolResult.json(out, change.summary() + " completed.");
  }
}
