package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Suggestions;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * One search engine behind the search_* tools (docs/search-engines.md). Hits come back in one shape —
 * {@code {"id"?, "score"?, "document"}} — and facets as {@code {field: {value: count}}}, whatever the engine calls them.
 */
abstract class SearchBackend extends StoreBackend {

  /** A sort key. */
  record Sort(String field, boolean descending) {}

  /**
   * search_query.
   *
   * @param text   the words, {@code null} or empty for every match of the filter
   * @param vector a vector to search near, with {@code vectorField}; alone or with {@code text}
   */
  record Query(String index, String text, Filter.Node filter, List<String> facets, List<Sort> sort,
      List<String> fields, List<String> searchFields, int limit, int offset, List<Double> vector,
      String vectorField) {}

  /** A page of hits: the total when the engine says it, exact or estimated. */
  record Hits(List<ObjectNode> hits, Long total, boolean exact, ObjectNode facets) {}

  /** Documents fetched by id; {@code missing}: ids that don't exist. */
  record Documents(List<ObjectNode> documents, List<JsonNode> missing) {}

  @Override
  final String listField() {
    return "indexes";
  }

  boolean hasTaskStatus() {
    return false;
  }

  ObjectNode task(Call c, String index, long id) throws ConnectorException {
    throw ConnectorException.badInput(name() + " has no index task status operation.");
  }

  /** What a field name in a filter, a facet, a sort or a field list may be here. */
  abstract Pattern fieldPattern();

  /** The words of {@link #fieldPattern} for an agent. */
  abstract String fieldRule();

  /** Checks the filter's fields and operators for this engine, without I/O. */
  void checkFilter(Filter.Node filter) throws Filter.Invalid {
    Filter.checkFields(filter, fieldPattern(), fieldRule());
  }

  /** Why {@code q} can't run here (sorting on Algolia, a vector on Algolia), or {@code null}: no I/O. */
  abstract String queryProblem(Query q);

  /** Why {@code id} can't be a document id here, or {@code null}. */
  String idProblem(JsonNode id) {
    return null;
  }

  /** The field each document of a write must carry its id in, when known without I/O; {@code null}: looked up. */
  abstract String fixedIdField();

  /** The indexes the credentials see: {@code {name, documents?, …}}. */
  abstract List<ObjectNode> indexes(Call c) throws ConnectorException;

  /**
   * Service suggestions: the indexes the credentials see, for the connection's list. A key that may not list them
   * (the connection's own names stood in, {@link #listed}) offers none.
   */
  @Override
  void service(Call c, Suggestions.Builder out) throws ConnectorException {
    StoreSuggestions.offerList(this, c.cfg(), indexes(c), out);
  }

  /** One index: its fields or settings and its size. */
  abstract ObjectNode describe(Call c, String index) throws ConnectorException;

  abstract Hits search(Call c, Query q) throws ConnectorException;

  abstract Documents documents(Call c, String index, List<JsonNode> ids, List<String> fields)
      throws ConnectorException;

  // ── Indexes ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** The id field of a new index when the call names none: {@code id}; Algolia's {@code objectID}. */
  String defaultPrimaryKey() {
    return "id";
  }

  /** What a field of a new index may be called here: as in a filter, unless the engine says otherwise. */
  Pattern newFieldPattern() {
    return fieldPattern();
  }

  /** The words of {@link #newFieldPattern} for an agent. */
  String newFieldRule() {
    return fieldRule();
  }

  /**
   * Why a new index can't be made here as asked, without I/O: an id field the engine can't take, fields it needs and
   * lacks (Typesense) or can't honour (a type, a flag, any field on Meilisearch); {@code null} when it can.
   */
  abstract String createProblem(String primaryKey, List<IndexFields.Field> fields);

  /** What the approver of a new index reads besides the request (Algolia's way of making one), or {@code null}. */
  String createNote() {
    return null;
  }

  /** Whether an index of that name exists now: one cheap read. */
  abstract boolean exists(Call c, String index) throws ConnectorException;

  /**
   * What an index to delete holds, read before the approval.
   *
   * @param documents its document count, {@code null} where the engine doesn't say
   * @param warnings  what else the approver should know (Algolia's replicas)
   * @param refusal   why it can't be deleted as it is (an Algolia replica), or {@code null}
   * @param resolved  what the request needs (Azure AI Search's ETag)
   */
  record Dropping(Long documents, List<String> warnings, String refusal, ObjectNode resolved) {}

  /** {@link Dropping} of an index; one that doesn't exist is refused as bad input that names it. */
  abstract Dropping dropping(Call c, String index) throws ConnectorException;

  /** The refusal of a deletion of an index that doesn't exist. */
  static ConnectorException missing(ConnectionConfig cfg, String index) {
    return ConnectorException.badInput(index + " doesn't exist on " + cfg.name() + ": there is nothing to delete. "
        + "Call " + SearchTools.LIST + " to see the indexes.");
  }

  // ── Settings ────────────────────────────────────────────────────────────────────────────────────────────────

  /** The most a settings change may be, as JSON. */
  static final int MAX_SETTINGS_BYTES = 64 * 1024;

  /**
   * Why {@code settings} can't be sent here, without I/O: a key outside the engine's allowlist, one that sets a key or
   * a credential, a field the engine can't take; {@code null} when it can.
   */
  abstract String settingsProblem(JsonNode settings);

  /** The settings or schema a change is compared with, read before the approval; a missing index is refused. */
  abstract JsonNode currentSettings(Call c, String index) throws ConnectorException;

  /**
   * What a settings change does to {@code current}, one line each, bounded; empty when it changes nothing. A change the
   * current settings refuse (a field that exists already) is thrown as bad input.
   */
  abstract List<String> settingsDiff(Change change, JsonNode current) throws ConnectorException;

  /** What the request of a settings change needs of {@code current} (Azure AI Search's whole definition and ETag). */
  ObjectNode resolveSettings(Change change, JsonNode current) {
    return F.objectNode();
  }

  /** How a settings change is undone, for the approver. */
  String settingsUndo() {
    return "Write the earlier values back: each is shown above";
  }

  /** What one line of {@link #settingsDiff} is about: a setting, or a field of a schema. */
  String settingsNoun() {
    return "setting";
  }

  /** Drops what the backend remembers of an index once a change of it ran, or may have: its schema or its key. */
  void forgetIndex(ConnectionConfig cfg, String index) {}

  /** The primary key of a creation. */
  static String primaryKeyOf(Change change) {
    return change.spec().path("primaryKey").asString("id");
  }

  /** The fields of a creation or a schema change, read again. */
  static List<IndexFields.Field> fieldsOf(JsonNode list) throws ConnectorException {
    try {
      return IndexFields.of(list);
    } catch (Args.Refused r) {
      throw ConnectorException.badInput(r.getMessage());
    }
  }

  /** The settings of a settings change. */
  static JsonNode settingsOf(Change change) {
    return change.spec().path("settings");
  }

  /**
   * Each key of {@code settings} against {@code current}: {@code key: before → after} where it changes. With
   * {@code merged} (Meilisearch), an object is compared key by key, as the engine merges it into the current one.
   */
  static List<String> keyDiff(JsonNode current, JsonNode settings, boolean merged) {
    List<String> out = new ArrayList<>();
    for (var e : settings.properties()) {
      JsonNode before = current.get(e.getKey());
      JsonNode after = e.getValue();
      if (merged ? covered(before, after) : same(before, after)) {
        continue;
      }
      out.add(e.getKey() + ": " + (before == null ? "(not set)" : shorten(before.toString(), 240)) + " → "
          + (after.isNull() ? "null (the default)" : shorten(after.toString(), 240)) + (merged && after.isObject()
          && before != null && before.isObject() ? " (keys left out keep their values)" : ""));
    }
    return out;
  }

  private static boolean same(JsonNode before, JsonNode after) {
    return before == null ? after.isNull() : before.equals(after);
  }

  /** Whether {@code after}, merged into {@code before}, leaves it as it is. */
  private static boolean covered(JsonNode before, JsonNode after) {
    if (after.isObject() && before != null && before.isObject()) {
      for (var e : after.properties()) {
        if (!covered(before.get(e.getKey()), e.getValue())) {
          return false;
        }
      }
      return true;
    }
    return same(before, after);
  }

  /** At most {@code max} lines, and how many more there are. */
  static List<String> bounded(List<String> lines, int max) {
    if (lines.size() <= max) {
      return lines;
    }
    List<String> out = new ArrayList<>(lines.subList(0, max));
    out.add("…and " + (lines.size() - max) + " more");
    return out;
  }

  /** What a write needs looked up first, with I/O: the id field ({@code idField}) when it isn't fixed. */
  ObjectNode resolve(Call c, Change change) throws ConnectorException {
    return F.objectNode().put("idField", fixedIdField());
  }

  /** The same without I/O, for describeAction. */
  ObjectNode resolvedWithoutIo(ConnectionConfig cfg, Change change) {
    String field = fixedIdField();
    return F.objectNode().put("idField", field == null ? "id" : field);
  }

  /** The exact request of a change, without credentials and without I/O. */
  abstract ServiceHttp.Request request(ConnectionConfig cfg, Change change) throws ConnectorException;

  /** Where a change's request goes: the connection's endpoint, or Algolia's write host. */
  ServiceHttp.Endpoint changeEndpoint(ConnectionConfig cfg, Change change) throws ConnectorException {
    return endpoint(cfg);
  }

  /**
   * What the engine answered to a sent change, after waiting a few seconds for an engine that applies it later
   * (Algolia's and Meilisearch's tasks): {@code {"indexed"|"deleted": n, "applied": true|false, …}}, and for an index
   * itself {@code {"created"|"deleted": true, …}} or {@code {"updated": [keys], …}}.
   */
  abstract ObjectNode changed(Call c, Change change, ServiceHttp.Response r) throws ConnectorException;

  /**
   * The connection's own names when the key may not list indexes: a search key of Meilisearch, Algolia or Azure AI
   * Search. Names with * can't stand for an index, so without exact names the refusal stands.
   */
  final List<ObjectNode> listed(ConnectionConfig cfg, ServiceHttp.Response response, ServiceHttp.Request r)
      throws ConnectorException {
    return listed(cfg, response, r, "the key", "use a key that may list them");
  }

  /**
   * {@link #listed}, worded for the credentials: {@code who} may not list indexes ({@code the key}), {@code fix} says
   * how it could ({@code use a key that may list them}).
   */
  final List<ObjectNode> listed(ConnectionConfig cfg, ServiceHttp.Response response, ServiceHttp.Request r,
      String who, String fix) throws ConnectorException {
    List<ObjectNode> out = new ArrayList<>();
    for (String name : cfg.strings("/indexes")) {
      if (!name.contains("*") && nameProblem(name) == null) {
        out.add(F.objectNode().put("name", name).put("listedBy", "the connection: " + who + " may not list indexes"));
      }
    }
    if (out.isEmpty()) {
      throw ConnectorException.denied(name() + " refused " + r.what() + " (" + response.status() + "): " + who
          + " may not list indexes. Name the indexes agents may use under Indexes, or " + fix + ".");
    }
    return out;
  }

  /**
   * When the key may not list indexes and the connection's names stood in for the list ({@link #listed}): one search
   * of the first, so that a key the engine refuses fails the test rather than passing it on the names alone.
   */
  final void verifyListed(Call c, List<ObjectNode> indexes) throws ConnectorException {
    if (indexes.isEmpty() || !indexes.stream().allMatch(i -> i.has("listedBy"))) {
      return;
    }
    String first = indexes.getFirst().path("name").asString("");
    try {
      search(c, new Query(first, null, null, List.of(), List.of(), List.of(), List.of(), 1, 0, null, null));
    } catch (ConnectorException e) {
      if (e.kind() == ConnectorException.Kind.DENIED) {
        throw ConnectorException.denied(name() + " refused a search of " + first + " with the API key of "
            + c.cfg().name() + ": check the key under Credentials, and that it may search " + first + ".");
      }
      throw e;
    }
  }

  /** Which of a change's ids exist, for the approver; at most 100 are looked up. */
  List<JsonNode> existing(Call c, Change change) throws ConnectorException {
    List<JsonNode> ids = ids(change);
    if (ids.isEmpty()) {
      return List.of();
    }
    List<JsonNode> asked = ids.subList(0, Math.min(ids.size(), 100));
    Documents found = documents(c, change.target(), asked, List.of(idFieldOf(change)));
    List<JsonNode> out = new ArrayList<>(asked);
    out.removeIf(id -> found.missing().stream().anyMatch(m -> m.asString().equals(id.asString())));
    return out;
  }

  /** The ids of a change: the delete's, or each document's id field. */
  static List<JsonNode> ids(Change change) {
    List<JsonNode> out = new ArrayList<>();
    if ("delete".equals(change.op())) {
      change.ids().forEach(out::add);
    } else {
      String field = idFieldOf(change);
      change.records().forEach(d -> {
        JsonNode id = d.get(field);
        if (id != null) {
          out.add(id.isString() ? id : F.stringNode(id.asString()));
        }
      });
    }
    return out;
  }

  static String idFieldOf(Change change) {
    return change.resolved().path("idField").asString("id");
  }

  /** A document id as text: ids are text or integers. */
  static String idText(JsonNode id) {
    return id.isString() ? id.asString() : Long.toString(id.asLong());
  }
}
