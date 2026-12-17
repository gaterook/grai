package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectorException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Typesense v30 service-wide synonym and curation sets. Collection listings alone can be key-filtered. */
final class TypesenseSets {
  private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}");
  private static final Set<String> SYNONYM = Set.of("id", "root", "synonyms");
  private static final Set<String> CURATION = Set.of("id", "rule", "includes", "excludes", "filter_curated_hits",
      "remove_matched_tokens", "stop_processing");
  private static final Set<String> SEARCH_ACTIONS = Set.of("*", "documents:*", "documents:search");
  private static final List<String> RULE_DEFAULTS = List.of("stem", "synonyms");
  private static final int INVENTORY_BYTES = 16 << 20;
  private static final int MAX_COLLECTIONS = 10_000;
  private static final String EXTENDED = ":extended";
  private static final Object[] WRITES = new Object[32];
  static {
    Arrays.setAll(WRITES, i -> new Object());
  }

  private final TypesenseBackend backend;

  TypesenseSets(TypesenseBackend backend) {
    this.backend = backend;
  }

  static void validate(String family, String name, JsonNode value) throws Args.Refused {
    if (!("synonyms".equals(family) || "curation".equals(family)) || name == null || !NAME.matcher(name).matches()) {
      throw new Args.Refused("bad-argument", "Use the synonyms or curation family and a valid Typesense set name.", null);
    }
    if (value == null) return;
    JsonNode items = value.path("items");
    if (!value.isObject() || value.size() != 1 || !items.isArray() || items.size() > 100
        || ServiceHttp.bytes(value).length > SearchBackend.MAX_SETTINGS_BYTES) {
      throw invalid();
    }
    Set<String> ids = new HashSet<>();
    for (JsonNode item : items) {
      if (!boundedText(item.path("id"), 128) || !ids.add(item.get("id").asString())) throw invalid();
      if ("synonyms".equals(family)) {
        validateSynonym(item);
      } else {
        validateCuration(item);
      }
    }
  }

  private static void validateSynonym(JsonNode item) throws Args.Refused {
    JsonNode terms = item.path("synonyms");
    if (!fields(item, SYNONYM) || !terms.isArray() || terms.isEmpty() || terms.size() > 64) throw invalid();
    for (JsonNode word : terms) {
      if (!boundedText(word, 256)) throw invalid();
    }
    if (item.has("root")) {
      JsonNode root = item.get("root");
      if (!root.isString() || !root.asString().isEmpty() && !boundedText(root, 256)) throw invalid();
    }
  }

  private static void validateCuration(JsonNode item) throws Args.Refused {
    JsonNode rule = item.path("rule");
    if (!fields(item, CURATION) || !fields(rule, Set.of("query", "match")) || !boundedText(rule.path("query"), 256)
        || !Set.of("exact", "contains").contains(rule.path("match").asString(""))
        || !targets(item, "includes") || !targets(item, "excludes")
        || item.path("includes").isEmpty() && item.path("excludes").isEmpty()) {
      throw invalid();
    }
    for (String flag : List.of("filter_curated_hits", "remove_matched_tokens", "stop_processing")) {
      if (item.has(flag) && !item.get(flag).isBoolean()) throw invalid();
    }
  }

  private static boolean targets(JsonNode item, String field) {
    if (!item.has(field)) return true;
    JsonNode targets = item.get(field);
    boolean include = field.equals("includes");
    if (!targets.isArray() || targets.size() > 100) return false;
    for (JsonNode target : targets) {
      if (!fields(target, include ? Set.of("id", "position") : Set.of("id")) || !boundedText(target.path("id"), 256)) {
        return false;
      }
      if (include && (!target.path("position").isIntegralNumber() || !target.get("position").canConvertToInt()
          || target.get("position").asInt() < 1)) return false;
    }
    return true;
  }

  private static boolean fields(JsonNode object, Set<String> allowed) {
    return object.isObject() && allowed.containsAll(object.propertyNames());
  }

  private static boolean unsafeCharacter(int codePoint) {
    return Character.isISOControl(codePoint) || codePoint == 0x2028 || codePoint == 0x2029
        || codePoint >= 0x202a && codePoint <= 0x202e || codePoint >= 0x2066 && codePoint <= 0x2069;
  }

  private static boolean boundedText(JsonNode field, int max) {
    if (!field.isString()) return false;
    String text = field.asString();
    return !text.isBlank() && text.length() <= max && text.codePoints().noneMatch(TypesenseSets::unsafeCharacter);
  }

  private static Args.Refused invalid() {
    return new Args.Refused("bad-argument", "Provide a bounded Typesense items array with unique IDs. Synonyms accept "
        + "synonyms and optional root. Curations accept a query rule and included or excluded document IDs.", null);
  }

  SharedRelevance.State inspect(Call c, String family, String name, boolean mutation) throws ConnectorException {
    return inspect(c, family, name, mutation, backend.auth(c));
  }

  private SharedRelevance.State inspect(Call c, String family, String name, boolean mutation,
      Map<String, List<String>> key) throws ConnectorException {
    verify(family, name, null);
    if (!SharedRelevance.validIndexScope(c.cfg())) throw outside();
    boolean allIndexes = SharedRelevance.allIndexes(c.cfg());
    if (mutation && !allIndexes) throw outside();
    String resource = resource(family);
    Inventory inventory = inventory(c, key, resource, name);
    JsonNode current = read(c, key, "/" + resource + "/" + ServiceHttp.seg(name),
        SearchBackend.MAX_SETTINGS_BYTES + 1024, true);
    JsonNode value = current;
    if (!current.isNull()) {
      if (!current.isObject() || current.size() != 2 || !name.equals(current.path("name").asString(null))
          || !current.path("items").isArray() || current.path("items").size() > 100) throw incomplete();
      value = ServiceHttp.JSON.createObjectNode().set("items", current.get("items"));
      if (ServiceHttp.bytes(value).length > SearchBackend.MAX_SETTINGS_BYTES) throw incomplete();
    }
    // v30 has no collection ETag. Verify the complete credential and inventory again before exposing a
    // value on a restricted connection; a concurrent new reference must not disclose the set.
    if (!allIndexes && !inventory.equals(inventory(c, key, resource, name))) throw outside();
    ObjectNode snapshot = ServiceHttp.JSON.createObjectNode().put("family", family).put("name", name);
    snapshot.set("value", value);
    var indexes = snapshot.putArray("indexes");
    inventory.affected().forEach(indexes::add);
    try {
      String revision = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(ServiceHttp.bytes(snapshot)));
      if (!value.isNull()) {
        try {
          validate(family, name, writableView(family, value));
        } catch (Args.Refused unsupported) {
          revision += EXTENDED;
        }
      }
      return new SharedRelevance.State(value, inventory.affected(), revision);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is required by the JDK", e);
    }
  }

  private record Inventory(Set<String> collections, List<String> affected) {}

  private Inventory inventory(Call c, Map<String, List<String>> key, String resource, String name)
      throws ConnectorException {
    completeCredential(c, key);
    // v30 returns all collection summaries in one response when offset and limit are omitted.
    JsonNode all = read(c, key, "/collections", INVENTORY_BYTES, false);
    if (!all.isArray() || all.size() > MAX_COLLECTIONS) throw incomplete();
    Set<String> names = new HashSet<>();
    Set<String> affected = new TreeSet<>();
    for (JsonNode collection : all) {
      JsonNode index = collection.path("name");
      JsonNode sets = collection.path(resource);
      if (!boundedText(index, 512) || !names.add(index.asString()) || !sets.isArray()) throw incomplete();
      for (JsonNode bound : sets) {
        if (!boundedText(bound, 512)) throw incomplete();
        if (bound.asString().equals(name)) {
          if (!backend.allows(c.cfg(), index.asString())) throw outside();
          affected.add(index.asString());
        }
      }
    }
    if (affected.isEmpty() && !SharedRelevance.allIndexes(c.cfg())) throw outside();
    return new Inventory(Set.copyOf(names), List.copyOf(affected));
  }

  private void completeCredential(Call c, Map<String, List<String>> key) throws ConnectorException {
    String credential = key.get("X-TYPESENSE-API-KEY").getFirst();
    if (credential.length() < 4 || !credential.substring(0, 4).chars().allMatch(ch -> ch >= 33 && ch < 127)) {
      throw incomplete();
    }
    String prefix = credential.substring(0, 4);
    // v30 GET /keys is unfiltered, including for a collection-restricted key granted keys:list. Values are redacted
    // to their first four characters. Every possible match must grant unfiltered search across all collections.
    JsonNode keys = read(c, key, "/keys", INVENTORY_BYTES, false).path("keys");
    if (!keys.isArray() || keys.size() > MAX_COLLECTIONS) throw incomplete();
    boolean matched = false;
    for (JsonNode row : keys) {
      JsonNode p = row.path("value_prefix");
      if (!p.isString() || p.asString().isEmpty() || p.asString().length() > 4
          || !row.path("collections").isArray()) throw incomplete();
      if (!prefix.equals(p.asString())) continue;
      matched = true;
      if (row.get("collections").valueStream().noneMatch(it -> it.isString() && "*".equals(it.asString()))
          || !row.path("actions").isArray()
          || row.get("actions").valueStream().noneMatch(it -> it.isString() && SEARCH_ACTIONS.contains(it.asString()))) {
        throw incomplete();
      }
    }
    if (!matched) {
      // The bootstrap key isn't listed. Typesense authenticates this dedicated endpoint separately; search-only
      // derived keys cannot list keys, and the separate health credential alone cannot list collections or keys.
      JsonNode health = read(c, key, "/health_with_rusage", 32_768, false);
      if (!health.path("ok").isBoolean() || !health.get("ok").asBoolean()) throw incomplete();
    }
  }

  static void beforeChange(JsonNode value, SharedRelevance.State state) throws ConnectorException {
    if (value == null) return;
    if (state.revision().endsWith(EXTENDED)) {
      throw ConnectorException.denied("The existing Typesense set uses options this connector cannot preserve in a replacement.");
    }
    // Typesense materializes defaults in the stored definition. A successful write must still fit the next review.
    JsonNode projected = value.deepCopy();
    for (JsonNode entry : projected.get("items")) {
      ObjectNode item = (ObjectNode) entry;
      if (item.get("rule") instanceof ObjectNode rule) {
        if (!item.has("excludes")) item.putArray("excludes");
        if (!item.has("includes")) item.putArray("includes");
        if (!item.has("filter_curated_hits")) item.put("filter_curated_hits", false);
        if (!item.has("remove_matched_tokens")) item.put("remove_matched_tokens", false);
        if (!item.has("stop_processing")) item.put("stop_processing", true);
        RULE_DEFAULTS.forEach(flag -> rule.put(flag, false));
      } else if (!item.has("root")) {
        item.put("root", "");
      }
    }
    if (!SharedRelevanceAction.fitsReview(new SharedRelevance.State(projected, state.indexes(), state.revision()))) {
      throw ConnectorException.denied("The stored Typesense set and its collection bindings would exceed the 64 KiB review limit.");
    }
  }

  ObjectNode write(Call c, String family, String name, JsonNode value, SharedRelevance.State reviewed)
      throws ConnectorException {
    if (!c.ctx().approved() || c.ctx().approvalId().filter(id -> !id.isBlank()).isEmpty()) {
      throw ConnectorException.denied("A person must review the Typesense set change.");
    }
    verify(family, name, value);
    // Service-wide operations have no Typesense precondition. Serialize GateRook writers for this name and keep
    // the credential used for the final inventory and the single outgoing write identical.
    synchronized (WRITES[Math.floorMod((family + "/" + name).hashCode(), WRITES.length)]) {
      Map<String, List<String>> key = backend.auth(c);
      SharedRelevance.State now = inspect(c, family, name, true, key);
      if (!now.equals(reviewed) || value == null && now.value().isNull()) {
        throw ConnectorException.denied("The Typesense set or its collection bindings changed. Review it again.");
      }
      beforeChange(value, now);
      var endpoint = backend.endpoint(c.cfg());
      var uri = endpoint.uri("/" + resource(family) + "/" + ServiceHttp.seg(name));
      String what = "Typesense shared relevance change";
      var request = value == null ? new ServiceHttp.Request("DELETE", uri, key, null, what, true)
          : ServiceHttp.Request.json("PUT", uri, key, value, what, true);
      var response = ServiceHttp.send(c, endpoint, request, SearchBackend.MAX_SETTINGS_BYTES + 1024);
      if (!response.ok()) throw backend.failure(c.cfg(), request, response);
      try {
        JsonNode answer = ServiceHttp.json(response, what);
        if (answer != null && name.equals(answer.path("name").asString(null))
            && (value == null || confirms(value, writableView(family, answer)))) {
          return ServiceHttp.JSON.createObjectNode().put("applied", true).put("deleted", value == null);
        }
      } catch (ConnectorException ignored) {
        // The response to an already dispatched mutation cannot establish a safe retry.
      }
      throw ConnectorException.outcomeUnknown("Typesense did not confirm the set change. Read its current state.", null);
    }
  }

  /** Typesense 30.2 serializes these two disabled rule options even when they were omitted. */
  private static JsonNode writableView(String family, JsonNode nativeValue) {
    if (!"curation".equals(family)) return nativeValue;
    var result = nativeValue.deepCopy();
    for (JsonNode item : result.path("items")) {
      if (item.path("rule") instanceof ObjectNode rule) {
        for (String flag : RULE_DEFAULTS) {
          if (rule.path(flag).isBoolean() && !rule.get(flag).asBoolean()) rule.remove(flag);
        }
      }
    }
    return result;
  }

  /** The server may add defaults and reorder items, but it must acknowledge every submitted rule. */
  private static boolean confirms(JsonNode value, JsonNode answer) {
    JsonNode items = answer.path("items");
    if (!items.isArray() || items.size() != value.get("items").size()) return false;
    Map<String, JsonNode> received = new HashMap<>();
    for (JsonNode item : items) {
      if (!item.path("id").isString() || received.put(item.get("id").asString(), item) != null) return false;
    }
    for (JsonNode item : value.get("items")) {
      JsonNode stored = received.get(item.get("id").asString());
      if (stored == null || item.properties().stream().anyMatch(field -> !field.getValue().equals(stored.get(field.getKey())))) {
        return false;
      }
    }
    return true;
  }

  private JsonNode read(Call c, Map<String, List<String>> key, String path, int max, boolean missing)
      throws ConnectorException {
    var endpoint = backend.endpoint(c.cfg());
    var request = ServiceHttp.Request.get(endpoint.uri(path), key, "Typesense shared relevance inventory");
    var response = ServiceHttp.send(c, endpoint, request, max);
    if (missing && response.status() == 404) return ServiceHttp.JSON.nullNode();
    if (!response.ok() || response.truncated()) throw incomplete();
    JsonNode answer = ServiceHttp.json(response, "Typesense shared relevance inventory");
    if (answer == null || answer.isMissingNode() || answer.isNull()) throw incomplete();
    return answer;
  }

  private static void verify(String family, String name, JsonNode value) throws ConnectorException {
    try {
      validate(family, name, value);
    } catch (Args.Refused e) {
      throw ConnectorException.badInput(e.getMessage());
    }
  }

  private static String resource(String family) {
    return family.equals("synonyms") ? "synonym_sets" : "curation_sets";
  }

  private static ConnectorException incomplete() {
    return ConnectorException.denied("Typesense must provide a complete collection inventory with an unrestricted "
        + "credential. Grant keys:list, collections:list and documents:search for every collection.");
  }

  private static ConnectorException outside() {
    return ConnectorException.denied("The service-wide Typesense set cannot be authorized for this connection's collection scope.");
  }
}
