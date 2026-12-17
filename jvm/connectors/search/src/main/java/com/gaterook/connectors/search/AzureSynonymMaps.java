package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectorException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Azure AI Search 2025-09-01 synonym maps, authorized against the complete set of index definitions. */
final class AzureSynonymMaps {
  private static final Pattern NAME = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?");
  private static final Pattern FIELD = Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,127}");
  // Azure returns quoted strong entity tags and also documents the bare hexadecimal form.
  private static final Pattern ETAG = Pattern.compile("(?:\"[A-Za-z0-9._:-]{1,128}\"|0x[0-9A-Fa-f]{1,64})");
  private static final long INDEX_BYTES = 16L << 20;
  private static final int MAP_BYTES = SearchBackend.MAX_SETTINGS_BYTES;
  private final AzureSearchBackend backend;

  AzureSynonymMaps(AzureSearchBackend backend) {
    this.backend = backend;
  }

  static void validate(String family, String name, JsonNode value) throws Args.Refused {
    if (!"synonyms".equals(family) || name == null || !NAME.matcher(name).matches() || name.contains("--")) {
      throw new Args.Refused("bad-argument", "Choose the synonyms family and a valid Azure synonym map name.", null);
    }
    if (value == null) return;
    if (!value.isObject() || value.size() != 2 || !"solr".equals(value.path("format").asString(null))
        || !value.path("synonyms").isString() || ServiceHttp.bytes(value).length > MAP_BYTES) {
      throw new Args.Refused("bad-argument", "Supply format solr and a synonyms string of bounded Solr rules.", null);
    }
    String[] lines = value.get("synonyms").asString().split("\n", -1);
    if (lines.length > 20_000) throw new Args.Refused("bad-argument", "A synonym map has at most 20,000 rules.", null);
    for (String line : lines) {
      if (!validRule(line)) throw new Args.Refused("bad-argument",
          "Use one equivalence list or one directed mapping per line, with 2 to 20 nonempty terms.", null);
    }
  }

  private static boolean validRule(String line) {
    if (line.isBlank() || line.stripLeading().startsWith("#")) return false;
    boolean directed = false;
    int terms = 1;
    int start = 0;
    for (int i = 0; i < line.length(); i++) {
      char c = line.charAt(i);
      if (unsafeCharacter(c)) return false;
      if (c == '\\') {
        if (++i == line.length() || unsafeCharacter(line.charAt(i))) return false;
        continue;
      }
      boolean arrow = c == '=' && i + 1 < line.length() && line.charAt(i + 1) == '>';
      if (c == ',' || arrow) {
        if (line.substring(start, i).isBlank() || ++terms > 20 || arrow && directed) return false;
        if (arrow) {
          directed = true;
          i++;
        }
        start = i + 1;
      }
    }
    return terms >= 2 && !line.substring(start).isBlank();
  }

  private static boolean unsafeCharacter(char c) {
    return Character.isISOControl(c) || c == '\u2028' || c == '\u2029'
        || c >= '\u202a' && c <= '\u202e' || c >= '\u2066' && c <= '\u2069';
  }

  SharedRelevance.State inspect(Call c, String family, String name, boolean mutation) throws ConnectorException {
    checked(family, name, null);
    if (!SharedRelevance.validIndexScope(c.cfg())) {
      throw ConnectorException.denied("Set a valid index list before accessing a shared synonym map.");
    }
    JsonNode auth = c.cfg().config().path("auth");
    if (!auth.isMissingNode() && (!auth.isString() || !Set.of("apiKey", AzureSearchBackend.ENTRA_ID).contains(auth.asString()))) {
      throw ConnectorException.denied("Choose a supported Azure AI Search authentication method.");
    }
    if (mutation) requireAdminKey(c);
    Inventory inventory = inventory(c, name);
    boolean all = SharedRelevance.allIndexes(c.cfg());
    if (!all && (inventory.affected().isEmpty() || inventory.affected().stream().anyMatch(i -> !backend.allows(c.cfg(), i)))) {
      throw ConnectorException.denied("This connection cannot establish access to every use of the synonym map.");
    }
    // Service object permissions and per-index data permissions can be granted independently to an Entra identity.
    boolean entra = AzureSearchBackend.entra(c.cfg());
    if (entra) {
      if (inventory.affected().isEmpty()) {
        throw ConnectorException.denied("An unattached synonym map requires a service-wide admin API key.");
      }
      for (String index : inventory.affected()) {
        var probe = backend.send(c, get(c, "/indexes('" + index + "')/docs/$count"), 128);
        if (probe.status() != 200 || probe.truncated() || !probe.text().strip().matches("[0-9]{1,20}")) {
          throw ConnectorException.denied("The identity could not read every index using this synonym map.");
        }
      }
    }
    var request = get(c, path(name));
    var response = backend.send(c, request, MAP_BYTES * 2L);
    JsonNode value = StoreBackend.F.nullNode();
    String tag = "-";
    boolean encrypted = false;
    if (response.status() != 404) {
      JsonNode map = read(response, "Azure synonym map");
      if (!map.path("name").isString() || !name.equals(map.get("name").asString()) || !"solr".equals(map.path("format").asString(null))
          || !map.path("synonyms").isString()) throw incomplete();
      tag = etag(map);
      encrypted = map.hasNonNull("encryptionKey");
      value = StoreBackend.F.objectNode().put("format", "solr").put("synonyms", map.get("synonyms").asString());
      if (ServiceHttp.bytes(value).length > MAP_BYTES) throw incomplete();
    }
    // Bracket a restricted read with two full inventories. An attachment or schema change during the map GET
    // changes the index ETag, even if the original assignment was later restored.
    if ((!all || entra) && !inventory.equals(inventory(c, name))) {
      throw ConnectorException.denied("Index assignments changed while reading the synonym map. Retry the read.");
    }
    return new SharedRelevance.State(value, inventory.affected(),
        resource(c, name) + "|" + inventory.digest() + "|" + tag + "|" + (encrypted ? "encrypted" : "plain"));
  }

  static void beforeChange(JsonNode value, SharedRelevance.State state) throws ConnectorException {
    if (value != null && state.revision().endsWith("|encrypted")) {
      throw ConnectorException.denied("Update this encrypted map in Azure to preserve its key and credentials.");
    }
  }

  ObjectNode write(Call c, String family, String name, JsonNode value, SharedRelevance.State state) throws ConnectorException {
    checked(family, name, value);
    if (!c.ctx().approved() || c.ctx().approvalId().filter(id -> !id.isBlank()).isEmpty()) {
      throw ConnectorException.denied("A person must approve this synonym map change.");
    }
    requireAdminKey(c);
    beforeChange(value, state);
    String[] revision = state.revision().split("\\|", -1);
    if (revision.length != 4 || !resource(c, name).equals(revision[0]) || !revision[1].matches("[0-9a-f]{64}")
        || !Set.of("plain", "encrypted").contains(revision[3])) throw incomplete();
    boolean create = revision[2].equals("-");
    if (create != state.value().isNull() || !create && !ETAG.matcher(revision[2]).matches()) throw incomplete();
    if (value == null && create) throw ConnectorException.badInput("The synonym map does not exist.");
    var uri = backend.endpoint(c.cfg()).uri(path(name), "api-version", AzureSearchBackend.API_VERSION);
    String conditional = create ? "If-None-Match" : "If-Match";
    String tag = create ? "*" : revision[2];
    ServiceHttp.Request request;
    if (value == null) {
      request = ServiceHttp.Request.json("DELETE", uri, ServiceHttp.headers(conditional, tag), null,
          "Azure synonym map deletion", true);
    } else {
      ObjectNode body = StoreBackend.F.objectNode().put("name", name).put("format", "solr")
          .put("synonyms", value.get("synonyms").asString());
      request = ServiceHttp.Request.json("PUT", uri, ServiceHttp.headers(conditional, tag, "Prefer", "return=representation"),
          body, "Azure synonym map change", true);
    }
    var response = backend.send(c, request, MAP_BYTES * 2L);
    if (value == null ? response.status() == 204 : response.status() == 200 || response.status() == 201) {
      return StoreBackend.F.objectNode().put("name", name).put("applied", true);
    }
    if (response.status() == 409 || response.status() == 412) {
      throw ConnectorException.denied("Azure rejected the version condition. Review the current map before retrying.");
    }
    if (response.status() >= 500 || response.ok()) {
      throw ConnectorException.outcomeUnknown("Azure did not confirm the synonym map change. Read the map before retrying.", null);
    }
    throw ConnectorException.denied("Azure refused the synonym map change (HTTP " + response.status() + ").");
  }

  private record Inventory(List<String> affected, String digest) {}

  private Inventory inventory(Call c, String map) throws ConnectorException {
    // Query keys and per-index access cannot establish this independent service-wide total.
    JsonNode stats = read(backend.send(c, get(c, "/servicestats"), 1L << 20), "Azure service statistics");
    JsonNode count = stats.at("/counters/indexesCount/usage");
    if (!count.isIntegralNumber() || !count.canConvertToInt() || count.asInt() < 0) throw incomplete();
    // This stable API lists complete definitions without paging. Never accept a partial response or follow an external continuation.
    JsonNode list = read(backend.send(c, get(c, "/indexes"), INDEX_BYTES), "Azure index inventory");
    if (!list.path("value").isArray() || list.hasNonNull("@odata.nextLink") || list.get("value").size() != count.asInt()) {
      throw incomplete();
    }
    var versions = new TreeMap<String, String>();
    var affected = new TreeMap<String, Set<String>>();
    for (JsonNode index : list.get("value")) {
      String name = index.path("name").asString("");
      if (!index.path("name").isString() || backend.nameProblem(name) != null || versions.put(name, etag(index)) != null
          || !index.path("fields").isArray()
          || index.get("fields").isEmpty()) throw incomplete();
      var fields = new TreeSet<String>();
      assignments(index.get("fields"), map, "", 0, fields);
      if (!fields.isEmpty()) affected.put(name, fields);
    }
    ObjectNode proof = StoreBackend.F.objectNode();
    proof.set("versions", ServiceHttp.JSON.valueToTree(versions));
    proof.set("assignments", ServiceHttp.JSON.valueToTree(affected));
    return new Inventory(List.copyOf(affected.keySet()), digest(ServiceHttp.bytes(proof)));
  }

  private static void assignments(JsonNode fields, String map, String prefix, int depth, Set<String> used) throws ConnectorException {
    if (!fields.isArray() || depth > 10) throw incomplete();
    var names = new HashSet<String>();
    for (JsonNode field : fields) {
      String name = field.path("name").asString("");
      String type = field.path("type").asString("");
      if (!field.path("name").isString() || !FIELD.matcher(name).matches() || !names.add(name)
          || !field.path("type").isString() || type.isBlank()) throw incomplete();
      JsonNode maps = field.get("synonymMaps");
      if (maps != null && !maps.isNull()) {
        if (!maps.isArray()) throw incomplete();
        for (JsonNode attached : maps) {
          if (!attached.isString() || !NAME.matcher(attached.asString()).matches()) throw incomplete();
          if (attached.asString().equals(map)) used.add(prefix + name);
        }
      }
      JsonNode nested = field.get("fields");
      if (type.equals("Edm.ComplexType") || type.equals("Collection(Edm.ComplexType)")) {
        if (nested == null || !nested.isArray() || nested.isEmpty()) throw incomplete();
      }
      if (nested != null && !nested.isNull()) assignments(nested, map, prefix + name + "/", depth + 1, used);
    }
  }

  private String resource(Call c, String name) throws ConnectorException {
    return digest(ServiceHttp.bytes(StoreBackend.F.arrayNode().add(c.cfg().id()).add(c.cfg().version())
        .add(AzureSearchBackend.configured(c.cfg()).toString()).add(name)));
  }

  private ServiceHttp.Request get(Call c, String path) throws ConnectorException {
    return ServiceHttp.Request.get(backend.endpoint(c.cfg()).uri(path, "api-version", AzureSearchBackend.API_VERSION),
        null, "Azure synonym map authorization");
  }

  private static String path(String name) {
    return "/synonymmaps('" + name + "')";
  }

  private static String etag(JsonNode resource) throws ConnectorException {
    String tag = resource.path("@odata.etag").asString("");
    if (!ETAG.matcher(tag).matches()) throw incomplete();
    return tag;
  }

  private static JsonNode read(ServiceHttp.Response response, String what) throws ConnectorException {
    if (response.status() != 200) throw ConnectorException.denied("Cannot verify " + what + " (HTTP " + response.status() + ").");
    JsonNode result = ServiceHttp.json(response, what);
    if (result == null || !result.isObject()) throw incomplete();
    return result;
  }

  private static String digest(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is required by the JDK", e);
    }
  }

  private static void checked(String family, String name, JsonNode value) throws ConnectorException {
    try {
      validate(family, name, value);
    } catch (Args.Refused refusal) {
      throw refusal.exception();
    }
  }

  private static void requireAdminKey(Call c) throws ConnectorException {
    if (!SharedRelevance.allIndexes(c.cfg())) {
      throw ConnectorException.denied("Azure cannot bind index assignments to a map update. Use a connection allowing every index.");
    }
    if (!"apiKey".equals(c.cfg().config().path("auth").asString("apiKey"))) {
      throw ConnectorException.denied("This service-wide change needs an Azure admin API key. The data plane cannot verify future index access for an Entra identity.");
    }
  }

  private static ConnectorException incomplete() {
    return ConnectorException.denied("Azure did not provide a complete, versioned inventory of the synonym map and indexes.");
  }
}
