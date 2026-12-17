package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.TestResult.Hint;
import com.gaterook.connector.api.TestResult.Severity;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.dataformat.toml.TomlMapper;

/**
 * Algolia's Search REST API v1 (docs/search-engines.md): indices, their settings, search with {@code filters} GateRook
 * writes from the filter tree, records by objectID, and batches of record writes and deletes, which Algolia applies as
 * tasks: GateRook waits a few seconds for each. An index comes into being with its first settings or records, so
 * GateRook creates one by writing its settings; it deletes one that isn't a replica, and changes settings by the keys
 * of an allowlist ({@link #SETTINGS}), never {@code replicas}, which makes indices. Reads go to
 * {@code <APP>-dsn.algolia.net}, writes to {@code <APP>.algolia.net}: fixed hosts of the application, never one a
 * person or an agent types. The key goes in {@code X-Algolia-API-Key}; a Search API key is the engine's own boundary,
 * and Test connection reads the key's own ACL to say so.
 */
final class AlgoliaBackend extends SearchBackend {

  static final String TYPE = "algolia";
  static final String API_KEY = "/apiKey";
  /**
   * The settings search_update_settings changes: Algolia's index settings but replicas (which creates indices) and the
   * AI features that bill or train on queries (mode, semanticSearch, enablePersonalization, enableReRanking,
   * reRankingApplyFilter).
   */
  static final Set<String> SETTINGS = Set.of("advancedSyntax", "advancedSyntaxFeatures",
      "allowCompressionOfIntegerArray", "allowTyposOnNumericTokens", "alternativesAsExact",
      "attributeCriteriaComputedBy", "attributeCriteriaComputedByMinProximity", "attributeForDistinct",
      "attributesForFaceting", "attributesToHighlight", "attributesToRetrieve", "attributesToSnippet",
      "attributesToTransliterate", "camelCaseAttributes", "customNormalization", "customRanking",
      "decompoundedAttributes", "decompoundQuery", "disableExactOnAttributes", "disablePrefixOnAttributes",
      "disableTypoToleranceOnAttributes", "disableTypoToleranceOnWords", "distinct", "enableRules",
      "exactOnSingleWordQuery", "highlightPostTag", "highlightPreTag", "hitsPerPage", "ignorePlurals",
      "indexLanguages", "keepDiacriticsOnCharacters", "maxFacetHits", "maxValuesPerFacet", "minProximity",
      "minWordSizefor1Typo", "minWordSizefor2Typos", "numericAttributesForFiltering", "optionalWords",
      "paginationLimitedTo", "queryLanguages", "queryType", "ranking", "relevancyStrictness", "removeStopWords",
      "removeWordsIfNoResults", "renderingContent", "replaceSynonymsInHighlight", "responseFields",
      "restrictHighlightAndSnippetArrays", "searchableAttributes", "separatorsToIndex", "snippetEllipsisText",
      "sortFacetValuesBy", "typoTolerance", "unretrievableAttributes", "userData");
  private static final Pattern APP = Pattern.compile("[A-Za-z0-9]{6,32}");
  /** An index name: Algolia takes almost anything; GateRook refuses control characters, / and *. */
  private static final Pattern NAME = Pattern.compile("[^\\x00-\\x1f\\x7f/*]{1,256}");
  private static final Pattern FIELD = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,254}");
  private static final long MAX_READ = 16L << 20;
  private static final long TASK_WAIT_MILLIS = 4_000;
  /** ACLs that change data. */
  private static final Set<String> WRITE_ACL = Set.of("addObject", "deleteObject", "deleteIndex", "editSettings");

  private static final TomlMapper TOML = TomlMapper.builder().build();

  private final URI testBase;
  private volatile Function<String, String> env = System::getenv;
  private volatile Path home = Path.of(System.getProperty("user.home"));

  AlgoliaBackend() {
    this(null);
  }

  /** Tests: {@code testBase} on this computer replaces both of Algolia's hosts. Never a setting. */
  AlgoliaBackend(URI testBase) {
    if (testBase != null && !ServiceHttp.loopbackHost(testBase.getHost())) {
      throw new IllegalArgumentException("A test base is on this computer");
    }
    this.testBase = testBase;
  }

  @Override
  String type() {
    return TYPE;
  }

  @Override
  String name() {
    return "Algolia";
  }

  @Override
  String description() {
    return "Indices and records of Algolia: search with filters and facets, records by objectID. Writes and deletes "
        + "of records, indices and settings wait for approval.";
  }

  @Override
  String listNoun() {
    return "index";
  }

  @Override
  String listNouns() {
    return "indices";
  }

  @Override
  String signedIn(ConnectionConfig cfg) {
    String app = cfg.string("/applicationId");
    return "Algolia" + (app == null || app.isBlank() ? "" : " application " + app.strip());
  }

  @Override
  String cannotList(ConnectionConfig cfg) {
    return "The key may not list indices (its ACL lacks listIndexes), so none can be offered: name the ones agents "
        + "may use.";
  }

  /** Tests: this computer's environment and home folder elsewhere. */
  AlgoliaBackend machine(Function<String, String> env, Path home) {
    this.env = env;
    this.home = home;
    return this;
  }

  /**
   * Local suggestions: the application IDs of the Algolia CLI's profiles ({@code config.toml} in
   * {@code $XDG_CONFIG_HOME/algolia}, else {@code ~/.config/algolia}), the default profile's filled in, else the only
   * one's. The profiles' keys are never read into a suggestion.
   */
  @Override
  void local(ConnectionConfig cfg, Suggestions.Builder out) {
    String xdg = env.apply("XDG_CONFIG_HOME");
    Path file = (xdg != null && !xdg.isBlank() ? Path.of(xdg.strip()) : home.resolve(".config")).resolve("algolia")
        .resolve("config.toml");
    JsonNode profiles;
    try {
      if (!Files.isRegularFile(file) || Files.size(file) > 1 << 20) {
        return;
      }
      profiles = TOML.readTree(Files.readString(file, StandardCharsets.UTF_8));
    } catch (IOException | RuntimeException e) {
      // Not TOML, unreadable or gone: no suggestion from it.
      return;
    }
    List<Suggestions.Option> options = new ArrayList<>();
    String preferred = null;
    for (Map.Entry<String, JsonNode> e : profiles.properties()) {
      String app = e.getValue().path("application_id").asString("").strip();
      if (!e.getValue().isObject() || !APP.matcher(app).matches()) {
        continue;
      }
      boolean isDefault = e.getValue().path("default").asBoolean(false);
      if (isDefault) {
        // The Algolia CLI takes the last profile marked default.
        preferred = app;
      }
      Suggestions.Option option = new Suggestions.Option(app, null, "profile " + e.getKey() + (isDefault
          ? " (default)" : ""));
      int at = options.stream().map(Suggestions.Option::value).toList().indexOf(app);
      if (at < 0) {
        options.add(option);
      } else if (isDefault) {
        options.set(at, option);
      }
    }
    if (preferred == null && options.size() == 1) {
      preferred = options.getFirst().value();
    }
    Path homeDir = home.toAbsolutePath().normalize();
    Path shown = file.toAbsolutePath().normalize();
    out.value("/applicationId", shown.startsWith(homeDir) ? "~/" + homeDir.relativize(shown).toString()
        .replace('\\', '/') : shown.toString(), preferred, options);
  }

  private static String app(ConnectionConfig cfg) throws ConnectorException {
    String app = cfg.string("/applicationId");
    if (app == null || !APP.matcher(app.strip()).matches()) {
      throw ConnectorException.badInput("Enter the Algolia application ID: letters and digits, such as ABCD1234EF.");
    }
    return app.strip();
  }

  /** The read host: the nearest of Algolia's distributed search network. */
  @Override
  ServiceHttp.Endpoint endpoint(ConnectionConfig cfg) throws ConnectorException {
    String app = app(cfg);
    return new ServiceHttp.Endpoint(testBase != null ? testBase : URI.create("https://" + app.toLowerCase(Locale.ROOT)
        + "-dsn.algolia.net"), List.of());
  }

  /** The write host: the application's main cluster. */
  private ServiceHttp.Endpoint writes(ConnectionConfig cfg) throws ConnectorException {
    String app = app(cfg);
    return new ServiceHttp.Endpoint(testBase != null ? testBase : URI.create("https://" + app.toLowerCase(Locale.ROOT)
        + ".algolia.net"), List.of());
  }

  @Override
  ServiceHttp.Endpoint changeEndpoint(ConnectionConfig cfg, Change change) throws ConnectorException {
    return writes(cfg);
  }

  @Override
  Map<String, List<String>> auth(Call c) throws ConnectorException {
    return ServiceHttp.headers("X-Algolia-Application-Id", app(c.cfg()), "X-Algolia-API-Key",
        secret(c, API_KEY, "API key"));
  }

  @Override
  List<String> authShown(ConnectionConfig cfg) {
    String app;
    try {
      app = app(cfg);
    } catch (ConnectorException e) {
      app = "?";
    }
    return List.of("X-Algolia-Application-Id: " + app, "X-Algolia-API-Key: ‹secret›");
  }

  @Override
  String said(ServiceHttp.Response r) {
    try {
      String m = ServiceHttp.JSON.readTree(r.body()).path("message").asString(null);
      return m == null || m.isBlank() ? null : shorten(m, 500);
    } catch (RuntimeException e) {
      String text = r.text().strip();
      return text.isEmpty() ? null : shorten(text, 300);
    }
  }

  @Override
  String nameProblem(String name) {
    return NAME.matcher(name).matches() && !name.equals(".") && !name.equals("..") ? null : "An Algolia index name "
        + "has 1 to 256 characters, without /, * or control characters, and isn't . or ..";
  }

  @Override
  Pattern fieldPattern() {
    return FIELD;
  }

  @Override
  String fieldRule() {
    return "an Algolia attribute name has letters, digits, _, - and . into objects.";
  }

  @Override
  String fixedIdField() {
    return "objectID";
  }

  @Override
  String idProblem(JsonNode id) {
    return idText(id).getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 512 ? "An objectID has at most 512 "
        + "bytes." : null;
  }

  @Override
  void checkFilter(Filter.Node filter) throws Filter.Invalid {
    super.checkFilter(filter);
    check(filter, false);
  }

  /** Algolia's {@code filters} can't put an AND inside an OR, have no $exists, and compare numbers only. */
  private static void check(Filter.Node node, boolean inOr) throws Filter.Invalid {
    switch (node) {
      case Filter.And a -> {
        if (inOr) {
          throw new Filter.Invalid("Algolia's filters can't put an $and inside an $or: write the filter as an "
              + "$and of $or lists.");
        }
        for (Filter.Node n : a.nodes()) {
          check(n, false);
        }
      }
      case Filter.Or o -> {
        for (Filter.Node n : o.nodes()) {
          check(n, true);
        }
      }
      case Filter.Exists e -> throw new Filter.Invalid("Algolia's filters can't test whether an attribute exists.");
      case Filter.Cmp cmp -> {
        if (cmp.op().range() && !(cmp.value() instanceof Filter.Int || cmp.value() instanceof Filter.Num)) {
          throw new Filter.Invalid("Algolia compares numbers with " + cmp.op().name + ", not text.");
        }
      }
      case Filter.In in -> {
        if (inOr && in.not()) {
          throw new Filter.Invalid("Algolia's filters can't put a $nin inside an $or.");
        }
      }
    }
  }

  @Override
  String queryProblem(Query q) {
    if (!q.sort().isEmpty()) {
      return "Algolia sorts by its replica indices, not per query: search the replica that sorts this way.";
    }
    if (q.vector() != null) {
      return "Algolia's API takes no vectors: search with words and filters.";
    }
    return null;
  }

  @Override
  boolean hasTaskStatus() { return true; }

  @Override
  ObjectNode task(Call c, String index, long id) throws ConnectorException {
    var main = writes(c.cfg());
    var req = ServiceHttp.Request.get(main.uri(index(index) + "/task/" + id), null, "index task status");
    var reply = send(c, main, req, 64 * 1024);
    if (!reply.ok()) throw failure(c.cfg(), req, reply);
    String status = ServiceHttp.json(reply, req.what()).path("status").asString("");
    if (!java.util.Set.of("published", "notPublished").contains(status)) {
      throw ConnectorException.resourceError("Algolia returned an unknown task status.", null);
    }
    return F.objectNode().put("task", id).put("index", index).put("status", status);
  }

  private static String relevancePath(String name, JsonNode spec) {
    return index(name) + "/" + spec.path("family").asString() + "/" + ServiceHttp.seg(spec.path("objectID").asString());
  }

  JsonNode relevance(Call c, String index, ObjectNode spec) throws ConnectorException {
    ServiceHttp.Endpoint endpoint = writes(c.cfg());
    var request = ServiceHttp.Request.get(endpoint.uri(relevancePath(index, spec)), null, "index relevance object");
    var reply = send(c, endpoint, request, 16384);
    if (reply.status() == 404) return F.nullNode();
    if (!reply.ok()) throw failure(c.cfg(), request, reply);
    JsonNode value = ServiceHttp.json(reply, request.what());
    if (!spec.path("objectID").equals(value.path("objectID"))) {
      throw ConnectorException.denied("Algolia returned a different relevance object.");
    }
    try {
      AlgoliaRelevance.validate(spec.get("family").asString(), value);
    } catch (Args.Refused e) {
      throw e.exception();
    }
    return value;
  }

  private static String index(String name) {
    return "/1/indexes/" + ServiceHttp.seg(name);
  }

  // ── Reads ───────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  List<ObjectNode> indexes(Call c) throws ConnectorException {
    ServiceHttp.Request r = ServiceHttp.Request.get(endpoint(c.cfg()).uri("/1/indexes", "hitsPerPage", "1000",
        "page", "0"), null, "Algolia's index list");
    ServiceHttp.Response response = send(c, r, MAX_READ);
    if (response.status() == 403 && !c.cfg().strings("/indexes").isEmpty()) {
      return listed(c.cfg(), response, r);
    }
    if (!response.ok()) {
      throw failure(c.cfg(), r, response);
    }
    List<ObjectNode> out = new ArrayList<>();
    for (JsonNode i : ServiceHttp.json(response, r.what()).path("items")) {
      ObjectNode o = F.objectNode().put("name", i.path("name").asString(""));
      if (i.path("entries").isNumber()) {
        o.set("documents", i.get("entries"));
      }
      if (i.path("primary").isString()) {
        o.put("replicaOf", i.get("primary").asString());
      }
      if (i.path("replicas").isArray() && !i.get("replicas").isEmpty()) {
        o.set("replicas", i.get("replicas"));
      }
      if (i.path("updatedAt").isString()) {
        o.put("updatedAt", i.get("updatedAt").asString());
      }
      out.add(o);
    }
    return out;
  }

  @Override
  ObjectNode describe(Call c, String index) throws ConnectorException {
    ObjectNode out = F.objectNode().put("name", index);
    ServiceHttp.Request settings = ServiceHttp.Request.get(endpoint(c.cfg()).uri(index(index) + "/settings",
        "getVersion", "2"), null, "Algolia's settings of " + index);
    ServiceHttp.Response s = send(c, settings, MAX_READ);
    if (s.ok()) {
      JsonNode body = ServiceHttp.json(s, settings.what());
      for (String key : List.of("searchableAttributes", "attributesForFaceting", "customRanking", "ranking",
          "replicas", "primary", "attributesToRetrieve", "unretrievableAttributes", "numericAttributesForFiltering",
          "attributeForDistinct", "paginationLimitedTo")) {
        if (body.has(key) && !body.get(key).isNull()) {
          out.set(key, body.get(key));
        }
      }
    } else if (s.status() == 403) {
      out.put("settings", "Not readable with this key (it lacks the settings ACL).");
    } else {
      throw failure(c.cfg(), settings, s);
    }
    try {
      ObjectNode body = F.objectNode().put("query", "").put("hitsPerPage", 0);
      JsonNode answer = json(c, ServiceHttp.Request.json("POST", endpoint(c.cfg()).uri(index(index) + "/query"), null,
          body, "Algolia's count of " + index, false), 1 << 20);
      out.set("documents", answer.path("nbHits"));
    } catch (ConnectorException e) {
      // The count is a nicety.
    }
    out.put("filters", "Facet filters on attributesForFaceting; numeric comparisons on numeric attributes.");
    return out;
  }

  @Override
  Hits search(Call c, Query q) throws ConnectorException {
    ObjectNode body = F.objectNode().put("query", q.text() == null ? "" : q.text());
    if (q.filter() != null) {
      body.put("filters", filters(q.filter()));
    }
    if (!q.facets().isEmpty()) {
      ArrayNode facets = body.putArray("facets");
      q.facets().forEach(facets::add);
    }
    if (!q.fields().isEmpty()) {
      ArrayNode fields = body.putArray("attributesToRetrieve");
      q.fields().forEach(fields::add);
    }
    if (!q.searchFields().isEmpty()) {
      ArrayNode on = body.putArray("restrictSearchableAttributes");
      q.searchFields().forEach(on::add);
    }
    body.put("offset", q.offset()).put("length", q.limit());
    body.putArray("attributesToHighlight");
    body.putArray("attributesToSnippet");
    JsonNode answer = json(c, ServiceHttp.Request.json("POST", endpoint(c.cfg()).uri(index(q.index()) + "/query"),
        null, body, "Algolia's search of " + q.index(), false), MAX_READ);
    List<ObjectNode> hits = new ArrayList<>();
    for (JsonNode h : answer.path("hits")) {
      ObjectNode doc = (ObjectNode) h.deepCopy();
      doc.remove("_highlightResult");
      doc.remove("_snippetResult");
      doc.remove("_rankingInfo");
      ObjectNode hit = F.objectNode();
      if (doc.has("objectID")) {
        hit.set("id", doc.get("objectID"));
      }
      hit.set("document", doc);
      hits.add(hit);
    }
    boolean exact = answer.path("exhaustive").path("nbHits").asBoolean(answer.path("exhaustiveNbHits")
        .asBoolean(true));
    ObjectNode facets = answer.path("facets").isObject() ? (ObjectNode) answer.get("facets") : null;
    return new Hits(hits, answer.has("nbHits") ? answer.get("nbHits").asLong() : null, exact, facets);
  }

  /** The filter as Algolia's {@code filters}: text facet values in double quotes, numbers compared. */
  static String filters(Filter.Node node) {
    return switch (node) {
      case Filter.And a -> join(a.nodes(), " AND ");
      case Filter.Or o -> "(" + join(o.nodes(), " OR ") + ")";
      case Filter.Cmp cmp -> {
        boolean number = cmp.value() instanceof Filter.Int || cmp.value() instanceof Filter.Num;
        if (number) {
          yield cmp.field() + " " + switch (cmp.op()) {
            case EQ -> "=";
            case NE -> "!=";
            case GT -> ">";
            case GTE -> ">=";
            case LT -> "<";
            case LTE -> "<=";
          } + " " + Filter.number(cmp.value());
        }
        String facet = cmp.field() + ":" + literal(cmp.value());
        yield cmp.op() == Filter.Op.NE ? "NOT " + facet : facet;
      }
      case Filter.In in -> {
        List<String> parts = new ArrayList<>();
        for (Filter.Value v : in.values()) {
          boolean number = v instanceof Filter.Int || v instanceof Filter.Num;
          String one = number ? in.field() + (in.not() ? " != " : " = ") + Filter.number(v)
              : (in.not() ? "NOT " : "") + in.field() + ":" + literal(v);
          parts.add(one);
        }
        yield in.not() ? String.join(" AND ", parts) : "(" + String.join(" OR ", parts) + ")";
      }
      case Filter.Exists e -> throw new IllegalStateException("checked before");
    };
  }

  private static String join(List<Filter.Node> nodes, String op) {
    StringBuilder out = new StringBuilder();
    for (Filter.Node n : nodes) {
      out.append(out.isEmpty() ? "" : op).append(filters(n));
    }
    return out.toString();
  }

  private static String literal(Filter.Value v) {
    return switch (v) {
      case Filter.Text t -> MilvusBackend.quote(t.value());
      case Filter.Bool b -> b.value() ? "true" : "false";
      default -> Filter.number(v);
    };
  }

  @Override
  Documents documents(Call c, String index, List<JsonNode> ids, List<String> fields) throws ConnectorException {
    ObjectNode body = F.objectNode();
    ArrayNode requests = body.putArray("requests");
    for (JsonNode id : ids) {
      ObjectNode r = requests.addObject().put("indexName", index).put("objectID", idText(id));
      if (!fields.isEmpty()) {
        ArrayNode f = r.putArray("attributesToRetrieve");
        fields.forEach(f::add);
        if (!fields.contains("objectID")) {
          f.add("objectID");
        }
      }
    }
    JsonNode answer = json(c, ServiceHttp.Request.json("POST", endpoint(c.cfg()).uri("/1/indexes/*/objects"), null,
        body, "Algolia's records of " + index, false), MAX_READ);
    List<ObjectNode> docs = new ArrayList<>();
    List<JsonNode> missing = new ArrayList<>();
    JsonNode results = answer.path("results");
    for (int i = 0; i < ids.size(); i++) {
      JsonNode doc = results.path(i);
      if (doc.isObject()) {
        docs.add((ObjectNode) doc);
      } else {
        missing.add(ids.get(i));
      }
    }
    return new Documents(docs, missing);
  }

  // ── Indices and settings ────────────────────────────────────────────────────────────────────────────────────

  @Override
  String defaultPrimaryKey() {
    return "objectID";
  }

  @Override
  String createProblem(String primaryKey, List<IndexFields.Field> fields) {
    if (!primaryKey.equals("objectID")) {
      return "Algolia's records carry their id in objectID: leave primaryKey out.";
    }
    for (IndexFields.Field f : fields) {
      if (f.sort()) {
        return "Algolia sorts by replica indices, not by a field of the index: leave sort out of " + f.name() + ".";
      }
      if (f.type().equals("date")) {
        return "Algolia has no date type: store " + f.name() + " as a number (seconds since 1970) and give it type "
            + "integer.";
      }
    }
    return null;
  }

  @Override
  String createNote() {
    return "Algolia has no call that makes an empty index: an index comes into being with its first settings, so "
        + "GateRook writes its searchable attributes and attributes for faceting.";
  }

  private ServiceHttp.Request settingsRequest(ConnectionConfig cfg, String index) throws ConnectorException {
    return ServiceHttp.Request.get(endpoint(cfg).uri(index(index) + "/settings", "getVersion", "2"), null,
        "Algolia's settings of " + index);
  }

  @Override
  boolean exists(Call c, String index) throws ConnectorException {
    ServiceHttp.Request r = settingsRequest(c.cfg(), index);
    ServiceHttp.Response response = send(c, r, MAX_READ);
    if (response.status() == 404) {
      return false;
    }
    if (!response.ok()) {
      throw failure(c.cfg(), r, response);
    }
    return true;
  }

  /**
   * What an index to delete holds: its records (a query that returns none), and, from its settings, whether it is a
   * replica — which Algolia deletes only once it's unlinked from its primary — or has replicas, which then stand alone.
   */
  @Override
  Dropping dropping(Call c, String index) throws ConnectorException {
    List<String> warnings = new ArrayList<>();
    String refusal = null;
    ServiceHttp.Request r = settingsRequest(c.cfg(), index);
    ServiceHttp.Response response = send(c, r, MAX_READ);
    if (response.status() == 404) {
      throw missing(c.cfg(), index);
    }
    if (response.ok()) {
      JsonNode s = ServiceHttp.json(response, r.what());
      if (s.path("primary").isString()) {
        refusal = index + " is a replica of " + s.get("primary").asString() + ": Algolia deletes a replica only once "
            + "it's taken out of the replicas of " + s.get("primary").asString() + ", which GateRook doesn't change. "
            + "Do that in Algolia first.";
      }
      if (s.path("replicas").isArray() && !s.get("replicas").isEmpty()) {
        warnings.add("The replicas of " + index + " (" + shorten(s.get("replicas").toString(), 200) + ") stay: "
            + "Algolia makes them indices of their own.");
      }
    } else {
      warnings.add("GateRook couldn't read the settings of " + index + " (" + response.status() + "), so it didn't "
          + "check its replicas.");
    }
    Long documents = null;
    try {
      ObjectNode body = F.objectNode().put("query", "").put("hitsPerPage", 0);
      JsonNode answer = json(c, ServiceHttp.Request.json("POST", endpoint(c.cfg()).uri(index(index) + "/query"), null,
          body, "Algolia's count of " + index, false), 1 << 20);
      documents = answer.path("nbHits").isNumber() ? answer.get("nbHits").asLong() : null;
    } catch (ConnectorException e) {
      warnings.add("GateRook couldn't count the records of " + index + ": " + e.getMessage());
    }
    return new Dropping(documents, warnings, refusal, F.objectNode());
  }

  @Override
  String settingsProblem(JsonNode settings) {
    for (String key : settings.propertyNames()) {
      if (key.equals("replicas")) {
        return "replicas makes Algolia create and link indices, which GateRook doesn't do: create a replica in "
            + "Algolia.";
      }
      if (!SETTINGS.contains(key)) {
        return "Algolia's setting " + shorten(key, 60) + " isn't one GateRook changes: it changes "
            + String.join(", ", new java.util.TreeSet<>(SETTINGS)) + ".";
      }
    }
    return null;
  }

  @Override
  JsonNode currentSettings(Call c, String index) throws ConnectorException {
    ServiceHttp.Request r = settingsRequest(c.cfg(), index);
    ServiceHttp.Response response = send(c, r, MAX_READ);
    if (response.status() == 404) {
      // Writing the settings of a missing index would create it: a change of settings changes an index only.
      throw ConnectorException.badInput(index + " doesn't exist on " + c.cfg().name() + ": " + SearchTools.CREATE
          + " creates it.");
    }
    if (!response.ok()) {
      throw failure(c.cfg(), r, response);
    }
    return ServiceHttp.json(response, r.what());
  }

  /** Each key before and after: Algolia replaces a setting whole. */
  @Override
  List<String> settingsDiff(Change change, JsonNode current) {
    return keyDiff(current, settingsOf(change), false);
  }

  /** The settings that make a new index: its searchable attributes and attributes for faceting, from its fields. */
  private static ObjectNode newSettings(Change change) throws ConnectorException {
    ObjectNode body = F.objectNode();
    ArrayNode searchable = body.putArray("searchableAttributes");
    ArrayNode faceting = body.putArray("attributesForFaceting");
    for (IndexFields.Field f : fieldsOf(change.spec().get("fields"))) {
      if (f.search()) {
        searchable.add(f.name());
      }
      boolean number = f.type().equals("integer") || f.type().equals("number");
      if (f.facet()) {
        faceting.add(f.name());
      } else if (f.filter() && !number) {
        // Algolia filters text and booleans as facets, numbers with comparisons of their own.
        faceting.add("filterOnly(" + f.name() + ")");
      }
    }
    return body;
  }

  // ── Changes ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  ServiceHttp.Request request(ConnectionConfig cfg, Change change) throws ConnectorException {
    switch (change.op()) {
      case Change.CREATE -> {
        return ServiceHttp.Request.json("PUT", writes(cfg).uri(index(change.target()) + "/settings"), null,
            newSettings(change), "Algolia's settings of the new index " + change.target(), true);
      }
      case Change.DROP -> {
        return new ServiceHttp.Request("DELETE", writes(cfg).uri(index(change.target())), null, null,
            "Algolia's deletion of index " + change.target(), true);
      }
      case Change.RELEVANCE -> {
        java.net.URI uri = writes(cfg).uri(relevancePath(change.target(), change.spec()), "forwardToReplicas", "false");
        if ("delete".equals(change.spec().path("action").asString())) {
          return new ServiceHttp.Request("DELETE", uri, null, null, "delete index relevance object", true);
        }
        return ServiceHttp.Request.json("PUT", uri, null, change.spec().get("value"), "set index relevance object", true);
      }
      case Change.SETTINGS -> {
        return ServiceHttp.Request.json("PUT", writes(cfg).uri(index(change.target()) + "/settings"), null,
            settingsOf(change), "Algolia's settings of " + change.target(), true);
      }
      default -> {
        // Records, below.
      }
    }
    ObjectNode body = F.objectNode();
    ArrayNode requests = body.putArray("requests");
    if ("delete".equals(change.op())) {
      change.ids().forEach(id -> requests.addObject().put("action", "deleteObject").putObject("body")
          .put("objectID", idText(id)));
    } else {
      String action = "merge".equals(change.op()) ? "partialUpdateObject" : "updateObject";
      for (JsonNode d : change.records()) {
        ObjectNode doc = (ObjectNode) d.deepCopy();
        doc.put("objectID", idText(d.get("objectID")));
        ObjectNode r = requests.addObject().put("action", action);
        r.set("body", doc);
      }
    }
    return ServiceHttp.Request.json("POST", writes(cfg).uri(index(change.target()) + "/batch"), null, body,
        "Algolia's batch on " + change.target(), true);
  }

  @Override
  ObjectNode changed(Call c, Change change, ServiceHttp.Response r) throws ConnectorException {
    JsonNode answer = ServiceHttp.json(r, "Algolia's answer");
    ObjectNode out = F.objectNode();
    switch (change.op()) {
      case Change.CREATE -> out.put("created", true);
      case Change.DROP -> out.put("deleted", true);
      case Change.RELEVANCE -> out.put("objectID", change.spec().get("objectID").asString());
      case Change.SETTINGS -> settingsOf(change).propertyNames().forEach(out.putArray("updated")::add);
      default -> out.put("delete".equals(change.op()) ? "deleted" : "indexed", change.count());
    }
    long task = answer.path("taskID").asLong(-1);
    out.put("task", task);
    if (task < 0) {
      out.put("applied", false);
      return out;
    }
    long until = System.currentTimeMillis() + Math.min(TASK_WAIT_MILLIS, Math.max(0,
        c.ctx().remaining().toMillis() - 1_000));
    String status = "notPublished";
    while (System.currentTimeMillis() < until) {
      ServiceHttp.Request poll = ServiceHttp.Request.get(writes(c.cfg()).uri(index(change.target()) + "/task/"
          + task), null, "Algolia's task " + task);
      ServiceHttp.Response p = send(c, writes(c.cfg()), poll, 64 * 1024);
      if (!p.ok()) {
        if (p.status() == 404 && Change.DROP.equals(change.op())) {
          out.put("note", "Algolia accepted the deletion as task " + task + ", whose status isn't readable once the "
              + "index is gone: " + SearchTools.LIST + " shows whether it is.");
        }
        break;
      }
      status = ServiceHttp.json(p, poll.what()).path("status").asString(status);
      if (status.equals("published")) {
        break;
      }
      try {
        Thread.sleep(200);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        break;
      }
    }
    out.put("applied", status.equals("published"));
    out.put("status", status);
    return out;
  }

  // ── Test connection ─────────────────────────────────────────────────────────────────────────────────────────

  @Override
  TestResult test(Call c) {
    long started = System.nanoTime();
    List<ObjectNode> all;
    try {
      all = indexes(c);
      verifyListed(c, all);
    } catch (ConnectorException e) {
      return TestResult.failure(QdrantBackend.code(e), e.getMessage(), null);
    }
    long latency = (System.nanoTime() - started) / 1_000_000;
    List<TestResult.Check> checks = new ArrayList<>();
    long visible = all.stream().filter(o -> allows(c.cfg(), o.path("name").asString(""))).count();
    checks.add(new TestResult.Check("indexes", true, latency, count(visible, "index", "indexes") + " agents may "
        + "use"));
    TestResult.Permissions permissions = permissions(c);
    TestResult result = TestResult.success(latency, "Algolia", "API key", permissions).withChecks(checks)
        .withMetadata(F.objectNode().put("serverVersion", "Algolia"));
    if (permissions.level() != TestResult.Level.READ) {
      result = result.withHint(new Hint(permissions.level() == TestResult.Level.UNKNOWN
          || c.cfg().env() == com.gaterook.connector.api.Env.DEV ? Severity.INFO : Severity.WARNING,
          "algolia.search-key", "/apiKey", "Give agents the Search API key, or a key with search, browse and "
          + "listIndexes only, unless they should write records."));
    }
    if (visible == 0) {
      result = result.withHint(new Hint(Severity.WARNING, "algolia.no-indexes", "/indexes", "No index agents may "
          + "use."));
    }
    return result;
  }

  /**
   * The key's own ACL: Algolia lets any key read its own permissions ({@code GET /1/keys/{key}}). The key is in that
   * path, sent only to the application's own host over TLS like its header, and tainted.
   */
  private TestResult.Permissions permissions(Call c) {
    try {
      String key = secret(c, API_KEY, "API key");
      JsonNode answer = json(c, ServiceHttp.Request.get(endpoint(c.cfg()).uri("/1/keys/" + ServiceHttp.seg(key)), null,
          "Algolia's permissions of the key"), 64 * 1024);
      List<String> acl = new ArrayList<>();
      answer.path("acl").forEach(a -> acl.add(a.asString("")));
      List<String> writes = acl.stream().filter(WRITE_ACL::contains).toList();
      if (acl.isEmpty()) {
        return new TestResult.Permissions(TestResult.Level.UNKNOWN, "Algolia didn't list the key's permissions.",
            null, List.of(), null);
      }
      return writes.isEmpty()
          ? new TestResult.Permissions(TestResult.Level.READ, "The key may " + String.join(", ", acl) + ": it can't "
              + "change records.", null, List.of(), null)
          : new TestResult.Permissions(TestResult.Level.WRITE, "The key may " + String.join(", ", acl) + ".",
              "It may change data: " + String.join(", ", writes) + ".", List.of(), null);
    } catch (ConnectorException e) {
      return new TestResult.Permissions(TestResult.Level.UNKNOWN, "The key's permissions aren't readable: "
          + shorten(e.getMessage(), 200), null, List.of(), null);
    }
  }

  @Override
  JsonNode describeConnection(ConnectionConfig cfg) {
    return F.objectNode().put("ids", "objectID")
        .put("search", "Words with filters and facets; sorting comes from replica indices")
        .put("changes", "Applied as tasks: GateRook waits a few seconds and says whether each ran");
  }
}
