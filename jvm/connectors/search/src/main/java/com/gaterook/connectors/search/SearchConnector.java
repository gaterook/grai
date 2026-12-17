package com.gaterook.connectors.search;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.search.Args.Refused;
import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.Glob;
import com.gaterook.connectors.support.SchemaResources;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A search engine behind the search_* tools (docs/search-engines.md): one connector per type, its backend speaking the
 * engine's REST API. Like {@link VectorConnector}: {@link #classify} reads the call without I/O, reads run at once, a
 * change is a MUTATION whose exact request {@link #prepare} shows with what it touches — the ids of documents that
 * exist, whether a new index's name is taken, how many documents a deleted index holds, the settings before and after
 * — and {@link #execute} runs only the approved payload, never retried.
 */
final class SearchConnector implements Connector {

  static final int MAX_DOCUMENTS = 100;
  static final int MAX_DELETE = 1_000;
  static final int MAX_CHANGE_BYTES = 1 << 20;
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private final SearchBackend backend;
  private final ConnectorManifest manifest;
  /** SSH tunnels of the connections that have one (docs/ssh-tunnels.md): servers of a person's own only. */
  private final SshTunnels tunnels = new SshTunnels();

  SearchConnector(SearchBackend backend) {
    this.backend = Objects.requireNonNull(backend, "backend");
    SchemaResources schemas = SchemaResources.of(SearchConnector.class, "search");
    this.manifest = ConnectorManifest.builder(backend.type(), BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name(backend.name())
        .icon("search")
        .group("Databases")
        .description(backend.description())
        .configSchema(backend.tunnels() ? SshTunnels.withTunnel(schemas.load(backend.type() + ".config"))
            : schemas.load(backend.type() + ".config"))
        .tools(SearchTools.definitions(schemas, backend))
        .access(ConnectorManifest.RequiredAccess.none())
        .build();
  }

  SearchBackend backend() {
    return backend;
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  // ── Classification ──────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    try {
      backend.endpoint(cfg);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("bad-config"), e.getMessage(), "Complete the connection's settings.");
    }
    JsonNode args = call.arguments();
    try {
      switch (call.tool()) {
        case SearchTools.LIST -> {
          like(args);
          return Classification.read();
        }
        case SearchTools.GET_SHARED, SearchTools.CHANGE_SHARED -> {
          boolean mutation = call.tool().equals(SearchTools.CHANGE_SHARED);
          SharedRelevanceAction shared = SharedRelevanceAction.parse(backend, args, mutation);
          if (mutation && !SharedRelevance.allIndexes(cfg)) {
            return Classification.deny(policy.rule("not-listed"), "A shared change needs access to all indexes.", null);
          }
          return mutation ? Classification.mutation(shared.summary(), F.objectNode().put("family", shared.family())
              .put("name", shared.name())) : Classification.read();
        }
        case SearchTools.GET_RELEVANCE -> {
          algolia();
          index(args, cfg);
          AlgoliaRelevance.target(args);
          return Classification.read();
        }
        case SearchTools.TASK -> {
          index(args, cfg);
          taskId(args);
          return Classification.read();
        }
        case SearchTools.DESCRIBE -> {
          index(args, cfg);
          return Classification.read();
        }
        case SearchTools.QUERY -> {
          query(args, cfg, Integer.MAX_VALUE);
          return Classification.read();
        }
        case SearchTools.GET -> {
          index(args, cfg);
          ids(args, MAX_DOCUMENTS);
          fields(args, "fields", 100);
          return Classification.read();
        }
        case SearchTools.INDEX, SearchTools.DELETE, SearchTools.CREATE, SearchTools.DROP, SearchTools.SETTINGS, SearchTools.UPDATE_RELEVANCE -> {
          Change change = change(call.tool(), args, cfg);
          ObjectNode facts = F.objectNode().put("index", change.target());
          if (change.ofTarget()) {
            facts.put("op", change.op());
          } else {
            facts.put("documents", change.count());
          }
          return Classification.mutation(summary(change), facts);
        }
        default -> {
          return Classification.deny(policy.rule("unknown-tool"), backend.name() + " has no tool " + call.tool()
              + ".", null);
        }
      }
    } catch (Refused r) {
      return r.denial(policy);
    }
  }

  private static String like(JsonNode args) throws Refused {
    String like = Args.text(args, "like");
    if (like != null && (like.isBlank() || like.length() > 255)) {
      throw new Refused("bad-argument", "like is a name with * for any characters.", null);
    }
    return like;
  }

  private AlgoliaBackend algolia() throws Refused {
    if (backend instanceof AlgoliaBackend a) return a;
    throw new Refused("unsupported", "This engine has no index-local rule and synonym tool.", null);
  }

  private long taskId(JsonNode args) throws Refused {
    JsonNode id = args.path("task");
    if (!backend.hasTaskStatus() || !id.isIntegralNumber() || !id.canConvertToLong() || id.asLong() < 0) {
      throw new Refused("bad-argument", "Choose an engine with task status and a non-negative numeric task ID.", null);
    }
    return id.asLong();
  }

  private String index(JsonNode args, ConnectionConfig cfg) throws Refused {
    return Args.target(args, "index", backend, cfg, "index", SearchTools.LIST);
  }

  private List<JsonNode> ids(JsonNode args, int max) throws Refused {
    List<JsonNode> ids = Args.ids(args, "ids", max, backend::idProblem);
    if (ids.isEmpty()) {
      throw new Refused("bad-argument", "Name the ids of the documents.", null);
    }
    return ids;
  }

  private List<String> fields(JsonNode args, String name, int max) throws Refused {
    JsonNode list = args == null ? null : args.get(name);
    if (list == null || list.isNull()) {
      return List.of();
    }
    if (!list.isArray() || list.size() > max) {
      throw new Refused("bad-argument", name + " is a list of at most " + max + " field names.", null);
    }
    List<String> out = new ArrayList<>();
    for (JsonNode f : list) {
      String v = f.isString() ? f.asString() : null;
      if (v == null || !backend.fieldPattern().matcher(v).matches()) {
        throw new Refused("bad-argument", "The field " + (v == null ? f.toString() : v) + " of " + name + " can't be "
            + "used here: " + backend.fieldRule(), null);
      }
      if (!out.contains(v)) {
        out.add(v);
      }
    }
    return out;
  }

  private SearchBackend.Query query(JsonNode args, ConnectionConfig cfg, int maxRows) throws Refused {
    String index = index(args, cfg);
    String text = Args.text(args, "query");
    if (text != null && (text.length() > 1_000 || text.chars().anyMatch(c -> c < 0x20 && c != '\t'))) {
      throw new Refused("bad-argument", "query has at most 1,000 characters, without control characters.", null);
    }
    Filter.Node filter = Args.filter(args, backend::checkFilter);
    List<String> facets = fields(args, "facets", 20);
    List<SearchBackend.Sort> sort = new ArrayList<>();
    JsonNode sorts = args.get("sort");
    if (sorts != null && !sorts.isNull()) {
      if (!sorts.isArray() || sorts.size() > 5) {
        throw new Refused("bad-argument", "sort is a list of at most 5 field:asc or field:desc.", null);
      }
      for (JsonNode s : sorts) {
        String v = s.isString() ? s.asString() : "";
        boolean desc = v.endsWith(":desc");
        String f = v.endsWith(":desc") ? v.substring(0, v.length() - 5) : v.endsWith(":asc") ? v.substring(0,
            v.length() - 4) : v;
        if (!backend.fieldPattern().matcher(f).matches()) {
          throw new Refused("bad-argument", "sort takes field:asc or field:desc; " + backend.fieldRule(), null);
        }
        sort.add(new SearchBackend.Sort(f, desc));
      }
    }
    List<String> fields = fields(args, "fields", 100);
    List<String> searchFields = fields(args, "searchFields", 50);
    int limit = Math.max(1, Math.min(Args.number(args, "limit", 1, 100, 10), maxRows));
    int offset = Args.number(args, "offset", 0, 10_000, 0);
    List<Double> vector = null;
    JsonNode v = args.get("vector");
    if (v != null && !v.isNull()) {
      vector = Args.vector(v, "vector");
    }
    String vectorField = Args.text(args, "vectorField");
    if (vectorField != null && !backend.fieldPattern().matcher(vectorField).matches()) {
      throw new Refused("bad-argument", "vectorField names a field: " + backend.fieldRule(), null);
    }
    if (vectorField != null && vector == null) {
      throw new Refused("bad-argument", "vectorField goes with vector.", null);
    }
    SearchBackend.Query q = new SearchBackend.Query(index, text == null || text.isBlank() ? null : text, filter,
        facets, sort, fields, searchFields, limit, offset, vector, vectorField);
    String problem = backend.queryProblem(q);
    if (problem != null) {
      throw new Refused("unsupported", problem, null);
    }
    return q;
  }

  /**
   * The change a call asks for, checked; nothing looked up yet. An index to create, delete or change is named like any
   * other: by the engine's rules and within the connection's list.
   */
  private Change change(String tool, JsonNode args, ConnectionConfig cfg) throws Refused {
    String index = index(args, cfg);
    switch (tool) {
      case SearchTools.CREATE -> {
        return new Change(Change.CREATE, index, null, null, null, null, newIndex(args));
      }
      case SearchTools.DROP -> {
        return new Change(Change.DROP, index, null, null, null, null, null);
      }
      case SearchTools.UPDATE_RELEVANCE -> {
        algolia();
        return new Change(Change.RELEVANCE, index, null, null, null, null, AlgoliaRelevance.spec(args));
      }
      case SearchTools.SETTINGS -> {
        return new Change(Change.SETTINGS, index, null, null, null, null, settings(args));
      }
      default -> {
        // Documents, below.
      }
    }
    if (SearchTools.DELETE.equals(tool)) {
      ArrayNode list = F.arrayNode();
      for (JsonNode id : ids(args, MAX_DELETE)) {
        list.add(id.isString() ? id : F.stringNode(SearchBackend.idText(id)));
      }
      return new Change("delete", index, null, null, list, null);
    }
    JsonNode docs = args.get("documents");
    if (docs == null || !docs.isArray() || docs.isEmpty()) {
      throw new Refused("bad-argument", "documents is a list of documents to write.", null);
    }
    if (docs.size() > MAX_DOCUMENTS) {
      throw new Refused("too-many", "One write holds at most " + MAX_DOCUMENTS + " documents; this one has "
          + docs.size() + ".", "Split them into several writes.");
    }
    String mode = Objects.requireNonNullElse(Args.text(args, "mode"), "replace");
    if (!mode.equals("replace") && !mode.equals("merge")) {
      throw new Refused("bad-argument", "mode is replace or merge.", null);
    }
    String idField = backend.fixedIdField();
    ArrayNode out = F.arrayNode();
    Set<String> seen = new HashSet<>();
    for (JsonNode d : docs) {
      if (!d.isObject() || d.isEmpty()) {
        throw new Refused("bad-argument", "Each document is an object of fields.", null);
      }
      if (idField != null) {
        JsonNode id = d.get(idField);
        String problem = Args.idText(id);
        if (problem == null) {
          problem = backend.idProblem(id);
        }
        if (problem != null) {
          throw new Refused("bad-argument", "Each document carries its id in " + idField + ": " + problem, null);
        }
        if (!seen.add(SearchBackend.idText(id))) {
          throw new Refused("bad-argument", "The id " + id + " is in documents twice.", null);
        }
      }
      out.add(d.deepCopy());
    }
    if (ServiceHttp.bytes(out).length > MAX_CHANGE_BYTES) {
      throw new Refused("too-large", "One write is at most 1 MiB of documents.", "Split them into several writes.");
    }
    return new Change(mode.equals("merge") ? "merge" : "upsert", index, null, out, null, null);
  }

  /**
   * What a new index asks the engine for, from the call's arguments or, when it runs, from the approved spec (the same
   * keys): its id field and its fields, each refused where the engine can't honour it.
   */
  private ObjectNode newIndex(JsonNode args) throws Refused {
    JsonNode pk = args.get("primaryKey");
    String key = backend.defaultPrimaryKey();
    if (pk != null && !pk.isNull()) {
      if (!pk.isString() || !backend.newFieldPattern().matcher(pk.asString()).matches()) {
        throw new Refused("bad-argument", "primaryKey names the id field: " + backend.newFieldRule(), null);
      }
      key = pk.asString();
    }
    List<IndexFields.Field> fields = IndexFields.parse(args.get("fields"), backend.newFieldPattern(),
        backend.newFieldRule());
    String problem = backend.createProblem(key, fields);
    if (problem != null) {
      throw new Refused("unsupported", problem, null);
    }
    ObjectNode spec = F.objectNode().put("primaryKey", key);
    if (!fields.isEmpty()) {
      spec.set("fields", IndexFields.json(fields));
    }
    return spec;
  }

  /**
   * The settings a call changes, from its arguments or, when it runs, from the approved spec: an object of at most
   * 64 KiB that the engine's allowlist takes, with no key or credential in it.
   */
  private ObjectNode settings(JsonNode args) throws Refused {
    JsonNode s = args.get("settings");
    if (s == null || !s.isObject() || s.isEmpty()) {
      throw new Refused("bad-argument", "settings is an object of the settings to change.", null);
    }
    if (ServiceHttp.bytes(s).length > SearchBackend.MAX_SETTINGS_BYTES) {
      throw new Refused("too-large", "A settings change is at most 64 KiB of JSON.", "Split it into several "
          + "changes.");
    }
    String problem = backend.settingsProblem(s);
    if (problem != null) {
      throw new Refused("bad-setting", problem, null);
    }
    ObjectNode spec = F.objectNode();
    spec.set("settings", s.deepCopy());
    return spec;
  }

  private String summary(Change change) {
    String noun = backend.listNoun() + " " + change.target();
    return switch (change.op()) {
      case "delete" -> "Deletes " + StoreBackend.count(change.count(), "document") + " from " + change.target();
      case "merge" -> "Merges " + StoreBackend.count(change.count(), "document") + " into " + change.target();
      case Change.CREATE -> {
        int fields = change.spec().path("fields").size();
        yield "Creates " + noun + (fields == 0 ? "" : " with " + StoreBackend.count(fields, "field"));
      }
      case Change.DROP -> "Deletes " + noun + " with every document";
      case Change.RELEVANCE -> change.spec().path("action").asString() + " " + change.spec().path("family").asString()
          + "/" + change.spec().path("objectID").asString() + " in " + noun;
      case Change.SETTINGS -> "Changes " + String.join(", ", SearchBackend.settingsOf(change).propertyNames())
          + " of " + change.target();
      default -> "Indexes " + StoreBackend.count(change.count(), "document") + " into " + change.target();
    };
  }

  /** The tool of a change's op; none for an op the search_* tools don't make. */
  private static String tool(Change change) {
    return switch (change.op()) {
      case Change.UPSERT, Change.MERGE -> SearchTools.INDEX;
      case Change.DELETE -> SearchTools.DELETE;
      case Change.CREATE -> SearchTools.CREATE;
      case Change.DROP -> SearchTools.DROP;
      case Change.RELEVANCE -> SearchTools.UPDATE_RELEVANCE;
      case Change.SETTINGS -> SearchTools.SETTINGS;
      default -> "";
    };
  }

  private static boolean changes(String tool) {
    return SearchTools.INDEX.equals(tool) || SearchTools.DELETE.equals(tool) || SearchTools.CREATE.equals(tool)
        || SearchTools.DROP.equals(tool) || SearchTools.SETTINGS.equals(tool) || SearchTools.UPDATE_RELEVANCE.equals(tool);
  }

  /** Checks the documents of a write against the id field looked up, before the approval. */
  private static String idProblems(Change change) {
    if ("delete".equals(change.op())) {
      return null;
    }
    String field = SearchBackend.idFieldOf(change);
    Set<String> seen = new HashSet<>();
    for (JsonNode d : change.records()) {
      JsonNode id = d.get(field);
      if (Args.idText(id) != null) {
        return "Each document carries its id in " + field + ", the index's id field: one doesn't.";
      }
      if (!seen.add(SearchBackend.idText(id))) {
        return "The id " + id + " is in documents twice.";
      }
    }
    return null;
  }

  // ── Approval ────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    if (SearchTools.CHANGE_SHARED.equals(call.tool())) {
      try {
        return SharedRelevanceAction.parse(backend, call.arguments(), true).preview(target(cfg), null);
      } catch (Refused r) {
        return ActionPreview.of(ActionPreview.Kind.TEXT, "text", r.getMessage(), cfg.name(), "Invalid shared change");
      }
    }
    if (changes(call.tool())) {
      try {
        Change change = change(call.tool(), call.arguments(), cfg);
        change = change.withResolved(backend.resolvedWithoutIo(cfg, change));
        return change.ofTarget() ? previewIndex(cfg, change, List.of(), null, null)
            : preview(cfg, change, List.of(), null);
      } catch (Refused | ConnectorException e) {
        return ActionPreview.of(ActionPreview.Kind.TEXT, "text", e.getMessage(), cfg.name(),
            StoreBackend.shorten(call.tool() + " on " + cfg.name() + ": not runnable", 120))
            .withPayload(F.objectNode().set("arguments", call.arguments().deepCopy()));
      }
    }
    ObjectNode args = call.arguments().deepCopy();
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", args.toString(), target(cfg),
            StoreBackend.shorten(call.tool() + " on " + cfg.name(), 120))
        .withPayload(F.objectNode().set("arguments", args))
        .withFacets(Map.of("tool", call.tool()))
        .withImpact(List.of(new Field("Reads", "Documents, no change")));
  }

  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    if (SearchTools.CHANGE_SHARED.equals(call.tool())) {
      try {
        return SharedRelevanceAction.parse(backend, call.arguments(), true)
            .prepare(call(cfg, secrets, ctx), backend, target(cfg));
      } catch (Refused | ConnectorException e) {
        return PreparedAction.reject(e.getMessage());
      }
    }
    if (!changes(call.tool())) {
      return PreparedAction.approval(describeAction(call, cfg), null);
    }
    Change change;
    try {
      change = change(call.tool(), call.arguments(), cfg);
    } catch (Refused r) {
      return PreparedAction.reject(r.getMessage());
    }
    if (change.ofTarget()) {
      return prepareIndex(cfg, secrets, ctx, change);
    }
    Call c;
    try {
      c = call(cfg, secrets, ctx);
      change = change.withResolved(backend.resolve(c, change));
    } catch (ConnectorException e) {
      return PreparedAction.reject(e.getMessage());
    }
    String problem = idProblems(change);
    if (problem != null) {
      return PreparedAction.reject(problem);
    }
    List<String> warnings = new ArrayList<>();
    List<JsonNode> existing = null;
    try {
      existing = backend.existing(c, change);
    } catch (ConnectorException e) {
      warnings.add("GateRook couldn't check which ids exist: " + e.getMessage());
    }
    try {
      return PreparedAction.approval(preview(cfg, change, warnings, existing), null);
    } catch (ConnectorException e) {
      return PreparedAction.reject(e.getMessage());
    }
  }

  private ActionPreview preview(ConnectionConfig cfg, Change change, List<String> warningsSoFar,
      List<JsonNode> existing) throws ConnectorException {
    ServiceHttp.Request request = backend.request(cfg, change);
    ServiceHttp.Endpoint endpoint = backend.changeEndpoint(cfg, change);
    String text = VectorConnector.requestText(request, backend.authShown(cfg));
    boolean delete = "delete".equals(change.op());
    List<JsonNode> ids = SearchBackend.ids(change);
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Index", change.target()));
    fields.add(new Field(delete ? "Ids" : "Documents", Integer.toString(change.count())));
    if (!delete) {
      fields.add(new Field("Mode", "merge".equals(change.op()) ? "Merge fields into existing documents (create "
          + "missing ones)" : "Replace whole documents (add new ones)"));
      fields.add(new Field("Id field", SearchBackend.idFieldOf(change)));
    }
    List<String> shown = new ArrayList<>();
    if (delete) {
      for (int i = 0; i < Math.min(ids.size(), 20); i++) {
        shown.add(SearchBackend.idText(ids.get(i)));
      }
      fields.add(new Field(ids.size() <= 20 ? "Each id" : "First 20 ids", String.join(", ", shown)));
    } else {
      for (int i = 0; i < Math.min(change.records().size(), 10); i++) {
        shown.add(StoreBackend.shorten(change.records().get(i).toString(), 500));
      }
      fields.add(new Field(change.records().size() <= 10 ? "Each document" : "First 10 documents",
          String.join("\n", shown)));
    }
    List<String> warnings = new ArrayList<>(warningsSoFar);
    if (existing != null) {
      int asked = Math.min(ids.size(), 100);
      if (delete) {
        int missing = asked - existing.size();
        if (missing > 0) {
          warnings.add(missing + " of " + (asked == ids.size() ? "the " + asked : "the first " + asked)
              + " ids don't exist: deleting them changes nothing.");
        }
      } else if (!existing.isEmpty()) {
        warnings.add(StoreBackend.count(existing.size(), "document") + " already exist" + (existing.size() == 1 ? "s"
            : "") + " and will be " + ("merge".equals(change.op()) ? "updated" : "replaced") + ": "
            + StoreBackend.shorten(existing.toString(), 300) + ".");
      }
    }
    if (text.length() > VectorConnector.CHANNEL_LIMIT) {
      warnings.add("The request is longer than 3,000 characters: Slack and Telegram show it cut and don't offer "
          + "Approve. Read it here.");
    }
    List<Field> impact = new ArrayList<>();
    impact.add(new Field(delete ? "Deletes" : "Writes", StoreBackend.count(change.count(), "document") + (delete
        ? " by id from " : " to ") + change.target() + " on " + endpoint.target()));
    impact.add(new Field("Undo", "None: the engine keeps no copy of what it replaces or deletes"));
    impact.add(new Field("Retried", "No: an answer lost after sending is reported as unknown"));
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("index", change.target());
    facets.put("documents", Integer.toString(change.count()));
    facets.put("op", change.op());
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, target(cfg) + " · " + change.target(),
            StoreBackend.shorten((delete ? SearchTools.DELETE : SearchTools.INDEX) + " on " + cfg.name() + ": "
                + summary(change), 120))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(change.payload());
  }

  /**
   * Prepare a change of an index itself: a new one's name must be free, one to delete must exist (what it holds is
   * shown), and a settings change is compared with the current settings — unchanged ones need no approval.
   */
  private PreparedAction prepareIndex(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Change change) {
    List<String> warnings = new ArrayList<>();
    SearchBackend.Dropping dropping = null;
    List<String> diff = null;
    try {
      Call c = call(cfg, secrets, ctx);
      switch (change.op()) {
        case Change.RELEVANCE -> {
          AlgoliaBackend a = (AlgoliaBackend) backend;
          if (!a.exists(c, change.target())) {
            return PreparedAction.reject("Create the index before changing relevance.");
          }
          JsonNode previous = a.relevance(c, change.target(), change.spec());
          if (previous.equals(change.spec().path("value")) || previous.isNull() && !change.spec().has("value")) {
            return PreparedAction.noChange("The requested relevance object already has the desired state.");
          }
          ObjectNode resolved = F.objectNode().put("connectionId", cfg.id()).put("connectionVersion", cfg.version());
          resolved.set("previous", previous);
          change = change.withResolved(resolved);
        }
        case Change.CREATE -> {
          try {
            if (backend.exists(c, change.target())) {
              return PreparedAction.reject(change.target() + " already exists on " + cfg.name() + ": choose another "
                  + "name, or delete it first with " + SearchTools.DROP + ".");
            }
          } catch (ConnectorException e) {
            warnings.add("GateRook couldn't check whether " + change.target() + " exists: " + e.getMessage() + " "
                + backend.name() + " refuses a name that is taken.");
          }
        }
        case Change.DROP -> {
          dropping = backend.dropping(c, change.target());
          if (dropping.refusal() != null) {
            return PreparedAction.reject(dropping.refusal());
          }
          change = change.withResolved(dropping.resolved());
        }
        default -> {
          JsonNode current = backend.currentSettings(c, change.target());
          diff = backend.settingsDiff(change, current);
          if (diff.isEmpty()) {
            return PreparedAction.noChange("Unchanged: the settings of " + change.target() + " already are what "
                + SearchTools.SETTINGS + " asks for.");
          }
          change = change.withResolved(backend.resolveSettings(change, current));
        }
      }
      return PreparedAction.approval(previewIndex(cfg, change, warnings, dropping, diff), null);
    } catch (ConnectorException e) {
      return PreparedAction.reject(e.getMessage());
    }
  }

  /** The approver's view of an index created, deleted or changed: the exact request and what it does. */
  private ActionPreview previewIndex(ConnectionConfig cfg, Change change, List<String> warningsSoFar,
      SearchBackend.Dropping dropping, List<String> diff) throws ConnectorException {
    ServiceHttp.Request request = backend.request(cfg, change);
    ServiceHttp.Endpoint endpoint = backend.changeEndpoint(cfg, change);
    String text = VectorConnector.requestText(request, backend.authShown(cfg));
    String noun = backend.listNoun();
    String on = " on " + endpoint.target();
    List<Field> fields = new ArrayList<>();
    fields.add(new Field(Character.toUpperCase(noun.charAt(0)) + noun.substring(1), change.target()));
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    switch (change.op()) {
      case Change.RELEVANCE -> {
        fields.add(new Field("Previous value", change.resolved().has("previous")
            ? change.resolved().get("previous").toString() : "Checked during preparation"));
        impact.add(new Field("Scope", "Only this index and objectID. Replicas are not forwarded this change."));
      }
      case Change.CREATE -> {
        fields.add(new Field("Id field", SearchBackend.primaryKeyOf(change)));
        List<String> shown = new ArrayList<>();
        for (IndexFields.Field f : SearchBackend.fieldsOf(change.spec().get("fields"))) {
          shown.add(f.describe());
        }
        if (!shown.isEmpty()) {
          fields.add(new Field(shown.size() == 1 ? "Field" : StoreBackend.count(shown.size(), "field"),
              String.join("\n", shown)));
        }
        String note = backend.createNote();
        if (note != null) {
          fields.add(new Field("How", note));
        }
        impact.add(new Field("Creates", "An empty " + noun + " " + change.target() + on));
        impact.add(new Field("Undo", SearchTools.DROP + " deletes it again"));
      }
      case Change.DROP -> {
        String documents = dropping == null || dropping.documents() == null ? null : String.format(
            java.util.Locale.ROOT, "%,d", dropping.documents());
        fields.add(new Field("Documents", documents == null ? "Not counted" : documents));
        impact.add(new Field("Deletes", "The " + noun + " " + change.target() + on + " with every document it "
            + "holds" + (documents == null ? "" : " (" + documents + ")")));
        impact.add(new Field("Undo", "None: the engine keeps no copy"));
        warnings.add("Every document of " + change.target() + " is deleted with it" + (documents == null ? ""
            : " (" + documents + ")") + ", and this can't be undone.");
        if (dropping != null) {
          warnings.addAll(dropping.warnings());
        }
      }
      default -> {
        if (diff != null) {
          fields.add(new Field("Changes", String.join("\n", SearchBackend.bounded(diff, 40))));
        }
        impact.add(new Field("Changes", (diff == null ? "The settings" : StoreBackend.count(diff.size(),
            backend.settingsNoun())) + " of " + change.target() + on));
        impact.add(new Field("Undo", backend.settingsUndo()));
      }
    }
    warnings.addAll(warningsSoFar);
    if (text.length() > VectorConnector.CHANNEL_LIMIT) {
      warnings.add("The request is longer than 3,000 characters: Slack and Telegram show it cut and don't offer "
          + "Approve. Read it here.");
    }
    impact.add(new Field("Retried", "No: an answer lost after sending is reported as unknown"));
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("index", change.target());
    facets.put("op", change.op());
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, target(cfg) + " · " + change.target(),
            StoreBackend.shorten(tool(change) + " on " + cfg.name() + ": " + summary(change), 120))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(change.payload());
  }

  private String target(ConnectionConfig cfg) {
    try {
      return cfg.name() + " · " + backend.endpoint(cfg).target() + via(cfg);
    } catch (ConnectorException e) {
      return cfg.name();
    }
  }

  /** " via bastion.example.com:22" when the connection goes through an SSH tunnel, "" otherwise. */
  private String via(ConnectionConfig cfg) {
    return backend.tunnels() ? SshTunnels.via(cfg) : "";
  }

  /**
   * A call of the connection: through the route of its SSH tunnel when its type and its settings have one, whose
   * session opens with the call's secrets before the first request.
   */
  private Call call(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) throws ConnectorException {
    return new Call(cfg, secrets, ctx, backend.tunnels() ? tunnels.route(cfg) : null);
  }

  // ── Execution ───────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (SearchTools.UPDATE_RELEVANCE.equals(call.tool())
        && (!ctx.approved() || ctx.approvalId().filter(id -> !id.isBlank()).isEmpty())) {
      throw ConnectorException.denied("Not approved: a person must approve " + call.tool() + ".");
    }
    Call c = call(cfg, secrets, ctx);
    JsonNode args = arguments(call, ctx);
    int maxRows = Math.max(1, ctx.limits().maxRows());
    try {
      return switch (call.tool()) {
        case SearchTools.LIST -> list(c, like(args));
        case SearchTools.GET_SHARED -> SharedRelevanceAction.parse(backend, args, false).read(c, backend);
        case SearchTools.CHANGE_SHARED -> SharedRelevanceAction.execute(c, backend);
        case SearchTools.GET_RELEVANCE -> {
          String index = index(args, cfg);
          ObjectNode target = AlgoliaRelevance.target(args);
          JsonNode value = algolia().relevance(c, index, target);
          ObjectNode out = target.put("index", index);
          out.set("value", value);
          yield ToolResult.json(out, value.isNull() ? "The relevance object does not exist." : "Index relevance object.");
        }
        case SearchTools.TASK -> {
          String index = index(args, cfg);
          ObjectNode out = backend.task(c, index, taskId(args));
          yield ToolResult.json(out, "Task " + out.path("task").asLong() + " in " + index + ": " + out.path("status").asString());
        }
        case SearchTools.DESCRIBE -> {
          String index = index(args, cfg);
          yield ToolResult.json(backend.describe(c, index), "Index " + index + " of " + cfg.name() + ".");
        }
        case SearchTools.QUERY -> search(c, query(args, cfg, maxRows));
        case SearchTools.GET -> {
          String index = index(args, cfg);
          List<JsonNode> ids = ids(args, Math.min(MAX_DOCUMENTS, Math.max(maxRows, 1)));
          SearchBackend.Documents docs = backend.documents(c, index, ids, fields(args, "fields", 100));
          ObjectNode out = F.objectNode().put("index", index);
          ArrayNode list = out.putArray("documents");
          docs.documents().forEach(list::add);
          if (!docs.missing().isEmpty()) {
            ArrayNode missing = out.putArray("missing");
            docs.missing().forEach(missing::add);
          }
          VectorConnector.fit(ctx, list, out);
          yield ToolResult.json(out, StoreBackend.count(list.size(), "document") + " of " + index + ".");
        }
        case SearchTools.INDEX, SearchTools.DELETE, SearchTools.CREATE, SearchTools.DROP, SearchTools.SETTINGS, SearchTools.UPDATE_RELEVANCE ->
            change(c, call.tool());
        default -> throw ConnectorException.badInput(backend.name() + " has no tool " + call.tool() + ".");
      };
    } catch (Refused r) {
      throw r.exception();
    }
  }

  private static JsonNode arguments(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().has("arguments")) {
      return ctx.approvedPayload().get().get("arguments");
    }
    return call.arguments();
  }

  private ToolResult list(Call c, String like) throws ConnectorException {
    ArrayNode out = F.arrayNode();
    int hidden = 0;
    for (ObjectNode index : backend.indexes(c)) {
      String name = index.path("name").asString("");
      if (!backend.allows(c.cfg(), name)) {
        hidden++;
        continue;
      }
      if (like != null && !Glob.text(like).matches(name)) {
        continue;
      }
      out.add(index);
    }
    ObjectNode result = F.objectNode();
    result.set("indexes", out);
    if (hidden > 0) {
      result.put("notListed", hidden);
    }
    VectorConnector.fit(c.ctx(), out, result);
    return ToolResult.json(result, StoreBackend.count(out.size(), "index", "indexes") + " of " + c.cfg().name()
        + ".");
  }

  private ToolResult search(Call c, SearchBackend.Query q) throws ConnectorException {
    SearchBackend.Hits hits = backend.search(c, q);
    ObjectNode out = F.objectNode().put("index", q.index());
    if (hits.total() != null) {
      out.put("total", hits.total());
      if (!hits.exact()) {
        out.put("totalIsEstimate", true);
      }
    }
    ArrayNode list = out.putArray("hits");
    hits.hits().forEach(list::add);
    if (hits.facets() != null && !hits.facets().isEmpty()) {
      out.set("facets", hits.facets());
    }
    long next = (long) q.offset() + hits.hits().size();
    if (hits.hits().size() == q.limit() && (hits.total() == null || next < hits.total()) && next <= 10_000) {
      out.put("nextOffset", next);
    }
    VectorConnector.fit(c.ctx(), list, out);
    return ToolResult.json(out, list.size() + (list.size() == 1 ? " hit" : " hits") + " in " + q.index()
        + (hits.total() == null ? "" : " of " + (hits.exact() ? "" : "about ") + hits.total()) + ".");
  }

  private ToolResult change(Call c, String tool) throws ConnectorException {
    ExecContext ctx = c.ctx();
    if (!ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + tool + " changes data, so a person approves it first.");
    }
    Change change = Change.of(ctx.approvedPayload().orElse(null));
    // Defence in depth: execute gets no policy, so the change is checked against the connection again.
    if (!tool.equals(tool(change))) {
      throw ConnectorException.denied("The approved action is another change than " + tool + ".");
    }
    if (backend.nameProblem(change.target()) != null || !backend.allows(c.cfg(), change.target())) {
      throw ConnectorException.denied(change.target() + " isn't one of the indexes of " + c.cfg().name() + ".");
    }
    checkApproved(change);
    if (Change.RELEVANCE.equals(change.op())) {
      if (!(backend instanceof AlgoliaBackend a) || !c.cfg().id().equals(change.resolved().path("connectionId").asString(""))
          || c.cfg().version() != change.resolved().path("connectionVersion").asLong(-1)
          || !a.exists(c, change.target()) || !a.relevance(c, change.target(), change.spec()).equals(change.resolved().path("previous"))) {
        throw ConnectorException.denied("The index, connection or relevance object changed after approval.");
      }
    }
    ServiceHttp.Request request = backend.request(c.cfg(), change);
    ServiceHttp.Response response;
    try {
      response = backend.send(c, backend.changeEndpoint(c.cfg(), change), request, ServiceHttp.MAX_ERROR * 16);
    } finally {
      if (change.ofTarget()) {
        // Whatever the engine answers, or if the answer is lost: what the backend remembers of it may be stale now.
        backend.forgetIndex(c.cfg(), change.target());
      }
    }
    if (!response.ok()) {
      throw backend.failure(c.cfg(), request, response);
    }
    ObjectNode out = backend.changed(c, change, response);
    out.put("index", change.target());
    boolean delete = Change.DELETE.equals(change.op());
    boolean applied = out.path("applied").asBoolean(true);
    String later = applied ? "." : "; the engine hadn't applied it yet when GateRook stopped waiting.";
    String noun = backend.listNoun() + " " + change.target();
    return ToolResult.json(out, switch (change.op()) {
      case Change.CREATE -> "Created " + noun + later;
      case Change.DROP -> "Deleted " + noun + " with its documents" + later;
      case Change.RELEVANCE -> "Submitted the change to " + change.spec().path("objectID").asString() + " in " + noun + later;
      case Change.SETTINGS -> "Changed " + String.join(", ", SearchBackend.settingsOf(change).propertyNames())
          + " of " + change.target() + later;
      default -> (delete ? "Deleted " : "merge".equals(change.op()) ? "Merged " : "Indexed ")
          + StoreBackend.count(change.count(), "document") + (delete ? " from " : " into ") + change.target() + later;
    });
  }

  /** The approved change read again as classify read its arguments: its size, its ids, its new index, its settings. */
  private void checkApproved(Change change) throws ConnectorException {
    try {
      switch (change.op()) {
        case Change.CREATE -> newIndex(change.spec());
        case Change.RELEVANCE -> {
          algolia();
          if (!AlgoliaRelevance.spec(change.spec()).equals(change.spec())) {
            throw ConnectorException.denied("The approved relevance object is invalid.");
          }
        }
        case Change.SETTINGS -> settings(change.spec());
        case Change.DROP -> {
          if (!change.records().isEmpty() || !change.ids().isEmpty()) {
            throw ConnectorException.denied("The approved deletion of an index names documents.");
          }
        }
        default -> {
          if (change.count() == 0 || change.count() > (Change.DELETE.equals(change.op()) ? MAX_DELETE
              : MAX_DOCUMENTS)) {
            throw ConnectorException.denied("The approved change has no documents or too many.");
          }
          String problem = idProblems(change);
          if (problem != null) {
            throw ConnectorException.denied(problem);
          }
        }
      }
    } catch (Refused r) {
      throw ConnectorException.denied("The approved change can't run here: " + r.getMessage());
    }
  }

  // ── Test connection, describe ───────────────────────────────────────────────────────────────────────────────

  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    try {
      backend.endpoint(cfg);
    } catch (ConnectorException e) {
      return TestResult.failure(backend.type() + ".settings", e.getMessage(), null);
    }
    if (!backend.tunnels()) {
      return backend.test(new Call(cfg, secrets, ctx));
    }
    // Through the SSH tunnel first when the connection has one: its host key, its sign-in, then the server.
    return tunnels.test(cfg, secrets, ctx, route -> backend.test(new Call(cfg, secrets, ctx, route)));
  }

  /**
   * Setup helpers: an engine answering on its usual port of this computer, offered as its address, and the Azure
   * CLI's tenants for an Entra ID sign-in; signed in, the indexes the credentials see.
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return StoreSuggestions.suggest(backend, cfg, secrets, ctx, scope, tunnels);
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object) {
    ObjectNode out = F.objectNode().put("engine", backend.name());
    JsonNode own = backend.describeConnection(cfg);
    if (own != null && own.isObject()) {
      own.properties().forEach(e -> out.set(e.getKey(), e.getValue()));
    }
    List<String> listed = cfg.strings("/indexes");
    if (listed.isEmpty()) {
      out.put("indexes", "Every index the credentials see");
    } else {
      ArrayNode a = out.putArray("indexes");
      listed.forEach(a::add);
    }
    out.put("filters", "MongoDB-style filters ($eq $ne $gt $gte $lt $lte $in $nin $exists $and $or) that GateRook "
        + "writes in " + backend.name() + "'s own syntax");
    out.put("changes", "search_index_documents, search_delete_documents (by id), search_create_index, "
        + "search_delete_index and search_update_settings after approval");
    if (object != null && !object.isBlank()) {
      out.put("index", "Call search_describe_index with index " + object + ".");
    }
    return Optional.of(out);
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    backend.forget(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    backend.forget(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void close() {
    backend.close();
    tunnels.close();
  }
}
