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
 * A vector database behind the vector_* tools (docs/vector-databases.md): one connector per type, its backend speaking
 * the store's REST API.
 *
 * <p>{@link #classify} decides without I/O: the collection against the connection's list and the store's name rules
 * (a new collection's name too), the ids, the filter as GateRook reads it ({@link Filter}), the sizes, and what a new
 * collection asks the store for. Reads run at once. A change — an upsert, a delete by id or by filter, a collection
 * created or deleted — is a MUTATION: {@link #prepare} looks up what its request needs (an index host, a collection
 * id, the types a filter compares) and what it touches (which ids exist, how many records a filter matches, what a
 * deleted collection holds, whether a new one's name is taken), and shows the exact request; {@link #execute} runs only
 * when approved, from the approved payload, and never retries. The store's own credentials remain its boundary: give
 * agents a key that may only read where the store has one.
 */
final class VectorConnector implements Connector {

  static final int MAX_RECORDS = 100;
  static final int MAX_DELETE = 1_000;
  /** A new collection's dimension: the longest vector vector_query and vector_upsert take. */
  static final int MAX_DIMENSION = 20_000;
  private static final java.util.regex.Pattern REGION = java.util.regex.Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");
  /** One upsert's records as JSON. */
  static final int MAX_CHANGE_BYTES = 1 << 20;
  /** Slack's limit for the text of a section: a longer action can't be approved from a channel. */
  static final int CHANNEL_LIMIT = 3_000;
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private final VectorBackend backend;
  private final ConnectorManifest manifest;
  /** SSH tunnels of the connections that have one (docs/ssh-tunnels.md): servers of a person's own only. */
  private final SshTunnels tunnels = new SshTunnels();

  VectorConnector(VectorBackend backend) {
    this.backend = Objects.requireNonNull(backend, "backend");
    SchemaResources schemas = SchemaResources.of(VectorConnector.class, "search");
    this.manifest = ConnectorManifest.builder(backend.type(), BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name(backend.name())
        .icon("scan-search")
        .group("Databases")
        .description(backend.description())
        .configSchema(backend.tunnels() ? SshTunnels.withTunnel(schemas.load(backend.type() + ".config"))
            : schemas.load(backend.type() + ".config"))
        .tools(VectorTools.definitions(schemas, backend))
        .access(ConnectorManifest.RequiredAccess.none())
        .build();
  }

  VectorBackend backend() {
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
        case VectorTools.LIST -> {
          like(args);
          return Classification.read();
        }
        case VectorTools.DESCRIBE -> {
          collection(args, cfg);
          return Classification.read();
        }
        case VectorTools.GET -> {
          get(args, cfg, Integer.MAX_VALUE);
          return Classification.read();
        }
        case VectorTools.QUERY -> {
          query(args, cfg, Integer.MAX_VALUE);
          return Classification.read();
        }
        case VectorTools.METADATA, VectorTools.UPSERT, VectorTools.DELETE, VectorTools.CREATE, VectorTools.DROP -> {
          Change change = change(call.tool(), args, cfg);
          ObjectNode facts = F.objectNode().put("collection", change.target());
          if (Change.UPSERT.equals(change.op()) || Change.DELETE.equals(change.op())) {
            facts.put("records", change.count());
          } else {
            facts.put("op", change.op());
          }
          if (change.namespace() != null) {
            facts.put(backend.namespaceWord(), change.namespace());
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

  private String collection(JsonNode args, ConnectionConfig cfg) throws Refused {
    return Args.target(args, "collection", backend, cfg, "collection", VectorTools.LIST);
  }

  private String namespace(JsonNode args) throws Refused {
    String ns = Args.text(args, "namespace");
    if (ns == null) {
      if (args != null && args.has("namespace") && !args.get("namespace").isNull()) {
        throw new Refused("bad-argument", "namespace is text.", null);
      }
      return null;
    }
    if (backend.namespaceWord() == null) {
      throw new Refused("bad-argument", backend.name() + " has no namespaces: leave namespace out.", null);
    }
    if (ns.isEmpty() || ns.length() > 512 || ns.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
      throw new Refused("bad-argument", "A " + backend.namespaceWord() + " has 1 to 512 characters, without control "
          + "characters.", null);
    }
    return ns;
  }

  private VectorBackend.Get get(JsonNode args, ConnectionConfig cfg, int maxRows) throws Refused {
    String collection = collection(args, cfg);
    String ns = namespace(args);
    List<JsonNode> ids = Args.ids(args, "ids", MAX_RECORDS, backend::idProblem);
    Filter.Node filter = Args.filter(args, backend::checkFilter);
    if (!ids.isEmpty() && filter != null) {
      throw new Refused("bad-argument", "Give ids or a filter, not both.", null);
    }
    String cursor = Args.text(args, "cursor");
    if (cursor != null && (cursor.isEmpty() || cursor.length() > 2048)) {
      throw new Refused("bad-argument", "cursor is nextCursor of the previous page.", null);
    }
    if (cursor != null && !ids.isEmpty()) {
      throw new Refused("bad-argument", "A cursor pages through a filter's records, not through ids.", null);
    }
    int limit = Math.min(Args.number(args, "limit", 1, 100, 10), maxRows);
    return new VectorBackend.Get(collection, ns, ids, filter, Math.max(1, limit), cursor,
        Args.flag(args, "includeVectors"));
  }

  private VectorBackend.Query query(JsonNode args, ConnectionConfig cfg, int maxRows) throws Refused {
    String collection = collection(args, cfg);
    String ns = namespace(args);
    JsonNode vectorArg = args.get("vector");
    JsonNode idArg = args.get("id");
    String text = Args.text(args, "text");
    int given = (vectorArg == null || vectorArg.isNull() ? 0 : 1) + (idArg == null || idArg.isNull() ? 0 : 1)
        + (text == null ? 0 : 1);
    if (given != 1) {
      throw new Refused("bad-argument", "Search near exactly one of vector, id or text.", null);
    }
    List<Double> vector = null;
    JsonNode id = null;
    if (vectorArg != null && !vectorArg.isNull()) {
      vector = Args.vector(vectorArg, "vector");
    } else if (idArg != null && !idArg.isNull()) {
      String problem = Args.idText(idArg);
      if (problem == null) {
        problem = backend.idProblem(idArg);
      }
      if (problem != null) {
        throw new Refused("bad-argument", problem, null);
      }
      id = idArg;
    } else if (text.isBlank() || text.length() > 4_000) {
      throw new Refused("bad-argument", "text has 1 to 4,000 characters.", null);
    }
    VectorBackend.TextMode mode = VectorBackend.TextMode.SEMANTIC;
    String m = Args.text(args, "textMode");
    if (m != null) {
      try {
        mode = VectorBackend.TextMode.valueOf(m.toUpperCase(java.util.Locale.ROOT));
      } catch (IllegalArgumentException e) {
        throw new Refused("bad-argument", "textMode is semantic, keyword or hybrid.", null);
      }
    }
    Filter.Node filter = Args.filter(args, backend::checkFilter);
    String vectorName = Args.text(args, "vectorName");
    if (vectorName != null && (vectorName.isBlank() || vectorName.length() > 255)) {
      throw new Refused("bad-argument", "vectorName names one of the collection's vectors.", null);
    }
    int topK = Math.min(Args.number(args, "topK", 1, 100, 10), maxRows);
    VectorBackend.Query q = new VectorBackend.Query(collection, ns, vector, id, text, mode, filter, Math.max(1, topK),
        vectorName, Args.flag(args, "includeVectors"));
    String problem = backend.queryProblem(q);
    if (problem != null) {
      throw new Refused("unsupported", problem, null);
    }
    return q;
  }

  /**
   * The change a call asks for, checked; nothing looked up yet. A collection to create or delete is named like any
   * other: by the store's rules and within the connection's list.
   */
  private Change change(String tool, JsonNode args, ConnectionConfig cfg) throws Refused {
    String collection = collection(args, cfg);
    if (VectorTools.CREATE.equals(tool)) {
      return new Change(Change.CREATE, collection, null, null, null, null, newCollection(args).json());
    }
    if (VectorTools.DROP.equals(tool)) {
      return new Change(Change.DROP, collection, null, null, null, null, null);
    }
    String ns = namespace(args);
    if (VectorTools.METADATA.equals(tool)) {
      ObjectNode record = metadataRecord(args);
      return new Change(Change.METADATA, collection, ns, F.arrayNode().add(record), null, null);
    }
    if (VectorTools.DELETE.equals(tool)) {
      return delete(args, collection, ns);
    }
    JsonNode records = args.get("records");
    if (records == null || !records.isArray() || records.isEmpty()) {
      throw new Refused("bad-argument", "records is a list of records to write.", null);
    }
    if (records.size() > MAX_RECORDS) {
      throw new Refused("too-many", "One upsert writes at most " + MAX_RECORDS + " records; this one has "
          + records.size() + ".", "Split them into several upserts.");
    }
    ArrayNode out = F.arrayNode();
    Set<String> seen = new HashSet<>();
    for (JsonNode r : records) {
      out.add(record(r, seen));
    }
    if (ServiceHttp.bytes(out).length > MAX_CHANGE_BYTES) {
      throw new Refused("too-large", "One upsert is at most 1 MiB of records.", "Split them into several upserts.");
    }
    return new Change("upsert", collection, ns, out, null, null);
  }

  /**
   * A delete: by ids, or by a filter — exactly one of the two. An empty filter is refused, as it would match every
   * record: deleting all of them is vector_delete_collection's, or an explicit filter's.
   */
  private Change delete(JsonNode args, String collection, String ns) throws Refused {
    List<JsonNode> ids = Args.ids(args, "ids", MAX_DELETE, backend::idProblem);
    JsonNode filterArg = args.get("filter");
    if (filterArg == null || filterArg.isNull()) {
      if (ids.isEmpty()) {
        throw new Refused("bad-argument", "Name the ids to delete, or a filter of the records to delete.", null);
      }
      ArrayNode list = F.arrayNode();
      ids.forEach(list::add);
      return new Change("delete", collection, ns, null, list, null);
    }
    if (!ids.isEmpty()) {
      throw new Refused("bad-argument", "Give ids or a filter, not both.", null);
    }
    Filter.Node filter = Args.filter(args, backend::checkFilter);
    if (filter == null) {
      throw new Refused("bad-filter", "An empty filter would match every record of " + collection + ".", "Name "
          + "what to delete in the filter, or delete the whole " + backend.listNoun() + " with " + VectorTools.DROP
          + ".");
    }
    ObjectNode spec = F.objectNode();
    try {
      spec.set("filter", Filter.mongo(filter, true));
    } catch (Filter.Invalid e) {
      throw new Refused("bad-filter", e.getMessage(), null);
    }
    return new Change(Change.DELETE_WHERE, collection, ns, null, null, null, spec);
  }

  /**
   * What a new collection asks the store for, from the call's arguments or, when it runs, from the approved spec (the
   * same keys): a dimension, a metric, and the few settings a store needs besides, each refused where the store can't
   * honour it.
   */
  private VectorBackend.NewCollection newCollection(JsonNode args) throws Refused {
    Integer dimension = null;
    JsonNode d = args.get("dimension");
    if (d != null && !d.isNull()) {
      dimension = Args.number(args, "dimension", 1, MAX_DIMENSION, 0);
    }
    String metric = choice(args, "metric", VectorBackend.NewCollection.METRICS, "cosine");
    String cloud = choice(args, "cloud", VectorBackend.NewCollection.CLOUDS, null);
    String region = Args.text(args, "region");
    if (region == null && args.has("region") && !args.get("region").isNull()
        || region != null && !REGION.matcher(region).matches()) {
      throw new Refused("bad-argument", "region is a cloud region of lowercase letters, digits and hyphens, such as "
          + "us-east-1.", null);
    }
    VectorBackend.NewCollection n = new VectorBackend.NewCollection(dimension, metric, cloud, region);
    String problem = backend.createProblem(n);
    if (problem != null) {
      throw new Refused("unsupported", problem, null);
    }
    return n;
  }

  /** A text argument that is one of {@code values}, {@code dflt} when missing. */
  private static String choice(JsonNode args, String field, List<String> values, String dflt) throws Refused {
    JsonNode v = args.get(field);
    if (v == null || v.isNull()) {
      return dflt;
    }
    if (!v.isString() || !values.contains(v.asString())) {
      throw new Refused("bad-argument", field + " is " + String.join(", ", values.subList(0, values.size() - 1))
          + " or " + values.getLast() + ".", null);
    }
    return v.asString();
  }

  private ObjectNode metadataRecord(JsonNode args) throws Refused {
    if (!backend.updatesMetadata()) {
      throw new Refused("unsupported", backend.name() + " has no metadata update tool.", null);
    }
    JsonNode id = args.get("id");
    String problem = Args.idText(id);
    if (problem == null) problem = backend.idProblem(id);
    if (problem != null) throw new Refused("bad-argument", problem, null);
    if (!Set.of("connection", "collection", "namespace", "id", "metadata", "note").containsAll(args.propertyNames())) {
      throw new Refused("bad-argument", "This operation changes only metadata fields of one id.", null);
    }
    JsonNode metadata = args.path("metadata");
    if (!metadata.isObject() || metadata.isEmpty() || ServiceHttp.bytes(metadata).length > 65536) {
      throw new Refused("bad-argument", "metadata is a nonempty object of at most 64 KiB.", null);
    }
    ObjectNode record = F.objectNode();
    record.set("id", id);
    record.set("metadata", metadata.deepCopy());
    if (backend instanceof Recorded rules && rules.recordProblem(record) instanceof String error) {
      throw new Refused("bad-argument", error, null);
    }
    return record;
  }

  /** One record of an upsert, normalized: {@code {id, vector?, metadata?, document?}}. */
  private ObjectNode record(JsonNode r, Set<String> seen) throws Refused {
    if (!r.isObject()) {
      throw new Refused("bad-argument", "Each record is an object with an id.", null);
    }
    for (String key : r.propertyNames()) {
      if (!Set.of("id", "vector", "metadata", "document").contains(key)) {
        throw new Refused("bad-argument", "A record has id, vector, metadata and document; not " + key + ".", null);
      }
    }
    JsonNode id = r.get("id");
    String problem = Args.idText(id);
    if (problem == null) {
      problem = backend.idProblem(id);
    }
    if (problem != null) {
      throw new Refused("bad-argument", problem, null);
    }
    if (!seen.add(id.toString())) {
      throw new Refused("bad-argument", "The id " + id + " is in records twice.", null);
    }
    ObjectNode out = F.objectNode();
    out.set("id", id);
    JsonNode vector = r.get("vector");
    if (vector != null && !vector.isNull()) {
      if (vector.isArray()) {
        ArrayNode values = F.arrayNode();
        Args.vector(vector, "The vector of " + id).forEach(values::add);
        out.set("vector", values);
      } else if (vector.isObject() && !vector.isEmpty() && vector.size() <= 16) {
        ObjectNode named = F.objectNode();
        for (var e : vector.properties()) {
          ArrayNode values = F.arrayNode();
          Args.vector(e.getValue(), "The vector " + e.getKey() + " of " + id).forEach(values::add);
          named.set(e.getKey(), values);
        }
        out.set("vector", named);
      } else {
        throw new Refused("bad-argument", "The vector of " + id + " is a list of numbers, or named lists.", null);
      }
    }
    JsonNode metadata = r.get("metadata");
    if (metadata != null && !metadata.isNull()) {
      if (!metadata.isObject()) {
        throw new Refused("bad-argument", "The metadata of " + id + " is an object.", null);
      }
      out.set("metadata", metadata.deepCopy());
    }
    JsonNode document = r.get("document");
    if (document != null && !document.isNull()) {
      if (!document.isString()) {
        throw new Refused("bad-argument", "The document of " + id + " is text.", null);
      }
      out.put("document", document.asString());
    }
    String rule = backend instanceof Recorded rec ? rec.recordProblem(out) : null;
    if (rule != null) {
      throw new Refused("bad-record", rule, null);
    }
    return out;
  }

  /** A backend's own rules for a record of an upsert, without I/O. */
  interface Recorded {
    /** Why {@code record} can't be written here, or {@code null}. */
    String recordProblem(ObjectNode record);
  }

  private String summary(Change change) {
    String where = change.target() + (change.namespace() == null ? "" : " (" + backend.namespaceWord() + " "
        + change.namespace() + ")");
    return switch (change.op()) {
      case Change.METADATA -> "Updates metadata of record " + change.records().get(0).get("id") + " in " + where;
      case Change.DELETE -> "Deletes " + StoreBackend.count(change.count(), "record") + " from " + where;
      case Change.DELETE_WHERE -> "Deletes the records of " + where + " that match a filter";
      case Change.CREATE -> {
        VectorBackend.NewCollection n = VectorBackend.newCollectionOf(change);
        yield "Creates " + backend.listNoun() + " " + change.target() + " (" + (n.dimension() == null ? ""
            : "dimension " + n.dimension() + ", ") + n.metric() + ")";
      }
      case Change.DROP -> "Deletes " + backend.listNoun() + " " + change.target() + " with every record";
      default -> "Upserts " + StoreBackend.count(change.count(), "record") + " into " + where;
    };
  }

  /** The tool of a change's op; none for an op the vector_* tools don't make. */
  private static String tool(Change change) {
    return switch (change.op()) {
      case Change.METADATA -> VectorTools.METADATA;
      case Change.UPSERT -> VectorTools.UPSERT;
      case Change.DELETE, Change.DELETE_WHERE -> VectorTools.DELETE;
      case Change.CREATE -> VectorTools.CREATE;
      case Change.DROP -> VectorTools.DROP;
      default -> "";
    };
  }

  private static boolean changes(String tool) {
    return VectorTools.METADATA.equals(tool) || VectorTools.UPSERT.equals(tool) || VectorTools.DELETE.equals(tool) || VectorTools.CREATE.equals(tool)
        || VectorTools.DROP.equals(tool);
  }

  // ── Approval ────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    if (changes(call.tool())) {
      try {
        Change change = change(call.tool(), call.arguments(), cfg);
        change = change.withResolved(backend.resolvedWithoutIo(cfg, change));
        return preview(cfg, change, List.of(), Found.NOTHING);
      } catch (Refused | ConnectorException e) {
        return ActionPreview.of(ActionPreview.Kind.TEXT, "text", e.getMessage(), cfg.name(),
            StoreBackend.shorten(call.tool() + " on " + cfg.name() + ": not runnable", 120))
            .withPayload(F.objectNode().set("arguments", call.arguments().deepCopy()));
      }
    }
    // A read tool an endpoint put in Approval: its arguments are the whole action.
    ObjectNode args = call.arguments().deepCopy();
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", args.toString(), target(cfg),
            StoreBackend.shorten(call.tool() + " on " + cfg.name(), 120))
        .withPayload(F.objectNode().set("arguments", args))
        .withFacets(Map.of("tool", call.tool()))
        .withImpact(List.of(new Field("Reads", "Records, no change")));
  }

  /**
   * What prepare found besides the request: which ids of an upsert or a delete exist, what a collection to delete
   * holds, how many records a filter matches. {@code null} parts weren't looked up.
   */
  private record Found(List<JsonNode> existing, VectorBackend.Summary summary, VectorBackend.Matching matching) {
    static final Found NOTHING = new Found(null, null, null);
  }

  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    if (!changes(call.tool())) {
      return PreparedAction.approval(describeAction(call, cfg), null);
    }
    Change change;
    try {
      change = change(call.tool(), call.arguments(), cfg);
    } catch (Refused r) {
      return PreparedAction.reject(r.getMessage());
    }
    Call c;
    List<String> warnings = new ArrayList<>();
    Found found = Found.NOTHING;
    try {
      c = call(cfg, secrets, ctx);
      switch (change.op()) {
        case Change.CREATE -> {
          String taken = taken(c, change, warnings);
          if (taken != null) {
            return PreparedAction.reject(taken);
          }
        }
        case Change.DROP -> {
          if (!backend.exists(c, change.target())) {
            return PreparedAction.reject(change.target() + " doesn't exist on " + cfg.name() + ": there is nothing "
                + "to delete. Call " + VectorTools.LIST + " to see the " + backend.listNouns() + ".");
          }
          String refused = backend.dropProblem(c, change.target());
          if (refused != null) {
            return PreparedAction.reject(refused);
          }
          try {
            found = new Found(null, backend.summary(c, change.target()), null);
          } catch (ConnectorException e) {
            warnings.add("GateRook couldn't read what " + change.target() + " holds: " + e.getMessage());
          }
        }
        default -> {
          // Records: what the request needs (an index host, a collection id, field types) comes first.
        }
      }
      change = change.withResolved(backend.resolve(c, change));
    } catch (ConnectorException e) {
      return PreparedAction.reject(e.getMessage());
    }
    if (Change.DELETE_WHERE.equals(change.op())) {
      VectorBackend.Matching matching;
      try {
        matching = backend.matching(c, change);
      } catch (ConnectorException e) {
        if (e.kind() == ConnectorException.Kind.BAD_INPUT) {
          // The store refused the filter or the collection: the delete would be refused the same way.
          return PreparedAction.reject(e.getMessage());
        }
        matching = VectorBackend.Matching.uncounted(e.getMessage());
      }
      if (matching.count() != null && matching.count() == 0 && !matching.more()) {
        return PreparedAction.noChange("No record of " + change.target() + " matches the filter now, so there is "
            + "nothing to delete.");
      }
      found = new Found(null, null, matching);
    } else if (!change.ofTarget()) {
      try {
        found = new Found(backend.existing(c, change), null, null);
        if (Change.METADATA.equals(change.op()) && !found.existing().contains(change.records().get(0).get("id"))) {
          return PreparedAction.noChange("The record does not exist in " + change.target() + ".");
        }
      } catch (ConnectorException e) {
        if (Change.METADATA.equals(change.op())) {
          return PreparedAction.reject("Cannot verify the record to update: " + e.getMessage());
        }
        warnings.add("GateRook couldn't check which ids exist: " + e.getMessage());
      }
    }
    try {
      return PreparedAction.approval(preview(cfg, change, warnings, found), null);
    } catch (ConnectorException e) {
      return PreparedAction.reject(e.getMessage());
    }
  }

  /**
   * Why a new collection can't take its name: it exists already. A store whose answer doesn't tell leaves it to the
   * store itself, which refuses a taken name, with a warning for the approver.
   */
  private String taken(Call c, Change change, List<String> warnings) {
    try {
      if (backend.exists(c, change.target())) {
        return change.target() + " already exists on " + c.cfg().name() + ": choose another name, or delete it first "
            + "with " + VectorTools.DROP + ".";
      }
    } catch (ConnectorException e) {
      warnings.add("GateRook couldn't check whether " + change.target() + " exists: " + e.getMessage() + " "
          + backend.name() + " refuses a name that is taken.");
    }
    return null;
  }

  /** The approver's view: the exact request, what it changes, and what prepare found it touches. */
  private ActionPreview preview(ConnectionConfig cfg, Change change, List<String> warningsSoFar, Found found)
      throws ConnectorException {
    if (change.ofTarget() || Change.DELETE_WHERE.equals(change.op())) {
      return previewOther(cfg, change, warningsSoFar, found);
    }
    List<JsonNode> existing = found.existing();
    ServiceHttp.Request request = backend.request(cfg, change);
    ServiceHttp.Endpoint endpoint = backend.changeEndpoint(cfg, change);
    String text = requestText(request, backend.authShown(cfg));
    boolean metadata = Change.METADATA.equals(change.op());
    boolean delete = "delete".equals(change.op());
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Collection", change.target()));
    if (change.namespace() != null) {
      fields.add(new Field(capitalized(backend.namespaceWord()), change.namespace()));
    }
    fields.add(new Field(delete ? "Ids" : "Records", Integer.toString(change.count())));
    List<String> shown = new ArrayList<>();
    if (delete) {
      for (int i = 0; i < Math.min(change.ids().size(), 20); i++) {
        shown.add(change.ids().get(i).toString());
      }
      fields.add(new Field(change.ids().size() <= 20 ? "Each id" : "First 20 ids", String.join(", ", shown)));
    } else {
      for (int i = 0; i < Math.min(change.records().size(), 10); i++) {
        shown.add(StoreBackend.shorten(describeRecord(change.records().get(i)), 500));
      }
      fields.add(new Field(change.records().size() <= 10 ? "Each record" : "First 10 records",
          String.join("\n", shown)));
    }
    List<String> warnings = new ArrayList<>(warningsSoFar);
    if (existing != null) {
      int asked = Math.min(change.count(), 100);
      if (delete) {
        int missing = asked - existing.size();
        if (missing > 0) {
          warnings.add(missing + " of " + (asked == change.count() ? "the " + asked : "the first " + asked)
              + " ids don't exist: deleting them changes nothing.");
        }
      } else if (!metadata && !existing.isEmpty()) {
        warnings.add(StoreBackend.count(existing.size(), "record") + " already exist" + (existing.size() == 1 ? "s"
            : "") + " and will be replaced: " + StoreBackend.shorten(existing.toString(), 300) + ".");
      }
    }
    if (text.length() > CHANNEL_LIMIT) {
      warnings.add("The request is longer than 3,000 characters: Slack and Telegram show it cut and don't offer "
          + "Approve. Read it here.");
    }
    List<Field> impact = new ArrayList<>();
    impact.add(new Field(delete ? "Deletes" : "Writes", StoreBackend.count(change.count(), "record") + (delete
        ? " by id from " : " to ") + change.target() + " on " + endpoint.target()));
    if (metadata) {
      impact.add(new Field("Existing record", "Merge only the named metadata fields"));
    } else if (!delete) {
      impact.add(new Field("Existing records", "A record with the same id is replaced whole: its vector and "
          + "metadata"));
    }
    impact.add(new Field("Undo", delete ? "None: the store keeps no copy" : "None: the records replaced aren't kept"));
    impact.add(new Field("Retried", "No: an answer lost after sending is reported as unknown"));
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("collection", change.target());
    facets.put("records", Integer.toString(change.count()));
    facets.put("op", change.op());
    ObjectNode payload = change.payload();
    if (metadata) payload.put("connectionId", cfg.id()).put("connectionVersion", cfg.version());
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, target(cfg) + " · " + change.target(),
            StoreBackend.shorten(tool(change) + " on " + cfg.name() + ": "
                + summary(change), 120))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(payload);
  }

  /** The approver's view of a collection created or deleted, or of a delete by filter. */
  private ActionPreview previewOther(ConnectionConfig cfg, Change change, List<String> warningsSoFar, Found found)
      throws ConnectorException {
    ServiceHttp.Request request = backend.request(cfg, change);
    ServiceHttp.Endpoint endpoint = backend.changeEndpoint(cfg, change);
    String text = requestText(request, backend.authShown(cfg));
    String noun = backend.listNoun();
    String on = " on " + endpoint.target();
    List<Field> fields = new ArrayList<>();
    fields.add(new Field(capitalized(noun), change.target()));
    if (change.namespace() != null) {
      fields.add(new Field(capitalized(backend.namespaceWord()), change.namespace()));
    }
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    switch (change.op()) {
      case Change.CREATE -> {
        VectorBackend.NewCollection n = VectorBackend.newCollectionOf(change);
        fields.add(new Field("Dimension", n.dimension() == null ? "Fixed by the first records" : Integer.toString(
            n.dimension())));
        fields.add(new Field("Metric", n.metric() + " (" + backend.name() + "'s " + backend.metricName(n.metric())
            + ")"));
        if (n.cloud() != null) {
          fields.add(new Field("Cloud", n.cloud()));
        }
        if (n.region() != null) {
          fields.add(new Field("Region", n.region()));
        }
        impact.add(new Field("Creates", "An empty " + noun + " " + change.target() + on));
        impact.add(new Field("Undo", VectorTools.DROP + " deletes it again"));
      }
      case Change.DROP -> {
        VectorBackend.Summary s = found.summary();
        String records = s == null || s.records() == null ? null : String.format(java.util.Locale.ROOT, "%,d",
            s.records());
        fields.add(new Field("Records", records == null ? "Not counted" : records));
        if (s != null && s.dimension() != null) {
          fields.add(new Field("Dimension", s.dimension()));
        }
        if (s != null && s.metric() != null) {
          fields.add(new Field("Metric", s.metric()));
        }
        List<String> holds = new ArrayList<>();
        if (records != null) {
          holds.add(records + (s.records() == 1 ? " record" : " records"));
        }
        if (s != null && s.dimension() != null) {
          holds.add("dimension " + s.dimension());
        }
        if (s != null && s.metric() != null) {
          holds.add("metric " + s.metric());
        }
        impact.add(new Field("Deletes", "The " + noun + " " + change.target() + on + " with every record it holds"
            + (holds.isEmpty() ? "" : " (" + String.join(", ", holds) + ")")));
        impact.add(new Field("Undo", "None: the store keeps no copy"));
        warnings.add("Every record of " + change.target() + " is deleted with it" + (records == null ? ""
            : " (" + records + ")") + ", and this can't be undone.");
      }
      default -> {
        VectorBackend.Matching m = found.matching();
        fields.add(new Field("Filter", change.spec().path("filter").toString()));
        fields.add(new Field("Matching now", m == null ? "Not counted" : m.text()));
        impact.add(new Field("Deletes", "Every record of " + change.target() + on + " that matches the filter when "
            + backend.name() + " runs it" + (m == null || m.count() == null ? "" : " (now " + m.text() + ")")));
        impact.add(new Field("Undo", "None: the store keeps no copy"));
        String limit = backend.deleteWhereLimit();
        if (limit != null) {
          warnings.add(limit);
        }
      }
    }
    warnings.addAll(warningsSoFar);
    if (text.length() > CHANNEL_LIMIT) {
      warnings.add("The request is longer than 3,000 characters: Slack and Telegram show it cut and don't offer "
          + "Approve. Read it here.");
    }
    impact.add(new Field("Retried", "No: an answer lost after sending is reported as unknown"));
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("collection", change.target());
    facets.put("op", change.op());
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, target(cfg) + " · " + change.target(),
            StoreBackend.shorten(tool(change) + " on " + cfg.name() + ": " + summary(change), 120))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(change.payload());
  }

  private static String describeRecord(JsonNode r) {
    StringBuilder out = new StringBuilder(r.get("id").toString());
    JsonNode v = r.get("vector");
    if (v != null && v.isArray()) {
      out.append(" · vector of ").append(v.size());
    } else if (v != null && v.isObject()) {
      List<String> names = new ArrayList<>();
      v.properties().forEach(e -> names.add(e.getKey() + " (" + e.getValue().size() + ")"));
      out.append(" · vectors ").append(String.join(", ", names));
    }
    if (r.has("metadata")) {
      out.append(" · ").append(r.get("metadata"));
    }
    if (r.has("document")) {
      out.append(" · document \"").append(StoreBackend.shorten(r.get("document").asString(), 120)).append('"');
    }
    return out.toString();
  }

  /** What the approver reads: the request line, the headers GateRook sets, a blank line, the body as it is sent. */
  static String requestText(ServiceHttp.Request r, List<String> auth) {
    StringBuilder text = new StringBuilder(r.method()).append(' ').append(r.uri()).append('\n');
    if (r.headers() != null) {
      r.headers().forEach((k, v) -> v.forEach(value -> text.append(k).append(": ").append(value).append('\n')));
    }
    auth.forEach(h -> text.append(h).append('\n'));
    if (r.body() != null) {
      text.append('\n').append(new String(r.body(), java.nio.charset.StandardCharsets.UTF_8));
    }
    return text.toString();
  }

  private static String capitalized(String word) {
    return word == null || word.isEmpty() ? "" : Character.toUpperCase(word.charAt(0)) + word.substring(1);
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
    if (VectorTools.METADATA.equals(call.tool())
        && (!ctx.approved() || ctx.approvalId().filter(id -> !id.isBlank()).isEmpty())) {
      throw ConnectorException.denied("Not approved: a person must approve " + call.tool() + ".");
    }
    Call c = call(cfg, secrets, ctx);
    JsonNode args = arguments(call, ctx);
    int maxRows = Math.max(1, ctx.limits().maxRows());
    try {
      return switch (call.tool()) {
        case VectorTools.LIST -> list(c, like(args));
        case VectorTools.DESCRIBE -> {
          String collection = collection(args, cfg);
          ObjectNode out = backend.describe(c, collection);
          yield ToolResult.json(out, "Collection " + collection + " of " + cfg.name() + ".");
        }
        case VectorTools.GET -> get(c, get(args, cfg, maxRows));
        case VectorTools.QUERY -> query(c, query(args, cfg, maxRows));
        case VectorTools.METADATA, VectorTools.UPSERT, VectorTools.DELETE, VectorTools.CREATE, VectorTools.DROP -> change(c, call.tool());
        default -> throw ConnectorException.badInput(backend.name() + " has no tool " + call.tool() + ".");
      };
    } catch (Refused r) {
      throw r.exception();
    }
  }

  /** The arguments that run: the approved request's, or the call's. */
  private static JsonNode arguments(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().has("arguments")) {
      return ctx.approvedPayload().get().get("arguments");
    }
    return call.arguments();
  }

  private ToolResult list(Call c, String like) throws ConnectorException {
    List<ObjectNode> all = backend.collections(c);
    ArrayNode out = F.arrayNode();
    int hidden = 0;
    for (ObjectNode coll : all) {
      String name = coll.path("name").asString("");
      if (!backend.allows(c.cfg(), name)) {
        hidden++;
        continue;
      }
      if (like != null && !Glob.text(like).matches(name)) {
        continue;
      }
      out.add(coll);
    }
    ObjectNode result = F.objectNode();
    result.set("collections", out);
    if (hidden > 0) {
      result.put("notListed", hidden);
    }
    fit(c.ctx(), out, result);
    return ToolResult.json(result, StoreBackend.count(out.size(), "collection") + " of " + c.cfg().name() + ".");
  }

  private ToolResult get(Call c, VectorBackend.Get g) throws ConnectorException {
    VectorBackend.Page page = backend.get(c, g);
    ObjectNode out = F.objectNode().put("collection", g.collection());
    if (g.namespace() != null) {
      out.put(backend.namespaceWord(), g.namespace());
    }
    ArrayNode records = out.putArray("records");
    page.records().forEach(records::add);
    if (page.missing() != null && !page.missing().isEmpty()) {
      ArrayNode missing = out.putArray("missing");
      page.missing().forEach(missing::add);
    }
    if (page.nextCursor() != null) {
      out.put("nextCursor", page.nextCursor());
    }
    fit(c.ctx(), records, out);
    return ToolResult.json(out, StoreBackend.count(records.size(), "record") + " of " + g.collection() + ".");
  }

  private ToolResult query(Call c, VectorBackend.Query q) throws ConnectorException {
    List<ObjectNode> matches = backend.query(c, q);
    ObjectNode out = F.objectNode().put("collection", q.collection());
    if (q.namespace() != null) {
      out.put(backend.namespaceWord(), q.namespace());
    }
    ArrayNode list = out.putArray("matches");
    matches.forEach(list::add);
    fit(c.ctx(), list, out);
    return ToolResult.json(out, list.size() + (list.size() == 1 ? " match" : " matches") + " in " + q.collection()
        + ".");
  }

  /**
   * Keeps the answer within the call's size: records are dropped from the end, and {@code truncated} says how many,
   * so an answer never ends in the middle of a record.
   */
  static void fit(ExecContext ctx, ArrayNode items, ObjectNode out) {
    long budget = Math.max(4_096, ctx.limits().maxResponseBytes() * 3 / 4 - 2_048);
    long size = ServiceHttp.bytes(out).length;
    int dropped = 0;
    while (size > budget && !items.isEmpty()) {
      JsonNode last = items.remove(items.size() - 1);
      size -= ServiceHttp.bytes(last).length + 1;
      dropped++;
    }
    if (dropped > 0) {
      out.put("truncated", dropped);
      out.put("truncatedReason", "The answer reached the call's size limit: ask for fewer records, or leave the "
          + "vectors out.");
    }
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
      throw ConnectorException.denied(change.target() + " isn't one of the collections of " + c.cfg().name() + ".");
    }
    if (Change.METADATA.equals(change.op())) {
      JsonNode payload = ctx.approvedPayload().orElseThrow();
      if (!backend.updatesMetadata() || !c.cfg().id().equals(payload.path("connectionId").asString(""))
          || c.cfg().version() != payload.path("connectionVersion").asLong(-1) || change.records().size() != 1
          || !change.records().get(0).isObject()) {
        throw ConnectorException.denied("The approved metadata update does not match this connection.");
      }
      try {
        if (!metadataRecord(change.records().get(0)).equals(change.records().get(0))) {
          throw ConnectorException.denied("Only metadata can be updated.");
        }
        namespace(payload);
      } catch (Refused error) {
        throw error.exception();
      }
      backend.forgetCollection(c.cfg(), change.target());
      if (!backend.resolve(c, change).equals(change.resolved())) {
        throw ConnectorException.denied("The collection changed after approval. Prepare the update again.");
      }
    }
    checkApproved(change);
    ServiceHttp.Request request = backend.request(c.cfg(), change);
    ServiceHttp.Response response;
    try {
      response = backend.send(c, backend.changeEndpoint(c.cfg(), change), request, ServiceHttp.MAX_ERROR * 16);
    } finally {
      // Whatever the store answers, or if the answer is lost: what the backend remembers of it may be stale now.
      backend.forgetCollection(c.cfg(), change.target());
    }
    if (!response.ok()) {
      throw backend.failure(c.cfg(), request, response);
    }
    ObjectNode out = backend.changed(change, response);
    out.put("collection", change.target());
    if (change.namespace() != null) {
      out.put(backend.namespaceWord(), change.namespace());
    }
    String noun = backend.listNoun() + " " + change.target();
    String note = out.has("note") ? ": " + out.get("note").asString() : ".";
    return ToolResult.json(out, switch (change.op()) {
      case Change.CREATE -> (out.path("created").asBoolean(true) ? "Created " + noun : "Nothing was created") + note;
      case Change.DROP -> (out.path("deleted").asBoolean(true) ? "Deleted " + noun + " with its records"
          : "Nothing was deleted") + note;
      case Change.DELETE_WHERE -> "Deleted the records of " + change.target() + " that matched the filter"
          + (out.path("deleted").isNumber() ? " (" + StoreBackend.count(out.get("deleted").asLong(), "record") + ")"
          : "") + ".";
      case Change.METADATA -> "Submitted the metadata update for record " + change.records().get(0).get("id")
          + " in " + change.target() + ".";
      case Change.DELETE -> "Deleted " + StoreBackend.count(change.count(), "record") + " from " + change.target()
          + ".";
      default -> "Upserted " + StoreBackend.count(change.count(), "record") + " into " + change.target() + ".";
    });
  }

  /** The approved change read again as classify read its arguments: its size, its filter, its new collection. */
  private void checkApproved(Change change) throws ConnectorException {
    switch (change.op()) {
      case Change.CREATE -> {
        try {
          newCollection(change.spec());
        } catch (Refused r) {
          throw ConnectorException.denied("The approved collection can't be created: " + r.getMessage());
        }
      }
      case Change.DROP -> {
        if (!change.records().isEmpty() || !change.ids().isEmpty()) {
          throw ConnectorException.denied("The approved deletion of a collection names records.");
        }
      }
      case Change.DELETE_WHERE -> {
        try {
          backend.checkFilter(VectorBackend.filterOf(change));
        } catch (Filter.Invalid e) {
          throw ConnectorException.denied("The approved filter can't be used here: " + e.getMessage());
        }
      }
      default -> {
        if (change.count() == 0 || change.count() > (Change.DELETE.equals(change.op()) ? MAX_DELETE : MAX_RECORDS)) {
          throw ConnectorException.denied("The approved change has no records or too many.");
        }
      }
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
   * Setup helpers: a store answering on its usual port of this computer, offered as its address; signed in, the
   * collections the credentials see (Milvus's databases and Chroma's tenant and databases too).
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return StoreSuggestions.suggest(backend, cfg, secrets, ctx, scope, tunnels);
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object) {
    ObjectNode out = F.objectNode().put("store", backend.name());
    JsonNode own = backend.describeConnection(cfg);
    if (own != null && own.isObject()) {
      own.properties().forEach(e -> out.set(e.getKey(), e.getValue()));
    }
    List<String> listed = cfg.strings("/collections");
    if (listed.isEmpty()) {
      out.put("collections", "Every collection the credentials see");
    } else {
      ArrayNode a = out.putArray("collections");
      listed.forEach(a::add);
    }
    out.put("filters", "MongoDB-style metadata filters ($eq $ne $gt $gte $lt $lte $in $nin $exists $and $or), "
        + "evaluated by " + backend.name());
    if (backend.namespaceWord() != null) {
      out.put("namespace", "vector_*'s namespace is a " + backend.namespaceWord() + " here");
    }
    out.put("changes", "vector_upsert, vector_delete (by id or by filter), vector_create_collection and "
        + "vector_delete_collection after approval");
    if (object != null && !object.isBlank()) {
      out.put("collection", "Call vector_describe_collection with collection " + object + ".");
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
