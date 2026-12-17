package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Suggestions;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * One vector database behind the vector_* tools (docs/vector-databases.md). Records come back in one shape —
 * {@code {"id", "score"?, "metadata", "document"?, "vector"?}} — whatever the store calls them (points, entities,
 * objects, vectors, embeddings).
 */
abstract class VectorBackend extends StoreBackend {

  /** vector_get: records by id, or those a filter matches, a page at a time. */
  record Get(String collection, String namespace, List<JsonNode> ids, Filter.Node filter, int limit, String cursor,
      boolean vectors) {}

  /** A page of records; {@code missing}: ids asked for that don't exist. */
  record Page(List<ObjectNode> records, String nextCursor, List<JsonNode> missing) {}

  /** How a text is searched. */
  enum TextMode {
    SEMANTIC, KEYWORD, HYBRID;

    String id() {
      return name().toLowerCase(java.util.Locale.ROOT);
    }
  }

  /**
   * vector_query: the records nearest to a vector, to a stored record ({@code id}), or to a text the store embeds or
   * matches itself; exactly one of the three.
   */
  record Query(String collection, String namespace, List<Double> vector, JsonNode id, String text, TextMode mode,
      Filter.Node filter, int topK, String vectorName, boolean vectors) {}

  /**
   * A collection as vector_create_collection asks for it, the {@code spec} of its change.
   *
   * @param dimension how many numbers a vector has, {@code null} when not given (Weaviate and Chroma take it from the
   *                  first records)
   * @param metric    {@code cosine}, {@code dot} or {@code euclidean}
   * @param cloud     Pinecone's serverless cloud, {@code null} elsewhere
   * @param region    Pinecone's serverless region, {@code null} elsewhere
   */
  record NewCollection(Integer dimension, String metric, String cloud, String region) {

    static final List<String> METRICS = List.of("cosine", "dot", "euclidean");
    static final List<String> CLOUDS = List.of("aws", "gcp", "azure");

    /** The spec as the change carries it, with the defaults filled in. */
    ObjectNode json() {
      ObjectNode out = F.objectNode();
      if (dimension != null) {
        out.put("dimension", dimension);
      }
      out.put("metric", metric);
      if (cloud != null) {
        out.put("cloud", cloud);
      }
      if (region != null) {
        out.put("region", region);
      }
      return out;
    }
  }

  /** What a collection holds, for the approver of its deletion; each part {@code null} where the store doesn't say. */
  record Summary(Long records, String dimension, String metric) {}

  /**
   * How many records a delete by filter matches now: {@code count}, or more than {@code count} ({@code more}), or
   * nothing counted ({@code count} {@code null}) for the reason {@code why}.
   */
  record Matching(Long count, boolean more, String why) {

    static Matching exactly(long n) {
      return new Matching(n, false, null);
    }

    static Matching moreThan(long n) {
      return new Matching(n, true, null);
    }

    static Matching uncounted(String why) {
      return new Matching(null, false, why);
    }

    /** {@code 3 records}, {@code more than 1,000 records}, or {@code not counted: …}. */
    String text() {
      if (count == null) {
        return "Not counted: " + why;
      }
      String n = String.format(Locale.ROOT, "%,d", count);
      return (more ? "more than " + n : n) + (count == 1 && !more ? " record" : " records");
    }
  }

  @Override
  final String listField() {
    return "collections";
  }

  /** What vector_*'s {@code namespace} is here (a Pinecone namespace, a Weaviate tenant), or {@code null}: none. */
  abstract String namespaceWord();

  /** Why {@code id} can't be a record id here (a string or an integer), or {@code null}. */
  abstract String idProblem(JsonNode id);

  /** Checks the fields of a filter against this store's names. */
  abstract void checkFilter(Filter.Node filter) throws Filter.Invalid;

  /** Why {@code q} can't run here whatever the collection (a text on Chroma), or {@code null}: no I/O. */
  abstract String queryProblem(Query q);

  /** A native operation that changes only the requested metadata fields of an existing id. */
  boolean updatesMetadata() {
    return false;
  }

  /** Whether a record carries a text of its own besides its metadata (Chroma's documents). */
  boolean documents() {
    return false;
  }

  /** The collections the credentials see: {@code {name, dimension?, metric?, records?}}. */
  abstract List<ObjectNode> collections(Call c) throws ConnectorException;

  /** Service suggestions: the collections the credentials see, for the connection's list. */
  @Override
  void service(Call c, Suggestions.Builder out) throws ConnectorException {
    StoreSuggestions.offerList(this, c.cfg(), collections(c), out);
  }

  /** One collection: its vectors, fields and size. */
  abstract ObjectNode describe(Call c, String collection) throws ConnectorException;

  abstract Page get(Call c, Get g) throws ConnectorException;

  abstract List<ObjectNode> query(Call c, Query q) throws ConnectorException;

  // ── Collections ─────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * Why {@code n} can't be made here as asked, without I/O: an argument the store can't honour (a dimension Weaviate
   * takes from its records, a region outside Pinecone), or one it needs and lacks; {@code null} when it can.
   */
  abstract String createProblem(NewCollection n);

  /** The store's own name of a metric of {@link NewCollection#METRICS}: Qdrant's Cosine, Milvus's IP. */
  abstract String metricName(String metric);

  /** Whether a collection of that name exists now: one cheap read. */
  abstract boolean exists(Call c, String collection) throws ConnectorException;

  /**
   * Why a collection that exists can't be deleted as it is (Pinecone's deletion protection), read before the approval
   * so that the store doesn't refuse after it; {@code null} when nothing stands in the way.
   */
  String dropProblem(Call c, String collection) throws ConnectorException {
    return null;
  }

  /** What a delete by filter can't do in one request here (Weaviate's cap on objects per delete), or {@code null}. */
  String deleteWhereLimit() {
    return null;
  }

  /**
   * What a collection holds, read as vector_describe_collection reads it: its record count, dimension and metric where
   * the store says them. A collection that doesn't exist is refused in the store's words.
   */
  Summary summary(Call c, String collection) throws ConnectorException {
    ObjectNode d = describe(c, collection);
    Long records = d.path("records").isNumber() ? d.get("records").asLong() : null;
    String dimension = text(d.path("dimension"));
    String metric = text(d.path("metric"));
    if (dimension == null && d.path("vector").isObject()) {
      dimension = text(d.path("vector").path("dimension"));
      metric = text(d.path("vector").path("metric"));
    }
    return new Summary(records, dimension, metric);
  }

  /** A number or a non-empty text as text, {@code null} otherwise. */
  static String text(JsonNode n) {
    if (n == null || n.isMissingNode() || n.isNull()) {
      return null;
    }
    String s = n.isNumber() ? n.asString() : n.isString() ? n.asString() : null;
    return s == null || s.isBlank() ? null : s;
  }

  /**
   * How many records {@code change}, a delete by filter, matches now, with one read where the store counts cheaply;
   * {@link Matching#uncounted} where it can't.
   */
  Matching matching(Call c, Change change) throws ConnectorException {
    return Matching.uncounted(name() + " counts no records by a filter cheaply.");
  }

  /**
   * Drops what the backend remembers of a collection once a change of it ran (or may have): a cached schema, index
   * host or collection id would be stale after a deletion, a creation or an upsert that added fields.
   */
  void forgetCollection(ConnectionConfig cfg, String collection) {}

  /** The filter of a delete by filter, read again from its change. */
  static Filter.Node filterOf(Change change) throws ConnectorException {
    try {
      Filter.Node node = Filter.parse(change.spec().get("filter"));
      if (node == null) {
        throw ConnectorException.denied("The approved delete has no filter.");
      }
      return node;
    } catch (Filter.Invalid e) {
      throw ConnectorException.denied("The approved filter can't be read: " + e.getMessage());
    }
  }

  /** The new collection of a creation, read again from its change. */
  static NewCollection newCollectionOf(Change change) {
    JsonNode s = change.spec();
    return new NewCollection(s.path("dimension").isIntegralNumber() ? s.get("dimension").asInt() : null,
        s.path("metric").asString("cosine"), s.path("cloud").isString() ? s.get("cloud").asString() : null,
        s.path("region").isString() ? s.get("region").asString() : null);
  }

  // ── Changes ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** What a change needs looked up first, with I/O (Pinecone's index host, Chroma's collection id). */
  ObjectNode resolve(Call c, Change change) throws ConnectorException {
    return F.objectNode();
  }

  /** The same without I/O, for describeAction: from what the backend remembers, else placeholders. */
  ObjectNode resolvedWithoutIo(ConnectionConfig cfg, Change change) {
    return F.objectNode();
  }

  /** The exact request of a change, without credentials and without I/O. */
  abstract ServiceHttp.Request request(ConnectionConfig cfg, Change change) throws ConnectorException;

  /** Where a change's request goes: the connection's endpoint, or Pinecone's index host. */
  ServiceHttp.Endpoint changeEndpoint(ConnectionConfig cfg, Change change) throws ConnectorException {
    return endpoint(cfg);
  }

  /**
   * What the store answered to a sent change: {@code {"upserted"|"deleted": n, …}}, {@code {"created": true}} or
   * {@code {"deleted": true}} for a collection. A 2xx answer that reports a failure (Milvus's code, Weaviate's errors
   * per object) is thrown.
   */
  abstract ObjectNode changed(Change change, ServiceHttp.Response r) throws ConnectorException;

  /** A filter in MongoDB's form (Pinecone, Chroma), as the exception the core counts when the store can't take it. */
  static JsonNode mongo(Filter.Node node) throws ConnectorException {
    try {
      return Filter.mongo(node, true);
    } catch (Filter.Invalid e) {
      throw ConnectorException.badInput(e.getMessage());
    }
  }

  /** Which of a change's ids exist, for the approver; at most 100 are looked up. */
  List<JsonNode> existing(Call c, Change change) throws ConnectorException {
    List<JsonNode> ids = new ArrayList<>();
    if (Change.DELETE.equals(change.op())) {
      change.ids().forEach(ids::add);
    } else {
      change.records().forEach(r -> ids.add(r.get("id")));
    }
    if (ids.isEmpty()) {
      return List.of();
    }
    List<JsonNode> asked = ids.subList(0, Math.min(ids.size(), 100));
    Page page = get(c, new Get(change.target(), change.namespace(), asked, null, asked.size(), null, false));
    List<JsonNode> found = new ArrayList<>();
    for (ObjectNode r : page.records()) {
      found.add(r.get("id"));
    }
    return found;
  }
}
