package com.gaterook.connectors.cosmosdb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One {@code cosmosdb_batch}: 1 to {@value #MAX_OPERATIONS} operations on items of one partition of one container,
 * as one transactional batch request: {@code POST …/docs} with {@code x-ms-cosmos-is-batch-request},
 * {@code x-ms-cosmos-batch-atomic} and {@code x-ms-cosmos-batch-ordered}, the partition key value in
 * {@code x-ms-documentdb-partitionkey}, and the operations as a JSON array, each
 * {@code {operationType, id, ifMatch, resourceBody}} as Microsoft's SDKs send them to the gateway. Cosmos DB runs them
 * in order and commits every one or none: it answers 200 with each operation's status, or 207 when one failed, that
 * one with its own status and the others with 424 (Failed Dependency).
 *
 * <p>Each operation is checked as {@code cosmosdb_execute} checks a change ({@link CosmosChange}), with the batch's
 * partition key value: its id, its item or patch, its {@code ifMatch}. The body is the approval's text and the bytes
 * sent alike; {@link #approved} reads a payload back and accepts exactly the body {@link #of} renders, checked again.
 */
record CosmosBatch(String database, String container, PartitionKey partitionKey, List<CosmosChange> operations) {

  static final int MAX_OPERATIONS = 100;
  /** Cosmos DB's largest transactional batch. */
  static final long MAX_BATCH_BYTES = 2L * 1024 * 1024;
  private static final Set<String> FIELDS = Set.of("operation", "id", "item", "operations", "condition", "ifMatch");
  private static final Set<String> SENT = Set.of("operationType", "id", "ifMatch", "resourceBody");
  private static final Set<String> PAYLOAD = Set.of("database", "container", "partitionKey", "body");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /** The batch a call of {@code cosmosdb_batch} asks for. */
  static CosmosBatch of(JsonNode args, CosmosSettings s, long maxRequestBytes) throws Refusal {
    CosmosTarget target = CosmosTarget.of(args, s);
    PartitionKey pk = PartitionKey.of(args.get("partitionKey"));
    JsonNode list = args.get("operations");
    if (list == null || !list.isArray() || list.isEmpty()) {
      throw Refusal.bad("operations lists the operations, such as [{\"operation\": \"create\", \"item\": {\"id\": "
          + "\"o-1\", \"customerId\": \"c-42\"}}, {\"operation\": \"delete\", \"id\": \"o-2\"}].", null);
    }
    if (list.size() > MAX_OPERATIONS) {
      throw Refusal.bad("A transactional batch holds at most " + MAX_OPERATIONS + " operations, not " + list.size()
          + ".", "Split them over several calls.");
    }
    List<CosmosChange> changes = new ArrayList<>();
    for (int i = 0; i < list.size(); i++) {
      JsonNode op = list.get(i);
      String at = "Operation " + (i + 1);
      if (op == null || !op.isObject()) {
        throw Refusal.bad(at + " is an object such as {\"operation\": \"delete\", \"id\": \"o-2\"}.", null);
      }
      for (String key : op.propertyNames()) {
        if (!FIELDS.contains(key)) {
          throw Refusal.bad(at + " has " + CosmosIds.shown(key) + ": an operation has operation, id, item, "
              + "operations, condition and ifMatch.", null);
        }
      }
      ObjectNode change = F.objectNode().put("database", target.database()).put("container", target.container());
      change.set("partitionKey", pk.values().deepCopy());
      for (String key : FIELDS) {
        if (op.has(key)) {
          change.set(key, op.get(key));
        }
      }
      try {
        changes.add(CosmosChange.of(change, s, maxRequestBytes));
      } catch (Refusal r) {
        throw new Refusal(r.rule, at + ": " + r.getMessage(), r.hint);
      }
    }
    CosmosBatch batch = new CosmosBatch(target.database(), target.container(), pk, List.copyOf(changes));
    batch.checkSize(s, maxRequestBytes);
    return batch;
  }

  private void checkSize(CosmosSettings s, long maxRequestBytes) throws Refusal {
    long bytes = bytes().length;
    long max = Math.min(MAX_BATCH_BYTES, s.maxItemBytes());
    if (maxRequestBytes > 0) {
      max = Math.min(max, maxRequestBytes);
    }
    if (bytes > max) {
      throw new Refusal(Refusal.TOO_LARGE, "The batch's body is " + CosmosHttp.size(bytes) + ", larger than the "
          + CosmosHttp.size(max) + " a change may send on this endpoint.", "Send fewer operations per call, or patch "
          + "the properties that change.");
    }
  }

  // ── The request ───────────────────────────────────────────────────────────────────────────────────────────────

  /** Cosmos DB's name of an operation in a batch. */
  private static String type(String operation) {
    return Character.toUpperCase(operation.charAt(0)) + operation.substring(1);
  }

  /** The operations as Cosmos DB gets them. */
  ArrayNode body() {
    ArrayNode out = F.arrayNode();
    for (CosmosChange c : operations) {
      ObjectNode o = out.addObject().put("operationType", type(c.operation()));
      if (!c.operation().equals("create") && !c.operation().equals("upsert")) {
        o.put("id", c.id());
      }
      if (c.ifMatch() != null) {
        o.put("ifMatch", c.ifMatch());
      }
      if (c.body() != null) {
        o.set("resourceBody", CosmosHttp.JSON.readTree(c.body()));
      }
    }
    return out;
  }

  /** The body as it is sent and approved, byte for byte. */
  String bodyText() {
    return CosmosHttp.PRETTY.writeValueAsString(body());
  }

  byte[] bytes() {
    return bodyText().getBytes(StandardCharsets.UTF_8);
  }

  /** {@code dbs/app/colls/orders}: the container's link, which the signature covers. */
  String containerLink() {
    return "dbs/" + database + "/colls/" + container;
  }

  /** The encoded path of the container's items. */
  String path() {
    return "/dbs/" + CosmosIds.encode(database) + "/colls/" + CosmosIds.encode(container) + "/docs";
  }

  /** Cosmos DB's headers of the batch, in the order shown. */
  Map<String, String> headers() {
    Map<String, String> h = new LinkedHashMap<>();
    h.put("x-ms-documentdb-partitionkey", partitionKey.header());
    h.put("x-ms-cosmos-is-batch-request", "True");
    h.put("x-ms-cosmos-batch-atomic", "True");
    h.put("x-ms-cosmos-batch-ordered", "True");
    return h;
  }

  /** The request as the approver sees it: method, URL, Cosmos DB's headers and the body, byte for byte. */
  String text(CosmosEndpoint endpoint) {
    StringBuilder out = new StringBuilder("POST ").append(endpoint.base()).append(path()).append('\n');
    for (Map.Entry<String, String> h : headers().entrySet()) {
      out.append(h.getKey()).append(": ").append(h.getValue()).append('\n');
    }
    return out.append("Content-Type: application/json\n\n").append(bodyText()).toString();
  }

  /** {@code 2 create, 1 patch, 1 delete}, in the order operations first appear. */
  String counts() {
    Map<String, Integer> n = new LinkedHashMap<>();
    operations.forEach(c -> n.merge(c.operation(), 1, Integer::sum));
    List<String> parts = new ArrayList<>();
    n.forEach((op, count) -> parts.add(count + " " + op));
    return String.join(", ", parts);
  }

  /** What Activity and the approval list say the batch does. */
  String reason() {
    return "A transactional batch of " + operations.size() + (operations.size() == 1 ? " operation" : " operations")
        + " (" + counts() + ") in " + database + "/" + container + " changes data";
  }

  ObjectNode facts() {
    return F.objectNode().put("operation", "batch").put("database", database).put("container", container)
        .put("operations", operations.size());
  }

  /** One operation for the approval: {@code patch o-2: 2 operations, a condition, If-Match "e2"}. */
  static String summary(CosmosChange c) {
    StringBuilder out = new StringBuilder(c.operation()).append(' ').append(CosmosIds.shown(c.id()));
    if (c.operation().equals("patch")) {
      try {
        JsonNode body = CosmosHttp.JSON.readTree(c.body());
        int n = body.path("operations").size();
        out.append(": ").append(n).append(n == 1 ? " operation" : " operations");
        if (body.has("condition")) {
          out.append(", condition ").append(CosmosDbConnector.shorten(body.get("condition").asString(), 80));
        }
      } catch (JacksonException e) {
        // The body is the connector's own rendering: always JSON.
      }
    }
    if (c.ifMatch() != null) {
      out.append(c.operation().equals("patch") ? ", " : ": ").append("If-Match ").append(c.ifMatch());
    }
    return out.toString();
  }

  // ── The approval ──────────────────────────────────────────────────────────────────────────────────────────────

  /** What the approval stores and what runs. */
  ObjectNode payload() {
    ObjectNode p = F.objectNode().put("database", database).put("container", container);
    p.set("partitionKey", partitionKey.values().deepCopy());
    p.put("body", bodyText());
    return p;
  }

  /** The approver's view: the exact request, the partition, and one line per operation. */
  ActionPreview preview(ConnectionConfig cfg, CosmosSettings s) {
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Container", database + "/" + container));
    fields.add(new Field("Partition key", partitionKey.shown()));
    fields.add(new Field("Atomic", "Yes: every operation commits, or none does"));
    fields.add(new Field("Operations", operations.size() + ": " + counts()));
    List<String> warnings = new ArrayList<>();
    boolean inexact = false;
    for (int i = 0; i < operations.size(); i++) {
      CosmosChange c = operations.get(i);
      fields.add(new Field("Operation " + (i + 1), summary(c)));
      inexact |= c.inexactNumbers();
      if (c.ifMatch() == null && (c.operation().equals("replace") || c.operation().equals("upsert"))) {
        warnings.add("No ifMatch: operation " + (i + 1) + " replaces the whole item " + CosmosIds.shown(c.id())
            + ", whatever changed since it was read.");
      }
    }
    if (inexact) {
      warnings.add("Cosmos DB stores numbers as 64-bit floats: an integer beyond 2^53 in this body won't be stored "
          + "exactly.");
    }
    if (s.auth() == CosmosSettings.Auth.KEY) {
      warnings.add("An account key isn't limited to these items: Azure lets it change anything in the account.");
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("operation", "batch");
    facets.put("database", database);
    facets.put("container", container);
    facets.put("operations", String.valueOf(operations.size()));
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text(s.endpoint()), cfg.name() + " · " + s.label()
            + " · " + database + "/" + container + " · partition " + partitionKey.shown(),
            CosmosDbConnector.shorten(CosmosTools.BATCH + " on " + cfg.name() + ": " + operations.size()
                + (operations.size() == 1 ? " operation" : " operations") + " in " + database + "/" + container
                + ", partition " + partitionKey.shown(), 120))
        .withFields(fields)
        .withImpact(List.of(new Field("Items", "Up to " + operations.size() + " in partition " + partitionKey.shown()
                + " of " + database + "/" + container),
            new Field("Retried", "No: a request whose answer is lost is reported as unknown")))
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(payload());
  }

  /**
   * The approved payload read back: its body is taken apart into operations, checked again as a call's, and must be
   * exactly the body those operations render, so nothing the shapes don't name can ride along.
   */
  static CosmosBatch approved(JsonNode p, CosmosSettings s, long maxRequestBytes) throws Refusal {
    if (p == null || !p.isObject() || !p.path("body").isString() || !p.path("partitionKey").isArray()) {
      throw tampered();
    }
    for (String key : p.propertyNames()) {
      if (!PAYLOAD.contains(key)) {
        throw tampered();
      }
    }
    JsonNode body;
    try {
      body = CosmosHttp.JSON.readTree(p.get("body").asString());
    } catch (JacksonException e) {
      throw tampered();
    }
    if (body == null || !body.isArray()) {
      throw tampered();
    }
    ArrayNode operations = F.arrayNode();
    for (JsonNode sent : body) {
      if (!sent.isObject() || !sent.path("operationType").isString()) {
        throw tampered();
      }
      for (String key : sent.propertyNames()) {
        if (!SENT.contains(key)) {
          throw tampered();
        }
      }
      String type = sent.get("operationType").asString();
      String operation = type.isEmpty() ? "" : Character.toLowerCase(type.charAt(0)) + type.substring(1);
      if (!CosmosChange.OPERATIONS.contains(operation) || !type(operation).equals(type)) {
        throw tampered();
      }
      ObjectNode op = operations.addObject().put("operation", operation);
      if (sent.has("id")) {
        op.set("id", sent.get("id"));
      }
      if (sent.has("ifMatch")) {
        op.set("ifMatch", sent.get("ifMatch"));
      }
      JsonNode resource = sent.get("resourceBody");
      if (resource != null && operation.equals("patch")) {
        if (!resource.isObject()) {
          throw tampered();
        }
        for (String key : resource.propertyNames()) {
          if (!key.equals("operations") && !key.equals("condition")) {
            throw tampered();
          }
        }
        op.set("operations", resource.get("operations"));
        if (resource.has("condition")) {
          op.set("condition", resource.get("condition"));
        }
      } else if (resource != null) {
        op.set("item", resource);
      }
    }
    ObjectNode args = F.objectNode();
    args.set("database", p.get("database"));
    args.set("container", p.get("container"));
    args.set("partitionKey", p.get("partitionKey"));
    args.set("operations", operations);
    CosmosBatch batch = of(args, s, maxRequestBytes);
    if (!batch.bodyText().equals(p.get("body").asString())
        || !batch.partitionKey().sameAs(PartitionKey.of(p.get("partitionKey")))) {
      throw tampered();
    }
    return batch;
  }

  private static Refusal tampered() {
    return Refusal.bad("The approved action isn't one batch of cosmosdb_batch. Not executed.", null);
  }

  // ── The answer ────────────────────────────────────────────────────────────────────────────────────────────────

  /** Status code 424: an operation that didn't run because another one of its batch failed. */
  static final int FAILED_DEPENDENCY = 424;

  /**
   * Cosmos DB's answer as the agent's result: 200 with each operation's status, ETag and request units; 207 is a
   * batch rolled back, refused with the operation that failed and why.
   */
  ObjectNode result(CosmosHttp.Answer a) throws ConnectorException {
    JsonNode results = a.body();
    boolean listed = results.isArray() && results.size() == operations.size();
    if (a.status() == 207) {
      throw rolledBack(listed ? results : null);
    }
    ObjectNode out = F.objectNode().put("committed", true).put("database", database).put("container", container);
    out.set("partitionKey", partitionKey.values().deepCopy());
    out.put("status", a.status());
    ArrayNode list = out.putArray("operations");
    double charge = 0;
    for (int i = 0; i < operations.size(); i++) {
      CosmosChange c = operations.get(i);
      ObjectNode o = list.addObject().put("operation", c.operation()).put("id", c.id());
      if (listed) {
        JsonNode r = results.get(i);
        o.put("status", r.path("statusCode").asInt(0));
        String etag = r.path("eTag").asString(null);
        if (etag != null) {
          o.put("etag", OutputSanitizer.sanitize(etag));
        }
        charge += Math.max(0, r.path("requestCharge").asDouble(0));
      }
    }
    if (!listed) {
      out.put("note", "Cosmos DB committed the batch, but its answer doesn't list each operation's status.");
    }
    out.put("requestCharge", CosmosDbConnector.round(a.charge() > 0 ? a.charge() : charge));
    return out;
  }

  /** The text of a committed batch: one line per operation with its status. */
  String resultText(ObjectNode result) {
    StringBuilder out = new StringBuilder("Batch committed in ").append(CosmosIds.shown(database)).append('/')
        .append(CosmosIds.shown(container)).append(" (partition ").append(partitionKey.shown()).append("): ")
        .append(operations.size()).append(operations.size() == 1 ? " operation" : " operations")
        .append(String.format(Locale.US, " · %.2f RU", result.path("requestCharge").asDouble()));
    JsonNode list = result.path("operations");
    for (int i = 0; i < list.size(); i++) {
      JsonNode o = list.get(i);
      out.append('\n').append(i + 1).append(". ").append(done(o.path("operation").asString()))
          .append(' ').append(CosmosIds.shown(o.path("id").asString()));
      if (o.has("status")) {
        out.append(" (").append(o.get("status").asInt()).append(')');
      }
    }
    if (result.has("note")) {
      out.append('\n').append(result.get("note").asString());
    }
    return out.toString();
  }

  private static String done(String operation) {
    return switch (operation) {
      case "create" -> "Created";
      case "upsert" -> "Upserted";
      case "replace" -> "Replaced";
      case "patch" -> "Patched";
      default -> "Deleted";
    };
  }

  /** A rolled-back batch: nothing changed; which operation failed, why, and every operation's status. */
  private ConnectorException rolledBack(JsonNode results) {
    if (results == null) {
      return ConnectorException.resourceError("Cosmos DB rolled back the batch, so nothing changed, but its answer "
          + "doesn't say which operation failed.", null);
    }
    int failed = -1;
    for (int i = 0; i < results.size() && failed < 0; i++) {
      int status = results.get(i).path("statusCode").asInt(0);
      if (status >= 400 && status != FAILED_DEPENDENCY) {
        failed = i;
      }
    }
    List<String> statuses = new ArrayList<>();
    for (int i = 0; i < results.size(); i++) {
      statuses.add((i + 1) + " " + operations.get(i).operation() + " " + CosmosIds.shown(operations.get(i).id())
          + ": " + results.get(i).path("statusCode").asInt(0));
    }
    StringBuilder out = new StringBuilder("Cosmos DB rolled back the batch, so nothing changed.");
    int status = 0;
    if (failed >= 0) {
      JsonNode r = results.get(failed);
      status = r.path("statusCode").asInt(0);
      int sub = r.path("subStatusCode").asInt(0);
      CosmosChange c = operations.get(failed);
      out.append(" Operation ").append(failed + 1).append(" (").append(c.operation()).append(' ')
          .append(CosmosIds.shown(c.id())).append(") failed with ").append(status).append(sub > 0 ? "." + sub : "")
          .append(": ").append(why(status)).append('.');
    }
    out.append(" Statuses: ").append(String.join(", ", statuses)).append('.');
    String text = out.toString();
    return status == 400 || status == 404 ? ConnectorException.badInput(text)
        : ConnectorException.resourceError(text, null);
  }

  private static String why(int status) {
    return switch (status) {
      case 400 -> "Cosmos DB refused it, for example a partition key that doesn't match the item's";
      case 404 -> "there is no such item in the partition";
      case 409 -> "an item with this id already exists in the partition, or the item breaks a unique key";
      case 412 -> "the item changed since its ETag was read, or the patch's condition doesn't hold";
      case 413 -> "the item is larger than Cosmos DB takes";
      case 429 -> "Cosmos DB throttled it (the container's request units are used up); GateRook doesn't retry it";
      default -> "Cosmos DB refused it";
    };
  }
}
