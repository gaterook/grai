package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectorException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A change as a person approves it and execute runs it: what to change (the records to write or the ids to delete,
 * where) and what GateRook looked up to build the request ({@code resolved}: Pinecone's index host, Chroma's collection
 * id, Milvus's fields). The request is built from it by the same code before the approval (the preview) and after it
 * (the run), so the bytes sent are the bytes shown.
 *
 * @param op       {@link #UPSERT} (records), {@link #DELETE} (ids), {@link #DELETE_WHERE} (a filter), {@link #CREATE}
 *                 or {@link #DROP} of the collection or index itself; for search engines also {@link #MERGE} and
 *                 {@link #SETTINGS}
 * @param target   the collection or index
 * @param records  the records or documents to write; empty for a delete
 * @param ids      the ids to delete; empty for a write
 * @param spec     what else the change says, checked like its arguments: the filter of a delete by filter, the
 *                 dimension and metric of a new collection, the fields of a new index, the settings to write
 */
record Change(String op, String target, String namespace, ArrayNode records, ArrayNode ids, ObjectNode resolved,
    ObjectNode spec) {

  static final String UPSERT = "upsert";
  static final String METADATA = "metadata";
  static final String MERGE = "merge";
  static final String DELETE = "delete";
  static final String DELETE_WHERE = "deleteWhere";
  static final String CREATE = "create";
  static final String DROP = "drop";
  static final String RELEVANCE = "relevance";
  static final String SETTINGS = "settings";

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  Change {
    records = records == null ? F.arrayNode() : records;
    ids = ids == null ? F.arrayNode() : ids;
    resolved = resolved == null ? F.objectNode() : resolved;
    spec = spec == null ? F.objectNode() : spec;
  }

  /** A change of records or documents: nothing more to say than what and where. */
  Change(String op, String target, String namespace, ArrayNode records, ArrayNode ids, ObjectNode resolved) {
    this(op, target, namespace, records, ids, resolved, null);
  }

  Change withResolved(ObjectNode value) {
    return new Change(op, target, namespace, records, ids, value, spec);
  }

  /** Whether the change is of the collection or index itself, or of its settings, rather than of its records. */
  boolean ofTarget() {
    return CREATE.equals(op) || DROP.equals(op) || SETTINGS.equals(op) || RELEVANCE.equals(op);
  }

  /** The approved payload. A change of records keeps the shape it had before {@code spec} existed. */
  ObjectNode payload() {
    ObjectNode out = F.objectNode().put("op", op).put("target", target);
    if (namespace != null) {
      out.put("namespace", namespace);
    }
    out.set("records", records.deepCopy());
    out.set("ids", ids.deepCopy());
    out.set("resolved", resolved.deepCopy());
    if (!spec.isEmpty()) {
      out.set("spec", spec.deepCopy());
    }
    return out;
  }

  /** The change of an approved payload. */
  static Change of(JsonNode payload) throws ConnectorException {
    if (payload == null || !payload.isObject() || !payload.path("op").isString()
        || !payload.path("target").isString()) {
      throw ConnectorException.denied("The approved action carries no change.");
    }
    JsonNode ns = payload.get("namespace");
    return new Change(payload.get("op").asString(), payload.get("target").asString(),
        ns == null || ns.isNull() ? null : ns.asString(),
        payload.path("records").isArray() ? (ArrayNode) payload.get("records").deepCopy() : null,
        payload.path("ids").isArray() ? (ArrayNode) payload.get("ids").deepCopy() : null,
        payload.path("resolved").isObject() ? (ObjectNode) payload.get("resolved").deepCopy() : null,
        payload.path("spec").isObject() ? (ObjectNode) payload.get("spec").deepCopy() : null);
  }

  /** The records written or the ids deleted; 0 for a change that names neither. */
  int count() {
    return switch (op) {
      case DELETE -> ids.size();
      case UPSERT, MERGE, METADATA -> records.size();
      default -> 0;
    };
  }
}
