package com.gaterook.connectors.firebase;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The writes of {@code firestore_batch_write} as the body of one {@code documents:commit}: 1 to {@link #MAX_WRITES}
 * writes, each one as {@code firestore_write} makes it ({@link FirestoreWrite}), with its checks, the connection's
 * list and the precondition of its operation, and each on a document of its own. Firestore applies the writes of a
 * commit atomically and in order: all of them, or none.
 *
 * <p>The body is the approval's payload and what runs: {@link #approved} reads it back write by write, through the
 * same checks, and makes it again from its parts.
 */
record FirestoreBatch(List<FirestoreWrite> writes, ObjectNode commit) {

  static final int MAX_WRITES = 100;
  /** The writes the approval lists one by one; the request body holds every one. */
  static final int SHOWN = 25;
  private static final List<String> ORDER = List.of("create", "set", "update", "delete");
  private static final String WHAT = "the writes of firestore_batch_write";
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  FirestoreBatch {
    writes = List.copyOf(writes);
  }

  /** The batch the arguments of {@code firestore_batch_write} ask for. */
  static FirestoreBatch of(JsonNode args, FirestoreSettings s, long maxBytes) throws Refusal {
    JsonNode given = args.path("writes");
    if (!given.isArray() || given.isEmpty() || given.size() > MAX_WRITES) {
      throw Refusal.bad("writes must be a list of 1 to " + MAX_WRITES + " writes, such as [{\"operation\": \"set\", "
          + "\"document\": \"users/alice\", \"fields\": {\"name\": \"Alice\"}}].", null);
    }
    List<FirestoreWrite> writes = new ArrayList<>();
    Map<String, Integer> seen = new HashMap<>();
    int i = 0;
    for (JsonNode w : given) {
      String at = "writes[" + i + "]";
      if (!w.isObject()) {
        throw Refusal.bad(at + " must be an object such as {\"operation\": \"delete\", \"document\": "
            + "\"users/alice\"}.", null);
      }
      FirestoreWrite write;
      try {
        write = FirestoreWrite.of(w, s, 0);
      } catch (Refusal r) {
        throw new Refusal(r.rule, at + ": " + r.getMessage(), r.hint);
      }
      Integer first = seen.putIfAbsent(write.document().text(), i);
      if (first != null) {
        throw Refusal.bad(at + " writes " + Names.shown(write.document().text()) + " again, as writes[" + first
            + "] does: a document may appear only once in a batch.", "Put what both would write into one write.");
      }
      writes.add(write);
      i++;
    }
    FirestoreBatch b = new FirestoreBatch(writes, commit(writes));
    long bytes = Names.utf8Length(b.text());
    if (maxBytes > 0 && bytes > maxBytes) {
      throw new Refusal(Refusal.TOO_LARGE, "The batch is " + GoogleHttp.size(bytes) + ", larger than the "
          + GoogleHttp.size(maxBytes) + " a request may be on this endpoint.", "Split it into smaller batches.");
    }
    return b;
  }

  /**
   * The approved payload read back: 1 to {@link #MAX_WRITES} writes, each one of {@code firestore_write}'s shapes
   * ({@link FirestoreWrite#readBack}) on a document of its own, and nothing else.
   */
  static FirestoreBatch approved(JsonNode commit, FirestoreSettings s) throws Refusal {
    if (commit == null || !commit.isObject() || commit.size() != 1 || !commit.path("writes").isArray()
        || commit.get("writes").isEmpty() || commit.get("writes").size() > MAX_WRITES) {
      throw FirestoreWrite.tampered(WHAT);
    }
    List<FirestoreWrite> writes = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (JsonNode w : commit.get("writes")) {
      FirestoreWrite write = FirestoreWrite.readBack(w, s, WHAT);
      if (!seen.add(write.document().text())) {
        throw FirestoreWrite.tampered(WHAT);
      }
      writes.add(write);
    }
    return new FirestoreBatch(writes, commit(writes));
  }

  private static ObjectNode commit(List<FirestoreWrite> writes) {
    ObjectNode body = F.objectNode();
    ArrayNode list = body.putArray("writes");
    writes.forEach(w -> list.add(w.write().deepCopy()));
    return body;
  }

  /** How many writes of each operation, in the order create, set, update, delete; those with none left out. */
  Map<String, Integer> counts() {
    Map<String, Integer> out = new LinkedHashMap<>();
    for (String op : ORDER) {
      int n = (int) writes.stream().filter(w -> w.operation().equals(op)).count();
      if (n > 0) {
        out.put(op, n);
      }
    }
    return out;
  }

  /** {@code 2 create, 1 set, 3 delete}. */
  String countsText() {
    List<String> out = new ArrayList<>();
    counts().forEach((op, n) -> out.add(n + " " + op));
    return String.join(", ", out);
  }

  /** The collections written, in the order they first come. */
  List<String> collections() {
    Set<String> out = new LinkedHashSet<>();
    writes.forEach(w -> out.add(w.document().parent().text()));
    return new ArrayList<>(out);
  }

  /** The documents' full names, in the writes' order: what Firestore's refusals name. */
  List<String> names(FirestoreSettings s) {
    List<String> out = new ArrayList<>();
    writes.forEach(w -> out.add(w.document().name(s.documents())));
    return out;
  }

  /** {@code the update of users/bob} for each write, in order: what a refusal says it is about. */
  List<String> described() {
    List<String> out = new ArrayList<>();
    writes.forEach(w -> out.add("the " + w.operation() + (w.merge() ? " with merge" : "") + " of "
        + FirestoreConnector.shorten(w.document().text(), 300)));
    return out;
  }

  boolean has(String operation) {
    return writes.stream().anyMatch(w -> w.operation().equals(operation));
  }

  /** The body of the commit: the approval's text and the bytes sent alike. */
  String text() {
    return GoogleHttp.PRETTY.writeValueAsString(commit);
  }
}
