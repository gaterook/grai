package com.gaterook.connectors.firebase;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One write of {@code firestore_write} as the body of {@code documents:commit}: exactly one write, on one document of
 * a collection on the connection's list, with the precondition of its operation.
 *
 * <ul>
 *   <li>create: {@code update} of the whole document with {@code currentDocument.exists = false}: refused if it
 *       exists;</li>
 *   <li>set: {@code update} of the whole document without a precondition: it creates the document, or replaces every
 *       field of the one that exists. With merge, an {@code updateMask} of exactly the given fields: only they are
 *       written and the others stay, and a missing document is still created;</li>
 *   <li>update: {@code update} with an {@code updateMask} of the given fields and {@code currentDocument.exists =
 *       true}: the other fields stay, refused if the document doesn't exist;</li>
 *   <li>delete: {@code delete} with {@code currentDocument.exists = true}: refused if there is nothing to delete.
 *       Firestore keeps the document's subcollections.</li>
 * </ul>
 *
 * <p>A mask names the top-level fields given, so a map field is written whole. The body is the approval's payload and
 * what runs: {@link #approved} reads a payload back and accepts exactly these shapes, nothing else.
 *
 * @param merge a set that writes only its fields ({@code updateMask}); false for every other operation
 */
record FirestoreWrite(String operation, FirestorePath document, ObjectNode fields, boolean merge, ObjectNode commit) {

  static final Set<String> OPERATIONS = Set.of("create", "set", "update", "delete");
  private static final String WHAT = "one Firestore write of firestore_write";
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /** The write the arguments of {@code firestore_write} ask for, or one write of {@code firestore_batch_write}. */
  static FirestoreWrite of(JsonNode args, FirestoreSettings s, long maxBytes) throws Refusal {
    String operation = args.path("operation").isString() ? args.get("operation").asString() : null;
    if (operation == null || !OPERATIONS.contains(operation)) {
      throw Refusal.bad("operation must be create, set, update or delete.", null);
    }
    FirestorePath document = document(args.path("document"), s);
    JsonNode m = args.path("merge");
    if (!m.isMissingNode() && !m.isNull() && !m.isBoolean()) {
      throw Refusal.bad("merge must be true or false.", null);
    }
    boolean merge = m.isBoolean() && m.booleanValue();
    if (merge && !operation.equals("set")) {
      throw Refusal.bad("merge goes with set only.", "update writes only the fields it names already.");
    }
    JsonNode given = args.path("fields");
    boolean hasFields = !given.isMissingNode() && !given.isNull();
    ObjectNode fields;
    switch (operation) {
      case "delete" -> {
        if (hasFields) {
          throw Refusal.bad("delete takes no fields: it removes the whole document.", null);
        }
        fields = F.objectNode();
      }
      case "update" -> {
        fields = FirestoreValues.fields(given, s.documents(), "fields");
        if (fields.isEmpty()) {
          throw Refusal.bad("update needs the fields to set.", null);
        }
      }
      default -> {
        fields = FirestoreValues.fields(given, s.documents(), "fields");
        if (merge && fields.isEmpty()) {
          throw Refusal.bad("set with merge needs the fields to write.", "Without merge, a set with no fields "
              + "leaves the document without any.");
        }
      }
    }
    FirestoreWrite w = new FirestoreWrite(operation, document, fields, merge,
        commit(operation, document, fields, merge, s));
    long bytes = Names.utf8Length(w.text());
    if (maxBytes > 0 && bytes > maxBytes) {
      throw new Refusal(Refusal.TOO_LARGE, "The write is " + GoogleHttp.size(bytes) + ", larger than the "
          + GoogleHttp.size(maxBytes) + " a request may be on this endpoint.", "Write fewer or smaller fields.");
    }
    return w;
  }

  /** The approved payload read back: one write ({@link #readBack}) and nothing else. */
  static FirestoreWrite approved(JsonNode commit, FirestoreSettings s) throws Refusal {
    if (commit == null || !commit.isObject() || commit.size() != 1 || !commit.path("writes").isArray()
        || commit.get("writes").size() != 1) {
      throw tampered(WHAT);
    }
    return readBack(commit.get("writes").get(0), s, WHAT);
  }

  /**
   * One write of an approved commit read back: one of the four shapes on a document of this database whose collection
   * the connection allows, every value one of Firestore's typed values, checked again. What runs is this write made
   * again from its parts, so nothing the shapes don't name (a transform, another write) can ride along.
   *
   * @param what what the approved action is, for the refusal of anything else
   */
  static FirestoreWrite readBack(JsonNode w, FirestoreSettings s, String what) throws Refusal {
    if (w == null || !w.isObject()) {
      throw tampered(what);
    }
    JsonNode precondition = w.get("currentDocument");
    Boolean mustExist = null;
    if (precondition != null) {
      if (!precondition.isObject() || precondition.size() != 1 || !precondition.path("exists").isBoolean()) {
        throw tampered(what);
      }
      mustExist = precondition.get("exists").booleanValue();
    }
    boolean masked = w.has("updateMask");
    String operation;
    String name;
    JsonNode given;
    if (w.has("delete")) {
      if (w.size() != 2 || !w.get("delete").isString() || !Boolean.TRUE.equals(mustExist)) {
        throw tampered(what);
      }
      operation = "delete";
      name = w.get("delete").asString();
      given = F.objectNode();
    } else {
      JsonNode update = w.path("update");
      if (!update.isObject() || update.size() != 2 || !update.path("name").isString()
          || !update.path("fields").isObject() || w.size() != 1 + (masked ? 1 : 0) + (precondition == null ? 0 : 1)) {
        throw tampered(what);
      }
      if (mustExist == null) {
        // No precondition: a set, whole or with its mask.
        operation = "set";
      } else if (mustExist != masked) {
        throw tampered(what);
      } else {
        operation = masked ? "update" : "create";
      }
      name = update.get("name").asString();
      given = update.get("fields");
    }
    if (!name.startsWith(s.documents() + "/")) {
      throw new Refusal(Refusal.NOT_ALLOWED_COLLECTION, "The approved write is for a document of another database.",
          null);
    }
    FirestorePath document = document(F.stringNode(name.substring(s.documents().length() + 1)), s);
    ObjectNode fields = FirestoreValues.typedFields(given, s.documents(), "fields");
    if (masked) {
      JsonNode mask = w.get("updateMask");
      JsonNode paths = mask.path("fieldPaths");
      Set<String> expected = new HashSet<>();
      fields.propertyNames().forEach(f -> expected.add(FieldPaths.quote(f)));
      Set<String> named = new HashSet<>();
      for (JsonNode p : paths) {
        if (!p.isString()) {
          throw tampered(what);
        }
        named.add(p.asString());
      }
      if (!mask.isObject() || mask.size() != 1 || !paths.isArray() || fields.isEmpty()
          || paths.size() != fields.size() || !named.equals(expected)) {
        throw tampered(what);
      }
    }
    boolean merge = operation.equals("set") && masked;
    return new FirestoreWrite(operation, document, fields, merge, commit(operation, document, fields, merge, s));
  }

  static Refusal tampered(String what) {
    return Refusal.bad("The approved action isn't " + what + ". Not executed.", null);
  }

  private static FirestorePath document(JsonNode v, FirestoreSettings s) throws Refusal {
    if (!v.isString()) {
      throw Refusal.bad("document must be a document's path, such as users/alice.", null);
    }
    FirestorePath p = FirestorePath.parse(v.asString());
    if (!p.document()) {
      throw Refusal.bad("document " + Names.shown(v.asString()) + " isn't a document: a document's path has an even "
          + "number of IDs, such as users/alice or users/alice/orders/o-1.", null);
    }
    if (!s.allowsCollection(p.parent())) {
      throw new Refusal(Refusal.NOT_ALLOWED_COLLECTION, Names.shown(p.parent().text()) + " isn't one of the "
          + "collections agents may use on this connection.", "Call firestore_list_collections to see the "
          + "collections you can use.");
    }
    return p;
  }

  private static ObjectNode commit(String operation, FirestorePath document, ObjectNode fields, boolean merge,
      FirestoreSettings s) {
    ObjectNode body = F.objectNode();
    ObjectNode w = body.putArray("writes").addObject();
    String name = document.name(s.documents());
    if (operation.equals("delete")) {
      w.put("delete", name);
    } else {
      ObjectNode update = w.putObject("update");
      update.put("name", name);
      update.set("fields", fields.deepCopy());
      if (operation.equals("update") || merge) {
        ArrayNode mask = w.putObject("updateMask").putArray("fieldPaths");
        fields.propertyNames().forEach(f -> mask.add(FieldPaths.quote(f)));
      }
    }
    if (!operation.equals("set")) {
      w.putObject("currentDocument").put("exists", !operation.equals("create"));
    }
    return body;
  }

  /** Firestore's {@code Write} of this write: the one element of {@link #commit}'s {@code writes}. */
  ObjectNode write() {
    return (ObjectNode) commit.get("writes").get(0);
  }

  /** The names of the fields written, for the approver. */
  List<String> fieldNames() {
    return new ArrayList<>(fields.propertyNames());
  }

  /** The body of the commit: the approval's text and the bytes sent alike. */
  String text() {
    return GoogleHttp.PRETTY.writeValueAsString(commit);
  }
}
