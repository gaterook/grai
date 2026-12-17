package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connectors.support.OutputSanitizer;
import com.gaterook.connectors.support.PrettyJson;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One {@code dynamodb_batch_write}: puts and deletes of items of one table in one request, as a person approves it
 * and as it runs.
 *
 * <ul>
 *   <li>{@code batch} (the default): one {@code BatchWriteItem} of 1 to {@value #MAX_BATCH} entries. Each put and
 *       delete is atomic on its own, the request as a whole is not: DynamoDB may return entries as
 *       {@code UnprocessedItems}, which are reported as not written and never sent again. BatchWriteItem takes no
 *       conditions.</li>
 *   <li>{@code transaction}: one {@code TransactWriteItems} of 1 to {@value #MAX_TRANSACTION} entries, all or
 *       nothing; an entry may carry a {@code ConditionExpression} with its own names and values.</li>
 * </ul>
 * A put sends the whole item: it creates the item, or replaces the one with its key. A delete names the item's full
 * primary key. Values are DynamoDB typed values, checked as {@code dynamodb_execute}'s parameters are. A key may
 * appear once: without I/O the keys of deletes and identical items are compared, and {@code prepare} reads the table's
 * key schema ({@link KeySchema}) to compare every entry. The request is bounded by the call's request size and by
 * DynamoDB's own limits (16 MB for a batch, 4 MB for a transaction). Its JSON is the approval's text and the bytes
 * sent alike; {@link #approved} reads a payload back and accepts exactly the request {@link #of} renders, checked
 * again, nothing else.
 *
 * @param entries in the order of the call
 */
record BatchWrite(Mode mode, String table, List<Entry> entries) {

  /** Which request carries the entries. */
  enum Mode {
    BATCH("batch", "BatchWriteItem"), TRANSACTION("transaction", "TransactWriteItems");

    final String id;
    final String operation;

    Mode(String id, String operation) {
      this.id = id;
      this.operation = operation;
    }
  }

  /** What an entry does to its item. */
  enum Kind { PUT, DELETE }

  /**
   * One entry.
   *
   * @param value     the whole item of a put, the full primary key of a delete, as typed values
   * @param condition a transaction entry's {@code ConditionExpression}, or {@code null}
   * @param names     its {@code ExpressionAttributeNames}, or {@code null}
   * @param values    its {@code ExpressionAttributeValues}, or {@code null}
   */
  record Entry(Kind kind, ObjectNode value, String condition, ObjectNode names, ObjectNode values) {

    String word() {
      return kind == Kind.PUT ? "put" : "delete";
    }
  }

  static final int MAX_BATCH = 25;
  static final int MAX_TRANSACTION = 100;
  /** BatchWriteItem's largest request. */
  static final long MAX_BATCH_BYTES = 16L * 1024 * 1024;
  /** TransactWriteItems' largest sum of items: its whole request is held to it. */
  static final long MAX_TRANSACTION_BYTES = 4L * 1024 * 1024;
  static final int MAX_CONDITION = 4_096;
  static final int MAX_PLACEHOLDERS = 100;
  private static final Set<String> FIELDS = Set.of("put", "delete", "condition", "names", "values");
  private static final Set<String> PAYLOAD = Set.of("mode", "table", "request", "key");
  private static final Pattern NAME_PLACEHOLDER = Pattern.compile("#[A-Za-z0-9_]{1,255}");
  private static final Pattern VALUE_PLACEHOLDER = Pattern.compile(":[A-Za-z0-9_]{1,255}");
  private static final Set<String> KEY_TYPES = Set.of("S", "N", "B");
  private static final JsonMapper JSON = JsonMapper.builder().build();
  /** The request in the approval and on the wire: the same writer, the same bytes. */
  static final ObjectWriter PRETTY = PrettyJson.writer(JSON);
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /**
   * Why a call can't run, found without I/O: a policy denial with {@link #rule} in {@code classify}, a refusal in
   * {@code prepare} and {@code execute}.
   */
  static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    final String rule;
    final String hint;

    Refused(String rule, String message, String hint) {
      super(message, null, false, false);
      this.rule = rule;
      this.hint = hint;
    }

    static Refused bad(String message, String hint) {
      return new Refused("bad-argument", message, hint);
    }

    String text() {
      return hint == null ? getMessage() : getMessage() + " " + hint;
    }
  }

  // ── The call ─────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The write a call asks for, checked: a table of the connection, entries of the mode's kind and number, typed values,
   * no key twice that can be told without the key schema, and a request within {@code maxRequestBytes} (the endpoint's
   * request size; {@code 0}: unknown here) and DynamoDB's own limit.
   */
  static BatchWrite of(JsonNode args, DynamoSettings s, long maxRequestBytes) throws Refused {
    String table = args.path("table").isString() ? args.get("table").asString() : null;
    if (table == null || !PartiQl.TABLE.matcher(table).matches()) {
      throw Refused.bad((table == null ? "The call names no table" : shorten(table, 80)
          + " isn't a DynamoDB table name") + ".", "Call dynamodb_list_tables to see the tables.");
    }
    if (!s.allows(table)) {
      throw new Refused("table-not-allowed", table + " isn't one of the tables agents may use on this connection.",
          "Call dynamodb_list_tables to see the tables you can use.");
    }
    Mode mode = mode(args.get("mode"));
    JsonNode operations = args.get("operations");
    if (operations == null || !operations.isArray() || operations.isEmpty()) {
      throw Refused.bad("operations lists the entries, such as [{\"put\": {\"id\": {\"S\": \"o-1\"}}}, {\"delete\": "
          + "{\"id\": {\"S\": \"o-2\"}}}].", null);
    }
    int max = mode == Mode.BATCH ? MAX_BATCH : MAX_TRANSACTION;
    if (operations.size() > max) {
      throw Refused.bad(mode.operation + " takes at most " + max + " entries, not " + operations.size() + ".",
          mode == Mode.BATCH ? "Use mode transaction for up to " + MAX_TRANSACTION + ", or split them over several "
              + "calls." : "Split them over several calls.");
    }
    List<Entry> entries = new ArrayList<>();
    for (int i = 0; i < operations.size(); i++) {
      entries.add(entry(operations.get(i), i + 1, mode));
    }
    BatchWrite write = new BatchWrite(mode, table, List.copyOf(entries));
    write.checkKeys(null);
    write.checkSize(maxRequestBytes);
    return write;
  }

  private static Mode mode(JsonNode v) throws Refused {
    if (v == null || v.isNull() || v.isMissingNode()) {
      return Mode.BATCH;
    }
    for (Mode m : Mode.values()) {
      if (v.isString() && m.id.equals(v.asString())) {
        return m;
      }
    }
    throw Refused.bad("mode is batch (one BatchWriteItem) or transaction (one TransactWriteItems).", null);
  }

  private static boolean given(JsonNode v) {
    return v != null && !v.isNull() && !v.isMissingNode();
  }

  private static Entry entry(JsonNode e, int n, Mode mode) throws Refused {
    String at = "Entry " + n;
    if (e == null || !e.isObject()) {
      throw Refused.bad(at + " is an object such as {\"put\": {\"id\": {\"S\": \"o-1\"}}} or {\"delete\": "
          + "{\"id\": {\"S\": \"o-2\"}}}.", null);
    }
    for (String key : e.propertyNames()) {
      if (!FIELDS.contains(key)) {
        throw Refused.bad(at + " has " + shorten(key, 40) + ": an entry has put or delete, and in a transaction "
            + "condition, names and values.", null);
      }
    }
    boolean put = given(e.get("put"));
    boolean delete = given(e.get("delete"));
    if (put == delete) {
      throw Refused.bad(at + " has " + (put ? "both put and delete" : "neither put nor delete") + ": give one of "
          + "them.", null);
    }
    ObjectNode value = put ? item(e.get("put"), at) : key(e.get("delete"), at);
    boolean conditioned = given(e.get("condition"));
    if (conditioned && mode == Mode.BATCH) {
      throw Refused.bad(at + " has a condition, which BatchWriteItem doesn't take.", "Use mode transaction for "
          + "conditional writes.");
    }
    if (!conditioned && (given(e.get("names")) || given(e.get("values")))) {
      throw Refused.bad(at + ": names and values belong to a condition, and it has none.", null);
    }
    if (!conditioned) {
      return new Entry(put ? Kind.PUT : Kind.DELETE, value, null, null, null);
    }
    return new Entry(put ? Kind.PUT : Kind.DELETE, value, condition(e.get("condition"), at),
        names(e.get("names"), at), values(e.get("values"), at));
  }

  /** A put's item: attributes as typed values. */
  private static ObjectNode item(JsonNode v, String at) throws Refused {
    if (!v.isObject() || v.isEmpty()) {
      throw Refused.bad(at + "'s put is the whole item: an object of attributes as typed values, such as {\"id\": "
          + "{\"S\": \"o-1\"}, \"total\": {\"N\": \"12.5\"}}.", null);
    }
    for (Map.Entry<String, JsonNode> a : v.properties()) {
      if (a.getKey().isEmpty()) {
        throw Refused.bad(at + "'s item has an attribute without a name.", null);
      }
      String problem = Items.invalid(a.getValue());
      if (problem != null) {
        throw Refused.bad(at + "'s attribute " + shorten(a.getKey(), 80) + " " + problem + ".", null);
      }
    }
    return (ObjectNode) v.deepCopy();
  }

  /** A delete's key: one or two attributes, each a string, a number or binary. */
  private static ObjectNode key(JsonNode v, String at) throws Refused {
    if (!v.isObject() || v.isEmpty() || v.size() > 2) {
      throw Refused.bad(at + "'s delete is the item's full primary key: its partition key and, if the table has one, "
          + "its sort key, such as {\"id\": {\"S\": \"o-2\"}}.", null);
    }
    for (Map.Entry<String, JsonNode> a : v.properties()) {
      String problem = Items.invalid(a.getValue());
      if (problem == null && !KEY_TYPES.contains(type(a.getValue()))) {
        problem = "is a " + type(a.getValue()) + ", and a key attribute is a string, a number or binary (S, N or B)";
      }
      if (a.getKey().isEmpty() || problem != null) {
        throw Refused.bad(at + "'s key attribute " + shorten(a.getKey(), 80) + " " + (problem == null
            ? "has no name" : problem) + ".", null);
      }
    }
    return (ObjectNode) v.deepCopy();
  }

  private static String condition(JsonNode v, String at) throws Refused {
    if (!v.isString() || v.asString().isBlank() || v.asString().length() > MAX_CONDITION) {
      throw Refused.bad(at + "'s condition is a ConditionExpression of up to " + MAX_CONDITION + " characters, such "
          + "as attribute_not_exists(id).", null);
    }
    String text = v.asString();
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c < 0x20 || c == 0x7f) {
        throw Refused.bad(at + "'s condition holds a control character.", null);
      }
    }
    return text;
  }

  private static ObjectNode names(JsonNode v, String at) throws Refused {
    if (!given(v)) {
      return null;
    }
    if (!v.isObject() || v.size() > MAX_PLACEHOLDERS) {
      throw Refused.bad(at + "'s names are ExpressionAttributeNames such as {\"#s\": \"status\"}.", null);
    }
    for (Map.Entry<String, JsonNode> n : v.properties()) {
      if (!NAME_PLACEHOLDER.matcher(n.getKey()).matches() || !n.getValue().isString()
          || n.getValue().asString().isEmpty() || n.getValue().asString().length() > 255) {
        throw Refused.bad(at + "'s names are placeholders such as #s, each with an attribute name: "
            + shorten(n.getKey(), 40) + " isn't one.", null);
      }
    }
    return v.isEmpty() ? null : (ObjectNode) v.deepCopy();
  }

  private static ObjectNode values(JsonNode v, String at) throws Refused {
    if (!given(v)) {
      return null;
    }
    if (!v.isObject() || v.size() > MAX_PLACEHOLDERS) {
      throw Refused.bad(at + "'s values are ExpressionAttributeValues such as {\":open\": {\"S\": \"open\"}}.", null);
    }
    for (Map.Entry<String, JsonNode> n : v.properties()) {
      if (!VALUE_PLACEHOLDER.matcher(n.getKey()).matches()) {
        throw Refused.bad(at + "'s values are placeholders such as :open: " + shorten(n.getKey(), 40) + " isn't "
            + "one.", null);
      }
    }
    String problem = DynamoDbConnector.values(v);
    if (problem != null) {
      throw Refused.bad(at + ": " + problem, null);
    }
    return v.isEmpty() ? null : (ObjectNode) v.deepCopy();
  }

  /** The type of one typed value that passed {@link Items#invalid}. */
  private static String type(JsonNode typed) {
    return typed.propertyNames().iterator().next();
  }

  // ── Keys and size ──────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The table's primary key, as {@code DescribeTable} reports it: the partition key, then the sort key if there is
   * one, with their attribute types ({@code S}, {@code N}, {@code B}).
   */
  record KeySchema(List<String> names, List<String> types) {

    /** From DynamoDB's {@code DescribeTable} answer, or {@code null} when it names no usable key. */
    static KeySchema of(JsonNode describeTable) {
      JsonNode t = describeTable.path("Table");
      Map<String, String> declared = new HashMap<>();
      t.path("AttributeDefinitions").forEach(a -> declared.put(a.path("AttributeName").asString(""),
          a.path("AttributeType").asString("")));
      String hash = null;
      String range = null;
      for (JsonNode k : t.path("KeySchema")) {
        String name = k.path("AttributeName").asString("");
        switch (k.path("KeyType").asString("")) {
          case "HASH" -> hash = name;
          case "RANGE" -> range = name;
          default -> {
            return null;
          }
        }
      }
      List<String> names = new ArrayList<>();
      List<String> types = new ArrayList<>();
      for (String name : new String[] {hash, range}) {
        if (name == null) {
          continue;
        }
        String type = declared.get(name);
        if (name.isEmpty() || type == null || !KEY_TYPES.contains(type)) {
          return null;
        }
        names.add(name);
        types.add(type);
      }
      return hash == null ? null : new KeySchema(List.copyOf(names), List.copyOf(types));
    }

    /** From an approved payload's {@code key}, or {@code null} when it isn't one. */
    static KeySchema read(JsonNode key) {
      if (!key.isArray() || key.isEmpty() || key.size() > 2) {
        return null;
      }
      List<String> names = new ArrayList<>();
      List<String> types = new ArrayList<>();
      for (JsonNode k : key) {
        if (k.size() != 2 || !k.path("name").isString() || !KEY_TYPES.contains(k.path("type").asString(""))
            || k.get("name").asString().isEmpty()) {
          return null;
        }
        names.add(k.get("name").asString());
        types.add(k.get("type").asString());
      }
      return new KeySchema(List.copyOf(names), List.copyOf(types));
    }

    ArrayNode json() {
      ArrayNode out = F.arrayNode();
      for (int i = 0; i < names.size(); i++) {
        out.addObject().put("name", names.get(i)).put("type", types.get(i));
      }
      return out;
    }

    /** {@code customer_id (S) and created (S)}: DynamoDB's names, as text that is safe to show. */
    String described() {
      List<String> parts = new ArrayList<>();
      for (int i = 0; i < names.size(); i++) {
        parts.add(shown(i) + " (" + types.get(i) + ")");
      }
      return String.join(" and ", parts);
    }

    private String shown(int i) {
      return OutputSanitizer.sanitize(shorten(names.get(i), 80));
    }

    /** Why the entry doesn't fit the key, or {@code null}. */
    String problem(Entry e) {
      ObjectNode v = e.value();
      if (e.kind() == Kind.DELETE && (v.size() != names.size() || !names.stream().allMatch(v::has))) {
        return "names a key of " + String.join(", ", v.propertyNames()) + ", but the table's key is " + described();
      }
      for (int i = 0; i < names.size(); i++) {
        JsonNode a = v.get(names.get(i));
        if (a == null) {
          return "lacks the table's " + (i == 0 ? "partition" : "sort") + " key " + shown(i) + " ("
              + types.get(i) + ")";
        }
        if (!types.get(i).equals(type(a))) {
          return "has " + shown(i) + " as " + type(a) + ", but the table's key holds " + types.get(i);
        }
      }
      return null;
    }

    /** The key's values in one comparable text: numbers by their value, binary by its bytes. */
    String canonical(ObjectNode v) {
      StringBuilder out = new StringBuilder();
      for (String name : names) {
        out.append(canonicalValue(v.get(name))).append('\u0000');
      }
      return out.toString();
    }

    /** {@code customer_id = "c-1", created = "2026-11-01"}, cut. */
    String shown(ObjectNode v) {
      List<String> parts = new ArrayList<>();
      for (int i = 0; i < names.size(); i++) {
        parts.add(shown(i) + " = " + shorten(Items.plain(v.get(names.get(i)), 80, 0).toString(), 100));
      }
      return String.join(", ", parts);
    }
  }

  /**
   * Refuses a key that appears twice in the request: with {@code key}, every entry by its primary key (and an entry
   * that doesn't fit the key schema); without it, deletes by their keys and puts by identical items.
   */
  void checkKeys(KeySchema key) throws Refused {
    Map<String, Integer> seen = new HashMap<>();
    for (int i = 0; i < entries.size(); i++) {
      Entry e = entries.get(i);
      String canonical;
      if (key == null) {
        canonical = e.word() + " " + canonicalItem(e.value());
      } else {
        String problem = key.problem(e);
        if (problem != null) {
          throw Refused.bad("Entry " + (i + 1) + " (" + e.word() + ") " + problem + ".", null);
        }
        canonical = key.canonical(e.value());
      }
      Integer before = seen.putIfAbsent(canonical, i + 1);
      if (before != null) {
        throw Refused.bad("Entries " + before + " and " + (i + 1) + " name the same item" + (key == null ? ""
            : " (" + key.shown(e.value()) + ")") + ": a key may appear once in one request.", "Leave one of them "
            + "out.");
      }
    }
  }

  private void checkSize(long maxRequestBytes) throws Refused {
    long bytes = text().getBytes(StandardCharsets.UTF_8).length;
    long dynamo = mode == Mode.BATCH ? MAX_BATCH_BYTES : MAX_TRANSACTION_BYTES;
    long max = maxRequestBytes > 0 ? Math.min(maxRequestBytes, dynamo) : dynamo;
    if (bytes > max) {
      throw new Refused("too-large", "The request is " + size(bytes) + ", larger than the " + size(max) + " "
          + (max == dynamo ? mode.operation + " takes" : "a change may send on this endpoint") + ".",
          "Write fewer or smaller items per call.");
    }
  }

  // ── The request ───────────────────────────────────────────────────────────────────────────────────────────────

  /** The request DynamoDB gets. */
  ObjectNode request() {
    ObjectNode r = F.objectNode();
    if (mode == Mode.BATCH) {
      ArrayNode list = r.putObject("RequestItems").putArray(table);
      for (Entry e : entries) {
        ObjectNode w = list.addObject();
        if (e.kind() == Kind.PUT) {
          w.putObject("PutRequest").set("Item", e.value().deepCopy());
        } else {
          w.putObject("DeleteRequest").set("Key", e.value().deepCopy());
        }
      }
    } else {
      ArrayNode list = r.putArray("TransactItems");
      for (Entry e : entries) {
        ObjectNode a = list.addObject().putObject(e.kind() == Kind.PUT ? "Put" : "Delete");
        a.put("TableName", table);
        a.set(e.kind() == Kind.PUT ? "Item" : "Key", e.value().deepCopy());
        if (e.condition() != null) {
          a.put("ConditionExpression", e.condition());
          if (e.names() != null) {
            a.set("ExpressionAttributeNames", e.names().deepCopy());
          }
          if (e.values() != null) {
            a.set("ExpressionAttributeValues", e.values().deepCopy());
          }
        }
      }
    }
    r.put("ReturnConsumedCapacity", "TOTAL");
    return r;
  }

  /** The request as it is sent and approved, byte for byte. */
  String text() {
    return PRETTY.writeValueAsString(request());
  }

  int puts() {
    return (int) entries.stream().filter(e -> e.kind() == Kind.PUT).count();
  }

  int deletes() {
    return entries.size() - puts();
  }

  int conditions() {
    return (int) entries.stream().filter(e -> e.condition() != null).count();
  }

  /** {@code 3 puts and 2 deletes}. */
  String counts() {
    List<String> parts = new ArrayList<>();
    if (puts() > 0) {
      parts.add(puts() + (puts() == 1 ? " put" : " puts"));
    }
    if (deletes() > 0) {
      parts.add(deletes() + (deletes() == 1 ? " delete" : " deletes"));
    }
    return String.join(" and ", parts);
  }

  /** What Activity and the approval list say the write does. */
  String reason() {
    return mode.operation + " of " + counts() + " on " + table + " changes data";
  }

  ObjectNode facts() {
    return F.objectNode().put("mode", mode.id).put("table", table).put("puts", puts()).put("deletes", deletes());
  }

  /** The session policy this write runs under, with a role ({@code null}: none generated). */
  String sessionPolicy(DynamoSettings s) {
    return mode == Mode.BATCH ? s.batchWritePolicy(table) : s.transactionPolicy(table, puts() > 0, deletes() > 0);
  }

  /** The actions of {@link #sessionPolicy}, for the approval. */
  private String sessionActions() {
    if (mode == Mode.BATCH) {
      return "dynamodb:BatchWriteItem";
    }
    List<String> actions = new ArrayList<>();
    if (puts() > 0) {
      actions.add("dynamodb:PutItem");
    }
    if (deletes() > 0) {
      actions.add("dynamodb:DeleteItem");
    }
    return String.join(", ", actions);
  }

  // ── The approval ──────────────────────────────────────────────────────────────────────────────────────────────

  /** What the approval stores and what runs: the request's text and, when {@code prepare} read it, the key schema. */
  ObjectNode payload(KeySchema key) {
    ObjectNode p = F.objectNode().put("mode", mode.id).put("table", table).put("request", text());
    if (key != null) {
      p.set("key", key.json());
    }
    return p;
  }

  /**
   * The approver's view: the request as it is sent, its mode, how many puts, deletes and conditions it holds, the key
   * it was checked against and the session it runs in.
   *
   * @param key     the key schema {@code prepare} read, or {@code null}
   * @param keyNote why the key schema couldn't be read, or {@code null}
   */
  ActionPreview preview(ConnectionConfig cfg, DynamoSettings s, KeySchema key, String keyNote) {
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Table", table));
    fields.add(new Field("Mode", mode == Mode.BATCH ? "Batch: one BatchWriteItem; each entry is written on its own, "
        + "and DynamoDB may leave some unprocessed" : "Transaction: one TransactWriteItems; every entry is written, "
        + "or none is"));
    fields.add(new Field("Puts", String.valueOf(puts())));
    fields.add(new Field("Deletes", String.valueOf(deletes())));
    if (mode == Mode.TRANSACTION) {
      fields.add(new Field("Conditions", String.valueOf(conditions())));
    }
    fields.add(new Field("Key", key == null ? "Not read: deletes and identical items were compared; DynamoDB refuses "
        + "an item that appears twice" : key.described() + ": each item appears once"));
    if (s.local()) {
      fields.add(new Field("Endpoint", s.shownEndpoint() + " on this computer, not AWS"));
    } else if (s.credentials().roleArn() != null && s.generatedPolicy()) {
      fields.add(new Field("Session limited to", sessionActions() + " on " + table));
    }
    List<Field> impact = new ArrayList<>();
    List<String> did = new ArrayList<>();
    if (puts() > 0) {
      did.add(puts() + " put (created, or replacing the item with its key)");
    }
    if (deletes() > 0) {
      did.add(deletes() + " deleted");
    }
    impact.add(new Field("Items", entries.size() + " of " + table + ": " + String.join(", ", did)));
    impact.add(new Field("All or nothing", mode == Mode.BATCH ? "No: DynamoDB may write some entries and return "
        + "others unprocessed; GateRook reports them and doesn't send them again" : "Yes: a condition that fails, a "
        + "conflict or throttling cancels the whole transaction"));
    impact.add(new Field("Retried", "No: a request whose answer is lost is reported as unknown"));
    List<String> warnings = new ArrayList<>();
    if (!s.local() && (s.credentials().roleArn() == null || !s.generatedPolicy())) {
      warnings.add("AWS doesn't limit this change to " + table + ": the credentials' own permissions apply.");
    }
    if (keyNote != null) {
      warnings.add(keyNote);
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("mode", mode.id);
    facets.put("table", table);
    facets.put("puts", String.valueOf(puts()));
    facets.put("deletes", String.valueOf(deletes()));
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", text(), DynamoDbConnector.target(cfg, s, table),
            shorten(DynamoTools.BATCH_WRITE + " on " + cfg.name() + ": " + mode.operation + ", " + counts() + " in "
                + table, 120))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(payload(key));
  }

  /** An approved write read back: the write and the key schema it was checked against. */
  record Approved(BatchWrite write, KeySchema key) {}

  /**
   * The approved payload read back: its request is taken apart into entries, checked again as a call's, and must be
   * exactly the request those entries render, so nothing the shapes don't name can ride along. With the key schema
   * {@code prepare} read, every key is compared again.
   */
  static Approved approved(JsonNode p, DynamoSettings s, long maxRequestBytes) throws Refused {
    if (p == null || !p.isObject() || !p.path("mode").isString() || !p.path("table").isString()
        || !p.path("request").isString()) {
      throw tampered();
    }
    for (String field : p.propertyNames()) {
      if (!PAYLOAD.contains(field)) {
        throw tampered();
      }
    }
    String text = p.get("request").asString();
    String table = p.get("table").asString();
    String mode = p.get("mode").asString();
    JsonNode request;
    try {
      request = JSON.readTree(text);
    } catch (JacksonException e) {
      throw tampered();
    }
    if (request == null || !request.isObject()) {
      throw tampered();
    }
    ArrayNode operations = F.arrayNode();
    if (Mode.BATCH.id.equals(mode)) {
      for (JsonNode w : request.path("RequestItems").path(table)) {
        if (w.size() != 1) {
          throw tampered();
        }
        if (w.has("PutRequest")) {
          operations.addObject().set("put", w.get("PutRequest").path("Item"));
        } else if (w.has("DeleteRequest")) {
          operations.addObject().set("delete", w.get("DeleteRequest").path("Key"));
        } else {
          throw tampered();
        }
      }
    } else if (Mode.TRANSACTION.id.equals(mode)) {
      for (JsonNode a : request.path("TransactItems")) {
        boolean put = a.has("Put");
        JsonNode action = put ? a.get("Put") : a.get("Delete");
        if (a.size() != 1 || action == null) {
          throw tampered();
        }
        ObjectNode e = operations.addObject();
        e.set(put ? "put" : "delete", action.path(put ? "Item" : "Key"));
        copy(action, "ConditionExpression", e, "condition");
        copy(action, "ExpressionAttributeNames", e, "names");
        copy(action, "ExpressionAttributeValues", e, "values");
      }
    } else {
      throw tampered();
    }
    ObjectNode args = F.objectNode().put("table", table).put("mode", mode);
    args.set("operations", operations);
    BatchWrite write = of(args, s, maxRequestBytes);
    if (!write.text().equals(text)) {
      throw tampered();
    }
    KeySchema key = null;
    if (p.has("key")) {
      key = KeySchema.read(p.get("key"));
      if (key == null) {
        throw tampered();
      }
      write.checkKeys(key);
    }
    return new Approved(write, key);
  }

  private static void copy(JsonNode from, String field, ObjectNode to, String as) {
    if (from.has(field)) {
      to.set(as, from.get(field));
    }
  }

  private static Refused tampered() {
    return Refused.bad("The approved action isn't one dynamodb_batch_write. Not executed.", null);
  }

  // ── The answer ────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * What a {@code BatchWriteItem} left undone.
   *
   * @param entries   the entries DynamoDB returned as {@code UnprocessedItems}, by number from 1
   * @param unmatched unprocessed requests that match no entry of this write: which entries were written is then
   *                  partly unknown
   */
  record Unprocessed(List<Integer> entries, int unmatched) {}

  /** The entries of this write that DynamoDB's {@code UnprocessedItems} return, matched by their typed values. */
  Unprocessed unprocessed(JsonNode answer) {
    List<Integer> out = new ArrayList<>();
    int unmatched = 0;
    boolean[] taken = new boolean[entries.size()];
    JsonNode tables = answer.path("UnprocessedItems");
    if (tables.isObject()) {
      for (Map.Entry<String, JsonNode> t : tables.properties()) {
        for (JsonNode w : t.getValue()) {
          Kind kind = w.has("PutRequest") ? Kind.PUT : w.has("DeleteRequest") ? Kind.DELETE : null;
          JsonNode v = kind == Kind.PUT ? w.path("PutRequest").path("Item") : w.path("DeleteRequest").path("Key");
          int found = -1;
          if (kind != null && v.isObject() && t.getKey().equals(table)) {
            String c = canonicalItem(v);
            for (int i = 0; i < entries.size() && found < 0; i++) {
              if (!taken[i] && entries.get(i).kind() == kind && canonicalItem(entries.get(i).value()).equals(c)) {
                found = i;
              }
            }
          }
          if (found < 0) {
            unmatched++;
          } else {
            taken[found] = true;
            out.add(found + 1);
          }
        }
      }
    }
    out.sort(null);
    return new Unprocessed(List.copyOf(out), unmatched);
  }

  /** The capacity units of an answer: {@code ConsumedCapacity} of each table, added up. */
  static double capacity(JsonNode answer) {
    JsonNode c = answer.path("ConsumedCapacity");
    if (c.isObject()) {
      return c.path("CapacityUnits").asDouble(0);
    }
    double sum = 0;
    for (JsonNode t : c) {
      sum += t.path("CapacityUnits").asDouble(0);
    }
    return sum;
  }

  // ── Comparing typed values ────────────────────────────────────────────────────────────────────────────────────

  /** A map of attributes as one comparable text: names in order, values by {@link #canonicalValue}. */
  static String canonicalItem(JsonNode item) {
    TreeMap<String, String> sorted = new TreeMap<>();
    for (Map.Entry<String, JsonNode> a : item.properties()) {
      sorted.put(a.getKey(), canonicalValue(a.getValue()));
    }
    StringBuilder out = new StringBuilder("{");
    sorted.forEach((k, v) -> out.append(JSON.writeValueAsString(k)).append(':').append(v).append(','));
    return out.append('}').toString();
  }

  /**
   * One typed value as DynamoDB compares it: a number by its value ({@code 1.50} is {@code 1.5}), binary by its bytes,
   * sets in any order. Anything else than a typed value stays its JSON text.
   */
  static String canonicalValue(JsonNode v) {
    if (v == null || !v.isObject() || v.size() != 1) {
      return "?" + v;
    }
    String type = v.propertyNames().iterator().next();
    JsonNode x = v.get(type);
    try {
      return switch (type) {
        case "S" -> "S" + JSON.writeValueAsString(x.asString());
        case "N" -> "N" + number(x.asString());
        case "B" -> "B" + HexFormat.of().formatHex(Base64.getDecoder().decode(x.asString()));
        case "BOOL", "NULL" -> type + x.asBoolean();
        case "M" -> "M" + canonicalItem(x);
        case "L" -> {
          List<String> parts = new ArrayList<>();
          x.forEach(e -> parts.add(canonicalValue(e)));
          yield "L[" + String.join(",", parts) + "]";
        }
        case "SS", "NS", "BS" -> {
          List<String> parts = new ArrayList<>();
          x.forEach(e -> parts.add(canonicalValue(F.objectNode().set(type.substring(0, 1), e))));
          parts.sort(null);
          yield type + "[" + String.join(",", parts) + "]";
        }
        default -> "?" + v;
      };
    } catch (RuntimeException e) {
      return "?" + v;
    }
  }

  private static String number(String text) {
    BigDecimal n = new BigDecimal(text);
    return n.signum() == 0 ? "0" : n.stripTrailingZeros().toString();
  }

  static String shorten(String s, int max) {
    return s.length() <= max ? s : s.substring(0, max - 1) + "…";
  }

  static String size(long bytes) {
    return bytes >= 1024 * 1024 && bytes % (1024 * 1024) == 0 ? (bytes >> 20) + " MiB"
        : bytes >= 1024 ? String.format(Locale.US, "%,d KB", bytes >> 10) : bytes + " bytes";
  }
}
