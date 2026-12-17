package com.gaterook.connectors.redis;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One validated, bounded change executed as a single Redis command: a write or a removal on one key, a deletion of up
 * to 1,000 keys ({@code DEL}) or a message to one channel ({@code PUBLISH}). {@code key} is that key, the first of the
 * keys or the channel, each allowed by the connection's key lists; {@code arguments} are the command's arguments as
 * they go to the server, keys first; {@code items} counts what the call's row limit applies to.
 */
record RedisWrite(Cmd command, RedisRequest.Key key, List<byte[]> arguments, int items, int database,
    ObjectNode payload) implements RedisRequest {

  static final int MAX_ITEMS = 1_000;
  static final int MAX_BYTES = 1_048_576;
  /** Values one {@code LPOP} or {@code RPOP} removes at most. */
  static final int MAX_POP = 100;
  static final long MAX_TTL_MS = 2_147_483_647_000L;
  /** {@code Number.MAX_SAFE_INTEGER}: a counter beyond ± this comes back as text, which JavaScript can't round. */
  static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
  /** The fewest bytes of each popped value an answer shows, however many values one call pops. */
  static final int MIN_POP_BYTES = 64;

  private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
  private static final Set<String> COMMON = Set.of("connection", "tool", "database", "encoding", "note");
  /** The arguments of each tool besides {@link #COMMON}. */
  private static final Map<String, Set<String>> ARGUMENTS = Map.ofEntries(
      Map.entry("redis_rename", Set.of("key", "destination")),
      Map.entry("redis_set", Set.of("key", "value", "valueEncoding", "condition", "ttlMs", "keepTtl")),
      Map.entry("redis_hset", Set.of("key", "fields")),
      Map.entry("redis_zadd", Set.of("key", "members")),
      Map.entry("redis_lpush", Set.of("key", "values")),
      Map.entry("redis_rpush", Set.of("key", "values")),
      Map.entry("redis_sadd", Set.of("key", "values")),
      Map.entry("redis_del", Set.of("keys")),
      Map.entry("redis_expire", Set.of("key", "ttlMs", "persist")),
      Map.entry("redis_hdel", Set.of("key", "fields")),
      Map.entry("redis_srem", Set.of("key", "values")),
      Map.entry("redis_zrem", Set.of("key", "values")),
      Map.entry("redis_lpop", Set.of("key", "count")),
      Map.entry("redis_rpop", Set.of("key", "count")),
      Map.entry("redis_incrby", Set.of("key", "by")),
      Map.entry("redis_publish", Set.of("channel", "message", "messageEncoding")),
      Map.entry("redis_xadd", Set.of("key", "fields", "id", "maxLen")));

  static RedisWrite parse(String tool, JsonNode a, ConnectionConfig cfg, RedisSettings s) throws Refusal {
    Set<String> own = ARGUMENTS.get(tool);
    if (own == null) {
      throw bad("Unknown write tool: " + tool + ".");
    }
    List<Key> keys = switch (tool) {
      case "redis_del" -> keys(a, cfg, s);
      case "redis_publish" -> List.of(channel(a, cfg, s));
      default -> List.of(RedisRequest.key(a, cfg, s, verb(tool)));
    };
    for (String field : a.propertyNames()) {
      if (!COMMON.contains(field) && !own.contains(field)) {
        throw bad("Unknown argument: " + field + ".");
      }
    }
    Key key = keys.getFirst();
    ObjectNode p = JSON.objectNode().put("tool", tool);
    if (tool.equals("redis_del")) {
      ArrayNode names = p.putArray("keys");
      keys.forEach(k -> names.add(k.text()));
    } else {
      p.put(tool.equals("redis_publish") ? "channel" : "key", key.text());
    }
    p.put("database", s.database());
    if (key.base64()) {
      p.put("encoding", "base64");
    }
    List<byte[]> args = new ArrayList<>();
    keys.forEach(k -> args.add(k.bytes()));
    Cmd command;
    int items = 1;
    switch (tool) {
      case "redis_rename" -> {
        String destination = string(a.path("destination"), "destination");
        if (destination.isEmpty() || destination.length() > RedisRequest.MAX_NAME) {
          throw bad("destination is 1 to 1,024 characters.");
        }
        Key target = RedisRequest.name(destination, "destination", key.base64(), cfg, s, "rename to");
        if (java.util.Arrays.equals(target.bytes(), key.bytes())) throw bad("Choose a different destination key.");
        command = Cmd.RENAMENX;
        args.add(target.bytes());
        p.put("destination", target.text());
      }
      case "redis_set" -> {
        command = Cmd.SET;
        String value = string(a.path("value"), "value");
        String encoding = a.has("valueEncoding") ? string(a.path("valueEncoding"), "valueEncoding") : "utf8";
        byte[] bytes = decode(value, encoding, "value", "valueEncoding");
        valueSize(bytes, s);
        args.add(bytes);
        p.put("value", value).put("valueEncoding", encoding);
        String condition = a.has("condition") ? string(a.path("condition"), "condition") : "always";
        if (!Set.of("always", "NX", "XX").contains(condition)) {
          throw bad("condition is always, NX or XX.");
        }
        p.put("condition", condition);
        if (!condition.equals("always")) {
          args.add(utf8(condition));
        }
        if (a.has("keepTtl") && !a.path("keepTtl").isBoolean()) {
          throw bad("keepTtl is a boolean.");
        }
        boolean keep = a.path("keepTtl").asBoolean(false);
        if (keep && a.has("ttlMs")) {
          throw bad("Use ttlMs or keepTtl, not both.");
        }
        if (a.has("ttlMs")) {
          long ttl = ttl(a.path("ttlMs"));
          p.put("ttlMs", ttl);
          args.add(utf8("PX"));
          args.add(utf8(Long.toString(ttl)));
        } else if (keep) {
          p.put("keepTtl", true);
          args.add(utf8("KEEPTTL"));
        }
      }
      case "redis_hset" -> {
        command = Cmd.HSET;
        JsonNode fields = a.path("fields");
        if (!fields.isObject()) {
          throw bad("fields is an object of field names and string values.");
        }
        items = count(fields.size());
        for (var field : fields.properties()) {
          addValue(args, field.getKey(), s);
          addValue(args, string(field.getValue(), "fields values"), s);
        }
        p.set("fields", fields.deepCopy());
      }
      case "redis_zadd" -> {
        command = Cmd.ZADD;
        JsonNode members = a.path("members");
        if (!members.isArray()) {
          throw bad("members is an array of objects with score and value.");
        }
        items = count(members.size());
        for (JsonNode member : members) {
          JsonNode score = member.path("score");
          if (!member.isObject() || member.size() != 2 || !score.isNumber()
              || !Double.isFinite(score.asDouble())) {
            throw bad("Each member has a finite numeric score and a string value.");
          }
          args.add(utf8(Double.toString(score.asDouble())));
          addValue(args, string(member.path("value"), "member value"), s);
        }
        p.set("members", members.deepCopy());
      }
      case "redis_lpush", "redis_rpush", "redis_sadd", "redis_srem", "redis_zrem" -> {
        command = switch (tool) {
          case "redis_lpush" -> Cmd.LPUSH;
          case "redis_rpush" -> Cmd.RPUSH;
          case "redis_sadd" -> Cmd.SADD;
          case "redis_srem" -> Cmd.SREM;
          default -> Cmd.ZREM;
        };
        items = strings(a, "values", args, p, s);
      }
      case "redis_hdel" -> {
        command = Cmd.HDEL;
        items = strings(a, "fields", args, p, s);
      }
      case "redis_del" -> {
        command = Cmd.DEL;
        items = keys.size();
      }
      case "redis_expire" -> {
        JsonNode persist = a.path("persist");
        boolean persists = !persist.isMissingNode() && !persist.isNull();
        if (persists && !(persist.isBoolean() && persist.asBoolean())) {
          throw bad("persist is true, to remove the key's expiration.");
        }
        if (persists && a.has("ttlMs")) {
          throw bad("Use ttlMs or persist, not both.");
        }
        if (persists) {
          command = Cmd.PERSIST;
          p.put("persist", true);
        } else if (a.has("ttlMs")) {
          command = Cmd.PEXPIRE;
          long ttl = ttl(a.path("ttlMs"));
          p.put("ttlMs", ttl);
          args.add(utf8(Long.toString(ttl)));
        } else {
          throw bad("Pass ttlMs to set the key's expiration, or persist: true to remove it.");
        }
      }
      case "redis_lpop", "redis_rpop" -> {
        command = tool.equals("redis_lpop") ? Cmd.LPOP : Cmd.RPOP;
        JsonNode n = a.path("count");
        int count = 1;
        if (!n.isMissingNode() && !n.isNull()) {
          if (!n.isIntegralNumber() || !n.canConvertToInt() || n.asInt() < 1 || n.asInt() > MAX_POP) {
            throw bad("count is a whole number from 1 to 100.");
          }
          count = n.asInt();
        }
        items = count;
        p.put("count", count);
        args.add(utf8(Integer.toString(count)));
      }
      case "redis_incrby" -> {
        command = Cmd.INCRBY;
        JsonNode by = a.path("by");
        if (!by.isIntegralNumber() || !by.canConvertToLong()) {
          throw bad("by is a whole number from -9,223,372,036,854,775,808 to 9,223,372,036,854,775,807.");
        }
        p.put("by", by.asLong());
        args.add(utf8(Long.toString(by.asLong())));
      }
      case "redis_publish" -> {
        command = Cmd.PUBLISH;
        String message = string(a.path("message"), "message");
        String encoding = a.has("messageEncoding") ? string(a.path("messageEncoding"), "messageEncoding") : "utf8";
        byte[] bytes = decode(message, encoding, "message", "messageEncoding");
        if (bytes.length > s.maxValueBytes()) {
          throw bad("message must fit the connection's Max value size (" + s.maxValueBytes() + " bytes).");
        }
        args.add(bytes);
        p.put("message", message).put("messageEncoding", encoding);
      }
      case "redis_xadd" -> {
        command = Cmd.XADD;
        String id = a.has("id") ? string(a.path("id"), "id") : "*";
        if (!streamId(id)) {
          throw bad("id is * or <ms>-<seq>, two whole numbers greater than 0-0, like 1700000000000-0.");
        }
        p.put("id", id);
        if (a.has("maxLen")) {
          JsonNode max = a.path("maxLen");
          if (!max.isIntegralNumber() || !max.canConvertToLong() || max.asLong() < 1) {
            throw bad("maxLen is a whole number of at least 1.");
          }
          p.put("maxLen", max.asLong());
          args.add(utf8("MAXLEN"));
          args.add(utf8("~"));
          args.add(utf8(Long.toString(max.asLong())));
        }
        args.add(utf8(id));
        JsonNode fields = a.path("fields");
        if (!fields.isObject()) {
          throw bad("fields is an object of field names and string values.");
        }
        items = count(fields.size());
        for (var field : fields.properties()) {
          addValue(args, field.getKey(), s);
          addValue(args, string(field.getValue(), "fields values"), s);
        }
        p.set("fields", fields.deepCopy());
      }
      default -> throw bad("Unknown write tool: " + tool + ".");
    }
    if (total(args) > MAX_BYTES) {
      throw bad("A write may contain at most 1 MiB of key, fields and values.");
    }
    return new RedisWrite(command, key, List.copyOf(args), items, s.database(), p);
  }

  /** The tool whose request this is. */
  String tool() {
    return payload.path("tool").asString();
  }

  /** LPOP and RPOP return the values they remove. */
  boolean pops() {
    return command == Cmd.LPOP || command == Cmd.RPOP;
  }

  /** The line {@code classify} gives the change. */
  String reason() {
    return switch (command) {
      case DEL -> "Delete Redis keys.";
      case PEXPIRE, PERSIST -> "Change the expiration of a Redis key.";
      case RENAMENX -> "Rename a Redis key to an unused name.";
      case HDEL -> "Remove fields from a Redis hash.";
      case SREM -> "Remove members from a Redis set.";
      case ZREM -> "Remove members from a Redis sorted set.";
      case LPOP, RPOP -> "Remove and return values of a Redis list.";
      case INCRBY -> "Change a Redis counter.";
      case PUBLISH -> "Publish a message to a Redis channel.";
      case XADD -> "Append an entry to a Redis stream.";
      default -> "Write values to a Redis key.";
    };
  }

  /** What a reply lost after the command was sent leaves open, in the agent's words. */
  String unconfirmed() {
    return switch (command) {
      case RENAMENX -> "it may have renamed the key. Check both names before retrying.";
      case DEL -> "it may have deleted the keys. Read them before retrying.";
      case LPOP, RPOP -> "it may have removed values, which are then lost. Read the list before retrying.";
      case PUBLISH -> "it may have been delivered. Publishing it again may deliver it twice.";
      case XADD -> "it may have added the entry. Read the stream before retrying.";
      default -> "it may have been applied. Read the key before retrying.";
    };
  }

  void checkLimits(ExecContext ctx) throws ConnectorException {
    if (ctx.limits().maxRows() > 0 && items > ctx.limits().maxRows()) {
      throw ConnectorException.denied("This request exceeds the call's limit of " + ctx.limits().maxRows()
          + " elements. Send a smaller one; nothing was sent to Redis.");
    }
    if (ctx.limits().maxRequestBytes() > 0
        && payload.toString().getBytes(StandardCharsets.UTF_8).length > ctx.limits().maxRequestBytes()) {
      throw ConnectorException.denied("This request exceeds the call's request size limit. Nothing was sent to "
          + "Redis.");
    }
    if (ctx.cancelled()) {
      throw ConnectorException.timeout("The call was stopped before the command was sent.");
    }
  }

  String preview() {
    return command.wire() + " " + String.join(" ", arguments.stream().map(RedisValues::quote).toList());
  }

  /**
   * Bytes the reply keeps of each value it carries: for LPOP and RPOP a share of the answer, so that every value they
   * removed fits in it (at most the call's cell limit); everything for the other commands, whose replies are small.
   */
  int keep(Budget budget) {
    if (!pops()) {
      return -1;
    }
    long each = budget.bytes() / Math.max(1, items) - 2L * Budget.OVERHEAD;
    return Math.clamp(each, MIN_POP_BYTES, Math.max(MIN_POP_BYTES, budget.cellBytes()));
  }

  ToolResult result(Object reply, Budget budget) {
    ObjectNode out = JSON.objectNode().put("tool", tool());
    if (command == Cmd.PUBLISH) {
      out.put("channel", key.text());
    } else if (command != Cmd.DEL) {
      out.put("key", key.text());
    }
    out.put("database", database);
    if (key.base64()) {
      out.put("encoding", "base64");
    }
    String text = switch (command) {
      case RENAMENX -> {
        boolean renamed = Replies.integer(reply, 0) == 1;
        out.put("renamed", renamed).put("destination", payload.path("destination").asString());
        yield renamed ? "Key renamed." : "The destination already exists. Both keys were preserved.";
      }
      case SET -> {
        boolean applied = reply != null;
        out.put("applied", applied);
        yield applied ? "Value written." : "Condition not met; value unchanged.";
      }
      case LPUSH, RPUSH -> {
        long n = Replies.integer(reply, 0);
        out.put("length", n);
        yield "List length: " + n + ".";
      }
      case HSET, SADD, ZADD -> {
        long n = Replies.integer(reply, 0);
        out.put("added", n);
        yield "New entries added: " + n + ".";
      }
      case DEL -> {
        long n = Replies.integer(reply, 0);
        out.put("requested", items).put("deleted", n);
        yield n == items ? String.format(Locale.US, "Deleted %,d key%s.", n, n == 1 ? "" : "s")
            : String.format(Locale.US, "Deleted %,d of %,d keys; the others didn't exist.", n, items);
      }
      case PEXPIRE -> {
        boolean applied = Replies.integer(reply, 0) == 1;
        out.put("applied", applied);
        yield applied ? "Expiration set: the key expires in " + RedisText.ttl(payload.path("ttlMs").asLong()) + "."
            : "The key doesn't exist; nothing changed.";
      }
      case PERSIST -> {
        boolean applied = Replies.integer(reply, 0) == 1;
        out.put("applied", applied);
        yield applied ? "Expiration removed: the key is persistent."
            : "The key doesn't exist or had no expiration; nothing changed.";
      }
      case HDEL, SREM, ZREM -> {
        long n = Replies.integer(reply, 0);
        out.put("removed", n);
        yield (command == Cmd.HDEL ? "Fields removed: " : "Members removed: ") + n + ".";
      }
      case LPOP, RPOP -> popped(out, reply, budget);
      case INCRBY -> {
        long v = Replies.integer(reply, 0);
        if (v >= -MAX_SAFE_INTEGER && v <= MAX_SAFE_INTEGER) {
          out.put("value", v);
        } else {
          out.put("value", Long.toString(v));
        }
        yield "Value: " + v + ".";
      }
      case PUBLISH -> {
        long n = Replies.integer(reply, 0);
        out.put("receivers", n);
        yield String.format(Locale.US, "Received by %,d client%s.", n, n == 1 ? "" : "s");
      }
      case XADD -> {
        String id = Replies.text(reply);
        out.put("id", id);
        yield "Entry added: " + id + ".";
      }
      default -> throw new IllegalStateException("No result shape for " + command);
    };
    ToolResult result = ToolResult.json(out, text);
    return out.path("truncated").asBoolean(false) ? result.truncated("partial") : result;
  }

  /**
   * The values LPOP or RPOP removed, shaped as {@code redis_get} shapes list elements. All of them go into the answer,
   * since the list no longer holds them: each one is cut to the share {@link #keep} read, and to less still if the
   * answer would be too large (escaped or base64 text takes more room than its bytes).
   */
  private String popped(ObjectNode out, Object reply, Budget budget) {
    List<Object> values = reply instanceof List<?> ? Replies.list(reply) : reply == null ? List.of()
        : List.of(reply);
    int shown = keep(budget);
    boolean[] cut = new boolean[1];
    ArrayNode shaped = shape(values, shown, cut);
    long size = utf8(shaped.toString()).length;
    while (size > budget.bytes() && shown > MIN_POP_BYTES) {
      // Each value gives up its share of the excess (escaping only makes that count for more).
      long over = size - budget.bytes();
      shown = (int) Math.max(MIN_POP_BYTES, shown - over / values.size() - 1);
      cut = new boolean[1];
      shaped = shape(values, shown, cut);
      size = utf8(shaped.toString()).length;
    }
    out.set("values", shaped);
    out.put("popped", values.size()).put("truncated", cut[0]);
    String k = RedisValues.quote(key.bytes());
    StringBuilder text = new StringBuilder();
    if (values.isEmpty()) {
      text.append(k).append(" is empty or doesn't exist; nothing was removed.");
    } else {
      text.append(String.format(Locale.US, "Removed %,d value%s from the %s of %s; GateRook keeps no copy.",
          values.size(), values.size() == 1 ? "" : "s", command == Cmd.LPOP ? "head" : "tail", k))
          .append('\n').append(shaped);
    }
    if (cut[0]) {
      String note = String.format(Locale.US, "Values longer than %,d bytes are cut here and end with ‹truncated N "
          + "bytes›. %s removed them whole: the list no longer holds them, so the bytes left out can't be read again.",
          shown, command.wire());
      out.putArray("notes").add(note);
      text.append('\n').append(note);
    }
    return text.toString();
  }

  private static ArrayNode shape(List<Object> values, int bytes, boolean[] cut) {
    ArrayNode shaped = JSON.arrayNode();
    for (Object v : values) {
      shaped.add(RedisValues.element(v, bytes, cut));
    }
    return shaped;
  }

  /** {@code *}, or {@code <ms>-<seq>}: two unsigned 64-bit decimals, together greater than {@code 0-0}. */
  static boolean streamId(String id) {
    if (id.equals("*")) {
      return true;
    }
    int dash = id.indexOf('-');
    if (dash < 1 || dash > 20 || id.length() - dash - 1 < 1 || id.length() - dash - 1 > 20) {
      return false;
    }
    String ms = id.substring(0, dash);
    String seq = id.substring(dash + 1);
    if (!ms.chars().allMatch(c -> c >= '0' && c <= '9') || !seq.chars().allMatch(c -> c >= '0' && c <= '9')) {
      return false;
    }
    try {
      return Long.parseUnsignedLong(ms) != 0 || Long.parseUnsignedLong(seq) != 0;
    } catch (NumberFormatException e) {
      return false;
    }
  }

  /** DEL's keys: 1 to 1,000, each allowed by the connection's key lists; one refused key refuses the whole call. */
  private static List<Key> keys(JsonNode a, ConnectionConfig cfg, RedisSettings s) throws Refusal {
    JsonNode names = a.path("keys");
    if (!names.isArray() || names.isEmpty() || names.size() > MAX_ITEMS) {
      throw bad("keys is an array of 1 to 1,000 key names.");
    }
    boolean base64 = RedisRequest.base64(a);
    List<Key> out = new ArrayList<>(names.size());
    long bytes = 0;
    for (int i = 0; i < names.size(); i++) {
      JsonNode n = names.get(i);
      String text = n.isString() ? n.asString() : null;
      if (text == null || text.isEmpty() || text.length() > RedisRequest.MAX_NAME) {
        throw bad("keys[" + i + "] is a key name of 1 to 1,024 characters.");
      }
      Key k = RedisRequest.name(text, "keys[" + i + "]", base64, cfg, s, "delete");
      bytes += k.bytes().length;
      if (bytes > MAX_BYTES) {
        throw bad("A deletion may name at most 1 MiB of keys.");
      }
      out.add(k);
    }
    return out;
  }

  /** PUBLISH's channel: held to the connection's key lists as a key is. */
  private static Key channel(JsonNode a, ConnectionConfig cfg, RedisSettings s) throws Refusal {
    String text = a.path("channel").isString() ? a.path("channel").asString() : null;
    if (text == null || text.isEmpty() || text.length() > RedisRequest.MAX_NAME) {
      throw bad("channel is 1 to 1,024 characters.");
    }
    return RedisRequest.name(text, "channel", RedisRequest.base64(a), cfg, s, "publish to");
  }

  /** What the agent wants to do with the key, for a refusal: "doesn't let agents write …". */
  private static String verb(String tool) {
    return switch (tool) {
      case "redis_set", "redis_hset", "redis_lpush", "redis_rpush", "redis_sadd", "redis_zadd", "redis_incrby",
          "redis_xadd" -> "write";
      default -> "change";
    };
  }

  /** {@code field}: an array of 1 to 1,000 strings, each within the connection's Max value size, as arguments. */
  private static int strings(JsonNode a, String field, List<byte[]> args, ObjectNode p, RedisSettings s)
      throws Refusal {
    JsonNode values = a.path(field);
    if (!values.isArray()) {
      throw bad(field + " is an array of strings.");
    }
    int items = count(values.size());
    for (JsonNode value : values) {
      addValue(args, string(value, field + " entries"), s);
    }
    p.set(field, values.deepCopy());
    return items;
  }

  private static long ttl(JsonNode ttl) throws Refusal {
    if (!ttl.isIntegralNumber() || !ttl.canConvertToLong() || ttl.asLong() < 1 || ttl.asLong() > MAX_TTL_MS) {
      throw bad("ttlMs is a whole number from 1 to 2,147,483,647,000 milliseconds.");
    }
    return ttl.asLong();
  }

  private static byte[] decode(String text, String encoding, String field, String encodingField) throws Refusal {
    if (encoding.equals("base64")) {
      try {
        return Base64.getDecoder().decode(text);
      } catch (IllegalArgumentException e) {
        throw bad(field + " isn't base64, but " + encodingField + " says it is.");
      }
    }
    if (encoding.equals("utf8")) {
      return utf8(text);
    }
    throw bad(encodingField + " is utf8 or base64.");
  }

  private static int count(int count) throws Refusal {
    if (count < 1 || count > MAX_ITEMS) {
      throw bad("A write requires 1 to 1,000 elements.");
    }
    return count;
  }

  private static String string(JsonNode n, String field) throws Refusal {
    if (!n.isString() || n.asString().length() > MAX_BYTES * 2) {
      throw bad(field + " must be a string of at most 2 Mi characters.");
    }
    return n.asString();
  }

  private static void addValue(List<byte[]> args, String value, RedisSettings s) throws Refusal {
    byte[] bytes = utf8(value);
    valueSize(bytes, s);
    args.add(bytes);
    if (total(args) > MAX_BYTES) {
      throw bad("A write may contain at most 1 MiB of key, fields and values.");
    }
  }

  private static void valueSize(byte[] bytes, RedisSettings s) throws Refusal {
    if (bytes.length > s.maxValueBytes()) {
      throw bad("Each value or hash field must fit the connection's Max value size (" + s.maxValueBytes() + " bytes).");
    }
  }

  private static long total(List<byte[]> args) {
    return args.stream().mapToLong(b -> b.length).sum();
  }

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static Refusal bad(String message) {
    return new Refusal("bad-argument", message, null);
  }
}
