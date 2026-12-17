package com.gaterook.connectors.redis;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import redis.clients.jedis.exceptions.JedisDataException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Read-only RedisJSON, Search and Streams commands with fixed argument shapes. */
record RedisInspection(String tool, Cmd command, int database, int limit, ObjectNode payload, List<Object> args)
    implements RedisRequest {
  static final int MAX_ROWS = 100;
  private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
  private static final JsonMapper MAPPER = JsonMapper.builder().build();
  private static final Pattern JSON_PATH = Pattern.compile("\\$(?:\\.[a-zA-Z_][a-zA-Z0-9_]{0,63}|\\[[0-9]{1,6}\\]){0,16}");
  private static final Pattern INDEX = Pattern.compile("[a-zA-Z0-9_:.\\-]{1,128}");
  private static final Pattern QUERY = Pattern.compile("(?:\\*|[a-zA-Z0-9]{1,48}(?: [a-zA-Z0-9]{1,48}){0,9})");
  private static final Pattern SERVER = Pattern.compile("(?m)^redis_version:([0-9]{1,3})\\.");
  private static final Set<String> COMMON = Set.of("connection", "database", "tool");

  static boolean path(String value) { return value.length() <= 256 && JSON_PATH.matcher(value).matches(); }
  static boolean index(String value) { return INDEX.matcher(value).matches(); }

  static RedisInspection parse(String tool, JsonNode a, ConnectionConfig cfg, RedisSettings s) throws RedisRequest.Refusal {
    var p = JSON.objectNode().put("tool", tool).put("database", s.database());
    List<Object> args = new ArrayList<>();
    Set<String> fields;
    Cmd cmd;
    int limit = 1;
    if (tool.equals("redis_search") || tool.equals("redis_search_info")) {
      if (s.database() != 0) throw bad("Redis Search indexes require database 0.");
      String index = a.path("index").asString("");
      if (!index(index)) throw bad("index must be a simple index name of up to 128 characters.");
      args.add(index);
      p.put("index", index);
      if (tool.equals("redis_search_info")) {
        cmd = Cmd.FT_INFO;
        fields = Set.of("index");
        limit = MAX_ROWS;
      } else {
        cmd = Cmd.FT_SEARCH;
        fields = Set.of("index", "query", "keys", "limit");
        String query = a.path("query").asString("");
        if (!QUERY.matcher(query).matches()) throw bad("Use * or up to ten alphanumeric search terms.");
        p.put("query", query);
        args.addAll(List.of(query, "NOCONTENT", "VERBATIM"));
        if (a.has("keys")) {
          var keys = a.path("keys");
          if (!keys.isArray() || keys.isEmpty() || keys.size() > 50) throw bad("Supply 1 to 50 document keys.");
          var stored = p.putArray("keys");
          args.add("INKEYS");
          args.add(keys.size());
          for (JsonNode k : keys) {
            String text = k.asString("");
            if (!k.isString() || text.isEmpty() || text.length() > MAX_NAME) throw bad("Invalid document key.");
            args.add(RedisRequest.name(text, "keys", false, cfg, s, "search").bytes());
            stored.add(text);
          }
        } else if (s.filtersKeys()) {
          throw new Refusal("key-not-allowed", "Supply permitted document keys for search on this connection.", null);
        }
        limit = limit(a, p);
      }
    } else {
      var key = RedisRequest.key(a, cfg, s, "inspect");
      p.put("key", key.text());
      if (key.base64()) p.put("encoding", "base64");
      switch (tool) {
        case "redis_json_get" -> {
          cmd = Cmd.JSON_GET;
          fields = Set.of("key", "encoding", "path");
          String path = a.has("path") ? a.path("path").asString("") : "$";
          if (!path(path)) throw bad("Use $ followed by named fields or numeric array indices.");
          p.put("path", path);
          args.addAll(List.of(key.bytes(), path));
        }
        case "redis_stream_groups" -> {
          cmd = Cmd.XINFO;
          fields = Set.of("key", "encoding", "limit");
          limit = limit(a, p);
          args.addAll(List.of("GROUPS", key.bytes()));
        }
        case "redis_stream_pending" -> {
          cmd = Cmd.XPENDING;
          fields = Set.of("key", "encoding", "group", "limit");
          String group = a.path("group").asString("");
          if (!index(group)) throw bad("Supply a stream group name of up to 128 letters, digits, _, :, . or -.");
          p.put("group", group);
          limit = limit(a, p);
          args.addAll(List.of(key.bytes(), group, "-", "+"));
        }
        default -> throw bad("Unknown inspection tool.");
      }
    }
    for (String field : a.propertyNames()) {
      if (!COMMON.contains(field) && !fields.contains(field)) throw bad("Unknown inspection argument " + field + ".");
    }
    return new RedisInspection(tool, cmd, s.database(), limit, p, List.copyOf(args));
  }

  private static Refusal bad(String message) { return new Refusal("bad-argument", message, null); }

  private static int limit(JsonNode a, ObjectNode p) throws Refusal {
    JsonNode n = a.get("limit");
    if (n != null && (!n.isIntegralNumber() || !n.canConvertToInt() || n.asInt() < 1 || n.asInt() > MAX_ROWS)) {
      throw bad("limit must be a whole number between 1 and 100.");
    }
    int value = n == null ? 20 : n.asInt();
    p.put("limit", value);
    return value;
  }

  private List<Object> wire(int count) {
    var words = new ArrayList<>(args);
    if (command == Cmd.FT_SEARCH) words.addAll(List.of("LIMIT", 0, count, "TIMEOUT", 500, "DIALECT", 2));
    if (command == Cmd.XPENDING) words.add(count);
    return words;
  }

  static boolean searchShape(List<String> words) {
    int n = words.size();
    int tail = n - 7;
    if (tail < 5 || !index(words.get(1)) || !QUERY.matcher(words.get(2)).matches()
        || !words.get(3).equals("NOCONTENT") || !words.get(4).equals("VERBATIM")
        || !words.subList(tail, tail + 2).equals(List.of("LIMIT", "0"))
        || !words.subList(n - 4, n).equals(List.of("TIMEOUT", "500", "DIALECT", "2"))) return false;
    try {
      int count = Integer.parseInt(words.get(tail + 2));
      return count >= 1 && count <= MAX_ROWS && (tail == 5 || tail >= 8 && tail <= 57
          && words.get(5).equals("INKEYS") && Integer.toString(tail - 7).equals(words.get(6)));
    } catch (NumberFormatException e) {
      return false;
    }
  }

  String preview() {
    StringBuilder line = new StringBuilder(command.wire());
    for (Object v : wire(limit)) line.append(' ').append(v instanceof byte[] b
        ? RedisValues.quote(b) : RedisValues.quote(v.toString()));
    return line.toString();
  }

  ToolResult read(RedisSession session, Budget budget) throws ConnectorException {
    int max = (int) Math.min(1_048_576, budget.bytes());
    int count = Math.min(limit, budget.elements());
    if (command == Cmd.FT_INFO || command == Cmd.FT_SEARCH) requireSearchVersion(session);
    if (command == Cmd.JSON_GET) {
      Object usage = session.call(Cmd.MEMORY, "USAGE", args.getFirst());
      if (usage != null && (!(usage instanceof Long bytes) || bytes > Math.min(max, session.settings().maxValueBytes()))) {
        throw ConnectorException.resourceError("The JSON document exceeds the configured read budget.", null);
      }
    }
    Object response;
    try {
      response = session.inspect(max, command == Cmd.JSON_GET ? max : Math.min(4096, budget.cellBytes()),
          command, wire(count).toArray());
    } catch (JedisDataException e) {
      if (command != Cmd.FT_INFO && command != Cmd.FT_SEARCH) throw e;
      // Search can echo private prefixes or index statistics in errors.
      throw ConnectorException.resourceError("Redis Search refused this index or query. Check its name, module and permissions.", null);
    }
    var out = JSON.objectNode().put("database", database);
    switch (command) {
      case JSON_GET -> {
        if (response == null) out.putNull("value");
        else {
          var data = Replies.bytes(response);
          if (data == null || data.length > session.settings().maxValueBytes()) throw tooLarge();
          try {
            out.set("value", MAPPER.readTree(data));
          } catch (JacksonException e) {
            throw ConnectorException.resourceError("RedisJSON returned invalid or excessively nested JSON.", null);
          }
        }
      }
      case FT_INFO -> indexInfo(session.settings(), response, out, count);
      case FT_SEARCH -> searchKeys(session.settings(), response, out);
      case XINFO -> groups(response, out, count);
      case XPENDING -> pending(response, out);
      default -> throw new IllegalStateException("Unknown Redis inspection.");
    }
    if (out.toString().getBytes(StandardCharsets.UTF_8).length > max) throw tooLarge();
    return ToolResult.json(out, out.toString());
  }

  private static ConnectorException tooLarge() {
    return ConnectorException.resourceError("The Redis response exceeds the configured inspection budget.", null);
  }

  private static void requireSearchVersion(RedisSession session) throws ConnectorException {
    Object reply = session.state(16384, Cmd.INFO, "server");
    byte[] data = Replies.bytes(reply);
    if (data != null) {
      var m = SERVER.matcher(new String(data, StandardCharsets.US_ASCII));
      if (m.find() && Integer.parseInt(m.group(1)) >= 8) return;
    }
    throw ConnectorException.denied("Redis Search requires Redis 8 or newer with native index ACL checks and INFO server permission.");
  }

  private void indexInfo(RedisSettings settings, Object reply, ObjectNode out, int count) throws ConnectorException {
    var info = Replies.pairs(reply);
    var definition = Replies.pairs(info.get("index_definition"));
    if (settings.filtersKeys()) {
      var prefixes = Replies.list(definition.get("prefixes"));
      if (prefixes.isEmpty()) throw deniedIndex();
      for (var raw : prefixes) {
        byte[] bytes = Replies.bytes(raw);
        if (bytes == null || !covered(settings, RedisValues.utf8(bytes).orElse(null))) throw deniedIndex();
      }
    }
    out.put("index", payload.path("index").asString()).put("documents", Replies.integer(info.get("num_docs"), 0));
    var attrs = out.putArray("fields");
    var all = Replies.list(info.get("attributes"));
    for (var item : all.subList(0, Math.min(count, all.size()))) {
      var attr = Replies.pairs(item);
      var field = attrs.addObject();
      text(field, "name", attr.get("attribute"));
      text(field, "type", attr.get("type"));
    }
    out.put("truncated", all.size() > count);
  }

  private static ConnectorException deniedIndex() {
    return ConnectorException.denied("The index prefixes are outside this connection's verifiable key scope.");
  }

  // All keys starting with the prefix must be allowed. More complex policy globs cannot prove that inclusion.
  static boolean covered(RedisSettings settings, String prefix) {
    if (prefix == null) return false;
    boolean allowed = settings.keyAllowlist().isEmpty() || settings.keyAllowlist().stream().map(RedisGlob::pattern)
        .filter(p -> p.matches("[A-Za-z0-9_:./-]*\\*")).anyMatch(p -> prefix.startsWith(p.substring(0, p.length() - 1)));
    if (!allowed) return false;
    for (RedisGlob denied : settings.keyDenylist()) {
      String p = denied.pattern();
      int end = 0;
      while (end < p.length() && "*?[\\".indexOf(p.charAt(end)) < 0) end++;
      String literal = p.substring(0, end);
      if (literal.startsWith(prefix) || prefix.startsWith(literal) && end < p.length()) return false;
    }
    return true;
  }

  private void searchKeys(RedisSettings settings, Object reply, ObjectNode out) throws ConnectorException {
    var raw = Replies.list(reply);
    var keys = out.putArray("keys");
    for (int i = 1; i < raw.size(); i++) {
      byte[] bytes = Replies.bytes(raw.get(i));
      if (bytes == null) throw tooLarge();
      if (!settings.keyAllowed(bytes)) throw deniedIndex();
      if (payload.has("keys") && args.stream().filter(byte[].class::isInstance).map(byte[].class::cast)
          .noneMatch(key -> Arrays.equals(key, bytes))) throw deniedIndex();
      keys.add(RedisValues.value(bytes));
    }
    // A global match count on a scoped search could include keys outside the configured filters.
    if (!settings.filtersKeys() && !raw.isEmpty()) out.put("matches", Replies.integer(raw.getFirst(), 0));
  }

  private static void groups(Object response, ObjectNode out, int count) {
    var rows = Replies.list(response);
    var groups = out.putArray("groups");
    for (Object item : rows.subList(0, Math.min(rows.size(), count))) {
      var data = Replies.pairs(item);
      var row = groups.addObject();
      text(row, "name", data.get("name"));
      text(row, "lastDeliveredId", data.get("last-delivered-id"));
      for (String field : List.of("consumers", "pending", "lag")) {
        if (data.get(field) instanceof Long n) row.put(field, n);
      }
    }
    out.put("truncated", rows.size() > count);
  }

  private static void pending(Object response, ObjectNode out) {
    ArrayNode entries = out.putArray("entries");
    for (Object item : Replies.list(response)) {
      var row = Replies.list(item);
      if (row.size() != 4) continue;
      var entry = entries.addObject();
      text(entry, "id", row.get(0));
      text(entry, "consumer", row.get(1));
      entry.put("idleMs", Replies.integer(row.get(2), 0)).put("deliveries", Replies.integer(row.get(3), 0));
    }
  }

  private static void text(ObjectNode row, String field, Object raw) {
    if (raw instanceof byte[] b) row.set(field, RedisValues.value(b));
  }
}
