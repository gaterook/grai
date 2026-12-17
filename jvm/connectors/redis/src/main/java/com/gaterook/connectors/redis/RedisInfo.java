package com.gaterook.connectors.redis;

import com.gaterook.connector.api.ConnectorException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import redis.clients.jedis.exceptions.JedisAccessControlException;
import redis.clients.jedis.exceptions.JedisDataException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code redis_info}: {@code INFO <section>} for each section asked for, one at a time (Redis 6 takes one section per
 * call), then {@code DBSIZE} of the call's database, through an executor mode of their own
 * ({@link RedisCommandExecutor.Mode#STATE}). Each section becomes an object of its fields: whole numbers and decimals
 * as numbers (whole numbers past ±(2⁵³−1) as text), {@code name=value,…} lists such as {@code db0:keys=3,expires=0}
 * as objects, and other values as {@code redis_get} shows a value — UTF-8 text or {@code {"$base64": …}}, cut at the
 * call's cell limit.
 *
 * <p>The sections are the ones without other callers' data: no {@code CLIENT LIST}, {@code CONFIG GET} or
 * {@code SLOWLOG}, which carry client addresses, credentials and other callers' command arguments. {@code keyspace}
 * lists only the databases the connection selects, and {@code replication} leaves out the addresses of the primary and
 * of its replicas. {@code DBSIZE} counts every key of the database, as {@code describe_connection} does, including the
 * keys the connection's key lists hide.
 */
final class RedisInfo {

  /** The sections redis_info reads, in INFO's own order. */
  static final List<String> SECTIONS = List.of("server", "clients", "memory", "persistence", "stats", "replication",
      "cpu", "keyspace");
  /** Without {@code sections}: a small picture of the server. */
  static final List<String> DEFAULT = List.of("server", "clients", "memory", "keyspace");
  /** INFO of one section is a few kilobytes; of a longer one only this much is read. */
  static final int MAX_SECTION_BYTES = 64 * 1024;

  private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
  private static final Pattern WHOLE = Pattern.compile("-?(0|[1-9][0-9]{0,18})");
  private static final Pattern DECIMAL = Pattern.compile("-?(0|[1-9][0-9]{0,30})\\.[0-9]{1,30}");
  private static final Pattern DATABASE = Pattern.compile("db([0-9]{1,4})");
  private static final Pattern REPLICA = Pattern.compile("slave[0-9]+");
  private static final Pattern LIST_NAME = Pattern.compile("[A-Za-z0-9_]+");

  private RedisInfo() {}

  static ObjectNode read(RedisSession s, RedisRequest.Info r, Budget budget) throws ConnectorException {
    long t0 = System.nanoTime();
    RedisSettings settings = s.settings();
    Set<Integer> databases = settings.databases().isEmpty() ? Set.of(settings.database())
        : Set.copyOf(settings.databases());
    ObjectNode out = JSON.objectNode();
    out.put("database", r.database());
    ObjectNode sections = out.putObject("sections");
    List<String> notes = new ArrayList<>();
    boolean[] cut = new boolean[1];
    for (String section : r.sections()) {
      Object reply;
      try {
        reply = s.state(MAX_SECTION_BYTES, Cmd.INFO, section);
      } catch (JedisAccessControlException e) {
        throw refused(e, settings);
      } catch (JedisDataException e) {
        throw failed(e, settings);
      }
      byte[] text = Replies.head(reply);
      boolean partial = reply instanceof BoundedConnection.Cut;
      if (partial) {
        notes.add(String.format(Locale.US, "INFO %s is longer than %,d bytes; only its first lines are read.",
            section, MAX_SECTION_BYTES));
      }
      sections.set(section, section(section, text == null ? new byte[0] : text, partial, databases,
          budget.cellBytes(), cut));
    }
    try {
      Object keys = s.state(-1, Cmd.DBSIZE);
      if (keys instanceof Long n) {
        out.put("keys", n);
      } else {
        out.putNull("keys");
      }
    } catch (JedisDataException e) {
      // A user may run INFO and not DBSIZE: the count is left out, the sections still answer.
      out.putNull("keys");
      notes.add("DBSIZE isn't allowed for " + settings.userOrDefault() + ", so the key count is left out.");
    }
    if (cut[0]) {
      out.put("truncated", true);
      notes.add("Values longer than " + budget.cellBytes() + " bytes are cut and end with ‹truncated N bytes›.");
    }
    if (!notes.isEmpty()) {
      ArrayNode n = out.putArray("notes");
      notes.forEach(n::add);
    }
    out.put("elapsedMs", (System.nanoTime() - t0) / 1_000_000);
    return out;
  }

  /**
   * One section's {@code field:value} lines as an object, without its {@code # Title} line. {@code partial}: the reply
   * was cut, so its last line may be too and is left out. {@code keyspace} keeps the lines of {@code databases} only;
   * {@code replication} leaves out {@code master_host} and each replica's {@code ip}.
   */
  static ObjectNode section(String section, byte[] reply, boolean partial, Set<Integer> databases, int cellBytes,
      boolean[] cut) {
    ObjectNode out = JSON.objectNode();
    // One char per byte: the bytes of a value go to RedisValues unchanged.
    String text = new String(reply, StandardCharsets.ISO_8859_1);
    if (partial) {
      int end = text.lastIndexOf('\n');
      text = end < 0 ? "" : text.substring(0, end + 1);
    }
    for (String line : text.split("\r?\n")) {
      int colon = line.indexOf(':');
      if (line.startsWith("#") || colon <= 0) {
        continue;
      }
      String field = line.substring(0, colon);
      String value = line.substring(colon + 1);
      if (section.equals("keyspace") && !selected(field, databases)) {
        continue;
      }
      boolean replica = section.equals("replication") && REPLICA.matcher(field).matches();
      if (section.equals("replication") && field.equals("master_host")) {
        continue;
      }
      ObjectNode list = list(value, cellBytes, cut);
      if (replica) {
        if (list == null) {
          // A replica's line that isn't a list could still name its address.
          continue;
        }
        list.remove("ip");
      }
      out.set(RedisValues.field(bytes(field)), list != null ? list : scalar(value, cellBytes, cut));
    }
    return out;
  }

  /** {@code keys=3,expires=0,avg_ttl=0} as an object; {@code null} unless every part is a distinct {@code name=}. */
  private static ObjectNode list(String value, int cellBytes, boolean[] cut) {
    if (value.indexOf('=') < 0) {
      return null;
    }
    ObjectNode out = JSON.objectNode();
    Set<String> names = new HashSet<>();
    for (String part : value.split(",", -1)) {
      int eq = part.indexOf('=');
      if (eq < 1 || part.indexOf('=', eq + 1) >= 0) {
        return null;
      }
      String name = part.substring(0, eq);
      if (!LIST_NAME.matcher(name).matches() || !names.add(name)) {
        return null;
      }
      out.set(name, scalar(part.substring(eq + 1), cellBytes, cut));
    }
    return out;
  }

  /** A number when the text is one JavaScript keeps exact enough; else the value as {@code redis_get} shows one. */
  static JsonNode scalar(String value, int cellBytes, boolean[] cut) {
    if (WHOLE.matcher(value).matches()) {
      try {
        long n = Long.parseLong(value);
        if (n >= -RedisWrite.MAX_SAFE_INTEGER && n <= RedisWrite.MAX_SAFE_INTEGER) {
          return JSON.numberNode(n);
        }
      } catch (NumberFormatException e) {
        // Past 64 bits: kept as the server wrote it.
      }
      return JSON.stringNode(value);
    }
    if (DECIMAL.matcher(value).matches()) {
      double d = Double.parseDouble(value);
      if (Double.isFinite(d)) {
        return JSON.numberNode(d);
      }
    }
    return RedisValues.element(bytes(value), cellBytes, cut);
  }

  private static boolean selected(String field, Set<Integer> databases) {
    Matcher m = DATABASE.matcher(field);
    return !m.matches() || databases.contains(Integer.parseInt(m.group(1)));
  }

  /** The bytes of text made with ISO-8859-1, one char per byte. */
  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.ISO_8859_1);
  }

  /** INFO refused to the user (ACL): what to change, or where else the basics are. */
  private static ConnectorException refused(JedisAccessControlException e, RedisSettings s) {
    String m = e.getMessage() == null ? "" : e.getMessage();
    if (!m.startsWith("NOPERM")) {
      return RedisErrors.call(e, s);
    }
    return ConnectorException.resourceError("The user " + s.userOrDefault() + " may not run INFO on " + s.hostPort()
        + ". Redis counts INFO among the @dangerous commands, which read-only users usually leave out: the person can "
        + "allow +info for this user. describe_connection shows the server's version and key count meanwhile.", e);
  }

  private static ConnectorException failed(JedisDataException e, RedisSettings s) {
    String m = e.getMessage() == null ? "" : e.getMessage();
    if (m.startsWith("ERR unknown command")) {
      return ConnectorException.resourceError(s.hostPort() + " doesn't run INFO: managed services may rename or turn "
          + "it off. describe_connection shows the server's version and key count.", e);
    }
    return RedisErrors.call(e, s);
  }
}
