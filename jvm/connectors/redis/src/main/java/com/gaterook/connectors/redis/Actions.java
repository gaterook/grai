package com.gaterook.connectors.redis;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connectors.ssh.SshTunnels;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The exact action of a call, for a person who approves a Redis change or set a read to Approval (report 05 §3.6):
 * the commands as they go to the server, keys quoted the way {@code redis-cli} prints them — one spelling per byte, so
 * nothing invisible or look-alike hides in a key. The payload is the canonical request, which is what runs after the
 * approval.
 */
final class Actions {

  private Actions() {}

  static ActionPreview preview(RedisRequest r, RedisSettings s, ConnectionConfig cfg) {
    String target = cfg.name() + " · " + s.hostPort() + "/" + s.database() + SshTunnels.via(cfg);
    return switch (r) {
      case RedisRequest.Get g -> get(g, s, cfg, target);
      case RedisRequest.Scan sc -> scan(sc, cfg, target);
      case RedisRequest.Info i -> info(i, cfg, target);
      case RedisInspection inspection -> ActionPreview.of(ActionPreview.Kind.COMMAND, "text", inspection.preview(),
          target, inspection.tool() + " on " + cfg.name()).withPayload(inspection.payload());
      case RedisWrite w -> write(w, cfg, target);
    };
  }

  /**
   * A change: its wire command, what it acts on, and what the person should know beyond the command — that deleted
   * keys and popped values are kept nowhere, that a trimmed stream loses its oldest entries, that a channel belongs to
   * the whole server.
   */
  private static ActionPreview write(RedisWrite w, ConnectionConfig cfg, String target) {
    String k = RedisValues.quote(w.key().bytes());
    int n = w.items();
    String subject = w.command() == Cmd.DEL && n > 1 ? k + String.format(Locale.US, " and %,d more", n - 1) : k;
    List<ActionPreview.Field> fields = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    String end = w.command() == Cmd.LPOP ? "head" : "tail";
    switch (w.command()) {
      case RENAMENX -> {
        fields.add(new ActionPreview.Field("Source key", k));
        fields.add(new ActionPreview.Field("Destination key", RedisValues.quote(w.arguments().get(1))));
      }
      case DEL -> {
        fields.add(new ActionPreview.Field("Keys", String.format(Locale.US, "%,d", n)));
        // Nothing is read before the approval, so the text can't know which of the keys exist.
        warnings.add(n == 1 ? "DEL deletes " + k + " and its value, if it exists. GateRook keeps no copy to restore "
            + "it from." : String.format(Locale.US, "DEL deletes those of these %,d keys that exist, and their values. "
            + "GateRook keeps no copy to restore them from.", n));
      }
      case PEXPIRE -> fields.addAll(List.of(new ActionPreview.Field("Key", k), new ActionPreview.Field("Expires in",
          String.format(Locale.US, "%,d ms", w.payload().path("ttlMs").asLong()))));
      case PERSIST -> fields.addAll(List.of(new ActionPreview.Field("Key", k),
          new ActionPreview.Field("Expiration", "removed")));
      case HDEL -> fields.addAll(List.of(new ActionPreview.Field("Key", k), new ActionPreview.Field("Fields",
          String.format(Locale.US, "%,d", n))));
      case SREM, ZREM -> fields.addAll(List.of(new ActionPreview.Field("Key", k), new ActionPreview.Field("Members",
          String.format(Locale.US, "%,d", n))));
      case LPOP, RPOP -> {
        fields.addAll(List.of(new ActionPreview.Field("Key", k), new ActionPreview.Field("Removes",
            String.format(Locale.US, "up to %,d value%s from the %s", n, n == 1 ? "" : "s", end))));
        warnings.add(String.format(Locale.US, "%s removes up to %,d value%s from the %s of %s. They come back in the "
            + "answer only, cut where they don't fit it, and are kept nowhere else: once removed, they are gone.",
            w.command().wire(), n, n == 1 ? "" : "s", end, k));
      }
      case INCRBY -> fields.addAll(List.of(new ActionPreview.Field("Key", k),
          new ActionPreview.Field("By", Long.toString(w.payload().path("by").asLong()))));
      case PUBLISH -> {
        fields.addAll(List.of(new ActionPreview.Field("Channel", k), new ActionPreview.Field("Message",
            String.format(Locale.US, "%,d bytes", w.arguments().get(1).length))));
        warnings.add("A Redis channel belongs to the whole server, not to a database: every subscriber of " + k
            + " receives this message.");
      }
      case XADD -> {
        fields.addAll(List.of(new ActionPreview.Field("Key", k),
            new ActionPreview.Field("ID", w.payload().path("id").asString()),
            new ActionPreview.Field("Fields", String.format(Locale.US, "%,d", n))));
        if (w.payload().has("maxLen")) {
          long max = w.payload().path("maxLen").asLong();
          fields.add(new ActionPreview.Field("Trim", String.format(Locale.US, "MAXLEN ~ %,d", max)));
          warnings.add(String.format(Locale.US, "MAXLEN ~ %,d may trim the oldest entries of %s down to about %,d. "
              + "Trimmed entries are gone; GateRook keeps no copy.", max, k, max));
        }
      }
      default -> fields.addAll(List.of(new ActionPreview.Field("Key", k),
          new ActionPreview.Field("Elements", Integer.toString(n))));
    }
    String facet = w.command() == Cmd.PUBLISH ? "redis.channel" : "redis.key";
    ActionPreview p = ActionPreview.of(ActionPreview.Kind.COMMAND, "text", w.preview(), target,
        shorten(w.tool() + " " + subject + " · " + cfg.name() + " (" + cfg.env().id() + ")"))
        .withFields(fields)
        .withFacets(Map.of(facet, RedisReads.display(w.key().bytes())))
        .withPayload(w.payload());
    return warnings.isEmpty() ? p : p.withWarnings(warnings);
  }

  private static ActionPreview info(RedisRequest.Info i, ConnectionConfig cfg, String target) {
    List<String> lines = new ArrayList<>();
    i.sections().forEach(section -> lines.add("INFO " + section));
    lines.add("DBSIZE");
    String summary = shorten("redis_info " + String.join(", ", i.sections()) + " · " + cfg.name() + " ("
        + cfg.env().id() + ")");
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "text", String.join("\n", lines), target, summary)
        .withFields(List.of(new ActionPreview.Field("Sections", String.join(", ", i.sections()))))
        .withPayload(i.payload());
  }

  private static ActionPreview get(RedisRequest.Get g, RedisSettings s, ConnectionConfig cfg, String target) {
    String k = RedisValues.quote(g.key());
    int n = g.limit();
    String from = g.cursor() == null ? "0" : "<cursor>";
    String offset = g.cursor() == null ? "0" : "<cursor>";
    List<String> lines = new ArrayList<>(List.of(
        "TYPE " + k,
        "PTTL " + k,
        "MEMORY USAGE " + k,
        "then one read for its type:",
        "  string  STRLEN " + k + "; GET " + k + " (GETRANGE " + k + " 0 " + (s.maxValueBytes() - 1)
            + " when it is longer)",
        "  hash    HLEN " + k + "; HSCAN " + k + " " + from + " COUNT " + n,
        "  list    LLEN " + k + "; LRANGE " + k + " " + offset + " " + (g.cursor() == null ? n - 1 : "<cursor+" + (n - 1)
            + ">"),
        "  set     SCARD " + k + "; SSCAN " + k + " " + from + " COUNT " + n,
        "  zset    ZCARD " + k + "; ZRANGE " + k + " " + offset + " " + (g.cursor() == null ? n - 1 : "<cursor+"
            + (n - 1) + ">") + " WITHSCORES",
        "  stream  XLEN " + k + "; XREVRANGE " + k + " " + (g.cursor() == null ? "+" : "<cursor>") + " - COUNT " + n));
    String summary = shorten("redis_get " + k + " · " + cfg.name() + " (" + cfg.env().id() + ")");
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "text", String.join("\n", lines), target, summary)
        .withFields(List.of(new ActionPreview.Field("Key", k),
            new ActionPreview.Field("At most", String.format(Locale.US, "%,d elements (the row limit may lower it)",
                n))))
        .withFacets(Map.of("redis.key", RedisReads.display(g.key())))
        .withPayload(g.payload());
  }

  private static ActionPreview scan(RedisRequest.Scan sc, ConnectionConfig cfg, String target) {
    StringBuilder first = new StringBuilder("SCAN ").append(sc.cursor() == null ? "0" : "<cursor>");
    if (!sc.pattern().equals("*")) {
      first.append(" MATCH ").append(RedisValues.quote(sc.pattern()));
    }
    first.append(" COUNT ").append(Math.clamp(sc.count(), 10, 1_000));
    if (sc.type() != null) {
      first.append(" TYPE ").append(sc.type());
    }
    List<String> lines = new ArrayList<>(List.of(first.toString(),
        String.format(Locale.US, "again with the returned cursor until %,d keys, the end, %d rounds or %d s",
            sc.count(), ScanLoop.MAX_ITERATIONS, ScanLoop.SCAN_BUDGET.toSeconds())));
    if (sc.details()) {
      lines.add("then TYPE and PTTL of each key returned");
    }
    String summary = shorten("redis_scan " + RedisValues.quote(sc.pattern()) + " · " + cfg.name() + " ("
        + cfg.env().id() + ")");
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "text", String.join("\n", lines), target, summary)
        .withFields(List.of(new ActionPreview.Field("Pattern", RedisValues.quote(sc.pattern())),
            new ActionPreview.Field("At most", String.format(Locale.US, "%,d keys (the row limit may lower it)",
                sc.count()))))
        .withFacets(Map.of("redis.pattern", sc.pattern()))
        .withPayload(sc.payload());
  }

  private static String shorten(String s) {
    return s.length() <= 120 ? s : s.substring(0, 119) + "…";
  }
}
