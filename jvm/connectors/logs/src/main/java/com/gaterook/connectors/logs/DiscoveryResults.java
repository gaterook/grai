package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.text.NumberFormat;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The answer of the discovery tools ({@code logs_fields} and {@code logs_field_values} under each type's names, the
 * same answer for every type): {@code structuredContent} of their output schemas
 * and the same as text. Names and values come from the backend, and values are log content: every one is sanitized
 * like a log line (control characters, ANSI escapes and bidi overrides become visible) and cut to the call's cell
 * size; the core masks the answer as it masks a search's. The list is cut to the call's limit and to the response
 * size by whole items, and the answer says where and why.
 */
final class DiscoveryResults {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private DiscoveryResults() {}

  static ToolResult answer(Discovery d, Discovered r, Settings s, ConnectionConfig cfg, ExecContext ctx) {
    boolean values = d.tool() == Discovery.Tool.VALUES;
    int maxChars = Math.max(256, ctx.limits().maxCellChars());
    ObjectNode out = F.objectNode();
    out.put("backend", s.backend());
    out.put("supported", r.unsupported() == null);
    if (d.field() != null) {
      out.put("field", d.field());
    }
    if (d.source() != null) {
      out.put("source", d.source());
    }
    if (d.table() != null) {
      out.put("table", d.table());
    }
    if (r.timed()) {
      out.put("from", d.from().toString());
      out.put("to", d.to().toString());
    }
    String where = cfg.name() + " (" + s.title() + (d.source() == null ? "" : " · " + d.source())
        + (d.table() == null ? "" : " · " + d.table()) + ")";
    String range = r.timed() ? d.from() + " → " + d.to() : null;
    if (r.unsupported() != null) {
      out.put("reason", r.unsupported());
      out.putArray(values ? "values" : "names");
      out.put("count", 0);
      out.put("truncated", false);
      stats(out, r.stats());
      notes(out, d.notes(), r.notes());
      return ToolResult.json(out, "Not supported by " + s.title() + " on " + cfg.name() + ": " + r.unsupported());
    }

    List<Discovered.Item> found = new ArrayList<>();
    String match = d.match() == null ? null : d.match().toLowerCase(Locale.ROOT);
    for (Discovered.Item item : r.items()) {
      if (match == null || item.name().toLowerCase(Locale.ROOT).contains(match)) {
        found.add(clean(values ? masked(item, d.field(), ctx) : item, maxChars));
      }
    }
    long budget = Results.budget(ctx.limits());
    long used = 0;
    String cutBy = null;
    List<Discovered.Item> kept = new ArrayList<>();
    ArrayNode list = out.putArray(values ? "values" : "names");
    for (Discovered.Item item : found) {
      if (kept.size() == d.limit()) {
        cutBy = "limit";
        break;
      }
      ObjectNode json = json(item, values);
      long cost = utf8(json.toString()) + utf8(line(item, values, r.sampled())) + 4;
      if (!kept.isEmpty() && used + cost > budget) {
        cutBy = "size";
        break;
      }
      kept.add(item);
      list.add(json);
      used += cost;
    }
    String reason = cutBy != null ? cutBy : r.partial() != null ? r.partial() : r.more() ? "limit" : null;
    boolean counted = kept.stream().anyMatch(i -> i.count() != null);
    if (values) {
      out.put("counted", counted);
    }
    out.put("count", kept.size());
    out.put("truncated", reason != null);
    if (reason != null) {
      out.put("truncatedReason", reason);
    }
    if (r.sampled() > 0) {
      out.put("sampledEntries", r.sampled());
    }
    stats(out, r.stats());
    notes(out, d.notes(), r.notes());

    StringBuilder text = new StringBuilder();
    String noun = noun(kept.isEmpty() ? found : kept, values, kept.size() == 1);
    if (kept.isEmpty()) {
      text.append("No ").append(noun(found, values, false)).append(values ? " of " + d.field() : "").append(" on ")
          .append(where).append(range == null ? "." : " between " + range + ".");
    } else {
      text.append(kept.size()).append(' ').append(noun).append(values ? " of " + d.field() : "").append(" on ")
          .append(where).append(range == null ? "" : " · " + range);
      body(text, kept, values, r.sampled());
    }
    // Loki narrows by a stream selector; every other backend by its sources.
    String narrow = s instanceof Settings.Loki ? "query" : "source";
    if (reason != null) {
      text.append('\n').append(switch (reason) {
        case "size" -> "The answer's size limit cut the list after " + kept.size() + ": narrow it with "
            + (values ? narrow + " or a shorter range." : "match or " + narrow + ".");
        case "partial" -> "The backend stopped before it finished: these are what it found in time.";
        case "timeout" -> "The call ran out of time: these are what was found so far.";
        default -> values ? "More values exist than these " + kept.size() + "."
            : "More names exist than these " + kept.size() + ": narrow them with match or " + narrow
                + ", or raise limit.";
      });
    }
    if (!kept.isEmpty()) {
      text.append('\n').append(values ? "Use them in the queries of " + search(cfg) + "."
          : "List the values of one with " + Discovery.name(Discovery.Tool.VALUES, cfg.type()) + "; use them in "
              + "the queries of " + search(cfg) + ".");
    }
    for (String n : d.notes()) {
      text.append("\nNote: ").append(n).append('.');
    }
    for (String n : r.notes()) {
      text.append("\nNote: ").append(n);
    }
    ToolResult result = ToolResult.json(out, text.toString());
    return reason == null ? result : result.truncated(switch (reason) {
      case "limit" -> "row_limit";
      case "size" -> "size_limit";
      default -> reason;
    });
  }

  /** The search tool of the connection's connector type, by which an agent uses what it found. */
  static String search(ConnectionConfig cfg) {
    return switch (cfg.type()) {
      case "opensearch", "elasticsearch" -> cfg.type() + "_query";
      default -> LogsTools.searchName(cfg.type());
    };
  }

  private static final Pattern PATH_SEGMENT = Pattern.compile("\"([^\"]*)\"|[^.\"]+");

  /** A value as the core masks it at the field's own path: key-based and "always mask" rules apply to it. */
  private static Discovered.Item masked(Discovered.Item item, String field, ExecContext ctx) {
    List<String> names = new ArrayList<>();
    // A path is dotted; a segment that is not a plain identifier is quoted: labels."k8s-pod/app".
    Matcher segments = PATH_SEGMENT.matcher(field);
    while (segments.find()) {
      names.add(segments.group(1) != null ? segments.group(1) : segments.group());
    }
    if (names.isEmpty()) {
      return item;
    }
    ObjectNode doc = F.objectNode();
    ObjectNode at = doc;
    for (String name : names.subList(0, names.size() - 1)) {
      at = at.putObject(name);
    }
    at.put(names.getLast(), item.name());
    JsonNode shown = ctx.masked(doc);
    for (String name : names) {
      shown = shown == null || !shown.isObject() ? null : shown.get(name);
    }
    String text = shown == null || !shown.isString() ? "‹masked›" : shown.asString();
    return new Discovered.Item(text, item.kind(), item.type(), item.percent(), item.count(), item.aggregatable());
  }

  private static Discovered.Item clean(Discovered.Item item, int maxChars) {
    String type = item.type() == null ? null : cut(OutputSanitizer.sanitize(item.type()), 128);
    return new Discovered.Item(cut(OutputSanitizer.sanitize(item.name()), maxChars), item.kind(), type,
        item.percent(), item.count(), item.aggregatable());
  }

  private static String cut(String text, int max) {
    if (text.length() <= max) {
      return text;
    }
    int end = Math.max(0, max - 1);
    if (end > 0 && Character.isHighSurrogate(text.charAt(end - 1))) {
      end--;
    }
    return text.substring(0, end) + "…";
  }

  private static ObjectNode json(Discovered.Item item, boolean values) {
    ObjectNode n = F.objectNode();
    if (values) {
      n.put("value", item.name());
      if (item.count() != null) {
        n.put("count", item.count());
      }
      return n;
    }
    n.put("name", item.name());
    n.put("kind", item.kind());
    if (item.type() != null) {
      n.put("type", item.type());
    }
    if (item.percent() != null) {
      n.put("percent", item.percent());
    }
    if (item.count() != null) {
      n.put("count", item.count());
    }
    if (item.aggregatable() != null) {
      n.put("aggregatable", item.aggregatable());
    }
    return n;
  }

  /** The items as text: bare names of one kind on one line, others one per line, several kinds grouped by kind. */
  private static void body(StringBuilder text, List<Discovered.Item> items, boolean values, int sampled) {
    Map<String, List<Discovered.Item>> byKind = new LinkedHashMap<>();
    items.forEach(i -> byKind.computeIfAbsent(i.kind(), k -> new ArrayList<>()).add(i));
    boolean bare = items.stream().allMatch(i -> i.type() == null && i.percent() == null && i.count() == null);
    if (byKind.size() == 1) {
      if (bare) {
        text.append('\n').append(String.join(", ", items.stream().map(Discovered.Item::name).toList()));
      } else {
        items.forEach(i -> text.append('\n').append(line(i, values, sampled)));
      }
      return;
    }
    for (Map.Entry<String, List<Discovered.Item>> kind : byKind.entrySet()) {
      text.append('\n').append(heading(kind.getKey())).append(": ").append(String.join(", ", kind.getValue().stream()
          .map(i -> i.count() == null ? i.name() : i.name() + " (" + number(i.count()) + ")").toList()));
    }
  }

  /** One item as a line: {@code level · 87%}, {@code message · text, not aggregatable}, {@code error · 1,204}. */
  static String line(Discovered.Item i, boolean values, int sampled) {
    StringBuilder b = new StringBuilder(i.name().isEmpty() && values ? "(empty)" : i.name().replace('\n', ' '));
    if (i.type() != null) {
      b.append(" · ").append(i.type());
      if (Boolean.FALSE.equals(i.aggregatable())) {
        b.append(", not aggregatable");
      }
    }
    if (i.percent() != null) {
      b.append(" · ").append(Math.round(i.percent())).append('%');
    }
    if (i.count() != null) {
      b.append(" · ").append(number(i.count()));
      if (!values && sampled > 0) {
        b.append(" of ").append(number(sampled)).append(" sampled entries");
      } else if (i.kind().equals("table")) {
        b.append(i.count() == 1 ? " row" : " rows");
      }
    }
    return b.toString();
  }

  private static String noun(List<Discovered.Item> items, boolean values, boolean one) {
    if (values) {
      return one ? "value" : "values";
    }
    String kind = items.stream().map(Discovered.Item::kind).distinct().count() == 1 ? items.getFirst().kind() : "";
    return switch (kind) {
      case "label" -> one ? "label name" : "label names";
      case "logGroup" -> one ? "log group" : "log groups";
      case "field" -> one ? "field" : "fields";
      case "table" -> one ? "table" : "tables";
      case "column" -> one ? "column" : "columns";
      case "log" -> one ? "log" : "logs";
      default -> one ? "name" : "names";
    };
  }

  private static String heading(String kind) {
    return switch (kind) {
      case "log" -> "Logs (log_id)";
      case "resourceType" -> "Resource types (resource.type)";
      case "label" -> "Labels";
      case "field" -> "Fields";
      default -> kind;
    };
  }

  private static void stats(ObjectNode out, Page.Stats stats) {
    ObjectNode st = out.putObject("stats");
    st.put("requests", stats.requests());
    if (stats.bytesScanned() >= 0) {
      st.put("bytesScanned", stats.bytesScanned());
    }
    if (stats.recordsScanned() >= 0) {
      st.put("recordsScanned", stats.recordsScanned());
    }
  }

  private static void notes(ObjectNode out, List<String> requestNotes, List<String> backendNotes) {
    if (requestNotes.isEmpty() && backendNotes.isEmpty()) {
      return;
    }
    ArrayNode n = out.putArray("notes");
    requestNotes.forEach(n::add);
    backendNotes.forEach(n::add);
  }

  static String number(long n) {
    return NumberFormat.getIntegerInstance(Locale.ROOT).format(n);
  }

  private static long utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8).length;
  }
}
