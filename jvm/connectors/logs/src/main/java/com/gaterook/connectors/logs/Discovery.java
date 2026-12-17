package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.support.TimeArg;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One {@code logs_fields} or {@code logs_field_values} call, checked against the connection without I/O, as
 * {@link LogsRequest} checks a search: in {@code classify}, where a failure is a DENY with its rule, and again in
 * {@code execute}. The source must be one the connection's search may name; every name an agent passes is validated
 * here for the backend's language, and its backend quotes it again where it writes it into a query. The answer says
 * where a limit was lowered.
 *
 * @param source   one of the connection's sources (a log group, a project or log view, a workspace or component, an
 *                 index pattern), or {@code null} for all of them
 * @param table    Azure Monitor Logs: the table whose columns or values are asked for
 * @param field    {@code logs_field_values}: the name whose values are asked for
 * @param selector Loki: a stream selector that narrows names and values to matching streams
 * @param match    {@code logs_fields}: only names that contain this text, ignoring case
 * @param notes    what the gateway changed about the call, for the answer's text
 */
record Discovery(Tool tool, String source, String table, String field, String selector, String match, Instant from,
    Instant to, int limit, List<String> notes) {

  /**
   * The two operations, by the Logs connector's names; each dedicated type publishes them under its own
   * ({@link DiscoveryTools}).
   */
  enum Tool {
    FIELDS("logs_fields"), VALUES("logs_field_values");

    final String id;

    Tool(String id) {
      this.id = id;
    }

    static Tool of(String name) {
      for (Tool t : values()) {
        if (t.id.equals(name)) {
          return t;
        }
      }
      return null;
    }
  }

  /** Names per call by default and at most, whatever the policy says: the schema promises no more. */
  static final int DEFAULT_NAMES = 200;
  static final int MAX_NAMES = 1_000;
  /** Values per call by default and at most. */
  static final int DEFAULT_VALUES = 20;
  static final int MAX_VALUES = 100;
  /** Longest range of a call: names read indexes and samples, values scan the data itself. */
  static final Duration MAX_FIELDS_RANGE = Duration.ofDays(7);
  static final Duration MAX_VALUES_RANGE = Duration.ofDays(1);
  /** The default range, and a CloudWatch values query's, whose Logs Insights run AWS bills by the bytes it scans. */
  static final Duration DEFAULT_RANGE = Duration.ofHours(1);
  static final Duration CLOUDWATCH_VALUES_RANGE = Duration.ofMinutes(15);
  static final int MAX_MATCH = 256;
  /** An index expression of a connection with full API access: names, patterns, commas, a remote cluster's colon. */
  static final Pattern INDEX_EXPRESSION = Pattern.compile("[a-zA-Z0-9.*_,:-]{1,4096}");
  /** A field of a search engine's mappings: it travels JSON-escaped in a body and percent-escaped in a URL. */
  static final Pattern SEARCH_FIELD = Pattern.compile("[@A-Za-z0-9_][@A-Za-z0-9_.:/-]{0,511}");

  static boolean isTool(String name) {
    return Tool.of(name) != null;
  }

  /**
   * Checks a call.
   *
   * @param type   the connection's connector type, whose own tool names the refusals and notes use
   * @param limits the call's limits, or {@code null} where none are known yet (the approval preview): then the
   *               environment's range and line limits aren't checked, the tools' own are
   */
  static Discovery of(ToolCall call, Settings s, String type, Env env, Limits limits, Instant now)
      throws LogsRequest.Refusal {
    Tool tool = Tool.of(call.tool());
    if (tool == null) {
      throw new LogsRequest.Refusal("unknown_tool", "The Logs connector has no tool " + call.tool() + ".", null);
    }
    return check(tool, call.arguments(), s, type, env, limits, now);
  }

  /** The approved form of a call: what {@link #payload} stored, absolute times included. */
  static Discovery ofPayload(JsonNode payload, Settings s, String type, Env env, Limits limits, Instant now)
      throws LogsRequest.Refusal {
    Tool tool = Tool.of(payload.path("tool").asString(""));
    if (tool == null) {
      throw new LogsRequest.Refusal("unknown_tool", "The approved call names no discovery tool.", null);
    }
    return check(tool, payload.path("arguments"), s, type, env, limits, now);
  }

  /** A tool as the connector type publishes it: {@code loki_labels} for Loki's names, {@code logs_fields} for Logs. */
  static String name(Tool tool, String type) {
    return tool == Tool.FIELDS ? DiscoveryTools.fieldsName(type) : DiscoveryTools.valuesName(type);
  }

  private static Discovery check(Tool tool, JsonNode args, Settings s, String type, Env env, Limits limits,
      Instant now) throws LogsRequest.Refusal {
    String fields = name(Tool.FIELDS, type);
    String source = string(args, "source");
    String table = string(args, "table");
    String field = tool == Tool.VALUES ? string(args, "field") : null;
    String selector = string(args, "query");
    String match = tool == Tool.FIELDS ? string(args, "match") : null;
    if (match != null && match.length() > MAX_MATCH) {
      throw new LogsRequest.Refusal("discovery_argument", "match is at most " + MAX_MATCH + " characters.", null);
    }
    if (tool == Tool.VALUES && field == null) {
      String noun = s instanceof Settings.Loki ? "label" : s instanceof Settings.AzureMonitor ? "column" : "field";
      throw new LogsRequest.Refusal("discovery_name", "Name the " + noun + " whose values to list.", fields
          + " lists them.");
    }
    checkSource(s, source);
    if (selector != null && !(s instanceof Settings.Loki)) {
      throw new LogsRequest.Refusal("discovery_argument", "query is a stream selector, which " + s.title()
          + " doesn't take: narrow names with source" + (s instanceof Settings.AzureMonitor ? " and table." : "."),
          null);
    }
    if (table != null && !(s instanceof Settings.AzureMonitor)) {
      throw new LogsRequest.Refusal("discovery_argument", s.title() + " has no tables.", "Leave table out.");
    }
    if (selector != null) {
      try {
        selector = LogQl.selector(selector);
      } catch (IllegalArgumentException e) {
        throw new LogsRequest.Refusal("discovery_argument", e.getMessage(), null);
      }
    }
    try {
      switch (s) {
        case Settings.Loki l -> {
          if (field != null) {
            LogQl.label(field);
          }
        }
        case Settings.CloudWatch c -> {
          if (field != null && InsightsQuery.outside(CloudWatchBackend.valuesQuery(field, 1)).isPresent()) {
            throw new IllegalArgumentException(field + " reads as a SOURCE, lookup or unmask command even in "
                + "backticks, so GateRook doesn't put it into a Logs Insights query.");
          }
        }
        case Settings.Gcp g -> {
          if (field != null) {
            GcpLoggingFilter.path(field);
          }
        }
        case Settings.AzureMonitor a -> {
          if (table != null) {
            KqlQuery.entity(table);
          }
          if (field != null) {
            if (table == null) {
              throw new LogsRequest.Refusal("discovery_argument", "Azure Monitor Logs values need table, the "
                  + "table whose column field is.", fields + " without table lists the tables.");
            }
            KqlQuery.column(field);
          }
        }
        case Settings.OpenSearch o -> {
          if (field != null && !SEARCH_FIELD.matcher(field).matches()) {
            throw new IllegalArgumentException("A field name of " + o.title() + " has letters, digits and "
                + "@ _ . : / - only, like log.level or service.name.");
          }
        }
      }
    } catch (IllegalArgumentException e) {
      throw new LogsRequest.Refusal("discovery_name", e.getMessage(), fields + " lists the names this connection has.");
    }

    Duration cap = tool == Tool.FIELDS ? MAX_FIELDS_RANGE : MAX_VALUES_RANGE;
    Duration back = tool == Tool.VALUES && s instanceof Settings.CloudWatch ? CLOUDWATCH_VALUES_RANGE : DEFAULT_RANGE;
    String fromText = string(args, "from");
    String toText = string(args, "to");
    TimeArg.Range range;
    try {
      range = TimeArg.range(fromText == null ? "-" + back.toMinutes() + "m" : fromText.strip(),
          toText == null ? "now" : toText.strip(), now, null);
    } catch (TimeArg.InvalidTimeException e) {
      throw new LogsRequest.Refusal("range", e.getMessage(), "Write times as -15m, now-1h or "
          + "2026-10-22T14:00:00+02:00.");
    }
    if (range.length().compareTo(cap) > 0) {
      throw new LogsRequest.Refusal("range", name(tool, type) + " reads at most " + Actions.human(cap) + " at once; "
          + "this range is " + Actions.human(range.length()) + ".", "Narrow from and to.");
    }
    Duration maxRange = limits == null ? null : limits.maxRange();
    if (maxRange != null && range.length().compareTo(maxRange) > 0) {
      throw new LogsRequest.Refusal("range", "The range is " + Actions.human(range.length()) + "; this environment "
          + "allows at most " + Actions.human(maxRange) + ".", "Narrow from and to.");
    }

    List<String> notes = new ArrayList<>();
    int dflt = tool == Tool.FIELDS ? DEFAULT_NAMES : DEFAULT_VALUES;
    int max = tool == Tool.FIELDS ? MAX_NAMES : MAX_VALUES;
    int limit = args.path("limit").isNumber() ? args.path("limit").asInt() : dflt;
    limit = Math.max(1, limit);
    if (limit > max) {
      notes.add("limit lowered to " + max + ", the most " + name(tool, type) + " returns");
      limit = max;
    }
    if (limits != null && limit > Math.max(1, limits.maxLines())) {
      limit = Math.max(1, limits.maxLines());
      notes.add("limit lowered to " + limit + " by the " + env.id() + " policy");
    }
    return new Discovery(tool, source, table, field, selector, match, range.from(), range.to(), limit,
        List.copyOf(notes));
  }

  /**
   * The source of a call: one of the connection's, as its search takes it. A connection with full search engine API
   * access may name any index expression, as its query tool may: the server user's permissions are its scope.
   */
  private static void checkSource(Settings s, String source) throws LogsRequest.Refusal {
    if (source == null) {
      return;
    }
    if (s instanceof Settings.OpenSearch o && o.fullApi()) {
      if (!INDEX_EXPRESSION.matcher(source).matches() || source.startsWith("-") || source.equals(".")
          || source.equals("..")) {
        throw new LogsRequest.Refusal("source_not_allowed", "source takes an index, alias, data stream or pattern of "
            + o.title() + ", like logs-* or products, without a URL or path.", null);
      }
      return;
    }
    if (s instanceof Settings.Loki) {
      throw new LogsRequest.Refusal("source_not_allowed", "Loki connections have no sources: narrow names with "
          + "query, a stream selector.", "Pick streams with labels, like {app=\"api\"}.");
    }
    LogsRequest.checkSource(s, source);
  }

  /** The canonical form of the call that an approval stores and executes: absolute times, nothing relative. */
  ObjectNode payload() {
    ObjectNode p = JsonNodeFactory.instance.objectNode();
    p.put("tool", tool.id);
    ObjectNode a = p.putObject("arguments");
    putIf(a, "source", source);
    putIf(a, "table", table);
    putIf(a, "field", field);
    putIf(a, "query", selector);
    putIf(a, "match", match);
    a.put("from", from.toString());
    a.put("to", to.toString());
    a.put("limit", limit);
    return p;
  }

  /**
   * What a person sees when they put a discovery tool in Approval mode themselves: the request as the backend gets
   * it, its range in absolute time and the limit. The approved call runs with these values.
   */
  ActionPreview preview(Settings s, ConnectionConfig cfg, String toolName) {
    List<String> lines = new ArrayList<>();
    lines.add(toolName + " · " + cfg.name() + " (" + s.title() + " · " + s.target() + " · " + cfg.env().id() + ")");
    lines.addAll(request(s));
    lines.add("range: " + from + " → " + to + " (" + Actions.human(Duration.between(from, to)) + ") · limit " + limit);
    String what = field != null ? "values of " + field : table != null ? "columns of " + table : "names";
    String summary = toolName + " on " + cfg.name() + ": " + what;
    if (summary.length() > 120) {
      summary = summary.substring(0, 119) + "…";
    }
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", String.join("\n", lines), cfg.name() + " · "
        + s.target(), summary)
        .withFields(List.of(new ActionPreview.Field("Backend", s.title()), new ActionPreview.Field("Where",
            s.target()), new ActionPreview.Field("Range", from + " → " + to), new ActionPreview.Field("Limit",
            limit + (tool == Tool.FIELDS ? " names" : " values"))))
        .withPayload(payload());
  }

  /** The request lines of the preview, as each backend builds it; names are quoted as the backend quotes them. */
  private List<String> request(Settings s) {
    List<String> lines = new ArrayList<>();
    String where = source != null ? source : String.join(", ", s.sources());
    switch (s) {
      case Settings.Loki l -> lines.add((tool == Tool.FIELDS ? "GET /loki/api/v1/labels"
          : "GET /loki/api/v1/label/" + field + "/values") + (selector == null ? "" : " with query " + selector));
      case Settings.CloudWatch c -> {
        if (tool == Tool.FIELDS) {
          lines.add(source == null ? "the connection's log groups (no request)" : "GetLogGroupFields of " + source);
        } else {
          lines.add("log groups: " + where);
          lines.add(c.insights() ? "Logs Insights query: " + CloudWatchBackend.valuesQuery(field, limit + 1)
              : "not supported: this connection searches with filter patterns");
        }
      }
      case Settings.Gcp g -> {
        lines.add("resources: " + where);
        lines.add(tool == Tool.FIELDS ? "log names (logs.list) and the newest " + GcpLoggingBackend.SAMPLE_NAMES
            + " entries" : "the newest " + GcpLoggingBackend.SAMPLE_VALUES + " entries with filter: "
            + GcpLoggingBackend.filter(g, GcpLoggingBackend.presence(GcpLoggingFilter.path(field)),
                Search.nanos(from), Search.nanos(to)));
      }
      case Settings.AzureMonitor a -> {
        lines.add("sources: " + where);
        boolean component = source != null ? Settings.AzureMonitor.component(source) : a.workspaces().isEmpty();
        String column = component ? "timestamp" : "TimeGenerated";
        long f = Search.nanos(from);
        long t = Search.nanos(to);
        lines.add("query: " + (field != null ? AzureMonitorBackend.valuesQuery(table, field, column, f, t, limit + 1)
            : table != null ? AzureMonitorBackend.columnsQuery(table)
            : AzureMonitorBackend.tablesQuery(column, f, t, limit + 1)));
        boolean both = source == null && !a.workspaces().isEmpty() && !a.applicationInsights().isEmpty();
        if (both && (table == null || field != null)) {
          lines.add("components: the same query, with timestamp for TimeGenerated");
        }
      }
      case Settings.OpenSearch o -> {
        String target = source != null ? source : String.join(",", o.indices());
        lines.add(tool == Tool.FIELDS ? "GET /" + target + "/_field_caps" : "terms aggregation of " + field
            + " over " + target + (o.scopeQuery() == null ? "" : ", always: " + o.scopeQuery()));
      }
    }
    if (match != null) {
      lines.add("names containing: " + match);
    }
    return lines;
  }

  private static void putIf(ObjectNode node, String key, String value) {
    if (value != null) {
      node.put(key, value);
    }
  }

  private static String string(JsonNode args, String field) {
    JsonNode n = args.get(field);
    if (n == null || n.isNull()) {
      return null;
    }
    String v = n.asString();
    return v.isBlank() ? null : v;
  }
}
