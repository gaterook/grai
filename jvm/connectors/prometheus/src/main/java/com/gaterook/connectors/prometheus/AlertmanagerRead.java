package com.gaterook.connectors.prometheus;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;

/**
 * One read of Alertmanager as the request it becomes, checked without I/O: a fixed path of the API v2 and its encoded
 * parameters. {@code classify()} refuses what can't be one, and an endpoint that puts a read in Approval shows this
 * exact GET. Nothing of it is relative to now, so the approved request is the call's.
 *
 * @param path   the path under the connection's URL ({@code api/v2/alerts}, {@code api/v2/silence/<id>})
 * @param params the query's parameters in order; {@code filter} repeats
 * @param limit  the most items asked for, or {@code null}: the connection's and the endpoint's limits
 * @param state  the silences' state to keep ({@code active}, {@code pending}, {@code expired}), or {@code null}: all
 */
record AlertmanagerRead(String tool, String path, List<Map.Entry<String, String>> params, Integer limit,
    String state) {

  static final java.util.regex.Pattern UUID = java.util.regex.Pattern.compile(
      "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
  static final int MAX_RECEIVER = 256;
  private static final Set<String> ALERT_ARGS = Set.of("connection", "filter", "receiver", "active", "silenced",
      "inhibited", "unprocessed", "limit");
  private static final Set<String> GROUP_ARGS = Set.of("connection", "filter", "receiver", "active", "silenced",
      "inhibited", "limit");
  private static final Set<String> SILENCE_ARGS = Set.of("connection", "id", "filter", "state", "limit");
  private static final Set<String> STATUS_ARGS = Set.of("connection");

  AlertmanagerRead {
    params = List.copyOf(params);
  }

  /** The read of {@code tool} with {@code args}; what it can't ask is a refusal with what to do instead. */
  static AlertmanagerRead of(String tool, JsonNode args) throws Plan.Refusal {
    if (args == null || !args.isObject()) {
      throw bad("The call's arguments are an object.");
    }
    List<Map.Entry<String, String>> params = new ArrayList<>();
    return switch (tool) {
      case AlertmanagerTools.ALERTS -> {
        only(tool, args, ALERT_ARGS);
        flags(args, params, "active", "silenced", "inhibited", "unprocessed");
        filters(args, params);
        receiver(args, params);
        yield new AlertmanagerRead(tool, AlertmanagerApi.ALERTS, params, limit(args), null);
      }
      case AlertmanagerTools.GROUPS -> {
        only(tool, args, GROUP_ARGS);
        flags(args, params, "active", "silenced", "inhibited");
        filters(args, params);
        receiver(args, params);
        yield new AlertmanagerRead(tool, AlertmanagerApi.GROUPS, params, limit(args), null);
      }
      case AlertmanagerTools.SILENCES -> {
        only(tool, args, SILENCE_ARGS);
        String state = state(args);
        if (args.hasNonNull("id")) {
          if (args.hasNonNull("filter")) {
            throw bad("Give id or filter, not both: id reads one silence.");
          }
          yield new AlertmanagerRead(tool, AlertmanagerApi.SILENCE + id(args), params, limit(args), state);
        }
        filters(args, params);
        yield new AlertmanagerRead(tool, AlertmanagerApi.SILENCES, params, limit(args), state);
      }
      case AlertmanagerTools.STATUS -> {
        only(tool, args, STATUS_ARGS);
        yield new AlertmanagerRead(tool, AlertmanagerApi.STATUS, params, null, null);
      }
      default -> throw new Plan.Refusal("unknown-tool", "The Alertmanager connector has no read " + tool + ".", null);
    };
  }

  /** Whether the read is of one silence by its id. */
  boolean one() {
    return path.startsWith(AlertmanagerApi.SILENCE);
  }

  /** {@code id}: a silence's id, a UUID as Alertmanager writes it, in lower case. */
  static String id(JsonNode args) throws Plan.Refusal {
    JsonNode n = args.get("id");
    if (n == null || !n.isString() || !UUID.matcher(n.asString()).matches()) {
      throw bad("id is a silence's id from alertmanager_silences, a UUID such as "
          + "5f3c7a1e-2b4d-4c6e-8f10-9a2b3c4d5e6f.");
    }
    return n.asString().toLowerCase(Locale.ROOT);
  }

  private static void only(String tool, JsonNode args, Set<String> allowed) throws Plan.Refusal {
    for (String name : args.propertyNames()) {
      if (!allowed.contains(name)) {
        throw bad(tool + " takes no argument " + Matchers.abbreviate(name) + ".");
      }
    }
  }

  private static void flags(JsonNode args, List<Map.Entry<String, String>> params, String... names)
      throws Plan.Refusal {
    for (String name : names) {
      JsonNode v = args.get(name);
      if (v == null || v.isNull()) {
        continue;
      }
      if (!v.isBoolean()) {
        throw bad(name + " is true or false.");
      }
      params.add(Map.entry(name, Boolean.toString(v.asBoolean())));
    }
  }

  private static void filters(JsonNode args, List<Map.Entry<String, String>> params) throws Plan.Refusal {
    for (String f : Matchers.filters(args, "filter")) {
      params.add(Map.entry("filter", f));
    }
  }

  /** {@code receiver}: a regular expression a receiver's name must match, anchored by Alertmanager. */
  private static void receiver(JsonNode args, List<Map.Entry<String, String>> params) throws Plan.Refusal {
    JsonNode r = args.get("receiver");
    if (r == null || r.isNull()) {
      return;
    }
    if (!r.isString() || r.asString().isEmpty() || r.asString().length() > MAX_RECEIVER
        || !Matchers.clean(r.asString())) {
      throw bad("receiver is a regular expression of at most " + MAX_RECEIVER + " characters, such as team-.*.");
    }
    Matchers.regex(r.asString(), "receiver");
    params.add(Map.entry("receiver", r.asString()));
  }

  private static String state(JsonNode args) throws Plan.Refusal {
    JsonNode s = args.get("state");
    if (s == null || s.isNull()) {
      return null;
    }
    if (!s.isString() || !Set.of("active", "pending", "expired").contains(s.asString())) {
      throw bad("state is active, pending or expired.");
    }
    return s.asString();
  }

  private static Integer limit(JsonNode args) throws Plan.Refusal {
    JsonNode l = args.get("limit");
    if (l == null || l.isNull()) {
      return null;
    }
    if (!l.isIntegralNumber() || l.asLong() < 1) {
      throw bad("limit is a whole number of at least 1.");
    }
    return (int) Math.min(l.asLong(), Plan.MAX_LIST);
  }

  private static Plan.Refusal bad(String message) {
    return new Plan.Refusal("bad-argument", message, null);
  }
}
