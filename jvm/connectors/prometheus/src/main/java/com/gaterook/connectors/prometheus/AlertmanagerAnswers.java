package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The answers of the Alertmanager reads: structured content and the same as text, within the call's row limit and
 * response budget ({@link ListAnswers#fit}). Everything the server sent is untrusted: labels, annotations, comments
 * and names are sanitized and cut to the endpoint's cell size, and the status answer is built from named fields only,
 * so nothing of the configuration, which holds the receivers' secrets, can reach it.
 */
final class AlertmanagerAnswers {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  /** Ids of the silences or alerts that suppress one alert, and receivers of one alert, at most. */
  static final int MAX_REFS = 50;
  /** Peers of the cluster in a status answer, at most. */
  static final int MAX_PEERS = 100;

  private AlertmanagerAnswers() {}

  // ── Alerts and groups ─────────────────────────────────────────────────────────────────────────────────────

  static ToolResult alerts(PromJson.Tree t, QueryAnswers.Shape shape, PrometheusSettings s, boolean filtered) {
    List<ListAnswers.Item> items = new ArrayList<>();
    for (JsonNode a : t.data()) {
      if (a.isObject()) {
        ObjectNode node = alert(a, shape.maxCellChars());
        items.add(new ListAnswers.Item(node, alertText(node)));
      }
    }
    List<String> notes = new ArrayList<>();
    if (items.isEmpty()) {
      notes.add(filtered ? "No alert matches." : "Alertmanager has no alerts.");
    }
    ListAnswers.Header header = (n, more) -> {
      Map<String, Integer> states = new LinkedHashMap<>();
      for (int i = 0; i < n; i++) {
        states.merge(items.get(i).node().path("state").asString(""), 1, Integer::sum);
      }
      return count(n, more, "alert", "alerts") + summary(states);
    };
    return ListAnswers.fit(new ListAnswers.Listing("alerts", header, items, false, more(t, t.data()),
        F.objectNode(), notes), t, shape, s);
  }

  /**
   * Groups as Alertmanager notifies them. The row limit counts alerts: groups are taken in order with their alerts
   * until it is reached, and a group that doesn't fit whole says how many of its alerts it has.
   */
  static ToolResult groups(PromJson.Tree t, QueryAnswers.Shape shape, PrometheusSettings s, boolean filtered) {
    List<ListAnswers.Item> items = new ArrayList<>();
    int left = shape.rows();
    boolean more = more(t, t.data());
    for (JsonNode g : t.data()) {
      if (!g.isObject()) {
        continue;
      }
      if (left <= 0) {
        more = true;
        break;
      }
      ObjectNode group = F.objectNode();
      group.set("labels", ListAnswers.labels(g.path("labels"), shape.maxCellChars()));
      group.put("receiver", QueryReader.cell(g.path("receiver").path("name").asString(""), 256));
      ArrayNode alerts = group.putArray("alerts");
      StringBuilder text = new StringBuilder("group ").append(QueryAnswers.labelsText(group.path("labels")))
          .append(" · to ").append(group.path("receiver").asString());
      JsonNode all = g.path("alerts");
      for (JsonNode a : all) {
        if (alerts.size() >= left) {
          break;
        }
        if (a.isObject()) {
          ObjectNode node = alert(a, shape.maxCellChars());
          alerts.add(node);
          text.append("\n  ").append(alertText(node).replace("\n", "\n  "));
        }
      }
      long total = t.total(all);
      group.put("alertCount", total);
      if (total > alerts.size()) {
        more = true;
        text.append("\n  … ").append(total - alerts.size()).append(" more alerts in this group");
      }
      left -= alerts.size();
      items.add(new ListAnswers.Item(group, text.toString()));
    }
    List<String> notes = new ArrayList<>();
    if (items.isEmpty()) {
      notes.add(filtered ? "No alert matches." : "Alertmanager has no alerts.");
    }
    ListAnswers.Header header = (n, m) -> {
      long alerts = 0;
      for (int i = 0; i < n; i++) {
        alerts += items.get(i).node().path("alerts").size();
      }
      return count(n, m, "group", "groups") + " with " + alerts + (alerts == 1 ? " alert" : " alerts");
    };
    return ListAnswers.fit(new ListAnswers.Listing("groups", header, items, false, more, F.objectNode(), notes), t,
        shape, s);
  }

  /** One alert of the API's answer, every string sanitized and cut. */
  static ObjectNode alert(JsonNode a, int maxCellChars) {
    ObjectNode out = F.objectNode();
    out.put("fingerprint", QueryReader.cell(a.path("fingerprint").asString(""), 64));
    out.set("labels", ListAnswers.labels(a.path("labels"), maxCellChars));
    out.set("annotations", ListAnswers.labels(a.path("annotations"), maxCellChars));
    JsonNode status = a.path("status");
    out.put("state", QueryReader.cell(status.path("state").asString(""), 32));
    out.set("silencedBy", refs(status.path("silencedBy")));
    out.set("inhibitedBy", refs(status.path("inhibitedBy")));
    if (status.path("mutedBy").isArray()) {
      out.set("mutedBy", refs(status.path("mutedBy")));
    }
    out.put("startsAt", QueryReader.cell(a.path("startsAt").asString(""), 64));
    out.put("endsAt", QueryReader.cell(a.path("endsAt").asString(""), 64));
    out.put("updatedAt", QueryReader.cell(a.path("updatedAt").asString(""), 64));
    ArrayNode receivers = out.putArray("receivers");
    for (JsonNode r : a.path("receivers")) {
      if (receivers.size() < MAX_REFS) {
        receivers.add(QueryReader.cell(r.path("name").asString(""), 256));
      }
    }
    out.put("generatorURL", QueryReader.cell(withoutUser(a.path("generatorURL").asString("")), maxCellChars));
    return out;
  }

  private static String alertText(ObjectNode a) {
    StringBuilder text = new StringBuilder(QueryAnswers.labelsText(a.path("labels"))).append(" · ")
        .append(a.path("state").asString());
    if (!a.path("startsAt").asString().isEmpty()) {
      text.append(" since ").append(a.path("startsAt").asString());
    }
    List<String> receivers = strings(a.path("receivers"));
    if (!receivers.isEmpty()) {
      text.append(" · to ").append(String.join(", ", receivers));
    }
    for (String kind : List.of("silencedBy", "inhibitedBy", "mutedBy")) {
      List<String> by = strings(a.path(kind));
      if (!by.isEmpty()) {
        text.append("\n  ").append(switch (kind) {
          case "silencedBy" -> "silenced by ";
          case "inhibitedBy" -> "inhibited by ";
          default -> "muted by ";
        }).append(String.join(", ", by));
      }
    }
    JsonNode annotations = a.path("annotations");
    String about = annotations.path("summary").asString(annotations.path("description").asString(""));
    if (!about.isEmpty()) {
      text.append("\n  ").append(ListAnswers.cut(about, ListAnswers.TEXT_FIELD));
    }
    return text.toString();
  }

  // ── Silences ──────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * Silences of {@code r}'s state (all when it names none): Alertmanager can't filter by state, so the read keeps
   * those of the state from the whole list it read.
   */
  static ToolResult silences(PromJson.Tree t, AlertmanagerRead r, QueryAnswers.Shape shape, PrometheusSettings s) {
    List<ListAnswers.Item> items = new ArrayList<>();
    List<JsonNode> all = new ArrayList<>();
    if (r.one()) {
      if (t.root().has("id")) {
        all.add(t.root());
      }
    } else {
      t.data().forEach(all::add);
    }
    for (JsonNode sil : all) {
      if (!sil.isObject()) {
        continue;
      }
      ObjectNode node = silence(sil, shape.maxCellChars());
      if (r.state() == null || r.state().equals(node.path("state").asString())) {
        items.add(new ListAnswers.Item(node, silenceText(node)));
      }
    }
    List<String> notes = new ArrayList<>();
    if (items.isEmpty()) {
      notes.add(r.one() ? "No silence " + r.path().substring(AlertmanagerApi.SILENCE.length())
          + (r.state() == null ? "." : " is " + r.state() + ".")
          : "No silence" + (r.params().isEmpty() ? "" : " matches") + (r.state() == null ? "." : " is " + r.state()
          + "."));
    }
    ListAnswers.Header header = (n, more) -> {
      Map<String, Integer> states = new LinkedHashMap<>();
      for (int i = 0; i < n; i++) {
        states.merge(items.get(i).node().path("state").asString(""), 1, Integer::sum);
      }
      return count(n, more, "silence", "silences") + summary(states);
    };
    ObjectNode extra = F.objectNode();
    if (r.state() != null) {
      extra.put("state", r.state());
    }
    return ListAnswers.fit(new ListAnswers.Listing("silences", header, items, false, !r.one() && more(t, t.data()),
        extra, notes), t, shape, s);
  }

  /** One silence of the API's answer, every string sanitized and cut. */
  static ObjectNode silence(JsonNode sil, int maxCellChars) {
    ObjectNode out = F.objectNode();
    out.put("id", QueryReader.cell(sil.path("id").asString(""), 64));
    out.put("state", QueryReader.cell(sil.path("status").path("state").asString(""), 32));
    ArrayNode matchers = out.putArray("matchers");
    for (JsonNode m : sil.path("matchers")) {
      if (matchers.size() >= PromJson.INNER_ITEMS) {
        break;
      }
      matchers.add(F.objectNode()
          .put("name", QueryReader.cell(m.path("name").asString(""), 256))
          .put("value", QueryReader.cell(m.path("value").asString(""), maxCellChars))
          .put("isRegex", m.path("isRegex").asBoolean(false))
          .put("isEqual", m.path("isEqual").asBoolean(true)));
    }
    out.put("startsAt", QueryReader.cell(sil.path("startsAt").asString(""), 64));
    out.put("endsAt", QueryReader.cell(sil.path("endsAt").asString(""), 64));
    out.put("updatedAt", QueryReader.cell(sil.path("updatedAt").asString(""), 64));
    out.put("createdBy", QueryReader.cell(sil.path("createdBy").asString(""), maxCellChars));
    out.put("comment", QueryReader.cell(sil.path("comment").asString(""), maxCellChars));
    return out;
  }

  /** The matchers of a silence of {@link #silence} in their text form. */
  static String matchersText(JsonNode silence) {
    List<String> out = new ArrayList<>();
    for (JsonNode m : silence.path("matchers")) {
      out.add(new Matchers.Matcher(m.path("name").asString(""), m.path("value").asString(""),
          m.path("isRegex").asBoolean(false), m.path("isEqual").asBoolean(true)).text());
    }
    return String.join(", ", out);
  }

  private static String silenceText(ObjectNode sil) {
    StringBuilder text = new StringBuilder(sil.path("id").asString()).append(" · ").append(sil.path("state")
        .asString()).append(" · ").append(ListAnswers.cut(matchersText(sil), 1_000)).append(" · ")
        .append(sil.path("startsAt").asString()).append(" → ").append(sil.path("endsAt").asString());
    if (!sil.path("createdBy").asString().isEmpty()) {
      text.append(" · by ").append(ListAnswers.cut(sil.path("createdBy").asString(), 200));
    }
    if (!sil.path("comment").asString().isEmpty()) {
      text.append("\n  comment: ").append(ListAnswers.cut(sil.path("comment").asString(), ListAnswers.TEXT_FIELD));
    }
    return text.toString();
  }

  // ── Status ────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The status as named fields only: version, start, cluster and peers, and the receivers' names of
   * {@code /api/v2/receivers}. The status' {@code config} is never read into the answer: it holds the receivers'
   * webhook URLs, passwords and keys.
   */
  static ToolResult status(PromJson.Tree st, PromJson.Tree receivers, QueryAnswers.Shape shape) {
    ObjectNode out = F.objectNode();
    JsonNode v = st.root().path("versionInfo");
    out.put("version", QueryReader.cell(v.path("version").asString(""), 64));
    out.put("revision", QueryReader.cell(v.path("revision").asString(""), 64));
    out.put("branch", QueryReader.cell(v.path("branch").asString(""), 64));
    out.put("buildDate", QueryReader.cell(v.path("buildDate").asString(""), 64));
    out.put("goVersion", QueryReader.cell(v.path("goVersion").asString(""), 64));
    out.put("uptime", QueryReader.cell(st.root().path("uptime").asString(""), 64));
    JsonNode c = st.root().path("cluster");
    ObjectNode cluster = out.putObject("cluster");
    cluster.put("status", QueryReader.cell(c.path("status").asString(""), 32));
    if (c.path("name").isString()) {
      cluster.put("name", QueryReader.cell(c.path("name").asString(), 128));
    }
    ArrayNode peers = cluster.putArray("peers");
    for (JsonNode p : c.path("peers")) {
      if (peers.size() < MAX_PEERS) {
        peers.add(F.objectNode().put("name", QueryReader.cell(p.path("name").asString(""), 128))
            .put("address", QueryReader.cell(p.path("address").asString(""), 128)));
      }
    }
    cluster.put("peerCount", st.total(c.path("peers")));
    List<String> names = new ArrayList<>();
    for (JsonNode r : receivers.data()) {
      if (r.path("name").isString()) {
        names.add(QueryReader.cell(r.path("name").asString(), 256));
      }
    }
    boolean more = receivers.total(receivers.data()) > receivers.data().size() || receivers.cut();
    List<String> notes = new ArrayList<>();
    notes.add("The configuration isn't shown: it holds the receivers' secrets.");
    // Within the row limit and the budget: receivers go from the end.
    int keep = Math.min(names.size(), shape.rows());
    more |= keep < names.size();
    while (true) {
      ArrayNode list = F.arrayNode();
      names.subList(0, keep).forEach(list::add);
      out.set("receivers", list);
      out.put("more", more || keep < names.size());
      out.put("truncated", more || keep < names.size());
      ArrayNode n = out.putArray("notes");
      List<String> all = new ArrayList<>(notes);
      if (more || keep < names.size()) {
        all.add("More receivers than the " + keep + " shown.");
      }
      all.forEach(n::add);
      StringBuilder text = new StringBuilder("Alertmanager ").append(out.path("version").asString());
      if (!out.path("uptime").asString().isEmpty()) {
        text.append(" · up since ").append(out.path("uptime").asString());
      }
      text.append(" · cluster ").append(cluster.path("status").asString());
      if (peers.size() > 0) {
        long peerCount = cluster.path("peerCount").asLong();
        text.append(", ").append(peerCount).append(peerCount == 1 ? " peer: " : " peers: ");
        List<String> shown = new ArrayList<>();
        for (JsonNode p : peers) {
          shown.add(p.path("name").asString() + " " + p.path("address").asString());
        }
        text.append(ListAnswers.cut(String.join(", ", shown), 2_000));
      }
      text.append("\nReceivers (").append(keep).append(more || keep < names.size() ? "+" : "").append("): ")
          .append(String.join(", ", names.subList(0, keep)));
      for (String note : all) {
        text.append('\n').append(note);
      }
      String rendered = OutputSanitizer.sanitize(text.toString());
      if (keep == 0 || QueryAnswers.utf8(rendered) + QueryAnswers.utf8(out.toString()) <= shape.budget()) {
        ToolResult r = ToolResult.json(out, rendered);
        return more || keep < names.size() ? r.truncated("row_limit") : r;
      }
      keep = keep * 4 / 5;
    }
  }

  // ── Shared ────────────────────────────────────────────────────────────────────────────────────────────────

  /** Whether the read left items of {@code container} out. */
  private static boolean more(PromJson.Tree t, JsonNode container) {
    return t.total(container) > container.size();
  }

  private static ArrayNode refs(JsonNode ids) {
    ArrayNode out = F.arrayNode();
    for (JsonNode id : ids) {
      if (out.size() < MAX_REFS) {
        out.add(QueryReader.cell(id.asString(""), 64));
      }
    }
    return out;
  }

  private static List<String> strings(JsonNode array) {
    List<String> out = new ArrayList<>();
    array.forEach(v -> out.add(v.asString("")));
    return out;
  }

  private static String summary(Map<String, Integer> states) {
    List<String> parts = new ArrayList<>();
    states.forEach((state, k) -> parts.add(k + " " + state));
    return parts.isEmpty() ? "" : ": " + String.join(", ", parts);
  }

  private static String count(int n, boolean more, String one, String many) {
    return n + (more ? "+" : "") + " " + (n == 1 && !more ? one : many);
  }

  /** A URL without its user part, which may hold a password; anything that isn't a URL is left out. */
  static String withoutUser(String url) {
    if (url.isEmpty()) {
      return "";
    }
    try {
      URI u = URI.create(url);
      if (u.getScheme() == null || u.getRawAuthority() == null) {
        return "";
      }
      if (u.getRawUserInfo() == null) {
        return url;
      }
      return u.getScheme() + "://" + u.getHost() + (u.getPort() < 0 ? "" : ":" + u.getPort())
          + (u.getRawPath() == null ? "" : u.getRawPath()) + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
    } catch (IllegalArgumentException e) {
      return "";
    }
  }
}
