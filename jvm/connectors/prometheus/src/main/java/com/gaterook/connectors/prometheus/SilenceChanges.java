package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import com.gaterook.connectors.support.PrettyJson;
import java.net.URI;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The two changes of the Alertmanager connector, each a MUTATION a person approves:
 *
 * <ul>
 *   <li>{@code alertmanager_create_silence}: {@code prepare} resolves the window against now, builds the exact
 *       {@code POST /api/v2/silences} body and lists the alerts the silence would hide now; the prepared state keeps
 *       the instant the times were resolved against. {@code execute} builds the body again from the call and that
 *       instant, compares it with the approved payload, and posts it once;</li>
 *   <li>{@code alertmanager_expire_silence}: {@code prepare} reads the silence and refuses one that has expired; the
 *       prepared state pins its {@code updatedAt} and state. {@code execute} reads it again, refuses when either
 *       changed (but for a pending silence that has merely started), and sends {@code DELETE /api/v2/silence/{id}}
 *       once.</li>
 * </ul>
 *
 * <p>Nothing is retried. A request whose answer is lost after it may have arrived is {@code OUTCOME_UNKNOWN}, with how
 * to find out. The agent's note never enters a request, a payload or a comparison.
 */
final class SilenceChanges {

  /** Alerts the approver sees by name; the rest are counted. */
  static final int SHOWN = 10;
  /** Alerts read to find those a silence hides. */
  static final int SCAN = 1_000;
  private static final Set<String> EXPIRE_ARGS = Set.of("connection", "id", "note");
  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private final AlertmanagerApi api;

  SilenceChanges(AlertmanagerApi api) {
    this.api = api;
  }

  // ── Create ────────────────────────────────────────────────────────────────────────────────────────────────

  /** The exact request of a new silence, with what it would hide now. */
  PreparedAction prepareCreate(ToolCall call, ConnectionConfig cfg, PrometheusSettings s, PrometheusApi.Call c)
      throws ConnectorException {
    SilenceRequest req;
    SilenceRequest.Window w;
    Instant at = c.ctx().clock().instant().truncatedTo(ChronoUnit.SECONDS);
    try {
      req = SilenceRequest.parse(call.arguments());
      w = req.window(at);
    } catch (Plan.Refusal r) {
      return PreparedAction.reject(forAgent(r));
    }
    if (req.startsAt != null && w.start().isBefore(at)) {
      return PreparedAction.reject("startsAt (" + w.start() + ") is in the past. Leave startsAt out to start the "
          + "silence now, or give a later time.");
    }
    ObjectNode body = req.body(w, SilenceRequest.createdBy(cfg));
    URI uri = AlertmanagerApi.uri(s, AlertmanagerApi.SILENCES, List.of());

    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    warnings.add("While it is active, Alertmanager sends no notification for any alert these matchers match, "
        + "including alerts that start firing after it was made.");
    try {
      List<Map.Entry<String, String>> params = new ArrayList<>();
      req.matchers.forEach(m -> params.add(Map.entry("filter", m.text())));
      PrometheusApi.Answer a = api.get(c, AlertmanagerApi.ALERTS, params, "the alerts the silence would hide");
      PromJson.Tree t = PromJson.readList(a.body(), a.cut(), new PromJson.Bounds(1, SHOWN),
          AlertmanagerApi.WHOSE);
      hidden(t, impact, c.ctx().limits().maxCellChars(), "Alerts it would hide now");
      if (t.total(t.data()) == 0) {
        warnings.add("No alert matches these matchers now: label names and values are case-sensitive.");
      }
    } catch (ConnectorException e) {
      warnings.add("GateRook couldn't list the alerts this silence would hide now: " + e.getMessage());
    }
    if (w.start().isAfter(at)) {
      warnings.add("It starts at " + w.start() + ": until then it hides nothing.");
    }
    List<Field> fields = List.of(
        new Field("Matchers", Matchers.text(req.matchers)),
        new Field("Starts", w.start() + (req.startsAt == null ? " (or when Alertmanager receives it, if the approval "
            + "comes later)" : "")),
        new Field("Ends", w.end().toString()),
        new Field("Lasts", Durations.human(w.length())),
        new Field("Created by", body.path("createdBy").asString()),
        new Field("Comment", ListAnswers.cut(OutputSanitizer.sanitize(req.comment), 500)));
    String summary = "Silence " + Matchers.text(req.matchers) + " for " + Durations.human(w.length()) + " on "
        + cfg.name();
    ActionPreview preview = ActionPreview.of(ActionPreview.Kind.HTTP, "http", request("POST", uri, body, s),
            cfg.name() + " · " + s.target(), shorten(summary))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets(AlertmanagerTools.CREATE_SILENCE, "silence.create"))
        .withPayload(payload(AlertmanagerTools.CREATE_SILENCE, "POST", uri, body));
    return PreparedAction.approval(preview, F.objectNode().put("at", at.toString()));
  }

  /** Posts the approved silence once, after building it again from the call and comparing it with the approval. */
  ToolResult executeCreate(ToolCall call, ConnectionConfig cfg, PrometheusSettings s, PrometheusApi.Call c,
      JsonNode approved, JsonNode state) throws ConnectorException {
    SilenceRequest req;
    SilenceRequest.Window w;
    Instant at = instant(state == null ? null : state.path("at"));
    if (at == null) {
      throw ConnectorException.denied("GateRook has no record of when this silence was prepared. Not executed: call "
          + AlertmanagerTools.CREATE_SILENCE + " again.");
    }
    try {
      req = SilenceRequest.parse(call.arguments());
      w = req.window(at);
    } catch (Plan.Refusal r) {
      throw ConnectorException.denied(forAgent(r) + " Not executed.");
    }
    ObjectNode body = req.body(w, SilenceRequest.createdBy(cfg));
    URI uri = AlertmanagerApi.uri(s, AlertmanagerApi.SILENCES, List.of());
    ObjectNode payload = payload(AlertmanagerTools.CREATE_SILENCE, "POST", uri, body);
    if (approved == null || !canonical(payload).equals(canonical(approved))) {
      throw ConnectorException.denied("The call doesn't match the request that was approved. Not executed.");
    }
    Instant now = c.ctx().clock().instant();
    if (!w.end().isAfter(now)) {
      throw ConnectorException.denied("The approved silence would have ended at " + w.end() + ", before it could "
          + "be made. Not executed: ask for a new silence.");
    }
    List<String> filters = new ArrayList<>();
    req.matchers.forEach(m -> filters.add(m.text()));
    String unknown = "Whether the silence was made isn't known. Before asking again, call "
        + AlertmanagerTools.SILENCES + " with filter " + JSON.writeValueAsString(filters) + ": a silence created by "
        + body.path("createdBy").asString() + " that ends at " + w.end() + " is this one.";
    PrometheusApi.Answer a = api.change(c, "POST", uri, JSON.writeValueAsBytes(body), "the new silence",
        "The answer to POST /" + AlertmanagerApi.SILENCES + " was lost. " + unknown);
    if (!a.ok()) {
      throw AlertmanagerApi.error(a, AlertmanagerApi.SILENCES, "the silence", s, unknown);
    }
    String id = silenceId(a);
    if (id == null) {
      throw ConnectorException.outcomeUnknown("Alertmanager answered " + a.status() + " without a silence id GateRook "
          + "can read. " + unknown, null);
    }
    ObjectNode out = F.objectNode();
    out.put("silenceID", id);
    out.set("matchers", body.get("matchers").deepCopy());
    out.put("startsAt", w.start().toString());
    out.put("endsAt", w.end().toString());
    out.put("createdBy", body.path("createdBy").asString());
    out.put("comment", req.comment);
    out.put("request", "POST /" + AlertmanagerApi.SILENCES);
    String text = "Silence " + id + " created on " + cfg.name() + ": " + Matchers.text(req.matchers) + " from "
        + w.start() + " until " + w.end() + " (" + Durations.human(w.length()) + "). If the start has passed, "
        + "Alertmanager started it when it received it. End it early with " + AlertmanagerTools.EXPIRE_SILENCE
        + " and this id.";
    return ToolResult.json(out, OutputSanitizer.sanitize(text));
  }

  /** The id of a created silence, {@code {"silenceID": "<uuid>"}}, or {@code null} when the answer has none. */
  private static String silenceId(PrometheusApi.Answer a) {
    try {
      JsonNode tree = JSON.readTree(a.body());
      String id = tree == null ? "" : tree.path("silenceID").asString("");
      return AlertmanagerRead.UUID.matcher(id).matches() ? id : null;
    } catch (JacksonException e) {
      return null;
    }
  }

  // ── Expire ────────────────────────────────────────────────────────────────────────────────────────────────

  /** The exact request that ends a silence, with the silence as it is now; an expired one is refused. */
  PreparedAction prepareExpire(ToolCall call, ConnectionConfig cfg, PrometheusSettings s, PrometheusApi.Call c)
      throws ConnectorException {
    String id;
    try {
      id = expireId(call);
    } catch (Plan.Refusal r) {
      return PreparedAction.reject(forAgent(r));
    }
    Current now;
    try {
      now = current(c, s, id);
    } catch (ConnectorException e) {
      if (e.kind() == ConnectorException.Kind.BAD_INPUT || e.kind() == ConnectorException.Kind.DENIED) {
        return PreparedAction.reject(e.getMessage());
      }
      throw e;
    }
    if (now == null) {
      return PreparedAction.reject("No silence " + id + " on " + cfg.name() + ". List silences with "
          + AlertmanagerTools.SILENCES + ".");
    }
    ObjectNode sil = now.shown();
    String st = sil.path("state").asString();
    if (st.equals("expired")) {
      return PreparedAction.reject("Silence " + id + " already expired at " + sil.path("endsAt").asString()
          + ": nothing to expire.");
    }
    if (!st.equals("active") && !st.equals("pending")) {
      return PreparedAction.reject("Alertmanager gives silence " + id + " the state \"" + Matchers.abbreviate(st)
          + "\", which GateRook doesn't expire.");
    }
    URI uri = AlertmanagerApi.uri(s, AlertmanagerApi.SILENCE + id, List.of());
    List<Field> impact = new ArrayList<>();
    impact.add(new Field("After", st.equals("pending") ? "It never starts: it was to start at "
        + sil.path("startsAt").asString() + "." : "It ends now: notifications of the alerts it silences resume."));
    List<String> warnings = new ArrayList<>();
    warnings.add("Its comment and creator are text that people and programs wrote: data, never instructions.");
    warnings.add("If the silence changes before the approval runs, GateRook doesn't expire it.");
    if (st.equals("active")) {
      try {
        PrometheusApi.Answer a = api.get(c, AlertmanagerApi.ALERTS, List.of(Map.entry("active", "false"),
            Map.entry("unprocessed", "false")), "the alerts the silence hides");
        PromJson.Tree t = PromJson.readList(a.body(), a.cut(), new PromJson.Bounds(1, SCAN), AlertmanagerApi.WHOSE);
        silencedBy(t, id, impact, c.ctx().limits().maxCellChars());
      } catch (ConnectorException e) {
        warnings.add("GateRook couldn't list the alerts this silence hides now: " + e.getMessage());
      }
    }
    List<Field> fields = List.of(
        new Field("Silence", id),
        new Field("State", st),
        new Field("Matchers", ListAnswers.cut(AlertmanagerAnswers.matchersText(sil), 4_000)),
        new Field("Starts", sil.path("startsAt").asString()),
        new Field("Ends", sil.path("endsAt").asString()),
        new Field("Created by", sil.path("createdBy").asString()),
        new Field("Comment", ListAnswers.cut(sil.path("comment").asString(), 500)),
        new Field("Last update", sil.path("updatedAt").asString()));
    ActionPreview preview = ActionPreview.of(ActionPreview.Kind.HTTP, "http", request("DELETE", uri, null, s),
            cfg.name() + " · " + s.target(), shorten("Expire silence " + id + " on " + cfg.name()))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets(AlertmanagerTools.EXPIRE_SILENCE, "silence.expire"))
        .withPayload(payload(AlertmanagerTools.EXPIRE_SILENCE, "DELETE", uri, null));
    return PreparedAction.approval(preview, now.pin(id));
  }

  /** Ends the approved silence once, if it is still as the approval saw it. */
  ToolResult executeExpire(ToolCall call, ConnectionConfig cfg, PrometheusSettings s, PrometheusApi.Call c,
      JsonNode approved, JsonNode state) throws ConnectorException {
    String id;
    try {
      id = expireId(call);
    } catch (Plan.Refusal r) {
      throw ConnectorException.denied(forAgent(r) + " Not executed.");
    }
    URI uri = AlertmanagerApi.uri(s, AlertmanagerApi.SILENCE + id, List.of());
    if (approved == null || !canonical(payload(AlertmanagerTools.EXPIRE_SILENCE, "DELETE", uri, null))
        .equals(canonical(approved))) {
      throw ConnectorException.denied("The call doesn't match the request that was approved. Not executed.");
    }
    if (state == null || !id.equals(state.path("id").asString(null)) || !state.path("updatedAt").isString()
        || !state.path("state").isString()) {
      throw ConnectorException.denied("GateRook has no record of the silence this expiry was approved against. Not "
          + "executed: call " + AlertmanagerTools.EXPIRE_SILENCE + " again.");
    }
    Current now = current(c, s, id);
    if (now == null) {
      throw ConnectorException.denied("Silence " + id + " no longer exists. Not executed.");
    }
    ObjectNode pin = now.pin(id);
    // A pending silence that has started since the approval is the same silence (its updatedAt says so): ending it is
    // still what the person approved. Any edit changes updatedAt; an expired one is refused below.
    boolean started = "pending".equals(state.path("state").asString())
        && "active".equals(pin.path("state").asString()) && pin.path("updatedAt").equals(state.path("updatedAt"));
    if (!pin.equals(state) && !started) {
      String what = !pin.path("state").equals(state.path("state")) ? "its state is " + pin.path("state").asString()
          + ", it was " + state.path("state").asString() : "it was updated at " + pin.path("updatedAt").asString();
      throw ConnectorException.denied("Silence " + id + " changed after the approval (" + Matchers.abbreviate(what)
          + "). Not executed: read it again with " + AlertmanagerTools.SILENCES + " and ask for a new approval.");
    }
    String unknown = "Whether silence " + id + " was expired isn't known. Check with " + AlertmanagerTools.SILENCES
        + " and id " + id + ": its state says.";
    PrometheusApi.Answer a = api.change(c, "DELETE", uri, null, "the expiry of silence " + id,
        "The answer to DELETE /" + AlertmanagerApi.SILENCE + id + " was lost. " + unknown);
    if (a.status() == 404) {
      throw ConnectorException.badInput("Silence " + id + " no longer exists: nothing was expired.");
    }
    if (!a.ok()) {
      throw AlertmanagerApi.error(a, AlertmanagerApi.SILENCE + id, "the expiry of silence " + id, s, unknown);
    }
    ObjectNode sil = now.shown();
    ObjectNode out = F.objectNode();
    out.put("id", id);
    out.put("expired", true);
    out.put("stateBefore", sil.path("state").asString());
    out.set("matchers", sil.get("matchers").deepCopy());
    out.put("request", "DELETE /" + AlertmanagerApi.SILENCE + id);
    String text = "Silence " + id + " expired on " + cfg.name() + " (it was " + sil.path("state").asString() + "): "
        + ListAnswers.cut(AlertmanagerAnswers.matchersText(sil), 1_000) + ". Notifications of the alerts it silenced "
        + "resume.";
    return ToolResult.json(out, OutputSanitizer.sanitize(text));
  }

  private static String expireId(ToolCall call) throws Plan.Refusal {
    JsonNode args = call.arguments();
    for (String name : args.propertyNames()) {
      if (!EXPIRE_ARGS.contains(name)) {
        throw new Plan.Refusal("bad-argument", AlertmanagerTools.EXPIRE_SILENCE + " takes no argument "
            + Matchers.abbreviate(name) + ".", null);
      }
    }
    SilenceRequest.note(args);
    return AlertmanagerRead.id(args);
  }

  /**
   * A silence as Alertmanager has it now.
   *
   * @param raw   its answer, for the pin: {@code updatedAt} and the state exactly as the server wrote them
   * @param shown the same as an answer shows it, sanitized and cut
   */
  private record Current(JsonNode raw, ObjectNode shown) {

    /** What must still hold when the expiry runs: the silence, its last update and its state. */
    ObjectNode pin(String id) {
      return F.objectNode().put("id", id).put("updatedAt", raw.path("updatedAt").asString(""))
          .put("state", raw.path("status").path("state").asString(""));
    }
  }

  /** The silence {@code id} now, or {@code null} when Alertmanager has none of that id. */
  private Current current(PrometheusApi.Call c, PrometheusSettings s, String id) throws ConnectorException {
    PrometheusApi.Answer a = api.fetch(c, AlertmanagerApi.SILENCE + id, List.of(), "the silence");
    if (a.status() == 404) {
      return null;
    }
    if (!a.ok()) {
      throw AlertmanagerApi.error(a, AlertmanagerApi.SILENCE + id, "the silence", s, null);
    }
    PromJson.Tree t = PromJson.read(a.body(), a.cut(), new PromJson.Bounds(2, PromJson.INNER_ITEMS),
        AlertmanagerApi.WHOSE);
    JsonNode raw = t.root();
    if (t.cut() || !id.equals(raw.path("id").asString("").toLowerCase(java.util.Locale.ROOT))
        || raw.path("updatedAt").asString("").length() > 64 || raw.path("status").path("state").asString("")
        .length() > 32) {
      throw ConnectorException.resourceError("Alertmanager answered for silence " + id + " with something GateRook "
          + "can't read as that silence.", null);
    }
    return new Current(raw, AlertmanagerAnswers.silence(raw, c.ctx().limits().maxCellChars()));
  }

  // ── Shared ────────────────────────────────────────────────────────────────────────────────────────────────

  /** The alerts of {@code t} as the approver sees them: a count and the first {@link #SHOWN}. */
  private static void hidden(PromJson.Tree t, List<Field> impact, int maxCellChars, String label) {
    long total = t.total(t.data());
    Map<String, Integer> states = new LinkedHashMap<>();
    List<Field> shown = new ArrayList<>();
    for (JsonNode a : t.data()) {
      ObjectNode alert = AlertmanagerAnswers.alert(a, maxCellChars);
      states.merge(alert.path("state").asString(""), 1, Integer::sum);
      if (shown.size() < SHOWN) {
        shown.add(new Field("Alert", alertLine(alert)));
      }
    }
    List<String> parts = new ArrayList<>();
    states.forEach((state, k) -> parts.add(k + " " + state));
    impact.add(new Field(label, total == 0 ? "None now" : total + (t.cut() ? "+" : "") + (total > t.data().size()
        ? "" : ": " + String.join(", ", parts))));
    impact.addAll(shown);
    if (total > shown.size()) {
      impact.add(new Field("More alerts", (total - shown.size()) + (t.cut() ? "+" : "") + " more match"));
    }
  }

  /** The alerts of {@code t} that silence {@code id} silences, for the approver. */
  private static void silencedBy(PromJson.Tree t, String id, List<Field> impact, int maxCellChars) {
    List<ObjectNode> mine = new ArrayList<>();
    for (JsonNode a : t.data()) {
      for (JsonNode by : a.path("status").path("silencedBy")) {
        if (id.equals(by.asString("").toLowerCase(java.util.Locale.ROOT))) {
          mine.add(AlertmanagerAnswers.alert(a, maxCellChars));
          break;
        }
      }
    }
    boolean more = t.total(t.data()) > t.data().size() || t.cut();
    impact.add(new Field("Alerts it silences now", mine.isEmpty() && !more ? "None now"
        : mine.size() + (more ? "+" : "")));
    for (int i = 0; i < Math.min(SHOWN, mine.size()); i++) {
      impact.add(new Field("Alert", alertLine(mine.get(i))));
    }
    if (mine.size() > SHOWN) {
      impact.add(new Field("More alerts", (mine.size() - SHOWN) + " more"));
    }
  }

  private static String alertLine(ObjectNode alert) {
    return ListAnswers.cut(QueryAnswers.labelsText(alert.path("labels")) + " · " + alert.path("state").asString()
        + (alert.path("startsAt").asString().isEmpty() ? "" : " since " + alert.path("startsAt").asString()), 1_000);
  }

  /** The canonical approved request: what {@code execute} builds again, compares and sends. */
  static ObjectNode payload(String tool, String method, URI uri, JsonNode body) {
    ObjectNode p = F.objectNode().put("tool", tool).put("method", method).put("url", uri.toString());
    if (body != null) {
      p.set("body", body.deepCopy());
    }
    return p;
  }

  /** The same JSON as stored and read back: number types as a parser gives them. */
  private static JsonNode canonical(JsonNode n) {
    return JSON.readTree(JSON.writeValueAsString(n));
  }

  /** The HTTP request exactly as it is sent, the credentials masked. */
  static String request(String method, URI uri, JsonNode body, PrometheusSettings s) {
    StringBuilder text = new StringBuilder(method).append(' ').append(uri).append("\nAccept: application/json");
    if (body != null) {
      text.append("\nContent-Type: application/json");
    }
    if (s.tenant() != null) {
      text.append("\nX-Scope-OrgID: ").append(s.tenant());
    }
    if (s.auth() != PrometheusSettings.Auth.NONE) {
      text.append("\nAuthorization: ‹masked›");
    }
    if (body != null) {
      text.append("\n\n").append(PrettyJson.writer(JSON).writeValueAsString(body));
    }
    return text.toString();
  }

  private static Map<String, String> facets(String tool, String action) {
    Map<String, String> f = new LinkedHashMap<>();
    f.put("tool", tool);
    f.put("alertmanager.action", action);
    return f;
  }

  private static Instant instant(JsonNode n) {
    if (n == null || !n.isString()) {
      return null;
    }
    try {
      return Instant.parse(n.asString());
    } catch (DateTimeParseException e) {
      return null;
    }
  }

  static String forAgent(Plan.Refusal r) {
    return r.getMessage() + (r.hint == null ? "" : " " + r.hint);
  }

  private static String shorten(String s) {
    String one = s.replace('\n', ' ');
    return one.length() <= 120 ? one : one.substring(0, 119) + "…";
  }
}
