package com.gaterook.connectors.influxdb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.influxdb.InfluxHttp.Call;
import com.gaterook.connectors.influxdb.InfluxHttp.Request;
import com.gaterook.connectors.influxdb.InfluxSettings.Family;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Creation and targeted point deletion. Each approved change uses exactly one native mutating request. */
record InfluxChanges(String tool, String database, String measurement, Instant start, Instant stop,
    Map<String, String> tags, String retentionPolicy) {
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  static boolean handles(String tool) { return InfluxTools.CREATE_DB.equals(tool) || InfluxTools.DELETE.equals(tool); }
  boolean deletion() { return InfluxTools.DELETE.equals(tool); }

  static InfluxChanges parse(String tool, JsonNode args, InfluxSettings s) throws ConnectorException {
    String db = args.path("database").asString("");
    if (!InfluxDbConnector.validDatabase(db) || !safeText(db) || db.startsWith("_") || !s.allows(db)) {
      throw ConnectorException.denied("Choose a permitted user database for this change.");
    }
    if (s.family() == Family.V2 && s.organization() == null) {
      throw ConnectorException.badInput("Set the organization on the InfluxDB 2 connection to verify its target.");
    }
    boolean delete = InfluxTools.DELETE.equals(tool);
    if (!delete && !InfluxTools.CREATE_DB.equals(tool)) throw ConnectorException.badInput("Unknown InfluxDB change.");
    var accepted = delete ? Set.of("connection", "database", "measurement", "start", "stop", "tags", "note", "retentionPolicy")
        : Set.of("connection", "database", "note");
    for (String key : args.propertyNames()) {
      if (!accepted.contains(key)) throw ConnectorException.badInput("Unknown argument for this InfluxDB change.");
    }
    if (!delete) return new InfluxChanges(tool, db, null, null, null, Map.of(), null);
    if (s.family() == Family.V3) {
      throw ConnectorException.badInput("The selected InfluxDB 3 Core API does not support scoped point deletion.");
    }
    String measurement = args.path("measurement").asString("");
    if (!safeText(measurement)) throw ConnectorException.badInput("Supply one measurement without quotes or backslashes.");
    String rp = args.path("retentionPolicy").asString(null);
    if (s.family() == Family.V1 && !safeText(rp) || s.family() != Family.V1 && rp != null) {
      throw ConnectorException.badInput("Name the exact retention policy for InfluxDB 1.x only.");
    }
    Instant start = time(args, "start");
    Instant stop = time(args, "stop");
    if (!start.isBefore(stop)) throw ConnectorException.badInput("stop must be later than start.");
    var tags = new TreeMap<String, String>();
    if (args.has("tags")) {
      var raw = args.path("tags");
      if (!raw.isObject() || raw.size() > 16) throw ConnectorException.badInput("Use at most 16 exact tag matches.");
      for (var pair : raw.properties()) {
        String key = pair.getKey();
        if (!key.matches("[A-Za-z][A-Za-z0-9_]{0,63}") || key.equalsIgnoreCase("time")
            || !pair.getValue().isString() || !safeText(pair.getValue().asString())) {
          throw ConnectorException.badInput("A tag match needs a non-reserved tag key and a nonempty literal value "
              + "of up to 255 characters without quotes, control characters or backslashes.");
        }
        tags.put(key, pair.getValue().asString());
      }
    }
    return new InfluxChanges(tool, db, measurement, start, stop, java.util.Collections.unmodifiableMap(tags), rp);
  }

  private static boolean safeText(String v) {
    return v != null && !v.isBlank() && v.length() <= 255 && v.chars().noneMatch(c ->
        Character.isISOControl(c) || c == '"' || c == '\\');
  }

  private static Instant time(JsonNode args, String field) throws ConnectorException {
    try {
      Instant t = Instant.parse(args.path(field).asString(""));
      java.math.BigInteger.valueOf(t.getEpochSecond()).multiply(java.math.BigInteger.valueOf(1_000_000_000L))
          .add(java.math.BigInteger.valueOf(t.getNano())).longValueExact();
      return t;
    } catch (DateTimeException | ArithmeticException e) {
      throw ConnectorException.badInput("Use an RFC 3339 " + field + " timestamp within the nanosecond range.");
    }
  }

  record Target(String org, String bucket) {
    ObjectNode json() {
      ObjectNode node = F.objectNode();
      if (org != null) node.put("orgId", org);
      if (bucket != null) node.put("bucketId", bucket);
      return node;
    }
  }

  Target target(InfluxHttp http, Call call) throws ConnectorException {
    if (call.settings().family() != Family.V2) return new Target(null, null);
    String org = call.settings().organization();
    var orgs = lookup(http, call, Request.get("/api/v2/orgs", "Organization lookup", "org", org, "limit", "2"), "orgs");
    String orgId = id(orgs, "id");
    if (!org.equals(orgs.path("name").asString(null))) throw unresolved();
    if (!deletion()) return new Target(orgId, null);
    var bucket = lookup(http, call, Request.get("/api/v2/buckets", "Bucket lookup", "orgID", orgId,
        "name", database, "limit", "2"), "buckets");
    if (!database.equals(bucket.path("name").asString(null)) || !orgId.equals(bucket.path("orgID").asString(null))) {
      throw unresolved();
    }
    return new Target(orgId, id(bucket, "id"));
  }

  private static JsonNode lookup(InfluxHttp http, Call call, Request req, String field) throws ConnectorException {
    var response = http.send(call, req, 64 * 1024);
    if (!response.ok()) throw unresolved();
    var list = InfluxHttp.json(response, "Target verification").path(field);
    if (!list.isArray() || list.size() != 1) throw unresolved();
    return list.get(0);
  }

  private static String id(JsonNode item, String key) throws ConnectorException {
    String id = item.path(key).asString("");
    if (!id.matches("[0-9a-fA-F]{16}")) throw unresolved();
    return id;
  }

  private static ConnectorException unresolved() {
    return ConnectorException.denied("Cannot verify a unique organization and bucket for this change.");
  }

  Request request(InfluxSettings settings, Target target) {
    String what = deletion() ? "InfluxDB point deletion" : "InfluxDB database creation";
    var body = F.objectNode();
    if (settings.family() == Family.V1) {
      String query;
      if (!deletion()) {
        query = "CREATE DATABASE " + identifier(database);
      } else {
        StringBuilder clause = new StringBuilder("DELETE FROM ").append(identifier(retentionPolicy)).append('.')
            .append(identifier(measurement)).append(" WHERE time >= '").append(start).append("' AND time < '").append(stop).append("'");
        tags.forEach((k, v) -> clause.append(" AND ").append(identifier(k)).append(" = '")
            .append(v.replace("'", "\\'")).append("'"));
        query = clause.toString();
      }
      return Request.post("/query", "application/x-www-form-urlencoded", InfluxHttp.form("q", query,
          "db", deletion() ? database : null), what, true);
    }
    if (settings.family() == Family.V3) {
      return json("/api/v3/configure/database", body.put("db", database), what);
    }
    if (!deletion()) {
      body.put("orgID", target.org()).put("name", database).putArray("retentionRules");
      return json("/api/v2/buckets", body, what);
    }
    StringBuilder predicate = new StringBuilder("_measurement=").append(identifier(measurement));
    tags.forEach((k, v) -> predicate.append(" AND ").append(identifier(k)).append('=').append(identifier(v)));
    // InfluxDB OSS 2.x deletes the sample at the API's stop timestamp too. The public tool's exclusive end
    // becomes the preceding representable nanosecond, including when the entire window is one nanosecond.
    body.put("start", start.toString()).put("stop", stop.minusNanos(1).toString()).put("predicate", predicate.toString());
    return json("/api/v2/delete", body, what, "orgID", target.org(), "bucketID", target.bucket());
  }

  private static String identifier(String s) { return "\"" + s + "\""; }

  private static Request json(String path, ObjectNode body, String what, String... query) {
    return Request.post(path, "application/json", InfluxHttp.JSON.writeValueAsBytes(body), what, true, query);
  }

  ActionPreview preview(ConnectionConfig cfg, InfluxSettings settings, Target target) {
    var args = F.objectNode().put("database", database);
    if (deletion()) {
      args.put("measurement", measurement).put("start", start.toString()).put("stop", stop.toString());
      if (retentionPolicy != null) args.put("retentionPolicy", retentionPolicy);
      var pairs = args.putObject("tags");
      tags.forEach(pairs::put);
    }
    var payload = F.objectNode().put("tool", tool).put("connectionId", cfg.id()).put("version", cfg.version())
        .put("family", settings.family().id);
    payload.set("arguments", args);
    if (target != null) payload.set("target", target.json());
    String body = target == null && settings.family() == Family.V2 ? args.toPrettyString()
        : InfluxDbConnector.requestText(settings, request(settings, target));
    var review = ActionPreview.of(ActionPreview.Kind.TEXT, "text", body, cfg.name() + " · " + database,
        deletion() ? "Delete points in " + database + " / " + measurement : "Create " + database).withPayload(payload);
    return deletion() ? review.withWarnings(java.util.List.of("All matching points in the reviewed time range may be permanently deleted."))
        : review;
  }

  static ToolResult execute(String tool, InfluxHttp http, Call c) throws ConnectorException {
    var saved = c.ctx().approvedPayload();
    if (!c.ctx().approved() || c.ctx().approvalId().isEmpty() || saved.isEmpty()) {
      throw ConnectorException.denied("A human must approve the exact InfluxDB change first.");
    }
    var p = saved.get();
    if (!tool.equals(p.path("tool").asString(null)) || !c.cfg().id().equals(p.path("connectionId").asString(null))
        || c.cfg().version() != p.path("version").asLong(-1) || !c.settings().family().id.equals(p.path("family").asString(null))) {
      throw ConnectorException.denied("This approval does not match the current connection and operation.");
    }
    var change = parse(tool, p.path("arguments"), c.settings());
    var target = change.target(http, c);
    if (!target.json().equals(p.get("target"))) throw ConnectorException.denied("The approved target changed. Review it again.");
    var req = change.request(c.settings(), target);
    var reply = http.send(c, req, 64 * 1024);
    if (!reply.ok()) {
      if (reply.status() >= 500 && reply.status() != 501) throw ConnectorException.outcomeUnknown(
          "InfluxDB did not confirm the change. Inspect the target before retrying.", null);
      throw ConnectorException.resourceError("InfluxDB refused the change (HTTP " + reply.status()
          + "). Check permissions and the target API.", null);
    }
    if (c.settings().family() == Family.V2 && reply.status() != (change.deletion() ? 204 : 201)) {
      throw ConnectorException.outcomeUnknown("InfluxDB returned an unexpected acknowledgment. Inspect the target before retrying.", null);
    }
    if (c.settings().family() == Family.V1) {
      JsonNode results;
      try {
        results = InfluxHttp.JSON.readTree(reply.body()).path("results");
      } catch (tools.jackson.core.JacksonException e) {
        throw ConnectorException.outcomeUnknown("InfluxDB returned an unreadable acknowledgment. Inspect the target before retrying.", null);
      }
      if (!results.isArray() || results.size() != 1 || !results.get(0).isObject()) throw ConnectorException.outcomeUnknown(
          "InfluxDB returned no recognizable acknowledgment. Inspect the target before retrying.", null);
      if (results.get(0).has("error")) throw ConnectorException.resourceError("InfluxDB refused the reviewed command.", null);
    }
    var out = F.objectNode().put("accepted", true).put("database", change.database);
    return ToolResult.json(out, change.deletion() ? "InfluxDB accepted the targeted point deletion." : "InfluxDB accepted database creation.");
  }
}
