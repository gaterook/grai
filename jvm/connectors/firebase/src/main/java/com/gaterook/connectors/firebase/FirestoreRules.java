package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Read the deployed rules of the configured database or compile source without a simulation. */
final class FirestoreRules {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private FirestoreRules() {}

  static void validate(String tool, JsonNode args, FirestoreSettings s, long requestLimit) throws Refusal {
    if (s.emulator() != null) {
      throw Refusal.bad("The Firebase Rules API is unavailable on this emulator connection.", null);
    }
    if (FirestoreTools.RULES_READ.equals(tool)) {
      if (s.restricted()) {
        throw new Refusal(Refusal.NOT_ALLOWED_COLLECTION, "Reading database-wide rules needs access to every collection.", null);
      }
      return;
    }
    if (args.propertyNames().stream().anyMatch(k -> !Set.of("connection", "source").contains(k))) {
      throw Refusal.bad("Provide rules source only. Test suites and simulation are unavailable.", null);
    }
    String source = args.path("source").asString("");
    if (source.isBlank() || Names.utf8Length(source) > Math.min(128 * 1024L, requestLimit)) {
      throw Refusal.bad("Provide nonempty rules source within the request limit (at most 128 KiB).", null);
    }
  }

  static ToolResult run(String tool, JsonNode args, FirestoreSettings s, GoogleHttp.Caller caller, FirestoreApi api)
      throws Refusal, ConnectorException {
    validate(tool, args, s, caller.ctx().limits().maxRequestBytes());
    GoogleHttp.Caller c = new GoogleHttp.Caller(caller.cfg(), caller.spec(),
        List.of("https://www.googleapis.com/auth/firebase.readonly"), caller.secrets(), caller.ctx(), null);
    URI configured = api.http().cloud().endpoints().service("gcp.firebaserules");
    String base = (configured == null ? "https://firebaserules.googleapis.com" : configured.toString()).replaceAll("/$", "") + "/v1/";
    String project = "projects/" + s.project();
    if (FirestoreTools.RULES_CHECK.equals(tool)) {
      ObjectNode request = F.objectNode();
      request.putObject("source").putArray("files").addObject().put("name", "firestore.rules")
          .put("content", args.path("source").asString());
      JsonNode answer = request(api, c, base + project + ":test", request);
      JsonNode issues = answer.path("issues");
      ObjectNode result = F.objectNode().put("valid", !issues.valueStream()
          .anyMatch(i -> "ERROR".equals(i.path("severity").asString(""))));
      result.set("issues", issues.isArray() ? issues : F.arrayNode());
      return ToolResult.json(result, result.path("valid").asBoolean() ? "Rules compiled." : "Rules contain errors.");
    }
    String release = project + "/releases/cloud.firestore" + (FirestoreSettings.DEFAULT_DATABASE.equals(s.database())
        ? "" : "/" + s.database());
    JsonNode deployed = request(api, c, base + release, null);
    String name = deployed.path("rulesetName").asString("");
    String parent = project + "/rulesets/";
    if (!release.equals(deployed.path("name").asString("")) || !name.startsWith(parent)
        || !name.substring(parent.length()).matches("[A-Za-z0-9_-]{1,128}")) {
      throw ConnectorException.denied("Firebase did not confirm this database's deployed ruleset.");
    }
    JsonNode rules = request(api, c, base + name, null);
    if (!name.equals(rules.path("name").asString("")) || !rules.at("/source/files").isArray()) {
      throw ConnectorException.denied("Firebase returned an unexpected ruleset.");
    }
    ObjectNode out = F.objectNode().put("ruleset", name);
    out.set("files", rules.at("/source/files"));
    return ToolResult.json(out, "Deployed rules of " + s.label() + ".");
  }

  private static JsonNode request(FirestoreApi api, GoogleHttp.Caller c, String url, ObjectNode body)
      throws ConnectorException {
    URI uri = URI.create(url);
    GoogleHttp http = api.http();
    Map<String, List<String>> headers = http.token(c, uri, http.cloud()::sendsGoogleTokensTo, true);
    try (GoogleHttp.Answer result = http.send(c.ctx(), body == null ? "GET" : "POST", uri, headers,
        body == null ? null : body.toString().getBytes(StandardCharsets.UTF_8), "Firebase Rules", false)) {
      if (!result.ok()) {
        throw ConnectorException.resourceError("Firebase Rules returned HTTP " + result.status
            + ". Check this project's Rules API access.", null);
      }
      return result.json(FirestoreConnector.budget(c.ctx()));
    }
  }
}
