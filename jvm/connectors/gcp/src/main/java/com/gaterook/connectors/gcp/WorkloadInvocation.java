package com.gaterook.connectors.gcp;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.net.URI;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** A single POST to the canonical HTTPS endpoint returned by the Google control plane. */
record WorkloadInvocation(String resource, String project, String region, String name, boolean function, String body) {
  static final String TOOL = "gcp_invoke";
  private static final Pattern RESOURCE = Pattern.compile("//(run|cloudfunctions)\\.googleapis\\.com/projects/"
      + "([a-z][a-z0-9-]{4,28}[a-z0-9]|[1-9][0-9]{0,19})/locations/([a-z]+-[a-z]+[0-9]+)/"
      + "(services|functions)/([A-Za-z][A-Za-z0-9_-]{0,62})");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  static WorkloadInvocation of(JsonNode args, GcpPolicy p, long limit) throws Refusal {
    String resource = args.path("resource").asString("");
    Matcher m = RESOURCE.matcher(resource);
    if (!m.matches() || m.group(1).equals("run") != m.group(4).equals("services")) {
      throw new Refusal("bad_input", "Provide the full Google resource name of a Cloud Run service or HTTP function.", null);
    }
    DescribeRequest.checkService(m.group(1), m.group(1), p);
    if (!p.regionAllowed(m.group(3)) || !p.resourceAllowed(resource)) {
      throw new Refusal("resource_not_allowed", "This workload is outside the permitted resources or regions.", null);
    }
    String body = args.path("body").asString(null);
    if (!args.path("body").isString() || Call.utf8(body) > Math.min(256 * 1024, limit)) {
      throw new Refusal("bad_input", "Provide a UTF-8 request body within the endpoint limit, up to 256 KiB.", null);
    }
    return new WorkloadInvocation(resource, m.group(2), m.group(3), m.group(5), m.group(4).equals("functions"), body);
  }

  record Deployment(URI endpoint, String revision) {}

  Deployment resolve(Call c, ApiCall checker) throws ConnectorException {
    checker.requireProject(project);
    LiveRoutes.Target route = LiveRoutes.of(resource, c.endpoints()::service)
        .orElseThrow(() -> ConnectorException.denied("This workload has no Google management route."));
    JsonNode state = c.api().get(route.uri(), "Google workload metadata");
    String path = resource.substring(resource.indexOf("/projects/") + 1);
    if (!path.equals(state.path("name").asString("")) || state.hasNonNull("deleteTime") || state.hasNonNull("eventTrigger")) {
      throw ConnectorException.denied("The Google API did not confirm this HTTP workload.");
    }
    String rev = function ? state.path("updateTime").asString("") : state.path("etag").asString("");
    String endpoint = function ? state.path("serviceConfig").path("uri").asString(state.path("url").asString(""))
        : state.path("uri").asString("");
    URI uri;
    try {
      uri = URI.create(endpoint);
    } catch (IllegalArgumentException e) {
      throw ConnectorException.denied("Google did not return a canonical HTTPS workload endpoint.");
    }
    boolean run = uri.getHost() != null && uri.getHost().matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.run\\.app")
        && uri.getRawPath().isEmpty();
    boolean gen1 = function && (region + "-" + project + ".cloudfunctions.net").equals(uri.getHost())
        && ("/" + name).equals(uri.getRawPath());
    if (rev.isBlank() || !"https".equals(uri.getScheme()) || uri.getUserInfo() != null || uri.getPort() != -1
        || uri.getRawQuery() != null || uri.getRawFragment() != null || (!run && !gen1)) {
      throw ConnectorException.denied("Google did not confirm a versioned deployment at a canonical HTTPS workload endpoint.");
    }
    return new Deployment(uri, rev);
  }

  ActionPreview preview(ConnectionConfig cfg, Deployment d) {
    ObjectNode payload = F.objectNode().put("tool", TOOL).put("resource", resource).put("body", body)
        .put("connectionId", cfg.id()).put("version", cfg.version());
    if (d != null) {
      payload.put("endpoint", d.endpoint().toString()).put("revision", d.revision());
    }
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", body, resource, "Invoke HTTP workload on " + cfg.name())
        .withFields(List.of(new ActionPreview.Field("POST destination", d == null ? resource : d.endpoint().toString()),
            new ActionPreview.Field("Content type", "text/plain; charset=utf-8"))).withPayload(payload);
  }

  @FunctionalInterface
  interface Sender {
    int post(GoogleApi api, URI endpoint, String body) throws ConnectorException;
  }

  ToolResult invoke(Call c, ApiCall checker, JsonNode approved, Sender transport) throws ConnectorException {
    Deployment current = resolve(c, checker);
    if (!current.endpoint().toString().equals(approved.path("endpoint").asString(""))
        || !current.revision().equals(approved.path("revision").asString(""))) {
      throw ConnectorException.denied("The workload changed after approval. Prepare it again.");
    }
    if (!c.ctx().acquire("gcp:" + c.settings().consumerProject() + ":api", ApiCall.API_PER_MINUTE)) {
      throw ConnectorException.resourceError("The connection's Google API quota is exhausted.", null);
    }
    int status = transport.post(c.api(), current.endpoint(), body);
    return ToolResult.json(F.objectNode().put("resource", resource).put("httpStatus", status),
        "The HTTP workload returned status " + status + ".");
  }
}
