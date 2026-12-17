package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sRequests.CreateJob;
import com.gaterook.connectors.kubernetes.K8sRequests.Patch;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** A reviewed API dry run that must match a fresh dry run immediately before the actual PATCH or create-only POST. */
final class ReviewedChanges {

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
  private static final KindInfo CRON = Kinds.builtIn().resolve("cronjobs.batch").orElseThrow();
  private static final KindInfo JOB = Kinds.builtIn().resolve("jobs.batch").orElseThrow();
  private static final List<String> UID_LABELS = List.of("controller-uid", "batch.kubernetes.io/controller-uid");

  private ReviewedChanges() {}

  private record Review(String path, ObjectNode body, boolean create, ObjectNode before, ObjectNode after,
      ObjectNode state) {}

  static ActionPreview describe(Patch p, ConnectionConfig cfg, String target) {
    ObjectNode payload = NODES.objectNode().put("method", "PATCH").put("path", p.kind().path(p.namespace(), p.name()))
        .put("patchSha256", K8sText.sha256(p.patch()));
    return preview(cfg, target, payload);
  }

  static ActionPreview describe(CreateJob j, ConnectionConfig cfg, String target) {
    ObjectNode payload = NODES.objectNode().put("method", "POST").put("source", CRON.path(j.namespace(), j.cronJob()))
        .put("path", JOB.path(j.namespace(), null)).put("name", j.name());
    return preview(cfg, target, payload);
  }

  private static ActionPreview preview(ConnectionConfig cfg, String target, ObjectNode payload) {
    payload.put("connectionId", cfg.id()).put("connectionVersion", Long.toString(cfg.version()));
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", payload.toString(), cfg.name() + " · " + target,
        payload.path("method").asString() + " " + payload.path("path").asString()).withPayload(payload);
  }

  static PreparedAction prepare(Patch p, K8sApi api, ConnectionConfig cfg, String target, ExecContext ctx)
      throws ConnectorException {
    return approve(p.kind().display(p.name()), describe(p, cfg, target), inspect(p, api, ctx), ctx);
  }

  static PreparedAction prepare(CreateJob j, K8sApi api, ConnectionConfig cfg, String target, ExecContext ctx)
      throws ConnectorException {
    return approve(JOB.display(j.name()), describe(j, cfg, target), inspect(j, api, ctx), ctx);
  }

  private static PreparedAction approve(String name, ActionPreview preview, Review review, ExecContext ctx) {
    ObjectNode after = ObjectNormalizer.forAgent(review.after());
    ObjectNode before = review.before() == null ? null : ObjectNormalizer.forAgent(review.before());
    YamlDiff diff = YamlDiff.of(name, "server dry run", before, after);
    if (diff.lines().isEmpty()) {
      return review.after().equals(review.before()) ? PreparedAction.noChange(name + " already matches the patch.")
          : PreparedAction.reject("The change contains only hidden values and cannot be reviewed.");
    }
    String text = String.join("\n", diff.lines());
    if (diff.lines().size() > ApplyTool.MAX_DIFF_LINES
        || text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > ctx.limits().maxResponseBytes()) {
      return PreparedAction.reject("The dry-run diff exceeds the review limit.");
    }
    return PreparedAction.approval(ActionPreview.of(ActionPreview.Kind.DIFF, "diff", text, preview.target(),
        preview.summary()).withPayload(preview.payload()), review.state());
  }

  static ToolResult execute(Patch p, K8sApi api, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    JsonNode approved = prior(ctx);
    return commit(p.kind().display(p.name()), cfg, api, ctx, approved, inspect(p, api, ctx));
  }

  static ToolResult execute(CreateJob j, K8sApi api, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    JsonNode approved = prior(ctx);
    return commit(JOB.display(j.name()), cfg, api, ctx, approved, inspect(j, api, ctx));
  }

  private static JsonNode prior(ExecContext ctx) throws ConnectorException {
    return ctx.preparedState().filter(s -> s.hasNonNull("uid") && s.hasNonNull("rv") && s.hasNonNull("after"))
        .orElseThrow(() -> ConnectorException.denied("The approved server dry run is missing."));
  }

  private static ToolResult commit(String name, ConnectionConfig cfg, K8sApi api, ExecContext ctx, JsonNode approved,
      Review review) throws ConnectorException {
    if (!review.state().equals(approved)) {
      throw ConnectorException.denied("The source object or server dry run changed after approval. Request a new review.");
    }
    send(api, review.path(), review.body(), review.create(), false, ctx);
    return ToolResult.json(NODES.objectNode().put("status", "completed").put("object", name),
        (review.create() ? "Created " : "Patched ") + name + " on " + cfg.name() + ".");
  }

  private static Review inspect(Patch p, K8sApi api, ExecContext ctx) throws ConnectorException {
    String path = p.kind().path(p.namespace(), p.name());
    ObjectNode live = get(api, p.kind(), p.namespace(), p.name(), ctx);
    ObjectNode state = identity(live);
    ObjectNode body = p.patch().deepCopy();
    // uid and resourceVersion are Kubernetes preconditions on the live write, including changes after the last GET.
    body.withObject("metadata").put("uid", state.path("uid").asString()).put("resourceVersion", state.path("rv").asString());
    ObjectNode dry = object(send(api, path, body, false, true, ctx), p.kind(), p.namespace(), p.name());
    if (!live.path("metadata").path("uid").equals(dry.path("metadata").path("uid"))) {
      throw ConnectorException.denied("The dry run returned a different object identity.");
    }
    checkPod(dry);
    // Inline environment values are masked in the review. A patch cannot silently change anything the approver
    // cannot see, even if the same patch changes other, visible fields.
    if (!inlineEnvironment(live).equals(inlineEnvironment(dry))) {
      throw ConnectorException.denied("The patch changes inline environment values that are hidden from the review.");
    }
    ObjectNode after = ObjectNormalizer.forHash(dry);
    state.put("after", K8sText.sha256(after));
    return new Review(path, body, false, ObjectNormalizer.forHash(live), after, state);
  }

  private static Review inspect(CreateJob j, K8sApi api, ExecContext ctx) throws ConnectorException {
    ObjectNode cron = get(api, CRON, j.namespace(), j.cronJob(), ctx);
    ObjectNode state = identity(cron);
    JsonNode template = cron.at("/spec/jobTemplate");
    if (!template.path("spec").isObject() || !template.at("/spec/template/spec/containers").isArray()
        || template.at("/spec/template/spec/containers").isEmpty()
        || template.path("spec").has("selector") || template.path("spec").path("manualSelector").asBoolean(false)) {
      throw ConnectorException.badInput("The CronJob needs a pod template and an automatically generated Job selector.");
    }
    ObjectNode job = NODES.objectNode().put("apiVersion", JOB.apiVersion()).put("kind", JOB.kind());
    ObjectNode metadata = job.putObject("metadata").put("namespace", j.namespace()).put("name", j.name());
    for (String field : List.of("labels", "annotations")) {
      if (template.path("metadata").get(field) instanceof ObjectNode values) {
        ObjectNode copy = values.deepCopy();
        if (field.equals("annotations")) copy.remove(ObjectNormalizer.LAST_APPLIED);
        metadata.set(field, copy);
      }
    }
    job.set("spec", template.path("spec").deepCopy());
    checkPod(job);
    state.put("template", K8sText.sha256(job));
    String path = JOB.path(j.namespace(), null);
    ObjectNode dry = object(send(api, path, job, true, true, ctx), JOB, j.namespace(), j.name());
    checkPod(dry);
    ObjectNode after = ObjectNormalizer.forHash(dry);
    // Kubernetes generates a fresh controller UID and matching selector/template labels for each dry run of a Job.
    String uid = dry.at("/metadata/uid").asString(null);
    if (uid != null && !uid.isEmpty()) {
      for (String loc : List.of("/spec/selector/matchLabels", "/spec/template/metadata/labels", "/metadata/labels")) {
        if (after.at(loc) instanceof ObjectNode labels) {
          for (String label : UID_LABELS) {
            if (uid.equals(labels.path(label).asString(null))) labels.put(label, "<generated Job UID>");
          }
        }
      }
    }
    state.put("after", K8sText.sha256(after));
    return new Review(path, job, true, null, after, state);
  }

  private static JsonNode inlineEnvironment(JsonNode object) {
    var values = NODES.arrayNode();
    for (JsonNode pod : PodSpecs.of(object)) {
      for (String group : List.of("containers", "initContainers", "ephemeralContainers")) {
        for (JsonNode container : pod.path(group)) {
          for (JsonNode env : container.path("env")) {
            if (env.hasNonNull("value")) {
              ObjectNode entry = values.addObject().put("group", group);
              entry.set("container", container.path("name"));
              entry.set("name", env.path("name"));
              entry.set("value", env.path("value"));
            }
          }
        }
      }
    }
    return values;
  }

  private static void checkPod(ObjectNode object) throws ConnectorException {
    if (!PodSpecs.escapes(object).isEmpty()) {
      throw ConnectorException.denied("The dry run includes a host-accessing workload. This operation requires "
          + "an unprivileged pod template.");
    }
  }

  private static ObjectNode get(K8sApi api, KindInfo kind, String namespace, String name, ExecContext ctx)
      throws ConnectorException {
    try {
      return object(api.get(kind.path(namespace, name), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx),
          kind, namespace, name);
    } catch (K8sApi.StatusException e) {
      throw K8sErrors.of(e, kind.display(name));
    }
  }

  private static ObjectNode identity(ObjectNode object) throws ConnectorException {
    String uid = object.at("/metadata/uid").asString(null);
    String rv = object.at("/metadata/resourceVersion").asString(null);
    if (uid == null || uid.isBlank() || rv == null || rv.isBlank()) {
      throw ConnectorException.denied("The API server did not provide the source UID and resourceVersion.");
    }
    return NODES.objectNode().put("uid", uid).put("rv", rv);
  }

  private static ObjectNode object(JsonNode node, KindInfo kind, String namespace, String name)
      throws ConnectorException {
    if (!(node instanceof ObjectNode object) || !kind.apiVersion().equals(node.path("apiVersion").asString())
        || !kind.kind().equals(node.path("kind").asString()) || !name.equals(node.at("/metadata/name").asString())
        || !namespace.equals(node.at("/metadata/namespace").asString())) {
      throw ConnectorException.denied("The API server returned an object outside the requested identity or namespace.");
    }
    return object;
  }

  private static JsonNode send(K8sApi api, String path, ObjectNode body, boolean create, boolean dry, ExecContext ctx)
      throws ConnectorException {
    K8sApi.Query query = K8sApi.query().put("fieldManager", ApplyTool.FIELD_MANAGER).put("fieldValidation", "Strict")
        .put("dryRun", dry ? "All" : null);
    try {
      return api.send(create ? "POST" : "PATCH", path, query, K8sApi.ACCEPT_JSON,
          create ? K8sApi.ACCEPT_JSON : K8sApi.MERGE_PATCH, body.toString(), ctx);
    } catch (K8sApi.StatusException e) {
      throw K8sErrors.of(e, path);
    }
  }
}
