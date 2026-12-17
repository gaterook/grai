package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.Scale;
import com.gaterook.connectors.support.OutputSanitizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code k8s_scale}: what {@code kubectl scale} does — a new {@code spec.replicas} through the {@code scale}
 * subresource, the one RBAC grants as {@code deployments/scale} and autoscalers use — sent as a JSON merge patch with
 * the field manager {@code gaterook-scale}.
 *
 * <p>Held to what the person approved: {@code execute} reads the scale again and stops when the object was replaced or
 * its replica count moved since (a person, an autoscaler or GitOps scaled it). The patch carries the object's uid and
 * the {@code resourceVersion} of that read as preconditions, so a change in between fails (409) instead of being
 * overwritten.
 */
final class ScaleTool {

  static final String FIELD_MANAGER = "gaterook-scale";

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
  /** What looking for an autoscaler, or the generation after the patch, may take of the call's time. */
  private static final Duration EXTRA_READ = Duration.ofSeconds(1);

  private ScaleTool() {}

  /** The exact action without I/O: the command a person knows and the request it becomes. */
  static ActionPreview describe(Scale plan, ConnectionConfig cfg, String target) {
    String text = "kubectl scale " + plan.kind().display(plan.name()) + " --replicas=" + plan.replicas()
        + " --namespace " + plan.namespace();
    ObjectNode payload = NODES.objectNode();
    payload.put("apiVersion", plan.kind().apiVersion()).put("kind", plan.kind().kind())
        .put("namespace", plan.namespace()).put("name", plan.name()).put("replicas", plan.replicas());
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "sh", text, cfg.name() + " · " + target + " · ns "
        + plan.namespace(), KubernetesTools.SCALE + " · " + plan.kind().display(plan.name()) + " → "
        + plan.replicas() + " · " + cfg.name())
        .withFields(List.of(
            new Field("Request", "PATCH " + path(plan) + " · merge patch · field manager " + FIELD_MANAGER),
            new Field("Body", "{\"metadata\":{\"uid\":\"<uid of the approved object>\",\"resourceVersion\":"
                + "\"<its version when the scale runs>\"},\"spec\":{\"replicas\":" + plan.replicas() + "}}")))
        .withFacets(Map.of("k8s.kind", plan.kind().singular(), "k8s.namespace", plan.namespace(), "k8s.name",
            plan.name()))
        .withPayload(payload);
  }

  /** Before the request exists: the object and its scale, current → requested, and who else sets the count. */
  static PreparedAction prepare(Scale plan, K8sApi api, ConnectionConfig cfg, String target, ExecContext ctx)
      throws ConnectorException {
    String what = what(plan);
    JsonNode live = get(api, plan.kind().path(plan.namespace(), plan.name()), what, ctx);
    if (live == null) {
      return PreparedAction.reject(what + " not found.");
    }
    if (live.path("metadata").has("deletionTimestamp")) {
      return PreparedAction.reject(what + " is being deleted.");
    }
    JsonNode scale = get(api, path(plan), what, ctx);
    if (scale == null) {
      return PreparedAction.reject(what + " not found.");
    }
    int current = scale.path("spec").path("replicas").asInt(0);
    if (current == plan.replicas()) {
      return PreparedAction.noChange("unchanged: " + what + " already has " + K8sText.plural(current, "replica",
          "replicas") + ". Nothing to approve.");
    }
    List<Field> fields = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    fields.add(new Field("Workload", what));
    fields.add(new Field("Replicas", current + " → " + plan.replicas()));
    fields.add(new Field("Ready now", live.path("status").path("readyReplicas").asInt(0) + " of "
        + live.path("status").path("replicas").asInt(0)));
    fields.add(new Field("Pods", pods(plan, current)));
    if (plan.replicas() == 0) {
      warnings.add("Scales " + plan.kind().display(plan.name()) + " to 0: all of its pods stop, and nothing runs "
          + "until it is scaled up again.");
    }
    JsonNode owner = DeleteTool.controller(live.path("metadata"));
    if (owner != null) {
      warnings.add("Owned by " + owner.path("kind").asString("").toLowerCase(Locale.ROOT) + "/"
          + owner.path("name").asString("") + ", which sets its replicas back.");
    }
    if (plan.kind().kind().equals("StatefulSet") && plan.replicas() < current && "Delete".equals(live.path("spec")
        .path("persistentVolumeClaimRetentionPolicy").path("whenScaled").asString("Retain"))) {
      warnings.add("persistentVolumeClaimRetentionPolicy whenScaled: Delete — the claims of the pods that stop are "
          + "deleted, and the data on their volumes when those reclaim with Delete.");
    }
    autoscaler(plan, api, ctx, fields, warnings);
    Rollouts.gitOps(live).ifPresent(warnings::add);
    ObjectNode state = NODES.objectNode();
    state.put("uid", live.path("metadata").path("uid").asString());
    state.put("replicas", current);
    return PreparedAction.approval(describe(plan, cfg, target).withImpact(fields).withWarnings(warnings), state);
  }

  /** After approval: the approved object, at the replica count it had then, gets the new count. */
  static ToolResult execute(Scale plan, K8sApi api, ConnectionConfig cfg, ExecContext ctx)
      throws ConnectorException {
    JsonNode state = ctx.preparedState().orElse(null);
    String uid = state == null ? null : state.path("uid").asString(null);
    if (uid == null || uid.isEmpty() || !state.path("replicas").isIntegralNumber()) {
      throw ConnectorException.denied("The approved request has no object uid or replica count. Not scaled.");
    }
    int approved = state.path("replicas").asInt();
    String what = what(plan);
    JsonNode scale = get(api, path(plan), what, ctx);
    if (scale == null) {
      throw ConnectorException.resourceError(what + " is gone since approval. Not scaled.", null);
    }
    if (!uid.equals(scale.path("metadata").path("uid").asString())) {
      throw ConnectorException.resourceError(what + " was deleted or replaced after approval. Not scaled.", null);
    }
    int now = scale.path("spec").path("replicas").asInt(0);
    ObjectNode out = NODES.objectNode();
    out.put("kind", plan.kind().singular());
    out.put("name", plan.name());
    out.put("namespace", plan.namespace());
    out.put("replicas", plan.replicas());
    if (now != approved) {
      if (now == plan.replicas()) {
        out.put("status", "unchanged");
        return ToolResult.json(out, what + " already has " + K8sText.plural(now, "replica", "replicas") + " on "
            + cfg.name() + " (it was scaled after approval): nothing to change.");
      }
      throw ConnectorException.resourceError(what + " has " + now + " replicas now, not the " + approved + " it had "
          + "when this was approved (a person, an autoscaler or GitOps scaled it). Not scaled: ask again.", null);
    }
    ObjectNode patch = NODES.objectNode();
    patch.putObject("metadata").put("uid", uid).put("resourceVersion",
        scale.path("metadata").path("resourceVersion").asString(""));
    patch.putObject("spec").put("replicas", plan.replicas());
    try {
      api.patch(path(plan), K8sApi.query().put("fieldManager", FIELD_MANAGER), K8sApi.MERGE_PATCH,
          K8sApi.JSON.writeValueAsString(patch), ctx);
    } catch (StatusException e) {
      if (e.code == 409 || e.code == 404) {
        throw ConnectorException.resourceError(what + " changed while it was being scaled ("
            + OutputSanitizer.sanitize(K8sText.cut(e.getMessage(), 200)) + "). Not scaled.", null);
      }
      throw K8sErrors.of(e, what);
    }
    Long generation = generation(plan, api, ctx);
    out.put("status", "completed");
    out.put("previousReplicas", approved);
    out.put("generation", generation);
    String track = "k8s_get(kind=" + plan.kind().singular() + ", name=" + plan.name() + ")";
    out.put("hint", "Track it with " + track);
    return ToolResult.json(out, "Scaled " + what + " on " + cfg.name() + " from " + approved + " to "
        + K8sText.plural(plan.replicas(), "replica", "replicas") + (generation == null ? "" : " (generation "
            + generation + ")") + ". Track it with " + track + ".");
  }

  /** How many pods start or stop; a statefulset's by name, the highest ordinal first. */
  private static String pods(Scale plan, int current) {
    int requested = plan.replicas();
    boolean up = requested > current;
    int n = Math.abs(requested - current);
    if (!plan.kind().kind().equals("StatefulSet")) {
      return up ? n + " more start" : n + " stop";
    }
    String first = plan.name() + "-" + (up ? current : current - 1);
    String last = plan.name() + "-" + (up ? requested - 1 : requested);
    return (n == 1 ? first : first + " to " + last) + (up ? " start" : " stop, the highest ordinal first");
  }

  /** A HorizontalPodAutoscaler of the object sets the count on its own: the approver hears of it. */
  private static void autoscaler(Scale plan, K8sApi api, ExecContext ctx, List<Field> fields,
      List<String> warnings) {
    JsonNode list;
    try {
      list = api.get("apis/autoscaling/v2/namespaces/" + K8sApi.segment(plan.namespace())
          + "/horizontalpodautoscalers", K8sApi.query(), K8sApi.ACCEPT_JSON, ctx, EXTRA_READ);
    } catch (StatusException e) {
      fields.add(new Field("Autoscaler", "not checked: " + (e.code == 403 ? "forbidden by RBAC" : "HTTP " + e.code)));
      return;
    } catch (ConnectorException e) {
      fields.add(new Field("Autoscaler", "not checked: no answer in time"));
      return;
    }
    for (JsonNode hpa : list.path("items")) {
      JsonNode ref = hpa.path("spec").path("scaleTargetRef");
      if (!plan.kind().kind().equals(ref.path("kind").asString()) || !plan.name().equals(ref.path("name")
          .asString())) {
        continue;
      }
      String name = hpa.path("metadata").path("name").asString("");
      int min = hpa.path("spec").path("minReplicas").asInt(1);
      int max = hpa.path("spec").path("maxReplicas").asInt(0);
      fields.add(new Field("Autoscaler", "horizontalpodautoscaler/" + name + ", " + min + " to " + max + " replicas"));
      warnings.add(plan.replicas() == 0
          ? "HorizontalPodAutoscaler " + name + " pauses while " + plan.kind().display(plan.name()) + " has 0 "
              + "replicas, and scales it again once it has one."
          : "HorizontalPodAutoscaler " + name + " keeps " + plan.kind().display(plan.name()) + " between " + min
              + " and " + max + " replicas: it will change the count back.");
      return;
    }
    fields.add(new Field("Autoscaler", "none"));
  }

  /** The object's generation after the patch (the scale itself doesn't carry it); {@code null} when unread. */
  private static Long generation(Scale plan, K8sApi api, ExecContext ctx) {
    try {
      JsonNode o = api.get(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx,
          EXTRA_READ);
      return o.path("metadata").path("generation").isIntegralNumber()
          ? o.path("metadata").path("generation").asLong() : null;
    } catch (StatusException | ConnectorException e) {
      return null;
    }
  }

  private static JsonNode get(K8sApi api, String path, String what, ExecContext ctx) throws ConnectorException {
    try {
      return api.get(path, K8sApi.query(), K8sApi.ACCEPT_JSON, ctx);
    } catch (StatusException e) {
      if (e.code == 404) {
        return null;
      }
      throw K8sErrors.of(e, what);
    }
  }

  /** The {@code scale} subresource of the object. */
  static String path(Scale plan) {
    return plan.kind().path(plan.namespace(), plan.name()) + "/scale";
  }

  private static String what(Scale plan) {
    return plan.kind().display(plan.name()) + " in " + plan.namespace();
  }
}
