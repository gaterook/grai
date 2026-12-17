package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.Delete;
import com.gaterook.connectors.support.OutputSanitizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code k8s_delete}: what {@code kubectl delete} does to one object — a {@code DELETE} with {@code DeleteOptions} —
 * held to the object the person approved by {@code preconditions.uid}: if it was deleted and created again under the
 * same name since, the API server refuses (409) and nothing is deleted.
 *
 * <p>{@code prepare} reads the object, has the API server check the deletion with a dry run (RBAC and admission
 * answer before anyone approves) and tells the approver what goes with it: a workload's pods and replicas, the volume
 * behind a claim, the controller that creates a pod again, finalizers that keep it. A Secret is read as metadata only,
 * so its data isn't fetched, and of it the approver and the agent see its name, uid and finalizers alone (its
 * annotations, where kubectl's client-side apply copies the values, are read for nothing but their names). Kinds whose
 * deletion reaches past the object are refused while planning ({@link K8sRequests#deleteRefusal}).
 */
final class DeleteTool {

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
  /** What reading the volume behind a claim may take of prepare's time. */
  private static final Duration EXTRA_READ = Duration.ofSeconds(1);
  private static final String UID_PLACEHOLDER = "<uid of the approved object>";

  private DeleteTool() {}

  /** The exact action without I/O: the command a person knows and the request it becomes. */
  static ActionPreview describe(Delete plan, ConnectionConfig cfg, String target) {
    ObjectNode payload = NODES.objectNode();
    payload.put("apiVersion", plan.kind().apiVersion()).put("kind", plan.kind().kind());
    if (plan.namespace() != null) {
      payload.put("namespace", plan.namespace());
    }
    payload.put("name", plan.name()).put("propagationPolicy", plan.propagationPolicy());
    if (plan.gracePeriodSeconds() != null) {
      payload.put("gracePeriodSeconds", plan.gracePeriodSeconds());
    }
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "sh", command(plan), cfg.name() + " · " + target
        + (plan.namespace() == null ? "" : " · ns " + plan.namespace()), KubernetesTools.DELETE + " · "
        + plan.kind().display(plan.name()) + " · " + cfg.name())
        .withFields(request(plan, UID_PLACEHOLDER))
        .withFacets(facets(plan))
        .withPayload(payload);
  }

  /** {@code kubectl delete deployment/api --namespace app-dev --cascade=orphan --grace-period=10}. */
  static String command(Delete plan) {
    StringBuilder c = new StringBuilder("kubectl delete ").append(plan.kind().display(plan.name()));
    if (plan.namespace() != null) {
      c.append(" --namespace ").append(plan.namespace());
    }
    if (!plan.propagationPolicy().equals("Background")) {
      c.append(" --cascade=").append(plan.propagationPolicy().toLowerCase(Locale.ROOT));
    }
    if (plan.gracePeriodSeconds() != null) {
      c.append(" --grace-period=").append(plan.gracePeriodSeconds());
    }
    return c.toString();
  }

  /**
   * The {@code DeleteOptions} of the request; the uid makes it a deletion of that very object, or of nothing.
   *
   * @param dryRun whether the API server only checks it. In the body, never the query: a {@code DELETE} with a body
   *     takes its options from the body alone, and a {@code ?dryRun=All} beside it is ignored — the object is deleted.
   */
  static ObjectNode options(Delete plan, String uid, boolean dryRun) {
    ObjectNode o = NODES.objectNode();
    o.put("apiVersion", "v1").put("kind", "DeleteOptions");
    if (dryRun) {
      o.putArray("dryRun").add("All");
    }
    o.put("propagationPolicy", plan.propagationPolicy());
    if (plan.gracePeriodSeconds() != null) {
      o.put("gracePeriodSeconds", plan.gracePeriodSeconds());
    }
    o.putObject("preconditions").put("uid", uid);
    return o;
  }

  /** Before the request exists: the object is there and not going already; the API server's dry run allows it. */
  static PreparedAction prepare(Delete plan, K8sApi api, ConnectionConfig cfg, String target, ExecContext ctx)
      throws ConnectorException {
    JsonNode live = live(plan, api, ctx);
    if (live == null) {
      return PreparedAction.reject(plan.what() + " not found.");
    }
    JsonNode meta = live.path("metadata");
    String deleting = meta.path("deletionTimestamp").asString(null);
    if (deleting != null) {
      return PreparedAction.reject(plan.what() + " is already being deleted (since " + deleting + ")"
          + (finalizers(meta).isEmpty() ? "" : "; finalizers " + String.join(", ", finalizers(meta)) + " keep it")
          + ".");
    }
    String uid = meta.path("uid").asString("");
    if (uid.isEmpty()) {
      return PreparedAction.reject(plan.what() + " has no uid to hold the deletion to. Nothing deleted.");
    }
    List<String> warnings = new ArrayList<>();
    try {
      api.delete(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(),
          K8sApi.JSON.writeValueAsString(options(plan, uid, true)), ctx);
    } catch (StatusException e) {
      String m = K8sErrors.of(e, plan.what()).getMessage();
      if (!m.contains("does not support dry run")) {
        return PreparedAction.reject("Can't delete " + plan.what() + ": " + m + " Nothing deleted.");
      }
      warnings.add("The API server couldn't check this deletion in advance: " + m);
    }
    List<Field> impact = new ArrayList<>();
    impact(plan, live, api, ctx, impact, warnings);
    ObjectNode state = NODES.objectNode();
    state.put("uid", uid);
    ActionPreview preview = describe(plan, cfg, target).withFields(request(plan, uid)).withImpact(impact)
        .withWarnings(warnings);
    return PreparedAction.approval(preview, state);
  }

  /** After approval: the approved object, by its uid, is deleted with the approved options. */
  static ToolResult execute(Delete plan, K8sApi api, ConnectionConfig cfg, ExecContext ctx)
      throws ConnectorException {
    String uid = ctx.preparedState().map(s -> s.path("uid").asString(null)).orElse(null);
    if (uid == null || uid.isEmpty()) {
      throw ConnectorException.denied("The approved request has no object uid. Nothing deleted.");
    }
    JsonNode live = live(plan, api, ctx);
    if (live == null) {
      throw ConnectorException.resourceError(plan.what() + " is gone since approval: nothing deleted.", null);
    }
    if (!uid.equals(live.path("metadata").path("uid").asString())) {
      throw ConnectorException.resourceError(plan.what() + " was replaced after approval (another object has its "
          + "name now): nothing deleted.", null);
    }
    JsonNode result;
    try {
      result = api.delete(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(),
          K8sApi.JSON.writeValueAsString(options(plan, uid, false)), ctx);
    } catch (StatusException e) {
      if (e.code == 409 || e.code == 404) {
        // 409: the uid precondition failed, the object was replaced between the read and the request.
        throw ConnectorException.resourceError(plan.what() + " changed or is gone since approval ("
            + OutputSanitizer.sanitize(K8sText.cut(e.getMessage(), 200)) + "): nothing deleted.", null);
      }
      throw K8sErrors.of(e, plan.what());
    }
    // The API server answers a Status when the object is gone, or the object itself while finalizers or a pod's
    // grace period keep it.
    JsonNode meta = result.path("metadata");
    boolean pending = !"Status".equals(result.path("kind").asString()) && meta.has("deletionTimestamp");
    List<String> finalizers = finalizers(meta);
    ObjectNode out = NODES.objectNode();
    out.put("status", "completed");
    out.put("kind", plan.kind().singular());
    out.put("name", plan.name());
    out.put("namespace", plan.namespace());
    out.put("propagationPolicy", plan.propagationPolicy());
    out.put("deleted", !pending);
    String check = "k8s_get(kind=" + plan.kind().singular() + ", name=" + plan.name() + ")";
    if (!pending) {
      return ToolResult.json(out, "Deleted " + plan.what() + " on " + cfg.name() + ".");
    }
    ArrayNode f = out.putArray("finalizers");
    finalizers.forEach(f::add);
    out.put("hint", "Check with " + check);
    String until = finalizers.isEmpty()
        ? "its containers have stopped (grace period " + meta.path("deletionGracePeriodSeconds").asLong(0) + " s)"
        : "its finalizers are done: " + String.join(", ", finalizers);
    return ToolResult.json(out, "Deletion of " + plan.what() + " on " + cfg.name() + " started: it stays until "
        + until + ". Check with " + check + ".");
  }

  // ── what goes with the object ───────────────────────────────────────────────────────────────────────────────

  /** The approver's Impact block and warnings, from the live object (and, for a claim, its volume). */
  private static void impact(Delete plan, JsonNode live, K8sApi api, ExecContext ctx, List<Field> fields,
      List<String> warnings) {
    JsonNode meta = live.path("metadata");
    String group = plan.kind().group();
    String kind = plan.kind().kind();
    boolean orphan = plan.propagationPolicy().equals("Orphan");
    if (group.equals("apps") || group.equals("batch") || group.isEmpty() && kind.equals("ReplicationController")) {
      workload(plan, live, orphan, fields, warnings);
    } else if (group.isEmpty() && kind.equals("Pod")) {
      pod(plan, live, fields, warnings);
    } else if (group.isEmpty() && kind.equals("PersistentVolumeClaim")) {
      claim(live, api, ctx, fields, warnings);
    } else if (group.isEmpty() && (kind.equals("Secret") || kind.equals("ConfigMap"))) {
      warnings.add("Pods that use " + plan.kind().display(plan.name()) + " (environment, volumes, image pulls) fail "
          + "to start until it exists again.");
    }
    if (!kind.equals("Pod")) {
      JsonNode owner = controller(meta);
      if (owner != null) {
        warnings.add("Owned by " + owner.path("kind").asString("").toLowerCase(Locale.ROOT) + "/"
            + owner.path("name").asString("") + ", which may create it again.");
      }
    }
    if (!plan.propagationPolicy().equals("Background")) {
      fields.add(new Field("Dependents", orphan ? "kept, without an owner (Orphan)"
          : "deleted first; it stays until they are gone (Foreground)"));
    }
    if (plan.gracePeriodSeconds() != null) {
      fields.add(new Field("Grace period", plan.gracePeriodSeconds() + " s"));
    }
    List<String> finalizers = finalizers(meta);
    if (!finalizers.isEmpty()) {
      warnings.add("Finalizers " + String.join(", ", finalizers) + " keep it in Terminating until they are done.");
    }
    Rollouts.gitOps(live).ifPresent(warnings::add);
  }

  /** A workload: its replicas and the pods (and ReplicaSets, Jobs) that go with it. */
  private static void workload(Delete plan, JsonNode live, boolean orphan, List<Field> fields,
      List<String> warnings) {
    JsonNode spec = live.path("spec");
    JsonNode status = live.path("status");
    String name = plan.name();
    // What the garbage collector deletes after it, and the pods of that which are running now.
    String owned;
    String running;
    int pods;
    switch (plan.kind().kind()) {
      case "Deployment", "ReplicaSet", "ReplicationController" -> {
        pods = status.path("replicas").asInt(0);
        fields.add(new Field("Replicas", spec.path("replicas").asInt(1) + " (" + status.path("readyReplicas")
            .asInt(0) + " ready)"));
        running = K8sText.plural(pods, "pod", "pods");
        owned = (plan.kind().kind().equals("Deployment") ? "its ReplicaSets and " : "its ") + running;
      }
      case "StatefulSet" -> {
        pods = status.path("replicas").asInt(0);
        fields.add(new Field("Replicas", spec.path("replicas").asInt(1) + " (" + status.path("readyReplicas")
            .asInt(0) + " ready)"));
        running = K8sText.plural(pods, "pod", "pods") + (pods == 0 ? "" : pods == 1 ? " (" + name + "-0)"
            : " (" + name + "-0 to " + name + "-" + (pods - 1) + ")");
        owned = "its " + running;
        boolean claimsGo = "Delete".equals(spec.path("persistentVolumeClaimRetentionPolicy").path("whenDeleted")
            .asString("Retain"));
        fields.add(new Field("Volume claims", claimsGo ? "deleted with it (whenDeleted: Delete)"
            : "kept (whenDeleted: Retain)"));
        if (claimsGo && !orphan) {
          warnings.add("Its PersistentVolumeClaims are deleted too, and the data on their volumes when those "
              + "reclaim with Delete.");
        }
      }
      case "DaemonSet" -> {
        pods = status.path("currentNumberScheduled").asInt(0);
        running = K8sText.plural(pods, "pod", "pods") + ", one per node";
        owned = "its " + running;
      }
      case "Job" -> {
        pods = status.path("active").asInt(0);
        running = K8sText.plural(pods, "running pod", "running pods");
        owned = "its pods (" + pods + " running)";
      }
      case "CronJob" -> {
        pods = status.path("active").size();
        running = "the pods of " + K8sText.plural(pods, "running job", "running jobs");
        owned = "its Jobs and their pods (" + K8sText.plural(pods, "job", "jobs") + " running)";
      }
      default -> {
        return;
      }
    }
    fields.add(new Field("Deleted with it", orphan ? "nothing: Orphan keeps " + owned + " without an owner"
        : owned));
    if (pods > 0) {
      warnings.add(orphan ? "Orphan leaves " + running + " running with nothing that manages them: delete them "
          + "yourself later." : "Deleting " + plan.kind().display(name) + " stops " + running + ".");
    }
  }

  private static void pod(Delete plan, JsonNode live, List<Field> fields, List<String> warnings) {
    JsonNode owner = controller(live.path("metadata"));
    String node = live.path("spec").path("nodeName").asString(null);
    fields.add(new Field("Pod", live.path("status").path("phase").asString("Unknown")
        + (node == null ? ", not scheduled" : " on node " + node)));
    if (owner != null) {
      String by = owner.path("kind").asString("").toLowerCase(Locale.ROOT) + "/" + owner.path("name").asString("");
      fields.add(new Field("Owned by", by));
      warnings.add("Owned by " + by + ": it creates a new pod in its place.");
    } else {
      warnings.add("No controller owns " + plan.kind().display(plan.name()) + ": nothing creates it again.");
    }
  }

  /** A claim: the volume behind it and what its reclaim policy does to the data. */
  private static void claim(JsonNode live, K8sApi api, ExecContext ctx, List<Field> fields, List<String> warnings) {
    String volume = live.path("spec").path("volumeName").asString(null);
    if (volume == null || volume.isEmpty()) {
      fields.add(new Field("Volume", "none bound (" + live.path("status").path("phase").asString("Pending") + ")"));
      return;
    }
    String capacity = live.path("status").path("capacity").path("storage").asString(null);
    fields.add(new Field("Volume", volume + (capacity == null ? "" : " (" + capacity + ")")));
    String policy;
    try {
      JsonNode pv = api.get("api/v1/persistentvolumes/" + K8sApi.segment(volume), K8sApi.query(),
          K8sApi.ACCEPT_JSON, ctx, EXTRA_READ);
      policy = pv.path("spec").path("persistentVolumeReclaimPolicy").asString("");
    } catch (StatusException e) {
      fields.add(new Field("Reclaim policy", "not read: " + (e.code == 403 ? "forbidden by RBAC" : "HTTP " + e.code)));
      return;
    } catch (ConnectorException e) {
      fields.add(new Field("Reclaim policy", "not read: no answer in time"));
      return;
    }
    switch (policy) {
      case "Delete" -> {
        fields.add(new Field("Reclaim policy", "Delete: the volume and its data are deleted with the claim"));
        warnings.add("Deleting the claim deletes volume " + volume + " and the data on it.");
      }
      case "Retain" -> fields.add(new Field("Reclaim policy", "Retain: volume " + volume + " and its data stay, "
          + "Released"));
      default -> fields.add(new Field("Reclaim policy", policy.isEmpty() ? "not set" : policy));
    }
  }

  // ── helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** The object as it is; a Secret as metadata only. {@code null} when it doesn't exist. */
  private static JsonNode live(Delete plan, K8sApi api, ExecContext ctx) throws ConnectorException {
    String accept = K8sPolicy.secret(plan.kind()) ? K8sApi.ACCEPT_METADATA : K8sApi.ACCEPT_JSON;
    try {
      return api.get(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(), accept, ctx);
    } catch (StatusException e) {
      if (e.code == 404) {
        return null;
      }
      throw K8sErrors.of(e, plan.what());
    }
  }

  /** The owner reference that is the object's controller, or {@code null}. */
  static JsonNode controller(JsonNode meta) {
    for (JsonNode ref : meta.path("ownerReferences")) {
      if (ref.path("controller").asBoolean(false)) {
        return ref;
      }
    }
    return null;
  }

  private static List<String> finalizers(JsonNode meta) {
    List<String> out = new ArrayList<>();
    meta.path("finalizers").forEach(f -> out.add(OutputSanitizer.sanitize(f.asString())));
    return out;
  }

  private static List<Field> request(Delete plan, String uid) {
    return List.of(new Field("Request", "DELETE " + plan.kind().path(plan.namespace(), plan.name())),
        new Field("Body", K8sApi.JSON.writeValueAsString(options(plan, uid, false))));
  }

  private static Map<String, String> facets(Delete plan) {
    return plan.namespace() == null ? Map.of("k8s.kind", plan.kind().singular(), "k8s.name", plan.name())
        : Map.of("k8s.kind", plan.kind().singular(), "k8s.namespace", plan.namespace(), "k8s.name", plan.name());
  }
}
