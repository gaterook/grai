package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.Undo;
import com.gaterook.connectors.kubernetes.Revisions.Revision;
import com.gaterook.connectors.support.OutputSanitizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code k8s_rollout_undo}: what {@code kubectl rollout undo} does — the pod template of an earlier revision
 * ({@link Revisions}) takes the place of the workload's own, and its controller rolls it out as the newest revision.
 * For a deployment that template is the target ReplicaSet's without its {@code pod-template-hash} label; for a
 * statefulset or daemonset it is the target ControllerRevision's own patch, taken only when that patch holds the pod
 * template and nothing else. It is sent as a strategic merge patch that replaces {@code spec.template} whole
 * ({@code "$patch": "replace"}), with the workload's {@code metadata.uid} and the field manager
 * {@code gaterook-rollout}.
 *
 * <p>The approver reads the diff of the pod template, the images that change and how the pods are replaced. The request
 * pins the workload (its uid and a hash of the template the diff starts from) and the target revision (its object's uid
 * and a hash of its template): {@code execute} reads both again and stops if either moved, and the API server refuses
 * the patch if the workload was replaced in between (uid is immutable). Only the pod template changes: kubectl also
 * copies the ReplicaSet's annotations onto a deployment, which the diff wouldn't show.
 */
final class UndoTool {

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

  private UndoTool() {}

  /** The exact action without I/O: the command a person knows and the request it becomes. */
  static ActionPreview describe(Undo plan, ConnectionConfig cfg, String target) {
    ObjectNode payload = NODES.objectNode();
    payload.put("apiVersion", plan.kind().apiVersion()).put("kind", plan.kind().kind())
        .put("namespace", plan.namespace()).put("name", plan.name());
    if (plan.toRevision() != null) {
      payload.put("toRevision", plan.toRevision());
    }
    return ActionPreview.of(ActionPreview.Kind.COMMAND, "sh", command(plan), cfg.name() + " · " + target + " · ns "
        + plan.namespace(), KubernetesTools.UNDO + " · " + plan.kind().display(plan.name()) + " · " + cfg.name())
        .withFields(request(plan, "<uid of the approved object>", plan.toRevision() == null ? "the previous revision"
            : "revision " + plan.toRevision()))
        .withFacets(Map.of("k8s.kind", plan.kind().singular(), "k8s.namespace", plan.namespace(), "k8s.name",
            plan.name()))
        .withPayload(payload);
  }

  /** {@code kubectl rollout undo deployment/api --namespace app-dev --to-revision=2}. */
  static String command(Undo plan) {
    return "kubectl rollout undo " + plan.kind().display(plan.name()) + " --namespace " + plan.namespace()
        + (plan.toRevision() == null ? "" : " --to-revision=" + plan.toRevision());
  }

  /**
   * Before the request exists: the revision to go back to, the diff of the pod template from what runs now to it, and
   * how the pods are replaced.
   */
  static PreparedAction prepare(Undo plan, K8sApi api, ConnectionConfig cfg, String target, ExecContext ctx)
      throws ConnectorException {
    String what = what(plan);
    JsonNode live = workload(plan, api, ctx);
    if (live == null) {
      return PreparedAction.reject(what + " not found.");
    }
    if (live.path("metadata").has("deletionTimestamp")) {
      return PreparedAction.reject(what + " is being deleted.");
    }
    if (live.path("spec").path("paused").asBoolean(false)) {
      return PreparedAction.reject(what + " is paused. Resume it first.");
    }
    List<Revision> revisions = Revisions.of(live, plan.kind(), plan.revisions(), plan.namespace(), api, ctx);
    Revision current = Revisions.current(live, revisions);
    Revision to;
    if (plan.toRevision() != null) {
      to = revisions.stream().filter(r -> r.number() == plan.toRevision()).findFirst().orElse(null);
      if (to == null) {
        return PreparedAction.reject(what + " has no revision " + plan.toRevision() + "."
            + (revisions.isEmpty() ? "" : " Its revisions: " + Revisions.numbers(revisions) + "."));
      }
    } else {
      to = previous(revisions);
      if (to == null) {
        return PreparedAction.reject(what + " has no earlier revision to roll back to.");
      }
    }
    if (current != null && to.number() == current.number()) {
      return PreparedAction.reject("Revision " + to.number() + " is the one " + what + " rolls out now: nothing to "
          + "roll back.");
    }
    if (to.template() == null) {
      return PreparedAction.reject("Revision " + to.number() + " of " + what + " (" + to.name() + ") holds more than "
          + "a pod template, so GateRook doesn't roll back to it.");
    }
    JsonNode now = live.path("spec").path("template");
    if (K8sText.sha256(now).equals(to.sha256())) {
      return PreparedAction.reject(what + " already runs the pod template of revision " + to.number()
          + ": nothing to roll back.");
    }
    YamlDiff diff = YamlDiff.of(plan.kind().display(plan.name()), "revision " + to.number(), templateOnly(now),
        templateOnly(to.template()));
    if (diff.lines().size() > ApplyTool.MAX_DIFF_LINES) {
      return PreparedAction.reject("Denied by k8s.diff-too-large: the diff has " + diff.lines().size() + " lines, "
          + "more than " + ApplyTool.MAX_DIFF_LINES + " can be reviewed.");
    }
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    impact.add(new Field("Workload", what));
    impact.add(new Field("Revision", (current == null ? "?" : current.number()) + " → " + to.number() + " ("
        + to.name() + (to.created() == null ? "" : ", made " + K8sText.ageOf(to.created(), ctx.clock().instant())
            + " ago") + "), rolled out as a new revision"));
    if (to.changeCause() != null) {
      impact.add(new Field("Change cause of revision " + to.number(), to.changeCause()));
    }
    impact.add(new Field("Images", images(now, to.template())));
    Rollouts.replaced(live, Rollouts.ROLLBACK, impact, warnings);
    Rollouts.gitOps(live).ifPresent(warnings::add);
    ObjectNode state = NODES.objectNode();
    state.put("uid", live.path("metadata").path("uid").asString(""));
    state.put("template", K8sText.sha256(now));
    state.put("revision", to.number());
    state.put("revisionName", to.name());
    state.put("revisionUid", to.uid());
    state.put("revisionSha256", to.sha256());
    ActionPreview base = describe(plan, cfg, target);
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Command", command(plan)));
    fields.addAll(request(plan, state.path("uid").asString(), "revision " + to.number() + " (" + to.name() + ")"));
    ActionPreview preview = new ActionPreview(ActionPreview.Kind.DIFF, "diff", diff.text() + "\n", base.target(),
        base.summary(), List.copyOf(fields), List.copyOf(impact), List.copyOf(warnings), base.auditFacets(),
        base.payload(), null);
    return PreparedAction.approval(preview, state);
  }

  /** After approval: the approved revision's template, read again, replaces the template the diff started from. */
  static ToolResult execute(Undo plan, K8sApi api, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    JsonNode state = ctx.preparedState().orElse(null);
    if (state == null || state.path("uid").asString("").isEmpty() || state.path("revisionName").asString("")
        .isEmpty() || state.path("revisionSha256").asString("").isEmpty()) {
      throw ConnectorException.denied("The approved request has no revision to roll back to. Not rolled back.");
    }
    String what = what(plan);
    String uid = state.path("uid").asString();
    long number = state.path("revision").asLong();
    JsonNode live = workload(plan, api, ctx);
    if (live == null) {
      throw ConnectorException.resourceError(what + " is gone since approval. Not rolled back.", null);
    }
    if (!uid.equals(live.path("metadata").path("uid").asString())) {
      throw ConnectorException.resourceError(what + " was deleted or replaced after approval. Not rolled back.",
          null);
    }
    if (!state.path("template").asString().equals(K8sText.sha256(live.path("spec").path("template")))) {
      throw ConnectorException.resourceError(what + " was changed after approval: its pod template isn't the one the "
          + "approved diff starts from. Not rolled back: ask again.", null);
    }
    if (live.path("spec").path("paused").asBoolean(false)) {
      throw ConnectorException.resourceError(what + " was paused after approval. Not rolled back.", null);
    }
    String name = state.path("revisionName").asString();
    JsonNode item;
    try {
      item = api.get(plan.revisions().path(plan.namespace(), name), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx);
    } catch (StatusException e) {
      if (e.code == 404) {
        throw ConnectorException.resourceError("Revision " + number + " of " + what + " (" + name + ") is gone "
            + "since approval. Not rolled back.", null);
      }
      throw K8sErrors.of(e, plan.revisions().singular() + "/" + name + " in " + plan.namespace());
    }
    Revision to = Revisions.revision(item, plan.revisions().kind().equals("ReplicaSet"));
    if (to == null || to.template() == null || !to.uid().equals(state.path("revisionUid").asString())
        || !to.sha256().equals(state.path("revisionSha256").asString()) || !Revisions.controlledBy(item, uid)) {
      throw ConnectorException.resourceError("Revision " + number + " of " + what + " (" + name + ") changed after "
          + "approval. Not rolled back.", null);
    }
    ObjectNode template = NODES.objectNode();
    template.put("$patch", "replace");
    template.setAll(to.template());
    ObjectNode patch = NODES.objectNode();
    patch.putObject("metadata").put("uid", uid);
    patch.putObject("spec").set("template", template);
    JsonNode result;
    try {
      result = api.patch(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query().put("fieldManager",
          RestartTool.FIELD_MANAGER), K8sApi.STRATEGIC_MERGE_PATCH, K8sApi.JSON.writeValueAsString(patch), ctx);
    } catch (StatusException e) {
      if ((e.code == 422 || e.code == 409) && e.getMessage() != null && e.getMessage().contains("uid")) {
        throw ConnectorException.resourceError(what + " was replaced after approval ("
            + OutputSanitizer.sanitize(K8sText.cut(e.getMessage(), 200)) + "). Not rolled back.", null);
      }
      throw K8sErrors.of(e, what);
    }
    long generation = result.path("metadata").path("generation").asLong();
    String track = "k8s_get(kind=" + plan.kind().singular() + ", name=" + plan.name() + ")";
    ObjectNode out = NODES.objectNode();
    out.put("status", "completed");
    out.put("kind", plan.kind().singular());
    out.put("name", plan.name());
    out.put("namespace", plan.namespace());
    out.put("toRevision", number);
    out.put("generation", generation);
    out.put("hint", "Track it with " + track);
    return ToolResult.json(out, "Rolled back " + what + " on " + cfg.name() + " to revision " + number
        + " (generation " + generation + "). Track the rollout with " + track + ".");
  }

  /** What {@code kubectl rollout undo} goes back to without {@code --to-revision}: the newest revision but one. */
  private static Revision previous(List<Revision> revisions) {
    return revisions.size() < 2 ? null : revisions.get(revisions.size() - 2);
  }

  /** The images that change, container by container: {@code api: api:1.4.3 → api:1.4.2}. */
  private static String images(JsonNode now, JsonNode to) {
    Map<String, String> before = byContainer(PodSpecs.templateImages(now));
    Map<String, String> after = byContainer(PodSpecs.templateImages(to));
    List<String> out = new ArrayList<>();
    after.forEach((container, image) -> {
      String was = before.get(container);
      if (was == null) {
        out.add(container + " added: " + image);
      } else if (!was.equals(image)) {
        out.add(container + ": " + was + " → " + image);
      }
    });
    before.keySet().stream().filter(c -> !after.containsKey(c)).forEach(c -> out.add(c + " removed"));
    return out.isEmpty() ? "unchanged" : String.join("; ", out);
  }

  private static Map<String, String> byContainer(List<String> images) {
    Map<String, String> out = new LinkedHashMap<>();
    for (String i : images) {
      out.put(i.substring(0, i.indexOf('=')), i.substring(i.indexOf('=') + 1));
    }
    return out;
  }

  /** {@code {"spec":{"template":…}}}: the diff shows the template where it sits in the workload. */
  private static ObjectNode templateOnly(JsonNode template) {
    ObjectNode o = NODES.objectNode();
    o.putObject("spec").set("template", template.deepCopy());
    return o;
  }

  private static List<Field> request(Undo plan, String uid, String revision) {
    return List.of(new Field("Request", "PATCH " + plan.kind().path(plan.namespace(), plan.name()) + " · strategic "
        + "merge patch · field manager " + RestartTool.FIELD_MANAGER), new Field("Body", "{\"metadata\":{\"uid\":\""
        + uid + "\"},\"spec\":{\"template\":{\"$patch\":\"replace\", …the pod template of " + revision + "…}}}"));
  }

  private static JsonNode workload(Undo plan, K8sApi api, ExecContext ctx) throws ConnectorException {
    try {
      return api.get(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx);
    } catch (StatusException e) {
      if (e.code == 404) {
        return null;
      }
      throw K8sErrors.of(e, what(plan));
    }
  }

  private static String what(Undo plan) {
    return plan.kind().display(plan.name()) + " in " + plan.namespace();
  }
}
