package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.support.OutputSanitizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The revisions of a workload's rollouts, found the way {@code kubectl rollout history} and {@code rollout undo} find
 * them: a deployment's ReplicaSets, numbered by their {@code deployment.kubernetes.io/revision} annotation, or a
 * statefulset's or daemonset's ControllerRevisions. Only the objects that match the workload's selector and name it as
 * their controller count; one with another owner or without a number is not a revision of it.
 */
final class Revisions {

  static final String REVISION = "deployment.kubernetes.io/revision";
  static final String CHANGE_CAUSE = "kubernetes.io/change-cause";
  /** The label the deployment controller adds to each ReplicaSet's template; a rollback leaves it out. */
  static final String HASH_LABEL = "pod-template-hash";

  private Revisions() {}

  /**
   * One revision.
   *
   * @param name the ReplicaSet or ControllerRevision that keeps it
   * @param template the pod template it rolls out (a ReplicaSet's without its {@code pod-template-hash} label, a
   *     ControllerRevision's without the {@code $patch} directive), or {@code null} when a ControllerRevision's data is
   *     anything but a pod template
   */
  record Revision(long number, String name, String uid, String created, String changeCause, ObjectNode template) {

    /** What a rollback is held to: the template it puts back, byte for byte. */
    String sha256() {
      return template == null ? "" : K8sText.sha256(template);
    }
  }

  /** The workload's revisions, oldest first. */
  static List<Revision> of(JsonNode workload, KindInfo kind, KindInfo revisions, String ns, K8sApi api,
      ExecContext ctx) throws ConnectorException {
    String what = kind.display(workload.path("metadata").path("name").asString("")) + " in " + ns;
    String selector = LogsTool.selector(workload.path("spec").path("selector"));
    if (selector.isEmpty()) {
      throw ConnectorException.resourceError(what + " has no selector, so its revisions can't be found.", null);
    }
    JsonNode list;
    try {
      list = api.get(revisions.path(ns, null), K8sApi.query().put("labelSelector", selector), K8sApi.ACCEPT_JSON,
          ctx);
    } catch (StatusException e) {
      throw K8sErrors.of(e, revisions.plural() + " of " + what);
    }
    String uid = workload.path("metadata").path("uid").asString("");
    boolean replicaSets = revisions.kind().equals("ReplicaSet");
    List<Revision> out = new ArrayList<>();
    for (JsonNode item : list.path("items")) {
      if (controlledBy(item, uid)) {
        Revision r = revision(item, replicaSets);
        if (r != null) {
          out.add(r);
        }
      }
    }
    out.sort(Comparator.comparingLong(Revision::number));
    return out;
  }

  /** A ReplicaSet or ControllerRevision as a revision; {@code null} without a revision number. */
  static Revision revision(JsonNode item, boolean replicaSet) {
    JsonNode meta = item.path("metadata");
    long number;
    ObjectNode template;
    if (replicaSet) {
      try {
        number = Long.parseLong(meta.path("annotations").path(REVISION).asString(""));
      } catch (NumberFormatException e) {
        return null;
      }
      template = item.path("spec").path("template") instanceof ObjectNode t ? t.deepCopy() : null;
      if (template != null && template.path("metadata").path("labels") instanceof ObjectNode labels) {
        labels.remove(HASH_LABEL);
        if (labels.isEmpty()) {
          ((ObjectNode) template.get("metadata")).remove("labels");
        }
      }
    } else {
      if (!item.path("revision").isIntegralNumber()) {
        return null;
      }
      number = item.path("revision").asLong();
      template = recorded(item.path("data"));
    }
    String cause = meta.path("annotations").path(CHANGE_CAUSE).asString(null);
    return new Revision(number, meta.path("name").asString(""), meta.path("uid").asString(""),
        meta.path("creationTimestamp").asString(null), cause == null ? null : OutputSanitizer.sanitize(cause),
        template);
  }

  /**
   * The pod template of a ControllerRevision's data: {@code {"spec":{"template":{…,"$patch":"replace"}}}}, the
   * strategic merge patch the statefulset and daemonset controllers record. {@code null} when the data holds anything
   * else, which a rollback would apply unseen.
   */
  static ObjectNode recorded(JsonNode data) {
    JsonNode spec = data.path("spec");
    if (!data.isObject() || data.size() != 1 || !spec.isObject() || spec.size() != 1
        || !(spec.path("template") instanceof ObjectNode t)) {
      return null;
    }
    ObjectNode template = t.deepCopy();
    JsonNode directive = template.remove("$patch");
    return directive == null || "replace".equals(directive.asString()) ? template : null;
  }

  /**
   * The revision the workload rolls out now: the one a deployment's own annotation or a statefulset's
   * {@code updateRevision} names, else the newest (the controllers number the template they roll out last).
   */
  static Revision current(JsonNode workload, List<Revision> revisions) {
    if (revisions.isEmpty()) {
      return null;
    }
    String kind = workload.path("kind").asString("");
    String named = kind.equals("StatefulSet") ? workload.path("status").path("updateRevision").asString(null) : null;
    String number = kind.equals("Deployment") ? workload.path("metadata").path("annotations").path(REVISION)
        .asString(null) : null;
    for (Revision r : revisions) {
      if (r.name().equals(named) || String.valueOf(r.number()).equals(number)) {
        return r;
      }
    }
    return revisions.getLast();
  }

  static boolean controlledBy(JsonNode item, String uid) {
    JsonNode owner = DeleteTool.controller(item.path("metadata"));
    return owner != null && !uid.isEmpty() && uid.equals(owner.path("uid").asString());
  }

  /** {@code 1, 2, 3}: the numbers an agent may ask for. */
  static String numbers(List<Revision> revisions) {
    return String.join(", ", revisions.stream().map(r -> String.valueOf(r.number())).toList());
  }
}
