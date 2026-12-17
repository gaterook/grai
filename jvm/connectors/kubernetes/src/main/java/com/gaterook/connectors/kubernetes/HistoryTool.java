package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.History;
import com.gaterook.connectors.kubernetes.Revisions.Revision;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code k8s_rollout_history}: what {@code kubectl rollout history} shows — the revisions of a deployment, statefulset
 * or daemonset ({@link Revisions}), each with its number, when it was made, its change cause and its images, and which
 * one is rolled out now — and, for one {@code revision}, its pod template, environment values masked as
 * {@code k8s_get} masks them.
 */
final class HistoryTool {

  private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

  private HistoryTool() {}

  static ToolResult run(History plan, K8sApi api, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    String what = plan.kind().display(plan.name()) + " in " + plan.namespace();
    JsonNode workload;
    try {
      workload = api.get(plan.kind().path(plan.namespace(), plan.name()), K8sApi.query(), K8sApi.ACCEPT_JSON, ctx);
    } catch (StatusException e) {
      throw K8sErrors.of(e, what);
    }
    List<Revision> revisions = Revisions.of(workload, plan.kind(), plan.revisions(), plan.namespace(), api, ctx);
    Revision current = Revisions.current(workload, revisions);
    Revision asked = null;
    if (plan.revision() != null) {
      asked = revisions.stream().filter(r -> r.number() == plan.revision()).findFirst()
          .orElseThrow(() -> ConnectorException.badInput(what + " has no revision " + plan.revision() + "."
              + (revisions.isEmpty() ? "" : " Its revisions: " + Revisions.numbers(revisions) + ".")));
    }
    Instant now = ctx.clock().instant();
    ObjectNode out = NODES.objectNode();
    out.put("connection", cfg.name());
    out.put("kind", plan.kind().singular());
    out.put("name", plan.name());
    out.put("namespace", plan.namespace());
    out.put("current", current == null ? null : current.number());
    ArrayNode list = out.putArray("revisions");
    List<List<String>> cells = new ArrayList<>();
    for (Revision r : revisions) {
      ObjectNode o = list.addObject();
      o.put("revision", r.number());
      o.put("name", r.name());
      o.put("created", r.created());
      o.put("changeCause", r.changeCause());
      ArrayNode images = o.putArray("images");
      List<String> shown = new ArrayList<>();
      for (String image : r.template() == null ? List.<String>of() : PodSpecs.templateImages(r.template())) {
        int eq = image.indexOf('=');
        images.addObject().put("container", image.substring(0, eq)).put("image", image.substring(eq + 1));
        shown.add(image.substring(eq + 1));
      }
      o.put("current", r == current);
      cells.add(List.of(r.number() + (r == current ? " (current)" : ""), K8sText.ageOf(r.created(), now),
          r.changeCause() == null ? "<none>" : r.changeCause(), shown.isEmpty() ? "<none>" : String.join(", ",
              shown)));
    }
    StringBuilder text = new StringBuilder(what).append(" on ").append(cfg.name()).append(" · ")
        .append(K8sText.plural(revisions.size(), "revision", "revisions"));
    if (current != null) {
      text.append(" · current ").append(current.number());
    }
    text.append('\n');
    if (revisions.isEmpty()) {
      text.append("No revisions found: ").append(plan.revisions().plural()).append(" of ").append(what)
          .append(" don't exist, or its controller hasn't made them yet.\n");
    } else {
      text.append(K8sText.table(List.of("Revision", "Age", "Change-cause", "Images"), cells));
    }
    if (asked != null) {
      out.put("revision", asked.number());
      if (asked.template() == null) {
        out.putNull("template");
        text.append("Revision ").append(asked.number()).append(" (").append(asked.name()).append(") holds no pod "
            + "template GateRook can show.\n");
      } else {
        ObjectNode template = ObjectNormalizer.forAgent(asked.template());
        out.set("template", template);
        text.append("Pod template of revision ").append(asked.number()).append(" (").append(asked.name())
            .append("):\n").append(YamlText.write(template));
      }
    }
    return ToolResult.json(out, text.toString().stripTrailing());
  }
}
