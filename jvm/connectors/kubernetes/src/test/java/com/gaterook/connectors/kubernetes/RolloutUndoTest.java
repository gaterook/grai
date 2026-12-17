package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.FakeApiServer.ok;
import static com.gaterook.connectors.kubernetes.FakeApiServer.status;
import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.json;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * {@code k8s_rollout_undo} against the API server stand-in, for the three kinds: the revision it goes back to, the
 * diff the approver reads, the patch that runs after approval, and what stops it when either object moved since.
 */
class RolloutUndoTest {

  private static final String TOKEN = "cnry-sa-token-7f3k";
  private static final String DEPLOY = "/apis/apps/v1/namespaces/app-dev/deployments/api";
  private static final String RS = "/apis/apps/v1/namespaces/app-dev/replicasets";
  private static final String CR = "/apis/apps/v1/namespaces/app-dev/controllerrevisions";

  private FakeApiServer api;
  private KubernetesConnector connector;
  private ConnectionConfig cfg;
  private final Map<String, String> token = Map.of(K8sSettings.TOKEN, TOKEN);

  @BeforeEach
  void start() throws IOException {
    api = new FakeApiServer();
    connector = new KubernetesConnector();
    cfg = K8sTestKit.cfg("c1", Env.DEV, api.tokenConfig("app-dev"), null);
  }

  @AfterEach
  void stop() {
    connector.close();
    api.close();
  }

  private PreparedAction prepare(ToolCall call) throws ConnectorException {
    return connector.prepare(call, cfg, secrets(token), ctx(Env.DEV));
  }

  private ToolResult approved(ToolCall call, PreparedAction p) throws ConnectorException {
    return connector.execute(call, cfg, secrets(token), ctx(Env.DEV).approved(p.preview().payload(),
        p.preparedState()));
  }

  private static List<String> values(List<Field> fields) {
    return fields.stream().map(Field::value).toList();
  }

  // ── a deployment: its ReplicaSets ───────────────────────────────────────────────────────────────────────────

  private static String deployment(String uid, String image, boolean paused) {
    return """
        {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"api","namespace":"app-dev","uid":"%s",
          "generation":7,"annotations":{"deployment.kubernetes.io/revision":"3"}},
         "spec":{"replicas":3,"paused":%s,"selector":{"matchLabels":{"app":"api"}},
           "strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},
           "template":{"metadata":{"labels":{"app":"api"}},"spec":{"containers":[{"name":"api","image":"%s"}]}}}}
        """.formatted(uid, paused, image);
  }

  private static String replicaSet(String name, String uid, int revision, String image) {
    return """
        {"metadata":{"name":"%s","uid":"%s","creationTimestamp":"2026-11-20T10:00:00Z",
          "annotations":{"deployment.kubernetes.io/revision":"%d"%s},
          "ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"api","uid":"d-1","controller":true}]},
         "spec":{"template":{"metadata":{"labels":{"app":"api","pod-template-hash":"%s"}},
           "spec":{"containers":[{"name":"api","image":"%s"}]}}}}
        """.formatted(name, uid, revision, revision == 2 ? ",\"kubernetes.io/change-cause\":\"pin 1.4.2\"" : "",
        name.substring(4), image);
  }

  private void history(String... replicaSets) {
    api.json("GET", RS, "{\"kind\":\"ReplicaSetList\",\"items\":[" + String.join(",", replicaSets) + "]}");
  }

  private void threeRevisions() {
    api.json("GET", DEPLOY, deployment("d-1", "api:1.4.3", false));
    history(replicaSet("api-5d4", "rs-1", 1, "api:1.4.1"), replicaSet("api-6b2", "rs-2", 2, "api:1.4.2"),
        replicaSet("api-7c9", "rs-3", 3, "api:1.4.3"));
    api.json("GET", RS + "/api-6b2", replicaSet("api-6b2", "rs-2", 2, "api:1.4.2"));
    api.json("GET", RS + "/api-5d4", replicaSet("api-5d4", "rs-1", 1, "api:1.4.1"));
  }

  @Test
  void aDeploymentGoesBackToThePreviousTemplateHeldToBothObjects() throws Exception {
    threeRevisions();
    api.on("PATCH", DEPLOY, r -> ok("{\"metadata\":{\"generation\":8}}"));
    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\"}");

    PreparedAction p = prepare(undo);

    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ActionPreview preview = p.preview();
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.DIFF);
    assertThat(preview.text()).startsWith("--- deployment/api (live)\n+++ deployment/api (revision 2)\n")
        .contains("-      - image: api:1.4.3\n+      - image: api:1.4.2\n").doesNotContain("pod-template-hash");
    assertThat(preview.fields()).extracting(Field::label, Field::value).contains(
        org.assertj.core.groups.Tuple.tuple("Command", "kubectl rollout undo deployment/api --namespace app-dev"),
        org.assertj.core.groups.Tuple.tuple("Request", "PATCH apis/apps/v1/namespaces/app-dev/deployments/api · "
            + "strategic merge patch · field manager gaterook-rollout"));
    assertThat(values(preview.impact())).contains("deployment/api in app-dev", "pin 1.4.2",
        "api: api:1.4.3 → api:1.4.2", "3, up to 1 new at a time, at most 0 unavailable");
    assertThat(values(preview.impact())).anySatisfy(v -> assertThat(v).startsWith("3 → 2 (api-6b2, made "));
    assertThat(p.preparedState().path("revisionName").asString()).isEqualTo("api-6b2");
    assertThat(p.preparedState().path("revisionUid").asString()).isEqualTo("rs-2");
    assertThat(p.preparedState().path("uid").asString()).isEqualTo("d-1");
    assertThat(preview.payload().toString()).isEqualTo("{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\","
        + "\"namespace\":\"app-dev\",\"name\":\"api\"}");
    assertThat(api.requests("PATCH", DEPLOY)).isEmpty();

    ToolResult r = approved(undo, p);

    FakeApiServer.Request patch = api.requests("PATCH", DEPLOY).get(0);
    assertThat(patch.header("Content-Type")).startsWith("application/strategic-merge-patch+json");
    assertThat(patch.query()).containsEntry("fieldManager", "gaterook-rollout");
    assertThat(json(patch.body()).toString()).isEqualTo("{\"metadata\":{\"uid\":\"d-1\"},\"spec\":{\"template\":"
        + "{\"$patch\":\"replace\",\"metadata\":{\"labels\":{\"app\":\"api\"}},\"spec\":{\"containers\":[{\"name\":"
        + "\"api\",\"image\":\"api:1.4.2\"}]}}}}");
    assertThat(r.structuredContent().path("toRevision").asLong()).isEqualTo(2);
    assertThat(r.content().get(0).text()).isEqualTo("Rolled back deployment/api in app-dev on dev-cluster to "
        + "revision 2 (generation 8). Track the rollout with k8s_get(kind=deployment, name=api).");
  }

  @Test
  void whatCantBeRolledBackIsRefusedBeforeApproval() throws Exception {
    threeRevisions();

    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\",\"toRevision\":3}"))
        .message()).isEqualTo("Revision 3 is the one deployment/api in app-dev rolls out now: nothing to roll back.");
    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\",\"toRevision\":9}"))
        .message()).isEqualTo("deployment/api in app-dev has no revision 9. Its revisions: 1, 2, 3.");
    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"gone\"}")).message())
        .isEqualTo("deployment/gone in app-dev not found.");

    history(replicaSet("api-7c9", "rs-3", 3, "api:1.4.3"));
    PreparedAction alone = prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\"}"));
    assertThat(alone.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(alone.message()).isEqualTo("deployment/api in app-dev has no earlier revision to roll back to.");

    api.json("GET", DEPLOY, deployment("d-1", "api:1.4.3", true));
    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\",\"toRevision\":1}"))
        .message()).isEqualTo("deployment/api in app-dev is paused. Resume it first.");
    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"daemonset\",\"name\":\"api\",\"toRevision\":0}"))
        .message()).isEqualTo("toRevision is a revision number: 1 or more.");
    assertThat(api.requests).noneMatch(q -> q.method().equals("PATCH"));
  }

  @Test
  void aChangeOfEitherObjectAfterApprovalStopsTheRollback() throws Exception {
    threeRevisions();
    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\"}");
    PreparedAction p = prepare(undo);

    // Someone rolled out 1.5.0 after approval: the approved diff no longer starts from what runs.
    api.json("GET", DEPLOY, deployment("d-1", "api:1.5.0", false));
    assertThatThrownBy(() -> approved(undo, p)).hasMessage("deployment/api in app-dev was changed after approval: its "
        + "pod template isn't the one the approved diff starts from. Not rolled back: ask again.");
    api.json("GET", DEPLOY, deployment("d-9", "api:1.4.3", false));
    assertThatThrownBy(() -> approved(undo, p)).hasMessage("deployment/api in app-dev was deleted or replaced after "
        + "approval. Not rolled back.");
    api.json("GET", DEPLOY, deployment("d-1", "api:1.4.3", false));
    // The revision is gone, was replaced, or holds another template now.
    api.on("GET", RS + "/api-6b2", r -> status(404, "NotFound", "replicasets.apps \"api-6b2\" not found"));
    assertThatThrownBy(() -> approved(undo, p)).hasMessage("Revision 2 of deployment/api in app-dev (api-6b2) is "
        + "gone since approval. Not rolled back.");
    for (String changed : List.of(replicaSet("api-6b2", "rs-other", 2, "api:1.4.2"),
        replicaSet("api-6b2", "rs-2", 2, "api:1.4.2-hotfix"))) {
      api.json("GET", RS + "/api-6b2", changed);
      assertThatThrownBy(() -> approved(undo, p)).hasMessage("Revision 2 of deployment/api in app-dev (api-6b2) "
          + "changed after approval. Not rolled back.");
    }
    assertThat(api.requests("PATCH", DEPLOY)).isEmpty();

    // Replaced between the read and the patch: the uid in the patch makes the API server refuse it.
    api.json("GET", RS + "/api-6b2", replicaSet("api-6b2", "rs-2", 2, "api:1.4.2"));
    api.on("PATCH", DEPLOY, r -> status(422, "Invalid", "Deployment.apps \"api\" is invalid: metadata.uid: Invalid "
        + "value: \"d-1\": field is immutable"));
    assertThatThrownBy(() -> approved(undo, p)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
      assertThat(e.getMessage()).startsWith("deployment/api in app-dev was replaced after approval (")
          .endsWith("Not rolled back.");
    });
    assertThat(api.requests("PATCH", DEPLOY)).hasSize(1);
  }

  // ── a statefulset and a daemonset: their ControllerRevisions ────────────────────────────────────────────────

  private static String controllerRevision(String name, String uid, long revision, String owner, String data) {
    return """
        {"metadata":{"name":"%s","uid":"%s","creationTimestamp":"2026-11-20T10:00:00Z",
          "ownerReferences":[{"apiVersion":"apps/v1","kind":"StatefulSet","name":"db","uid":"%s","controller":true}]},
         "revision":%d,"data":%s}
        """.formatted(name, uid, owner, revision, data);
  }

  private static String data(String app, String image) {
    return "{\"spec\":{\"template\":{\"$patch\":\"replace\",\"metadata\":{\"labels\":{\"app\":\"" + app + "\"}},"
        + "\"spec\":{\"containers\":[{\"name\":\"" + app + "\",\"image\":\"" + image + "\"}]}}}}";
  }

  @Test
  void aStatefulSetGoesBackByItsControllerRevisionsPatch() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/statefulsets/db";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","namespace":"app-dev","uid":"s-1"},
         "spec":{"replicas":2,"selector":{"matchLabels":{"app":"db"}},"updateStrategy":{"type":"OnDelete"},
           "template":{"metadata":{"labels":{"app":"db"}},"spec":{"containers":[{"name":"db","image":"db:16"}]}}},
         "status":{"updateRevision":"db-2b","currentRevision":"db-2b"}}
        """);
    api.json("GET", CR, "{\"items\":[" + controllerRevision("db-1a", "cr-1", 1, "s-1", data("db", "db:15")) + ","
        + controllerRevision("db-2b", "cr-2", 2, "s-1", data("db", "db:16")) + "]}");
    api.json("GET", CR + "/db-1a", controllerRevision("db-1a", "cr-1", 1, "s-1", data("db", "db:15")));
    api.on("PATCH", path, r -> ok("{\"metadata\":{\"generation\":5}}"));
    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"statefulset\",\"name\":\"db\"}");

    PreparedAction p = prepare(undo);

    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(values(p.preview().impact())).contains("db: db:16 → db:15", "None until pods are deleted");
    assertThat(p.preview().warnings()).containsExactly("updateStrategy OnDelete: running pods keep their template "
        + "until they are deleted.");
    ToolResult r = approved(undo, p);

    FakeApiServer.Request patch = api.requests("PATCH", path).get(0);
    assertThat(patch.header("Content-Type")).startsWith("application/strategic-merge-patch+json");
    assertThat(json(patch.body()).toString()).isEqualTo("{\"metadata\":{\"uid\":\"s-1\"},\"spec\":{\"template\":"
        + "{\"$patch\":\"replace\",\"metadata\":{\"labels\":{\"app\":\"db\"}},\"spec\":{\"containers\":[{\"name\":"
        + "\"db\",\"image\":\"db:15\"}]}}}}");
    assertThat(r.content().get(0).text()).startsWith("Rolled back statefulset/db in app-dev on dev-cluster to "
        + "revision 1 (generation 5).");
  }

  @Test
  void aDaemonSetGoesBackToTheRevisionAskedFor() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/daemonsets/agent";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent","namespace":"app-dev","uid":"s-1"},
         "spec":{"selector":{"matchLabels":{"app":"agent"}},
           "template":{"metadata":{"labels":{"app":"agent"}},"spec":{"containers":[{"name":"agent",
             "image":"agent:3"}]}}},
         "status":{"desiredNumberScheduled":4}}
        """);
    api.json("GET", CR, "{\"items\":[" + controllerRevision("agent-1", "cr-1", 1, "s-1", data("agent", "agent:1"))
        + "," + controllerRevision("agent-2", "cr-2", 2, "s-1", data("agent", "agent:2")) + ","
        + controllerRevision("agent-3", "cr-3", 3, "s-1", data("agent", "agent:3")) + "]}");
    api.json("GET", CR + "/agent-1", controllerRevision("agent-1", "cr-1", 1, "s-1", data("agent", "agent:1")));
    api.on("PATCH", path, r -> ok("{\"metadata\":{\"generation\":4}}"));
    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"daemonset\",\"name\":\"agent\",\"toRevision\":1}");

    ActionPreview exact = connector.describeAction(undo, cfg);
    PreparedAction p = prepare(undo);
    approved(undo, p);

    assertThat(exact.text()).isEqualTo("kubectl rollout undo daemonset/agent --namespace app-dev --to-revision=1");
    assertThat(exact.payload().path("toRevision").asLong()).isEqualTo(1);
    assertThat(values(p.preview().impact())).contains("agent: agent:3 → agent:1",
        "4, one node at a time (maxUnavailable 1)");
    assertThat(json(api.requests("PATCH", path).get(0).body()).at("/spec/template/spec/containers/0/image")
        .asString()).isEqualTo("agent:1");
  }

  @Test
  void aRevisionThatHoldsMoreThanATemplateIsNeverApplied() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/statefulsets/db";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","uid":"s-1"},
         "spec":{"selector":{"matchLabels":{"app":"db"}},"template":{"metadata":{"labels":{"app":"db"}}}},
         "status":{"updateRevision":"db-2b"}}
        """);
    api.json("GET", CR, "{\"items\":[" + controllerRevision("db-1a", "cr-1", 1, "s-1",
        "{\"spec\":{\"replicas\":50,\"template\":{\"metadata\":{\"labels\":{\"app\":\"db\"}}}}}") + ","
        + controllerRevision("db-2b", "cr-2", 2, "s-1", data("db", "db:16")) + "]}");

    PreparedAction p = prepare(call("k8s_rollout_undo", "{\"kind\":\"statefulset\",\"name\":\"db\"}"));

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(p.message()).isEqualTo("Revision 1 of statefulset/db in app-dev (db-1a) holds more than a pod "
        + "template, so GateRook doesn't roll back to it.");
    assertThat(api.requests).noneMatch(q -> q.method().equals("PATCH"));
  }
}
