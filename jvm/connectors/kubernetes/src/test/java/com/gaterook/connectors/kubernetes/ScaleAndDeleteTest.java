package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.FakeApiServer.ok;
import static com.gaterook.connectors.kubernetes.FakeApiServer.status;
import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.json;
import static com.gaterook.connectors.kubernetes.K8sTestKit.policy;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * {@code k8s_scale} and {@code k8s_delete} against the API server stand-in: what the approver sees, the requests and
 * preconditions that run after approval, and what stops them when the cluster changed in between.
 */
class ScaleAndDeleteTest {

  private static final String TOKEN = "cnry-sa-token-7f3k";
  private static final String DEPLOYMENT_PATH = "/apis/apps/v1/namespaces/app-dev/deployments/api";
  private static final String SCALE_PATH = DEPLOYMENT_PATH + "/scale";
  private static final String HPA_PATH = "/apis/autoscaling/v2/namespaces/app-dev/horizontalpodautoscalers";
  private static final String DEPLOYMENT = """
      {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"api","namespace":"app-dev","uid":"%s",
        "generation":4%s},
       "spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"api","image":"api:1.4.2"}]}}},
       "status":{"replicas":3,"readyReplicas":3}}
      """;
  private static final String SCALE = """
      {"kind":"Scale","apiVersion":"autoscaling/v1","metadata":{"name":"api","namespace":"app-dev","uid":"%s",
        "resourceVersion":"%s"},"spec":{"replicas":%d},"status":{"replicas":%d,"selector":"app=api"}}
      """;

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

  // ── k8s_scale ───────────────────────────────────────────────────────────────────────────────────────────────

  private void deployment(String uid, int replicas, String rv) {
    api.json("GET", DEPLOYMENT_PATH, DEPLOYMENT.formatted(uid, ""));
    api.json("GET", SCALE_PATH, SCALE.formatted(uid, rv, replicas, replicas));
  }

  @Test
  void aScaleShowsCurrentToRequestedAndPatchesTheScaleWithItsPreconditions() throws Exception {
    deployment("u-1", 3, "10");
    api.json("GET", HPA_PATH, "{\"kind\":\"HorizontalPodAutoscalerList\",\"items\":[]}");
    api.on("PATCH", SCALE_PATH, r -> ok(SCALE.formatted("u-1", "12", 5, 3)));
    ToolCall scale = call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":5}");

    PreparedAction p = prepare(scale);

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().text()).isEqualTo("kubectl scale deployment/api --replicas=5 --namespace app-dev");
    assertThat(values(p.preview().impact())).contains("deployment/api in app-dev", "3 → 5", "2 more start", "none");
    assertThat(p.preparedState().toString()).isEqualTo("{\"uid\":\"u-1\",\"replicas\":3}");
    assertThat(api.requests("PATCH", SCALE_PATH)).isEmpty();

    // A status write in between moves the version: the patch carries the one read right before it.
    api.json("GET", SCALE_PATH, SCALE.formatted("u-1", "11", 3, 3));
    api.json("GET", DEPLOYMENT_PATH, DEPLOYMENT.formatted("u-1", "").replace("\"generation\":4", "\"generation\":5"));
    ToolResult r = approved(scale, p);

    FakeApiServer.Request patch = api.requests("PATCH", SCALE_PATH).get(0);
    assertThat(patch.header("Content-Type")).startsWith("application/merge-patch+json");
    assertThat(patch.query()).containsEntry("fieldManager", "gaterook-scale");
    assertThat(json(patch.body()).toString()).isEqualTo("{\"metadata\":{\"uid\":\"u-1\",\"resourceVersion\":\"11\"},"
        + "\"spec\":{\"replicas\":5}}");
    assertThat(r.structuredContent().path("generation").asLong()).isEqualTo(5);
    assertThat(r.content().get(0).text()).isEqualTo("Scaled deployment/api in app-dev on dev-cluster from 3 to 5 "
        + "replicas (generation 5). Track it with k8s_get(kind=deployment, name=api).");
  }

  @Test
  void zeroReplicasAndAnAutoscalerAreWarnings() throws Exception {
    deployment("u-1", 3, "10");
    api.json("GET", HPA_PATH, """
        {"kind":"HorizontalPodAutoscalerList","items":[
          {"metadata":{"name":"other"},"spec":{"scaleTargetRef":{"apiVersion":"apps/v1","kind":"Deployment",
            "name":"web"},"minReplicas":1,"maxReplicas":3}},
          {"metadata":{"name":"api"},"spec":{"scaleTargetRef":{"apiVersion":"apps/v1","kind":"Deployment",
            "name":"api"},"minReplicas":2,"maxReplicas":10}}]}
        """);

    PreparedAction zero = prepare(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":0}"));
    PreparedAction seven = prepare(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":7}"));

    assertThat(zero.preview().warnings()).containsExactly(
        "Scales deployment/api to 0: all of its pods stop, and nothing runs until it is scaled up again.",
        "HorizontalPodAutoscaler api pauses while deployment/api has 0 replicas, and scales it again once it has "
            + "one.");
    assertThat(values(zero.preview().impact())).contains("3 stop", "horizontalpodautoscaler/api, 2 to 10 replicas");
    assertThat(seven.preview().warnings()).containsExactly("HorizontalPodAutoscaler api keeps deployment/api between "
        + "2 and 10 replicas: it will change the count back.");

    api.on("GET", HPA_PATH, r -> status(403, "Forbidden", "horizontalpodautoscalers is forbidden"));
    PreparedAction unchecked = prepare(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":4}"));
    assertThat(values(unchecked.preview().impact())).contains("not checked: forbidden by RBAC");
  }

  @Test
  void theSameCountNeedsNoApprovalAndAMissingObjectIsRefused() throws Exception {
    deployment("u-1", 3, "10");

    PreparedAction same = prepare(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":3}"));
    PreparedAction missing = prepare(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"gone\",\"replicas\":3}"));
    PreparedAction daemonset = prepare(call("k8s_scale", "{\"kind\":\"daemonset\",\"name\":\"agent\",\"replicas\":2}"));

    assertThat(same.outcome()).isEqualTo(PreparedAction.Outcome.NO_CHANGE);
    assertThat(same.message()).isEqualTo("unchanged: deployment/api in app-dev already has 3 replicas. Nothing to "
        + "approve.");
    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).isEqualTo("deployment/gone in app-dev not found.");
    assertThat(daemonset.message()).isEqualTo("k8s_scale scales a deployment, statefulset or replicaset.");
    assertThat(api.requests).noneMatch(r -> r.method().equals("PATCH"));
  }

  @Test
  void aStatefulSetStopsItsHighestOrdinalsFirstAndMayTakeTheirClaims() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/statefulsets/db";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","uid":"s-1"},
         "spec":{"replicas":3,"persistentVolumeClaimRetentionPolicy":{"whenScaled":"Delete"}},
         "status":{"replicas":3,"readyReplicas":3}}
        """);
    api.json("GET", path + "/scale", SCALE.formatted("s-1", "7", 3, 3));
    api.json("GET", HPA_PATH, "{\"items\":[]}");

    PreparedAction down = prepare(call("k8s_scale", "{\"kind\":\"statefulset\",\"name\":\"db\",\"replicas\":1}"));
    PreparedAction up = prepare(call("k8s_scale", "{\"kind\":\"statefulset\",\"name\":\"db\",\"replicas\":4}"));

    assertThat(values(down.preview().impact())).contains("db-2 to db-1 stop, the highest ordinal first");
    assertThat(down.preview().warnings()).anySatisfy(w -> assertThat(w)
        .startsWith("persistentVolumeClaimRetentionPolicy whenScaled: Delete"));
    assertThat(values(up.preview().impact())).contains("db-3 start");
    assertThat(up.preview().warnings()).isEmpty();
  }

  @Test
  void aReplicaSetOfADeploymentIsSetBackByIt() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/replicasets/api-7d9c";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"api-7d9c","uid":"r-1","ownerReferences":[
          {"apiVersion":"apps/v1","kind":"Deployment","name":"api","uid":"u-1","controller":true}]},
         "spec":{"replicas":2},"status":{"replicas":2}}
        """);
    api.json("GET", path + "/scale", SCALE.formatted("r-1", "3", 2, 2));
    api.json("GET", HPA_PATH, "{\"items\":[]}");

    PreparedAction p = prepare(call("k8s_scale", "{\"kind\":\"replicaset\",\"name\":\"api-7d9c\",\"replicas\":4}"));

    assertThat(p.preview().warnings()).containsExactly("Owned by deployment/api, which sets its replicas back.");
  }

  @Test
  void aCountThatMovedOrAReplacedObjectIsNeverOverwritten() throws Exception {
    deployment("u-1", 3, "10");
    api.json("GET", HPA_PATH, "{\"items\":[]}");
    ToolCall scale = call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":5}");
    PreparedAction p = prepare(scale);

    // An autoscaler moved it to 4 after approval: the approved 3 → 5 is no longer what would happen.
    api.json("GET", SCALE_PATH, SCALE.formatted("u-1", "11", 4, 4));
    assertThatThrownBy(() -> approved(scale, p)).hasMessage("deployment/api in app-dev has 4 replicas now, not the 3 "
        + "it had when this was approved (a person, an autoscaler or GitOps scaled it). Not scaled: ask again.");
    // Deleted and created again: another uid.
    api.json("GET", SCALE_PATH, SCALE.formatted("u-2", "1", 3, 3));
    assertThatThrownBy(() -> approved(scale, p)).hasMessageContaining("deleted or replaced after approval");
    assertThat(api.requests("PATCH", SCALE_PATH)).isEmpty();

    // Changed between the read and the patch: the API server's precondition stops it.
    api.json("GET", SCALE_PATH, SCALE.formatted("u-1", "12", 3, 3));
    api.on("PATCH", SCALE_PATH, r -> status(409, "Conflict", "Operation cannot be fulfilled on deployments.apps "
        + "\"api\": the object has been modified; please apply your changes to the latest version and try again"));
    assertThatThrownBy(() -> approved(scale, p)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
      assertThat(e.getMessage()).startsWith("deployment/api in app-dev changed while it was being scaled")
          .endsWith("Not scaled.");
    });
    assertThat(api.requests("PATCH", SCALE_PATH)).hasSize(1);

    // Someone else already scaled it to the approved count: nothing left to do.
    api.json("GET", SCALE_PATH, SCALE.formatted("u-1", "13", 5, 5));
    ToolResult done = approved(scale, p);
    assertThat(done.structuredContent().path("status").asString()).isEqualTo("unchanged");
    assertThat(api.requests("PATCH", SCALE_PATH)).hasSize(1);
  }

  // ── k8s_delete ──────────────────────────────────────────────────────────────────────────────────────────────

  /** As the API server reads a DELETE with a body: its options, a dry run among them, come from the body alone. */
  private static boolean dryRun(FakeApiServer.Request r) {
    return json(r.body()).path("dryRun").toString().equals("[\"All\"]");
  }

  @Test
  void aDeletionIsCheckedByADryRunAndHeldToTheApprovedUid() throws Exception {
    api.json("GET", DEPLOYMENT_PATH, DEPLOYMENT.formatted("u-1", ""));
    api.on("DELETE", DEPLOYMENT_PATH, r -> ok(dryRun(r) ? DEPLOYMENT.formatted("u-1", "")
        : "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}"));
    ToolCall delete = call("k8s_delete", "{\"kind\":\"deploy\",\"name\":\"api\"}");

    PreparedAction p = prepare(delete);

    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().text()).isEqualTo("kubectl delete deployment/api --namespace app-dev");
    assertThat(p.preview().fields()).extracting(Field::label, Field::value).containsExactly(
        org.assertj.core.groups.Tuple.tuple("Request", "DELETE apis/apps/v1/namespaces/app-dev/deployments/api"),
        org.assertj.core.groups.Tuple.tuple("Body", "{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\","
            + "\"propagationPolicy\":\"Background\",\"preconditions\":{\"uid\":\"u-1\"}}"));
    assertThat(values(p.preview().impact())).contains("3 (3 ready)", "its ReplicaSets and 3 pods");
    assertThat(p.preview().warnings()).contains("Deleting deployment/api stops 3 pods.");
    List<FakeApiServer.Request> deletes = api.requests("DELETE", DEPLOYMENT_PATH);
    assertThat(deletes).hasSize(1);
    // In the body: beside a body, a ?dryRun=All is ignored by the API server and the object is deleted.
    assertThat(json(deletes.get(0).body()).toString()).isEqualTo("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\","
        + "\"dryRun\":[\"All\"],\"propagationPolicy\":\"Background\",\"preconditions\":{\"uid\":\"u-1\"}}");
    assertThat(deletes.get(0).query()).isEmpty();

    ToolResult r = approved(delete, p);

    deletes = api.requests("DELETE", DEPLOYMENT_PATH);
    assertThat(deletes).hasSize(2);
    assertThat(dryRun(deletes.get(1))).isFalse();
    assertThat(deletes.get(1).query()).isEmpty();
    assertThat(json(deletes.get(1).body()).toString()).isEqualTo("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\","
        + "\"propagationPolicy\":\"Background\",\"preconditions\":{\"uid\":\"u-1\"}}");
    assertThat(r.structuredContent().path("deleted").asBoolean()).isTrue();
    assertThat(r.content().get(0).text()).isEqualTo("Deleted deployment/api in app-dev on dev-cluster.");
  }

  @Test
  void aMissingOrTerminatingObjectIsRefusedBeforeApproval() throws Exception {
    api.json("GET", "/api/v1/namespaces/app-dev/configmaps/going", """
        {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"going","uid":"c-1",
          "deletionTimestamp":"2026-11-21T10:00:00Z","finalizers":["example.com/cleanup"]}}
        """);

    PreparedAction missing = prepare(call("k8s_delete", "{\"kind\":\"cm\",\"name\":\"gone\"}"));
    PreparedAction going = prepare(call("k8s_delete", "{\"kind\":\"cm\",\"name\":\"going\"}"));

    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).isEqualTo("configmap/gone in app-dev not found.");
    assertThat(going.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(going.message()).isEqualTo("configmap/going in app-dev is already being deleted (since "
        + "2026-11-21T10:00:00Z); finalizers example.com/cleanup keep it.");
    assertThat(api.requests).noneMatch(r -> r.method().equals("DELETE"));
  }

  @Test
  void aReplacedOrVanishedObjectIsNotDeleted() throws Exception {
    String path = "/api/v1/namespaces/app-dev/configmaps/cfg";
    String cm = "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cfg\",\"uid\":\"%s\"}}";
    api.json("GET", path, cm.formatted("c-1"));
    api.on("DELETE", path, r -> ok(cm.formatted("c-1")));
    ToolCall delete = call("k8s_delete", "{\"kind\":\"configmap\",\"name\":\"cfg\"}");
    PreparedAction p = prepare(delete);
    int dryRuns = api.requests("DELETE", path).size();

    api.json("GET", path, cm.formatted("c-2"));
    assertThatThrownBy(() -> approved(delete, p)).hasMessage("configmap/cfg in app-dev was replaced after approval "
        + "(another object has its name now): nothing deleted.");
    api.on("GET", path, r -> status(404, "NotFound", "configmaps \"cfg\" not found"));
    assertThatThrownBy(() -> approved(delete, p)).hasMessage("configmap/cfg in app-dev is gone since approval: "
        + "nothing deleted.");
    assertThat(api.requests("DELETE", path)).hasSize(dryRuns);

    // Replaced between the read and the request: the uid precondition makes the API server refuse it.
    api.json("GET", path, cm.formatted("c-1"));
    api.on("DELETE", path, r -> status(409, "Conflict", "Precondition failed: UID in precondition: c-1, UID in "
        + "object meta: c-3"));
    assertThatThrownBy(() -> approved(delete, p)).hasMessageStartingWith("configmap/cfg in app-dev changed or is "
        + "gone since approval (Precondition failed").hasMessageEndingWith("): nothing deleted.");
    api.on("DELETE", path, r -> status(404, "NotFound", "configmaps \"cfg\" not found"));
    assertThatThrownBy(() -> approved(delete, p)).hasMessageContaining("changed or is gone since approval");
  }

  @Test
  void aPodSaysWhetherItsControllerCreatesItAgain() throws Exception {
    api.json("GET", "/api/v1/namespaces/app-dev/pods/api-7d9c-xk2", """
        {"apiVersion":"v1","kind":"Pod","metadata":{"name":"api-7d9c-xk2","uid":"p-1","ownerReferences":[
          {"apiVersion":"apps/v1","kind":"ReplicaSet","name":"api-7d9c","uid":"r-1","controller":true}]},
         "spec":{"nodeName":"node-a"},"status":{"phase":"Running"}}
        """);
    api.json("GET", "/api/v1/namespaces/app-dev/pods/lonely", """
        {"apiVersion":"v1","kind":"Pod","metadata":{"name":"lonely","uid":"p-2"},"spec":{},
         "status":{"phase":"Pending"}}
        """);
    api.on("DELETE", "/api/v1/namespaces/app-dev/pods/api-7d9c-xk2", r -> ok("{}"));
    api.on("DELETE", "/api/v1/namespaces/app-dev/pods/lonely", r -> ok("{}"));

    PreparedAction owned = prepare(call("k8s_delete", "{\"kind\":\"po\",\"name\":\"api-7d9c-xk2\","
        + "\"gracePeriodSeconds\":5}"));
    PreparedAction lonely = prepare(call("k8s_delete", "{\"kind\":\"po\",\"name\":\"lonely\"}"));

    assertThat(owned.preview().text()).isEqualTo("kubectl delete pod/api-7d9c-xk2 --namespace app-dev "
        + "--grace-period=5");
    assertThat(owned.preview().warnings()).containsExactly("Owned by replicaset/api-7d9c: it creates a new pod in "
        + "its place.");
    assertThat(values(owned.preview().impact())).contains("Running on node node-a", "replicaset/api-7d9c", "5 s");
    assertThat(lonely.preview().warnings()).containsExactly("No controller owns pod/lonely: nothing creates it again.");
  }

  @Test
  void aClaimSaysWhatHappensToItsVolume() throws Exception {
    api.json("GET", "/api/v1/namespaces/app-dev/persistentvolumeclaims/data", """
        {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data","uid":"v-1",
          "finalizers":["kubernetes.io/pvc-protection"]},
         "spec":{"volumeName":"pv-1"},"status":{"phase":"Bound","capacity":{"storage":"10Gi"}}}
        """);
    api.on("DELETE", "/api/v1/namespaces/app-dev/persistentvolumeclaims/data", r -> ok("{}"));
    api.json("GET", "/api/v1/persistentvolumes/pv-1", """
        {"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv-1"},
         "spec":{"persistentVolumeReclaimPolicy":"Delete"}}
        """);
    ToolCall delete = call("k8s_delete", "{\"kind\":\"pvc\",\"name\":\"data\"}");

    PreparedAction p = prepare(delete);

    assertThat(values(p.preview().impact())).contains("pv-1 (10Gi)",
        "Delete: the volume and its data are deleted with the claim");
    assertThat(p.preview().warnings()).containsExactly("Deleting the claim deletes volume pv-1 and the data on it.",
        "Finalizers kubernetes.io/pvc-protection keep it in Terminating until they are done.");

    api.on("GET", "/api/v1/persistentvolumes/pv-1", r -> status(403, "Forbidden", "persistentvolumes is forbidden"));
    assertThat(values(prepare(delete).preview().impact())).contains("not read: forbidden by RBAC");
  }

  @Test
  void aStatefulSetOrphanedKeepsItsPodsAndSaysSo() throws Exception {
    String path = "/apis/apps/v1/namespaces/app-dev/statefulsets/db";
    api.json("GET", path, """
        {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","uid":"s-1"},
         "spec":{"replicas":3,"persistentVolumeClaimRetentionPolicy":{"whenDeleted":"Delete"}},
         "status":{"replicas":3,"readyReplicas":2}}
        """);
    api.on("DELETE", path, r -> ok("{}"));

    PreparedAction background = prepare(call("k8s_delete", "{\"kind\":\"sts\",\"name\":\"db\"}"));
    PreparedAction orphan = prepare(call("k8s_delete", "{\"kind\":\"sts\",\"name\":\"db\","
        + "\"propagationPolicy\":\"Orphan\"}"));

    assertThat(values(background.preview().impact())).contains("its 3 pods (db-0 to db-2)",
        "deleted with it (whenDeleted: Delete)");
    assertThat(background.preview().warnings()).contains("Its PersistentVolumeClaims are deleted too, and the data "
        + "on their volumes when those reclaim with Delete.", "Deleting statefulset/db stops 3 pods (db-0 to db-2).");
    assertThat(orphan.preview().text()).isEqualTo("kubectl delete statefulset/db --namespace app-dev --cascade=orphan");
    assertThat(values(orphan.preview().impact())).contains("nothing: Orphan keeps its 3 pods (db-0 to db-2) without "
        + "an owner", "kept, without an owner (Orphan)");
    assertThat(orphan.preview().warnings()).containsExactly("Orphan leaves 3 pods (db-0 to db-2) running with nothing "
        + "that manages them: delete them yourself later.");
    assertThat(json(api.requests("DELETE", path).get(1).body()).path("propagationPolicy").asString())
        .isEqualTo("Orphan");
  }

  @Test
  void whatTheClusterForbidsIsRefusedBeforeApprovalInItsOwnWords() throws Exception {
    api.json("GET", "/api/v1/namespaces/app-dev/configmaps/cfg", "{\"kind\":\"ConfigMap\",\"metadata\":{\"name\":"
        + "\"cfg\",\"uid\":\"c-1\"}}");
    api.on("DELETE", "/api/v1/namespaces/app-dev/configmaps/cfg", r -> status(403, "Forbidden",
        "configmaps \"cfg\" is forbidden: User \"gw\" cannot delete resource \"configmaps\""));

    PreparedAction p = prepare(call("k8s_delete", "{\"kind\":\"cm\",\"name\":\"cfg\"}"));

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(p.message()).startsWith("Can't delete configmap/cfg in app-dev: Forbidden by the cluster's RBAC: "
        + "configmaps \"cfg\" is forbidden").endsWith("Nothing deleted.");
  }

  @Test
  void aSecretIsDeletedOnlyWhenThePolicyNamesSecretsAndIsReadWithoutItsValues() throws Exception {
    String path = "/api/v1/namespaces/app-dev/secrets/db";
    api.on("GET", path, r -> ok("""
        {"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"db","uid":"s-1"}}
        """));
    api.on("DELETE", path, r -> ok("{\"kind\":\"Status\",\"status\":\"Success\"}"));
    ToolCall delete = call("k8s_delete", "{\"kind\":\"secret\",\"name\":\"db\"}");

    Classification closed = connector.classify(delete, cfg, policy(Env.DEV, "{}"));
    Classification open = connector.classify(delete, cfg, policy(Env.DEV, "{\"resources\":[\"secrets\"]}"));
    PreparedAction p = prepare(delete);
    ToolResult r = approved(delete, p);

    assertThat(closed.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(closed.reason()).isEqualTo("secrets is not on the list, so agents can't delete Kubernetes Secrets.");
    assertThat(open.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(api.requests("GET", path)).allSatisfy(q -> assertThat(q.header("Accept"))
        .isEqualTo("application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"));
    assertThat(p.preview().warnings()).containsExactly("Pods that use secret/db (environment, volumes, image pulls) "
        + "fail to start until it exists again.");
    assertThat(r.content().get(0).text()).isEqualTo("Deleted secret/db in app-dev on dev-cluster.");
  }

  @Test
  void aDeletionThatFinalizersHoldSaysItStarted() throws Exception {
    String path = "/api/v1/namespaces/app-dev/configmaps/cfg";
    api.json("GET", path, "{\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cfg\",\"uid\":\"c-1\"}}");
    api.on("DELETE", path, r -> ok("""
        {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg","uid":"c-1",
          "deletionTimestamp":"2026-11-21T10:00:00Z","finalizers":["example.com/cleanup"]}}
        """));
    ToolCall delete = call("k8s_delete", "{\"kind\":\"cm\",\"name\":\"cfg\"}");

    ToolResult r = approved(delete, prepare(delete));

    assertThat(r.structuredContent().path("deleted").asBoolean()).isFalse();
    assertThat(r.structuredContent().path("finalizers").toString()).isEqualTo("[\"example.com/cleanup\"]");
    assertThat(r.content().get(0).text()).isEqualTo("Deletion of configmap/cfg in app-dev on dev-cluster started: it "
        + "stays until its finalizers are done: example.com/cleanup. Check with k8s_get(kind=configmap, name=cfg).");
  }

  @Test
  void aPersistentVolumeIsClusterScoped() throws Exception {
    String path = "/api/v1/persistentvolumes/pv-1";
    AtomicInteger deletes = new AtomicInteger();
    api.json("GET", path, "{\"kind\":\"PersistentVolume\",\"metadata\":{\"name\":\"pv-1\",\"uid\":\"pv-u\"}}");
    api.on("DELETE", path, r -> {
      deletes.incrementAndGet();
      return ok("{\"kind\":\"Status\",\"status\":\"Success\"}");
    });
    ToolCall delete = call("k8s_delete", "{\"kind\":\"pv\",\"name\":\"pv-1\"}");

    PreparedAction p = prepare(delete);

    assertThat(p.preview().text()).isEqualTo("kubectl delete persistentvolume/pv-1");
    assertThat(p.preview().target()).isEqualTo("dev-cluster · " + api.url().substring("https://".length()));
    assertThat(p.preview().auditFacets()).doesNotContainKey("k8s.namespace");
    assertThat(approved(delete, p).content().get(0).text()).isEqualTo("Deleted persistentvolume/pv-1 on "
        + "dev-cluster.");
    assertThat(deletes).hasValue(2);
  }
}
