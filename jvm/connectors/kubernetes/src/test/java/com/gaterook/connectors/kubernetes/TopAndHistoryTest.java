package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.FakeApiServer.status;
import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.policy;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;

/** {@code k8s_top} and {@code k8s_rollout_history} against the API server stand-in, and the quantities they read. */
class TopAndHistoryTest {

  private static final String TOKEN = "cnry-sa-token-7f3k";
  private static final String POD_METRICS = "/apis/metrics.k8s.io/v1beta1/namespaces/app-dev/pods";
  private static final String PODS = "/api/v1/namespaces/app-dev/pods";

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

  private ToolResult run(ToolCall call) throws ConnectorException {
    return connector.execute(call, cfg, secrets(token), ctx(Env.DEV));
  }

  // ── quantities ──────────────────────────────────────────────────────────────────────────────────────────────

  @ParameterizedTest(name = "{0} → {1} m, {2} bytes")
  @CsvSource({"250m, 250, 1", "1, 1000, 1", "1.5, 1500, 2", "0.1, 100, 1", "1500000n, 2, 1", "12345u, 13, 1",
      "128Mi, 134217728000, 134217728", "1Ki, 1024000, 1024", "2Gi, 2147483648000, 2147483648", "1k, 1000000, 1000",
      "2e3, 2000000, 2000", "1M, 1000000000, 1000000", "0, 0, 0"})
  void quantitiesReadAsKubectlRoundsThem(String text, long millicores, long bytes) {
    assertThat(Quantities.millicores(text)).isEqualTo(millicores);
    assertThat(Quantities.bytes(text)).isEqualTo(bytes);
  }

  @Test
  void whatIsNoQuantityReadsAsNothing() {
    for (String text : new String[] {null, "", "abc", "1x", "12Mb", "--1", "1e99999"}) {
      assertThat(Quantities.parse(text)).as(String.valueOf(text)).isNull();
    }
    assertThat(Quantities.cpu(250L)).isEqualTo("250m");
    assertThat(Quantities.memory(134_217_728L + 1)).isEqualTo("128Mi");
  }

  // ── k8s_top ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static final String METRICS = """
      {"kind":"PodMetricsList","apiVersion":"metrics.k8s.io/v1beta1","items":[
        {"metadata":{"name":"api-1","namespace":"app-dev"},"timestamp":"2026-11-21T10:00:00Z","window":"15s",
         "containers":[{"name":"api","usage":{"cpu":"120m","memory":"256Mi"}},
                       {"name":"proxy","usage":{"cpu":"5m","memory":"16Mi"}}]},
        {"metadata":{"name":"worker-1","namespace":"app-dev"},"timestamp":"2026-11-21T10:00:00Z","window":"15s",
         "containers":[{"name":"worker","usage":{"cpu":"900m","memory":"64Mi"}}]},
        {"metadata":{"name":"cache-1","namespace":"app-dev"},"timestamp":"2026-11-21T10:00:00Z","window":"15s",
         "containers":[{"name":"cache","usage":{"cpu":"2500000n","memory":"1Gi"}}]}]}
      """;
  private static final String POD_SPECS = """
      {"kind":"PodList","items":[
        {"metadata":{"name":"api-1","namespace":"app-dev"},"spec":{
          "initContainers":[{"name":"proxy","restartPolicy":"Always","resources":{"requests":{"cpu":"10m",
            "memory":"32Mi"},"limits":{"cpu":"50m","memory":"64Mi"}}},
            {"name":"migrate","resources":{"requests":{"cpu":"2"}}}],
          "containers":[{"name":"api","resources":{"requests":{"cpu":"100m","memory":"128Mi"},
            "limits":{"cpu":"500m","memory":"512Mi"}}}]}},
        {"metadata":{"name":"worker-1","namespace":"app-dev"},"spec":{
          "containers":[{"name":"worker","resources":{"requests":{"cpu":"250m"}}}]}}]}
      """;

  @Test
  void podsComeWithTheirRequestsAndLimitsAsNumbers() throws Exception {
    api.json("GET", POD_METRICS, METRICS);
    api.json("GET", PODS, POD_SPECS);

    ToolResult r = run(call("k8s_top", "{\"sortBy\":\"cpu\",\"limit\":2}"));

    JsonNode out = r.structuredContent();
    assertThat(out.path("kind").asString()).isEqualTo("pods");
    assertThat(out.path("namespace").asString()).isEqualTo("app-dev");
    assertThat(out.path("total").asInt()).isEqualTo(3);
    assertThat(out.path("truncated").asBoolean()).isTrue();
    assertThat(r.truncated()).isTrue();
    assertThat(out.at("/rows/0").toString()).isEqualTo("{\"namespace\":\"app-dev\",\"name\":\"worker-1\","
        + "\"cpuMillicores\":900,\"memoryBytes\":67108864,\"cpuRequestMillicores\":250,\"memoryRequestBytes\":null,"
        + "\"cpuLimitMillicores\":null,\"memoryLimitBytes\":null}");
    // The sidecar counts, the init container that ran once doesn't.
    assertThat(out.at("/rows/1/name").asString()).isEqualTo("api-1");
    assertThat(out.at("/rows/1/cpuMillicores").asLong()).isEqualTo(125);
    assertThat(out.at("/rows/1/memoryBytes").asLong()).isEqualTo(272L << 20);
    assertThat(out.at("/rows/1/cpuRequestMillicores").asLong()).isEqualTo(110);
    assertThat(out.at("/rows/1/cpuLimitMillicores").asLong()).isEqualTo(550);
    assertThat(out.at("/rows/1/memoryLimitBytes").asLong()).isEqualTo(576L << 20);
    FakeApiServer.Request specs = api.requests("GET", PODS).get(0);
    assertThat(specs.query()).containsEntry("limit", "500").doesNotContainKey("labelSelector");
    String text = r.content().get(0).text();
    assertThat(text).startsWith("pods in app-dev on dev-cluster · 3 pods · by cpu · the first 2: raise limit or "
        + "narrow with labelSelector\n")
        .contains("NAME       CPU(CORES)   MEMORY(BYTES)   CPU REQ/LIM   MEMORY REQ/LIM")
        .contains("worker-1   900m         64Mi            250m/-        -/-")
        .contains("api-1      125m         272Mi           110m/550m     160Mi/576Mi");
  }

  @Test
  void containersGetARowEachAndSortByMemory() throws Exception {
    api.json("GET", POD_METRICS, METRICS);
    api.json("GET", PODS, POD_SPECS);

    ToolResult r = run(call("k8s_top", "{\"containers\":true,\"sortBy\":\"memory\"}"));

    JsonNode rows = r.structuredContent().path("rows");
    assertThat(rows).hasSize(4);
    assertThat(rows.get(0).path("container").asString()).isEqualTo("cache");
    assertThat(rows.get(0).path("cpuMillicores").asLong()).isEqualTo(3);
    assertThat(rows.get(0).has("cpuRequestMillicores")).as("cache-1's spec isn't in the list").isFalse();
    assertThat(rows.get(1).path("container").asString()).isEqualTo("api");
    assertThat(rows.get(1).path("cpuLimitMillicores").asLong()).isEqualTo(500);
    assertThat(rows.get(3).path("container").asString()).isEqualTo("proxy");
    assertThat(rows.get(3).path("memoryRequestBytes").asLong()).isEqualTo(32L << 20);
    assertThat(r.content().get(0).text()).startsWith("pods in app-dev on dev-cluster · 4 containers · by memory\n");
  }

  @Test
  void nodesShowWhatTheyCanAllocate() throws Exception {
    api.json("GET", "/apis/metrics.k8s.io/v1beta1/nodes", """
        {"kind":"NodeMetricsList","items":[{"metadata":{"name":"node-a"},"usage":{"cpu":"1500m","memory":"4Gi"}}]}
        """);
    api.json("GET", "/api/v1/nodes", """
        {"kind":"NodeList","items":[{"metadata":{"name":"node-a"},"status":{"allocatable":{"cpu":"4",
          "memory":"16Gi"}}}]}
        """);

    ToolResult r = run(call("k8s_top", "{\"kind\":\"nodes\"}"));

    assertThat(r.structuredContent().at("/rows/0").toString()).isEqualTo("{\"name\":\"node-a\",\"cpuMillicores\":1500,"
        + "\"memoryBytes\":4294967296,\"cpuAllocatableMillicores\":4000,\"memoryAllocatableBytes\":17179869184,"
        + "\"cpuPercent\":37,\"memoryPercent\":25}");
    assertThat(r.structuredContent().path("namespace").isNull()).isTrue();
    assertThat(r.content().get(0).text()).isEqualTo("""
        nodes on dev-cluster · 1 node
        NAME     CPU(CORES)   CPU%   MEMORY(BYTES)   MEMORY%
        node-a   1500m        37%    4096Mi          25%""");
  }

  @Test
  void aClusterWithoutTheMetricsApiIsToldSo() throws Exception {
    // Nothing serves the group: the API server's own 404 for a path it doesn't know.
    assertThatThrownBy(() -> run(call("k8s_top", "{}"))).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
      assertThat(e.getMessage()).isEqualTo("metrics-server is not installed or not ready: the cluster doesn't serve "
          + "metrics.k8s.io (HTTP 404). Install metrics-server, or wait until it is ready, then call k8s_top again.");
    });
    // The APIService is there but metrics-server isn't answering.
    api.on("GET", "/apis/metrics.k8s.io/v1beta1/nodes", r -> status(503, "ServiceUnavailable",
        "the server is currently unable to handle the request (get nodes.metrics.k8s.io)"));
    assertThatThrownBy(() -> run(call("k8s_top", "{\"kind\":\"nodes\"}")))
        .hasMessageStartingWith("metrics-server is not installed or not ready").hasMessageContaining("HTTP 503");
    api.on("GET", POD_METRICS + "/api-1", r -> status(404, "NotFound", "the server could not find the requested "
        + "resource"));
    assertThatThrownBy(() -> run(call("k8s_top", "{\"name\":\"api-1\"}")))
        .hasMessageStartingWith("metrics-server is not installed or not ready");
    // metrics-server is there, the pod has no metrics (yet).
    api.on("GET", POD_METRICS + "/starting", r -> status(404, "NotFound", "pods.metrics.k8s.io \"app-dev/starting\" "
        + "not found"));
    assertThatThrownBy(() -> run(call("k8s_top", "{\"name\":\"starting\"}"))).hasMessage("pod/starting in app-dev "
        + "has no metrics: it doesn't exist, isn't running, or metrics-server hasn't measured it yet.");
  }

  @Test
  void onePodByNameReadsOnlyThatPod() throws Exception {
    api.json("GET", POD_METRICS + "/api-1", """
        {"kind":"PodMetrics","metadata":{"name":"api-1","namespace":"app-dev"},
         "containers":[{"name":"api","usage":{"cpu":"120m","memory":"256Mi"}}]}
        """);
    api.json("GET", PODS + "/api-1", """
        {"kind":"Pod","metadata":{"name":"api-1","namespace":"app-dev"},"spec":{"resources":{"requests":{"cpu":"1",
          "memory":"1Gi"}},"containers":[{"name":"api","resources":{"requests":{"cpu":"100m"}}}]}}
        """);

    ToolResult r = run(call("k8s_top", "{\"name\":\"api-1\"}"));

    // Pod-level resources take the place of the containers' sum.
    assertThat(r.structuredContent().at("/rows/0/cpuRequestMillicores").asLong()).isEqualTo(1000);
    assertThat(r.structuredContent().at("/rows/0/memoryRequestBytes").asLong()).isEqualTo(1L << 30);
    assertThat(api.requests("GET", PODS)).isEmpty();
  }

  @Test
  void acrossNamespacesEachAllowedNamespaceIsAskedOnItsOwn() throws Exception {
    api.json("GET", POD_METRICS, METRICS);
    api.on("GET", "/apis/metrics.k8s.io/v1beta1/namespaces/web/pods", r -> status(403, "Forbidden",
        "pods.metrics.k8s.io is forbidden"));
    api.json("GET", PODS, POD_SPECS);
    ToolCall all = call("tc_top_all", "k8s_top", "{\"allNamespaces\":true}");

    Classification c = connector.classify(all, cfg, policy(Env.DEV, "{\"namespaces\":[\"app-dev\",\"web\"]}"));
    ToolResult r = run(all);

    assertThat(c.kind()).isEqualTo(Classification.Kind.READ);
    assertThat(api.requests).extracting(FakeApiServer.Request::path).containsExactly(POD_METRICS,
        "/apis/metrics.k8s.io/v1beta1/namespaces/web/pods", PODS);
    assertThat(r.structuredContent().path("namespace").isNull()).isTrue();
    assertThat(r.structuredContent().path("notes").toString()).contains("Skipped web: forbidden by RBAC.");
    assertThat(r.content().get(0).text()).startsWith("pods in app-dev, web on dev-cluster · 3 pods\n")
        .contains("NAMESPACE   NAME");
    // Without its classification the listing isn't guessed.
    assertThatThrownBy(() -> run(all)).hasMessageContaining("Call k8s_top again");
  }

  @Test
  void everyNamespaceIsOneRequestForTheWholeCluster() throws Exception {
    api.json("GET", "/apis/metrics.k8s.io/v1beta1/pods", METRICS.replace("\"name\":\"cache-1\",\"namespace\":"
        + "\"app-dev\"", "\"name\":\"cache-1\",\"namespace\":\"data\""));
    api.json("GET", "/api/v1/pods", POD_SPECS);
    ToolCall all = call("tc_top_cluster", "k8s_top", "{\"allNamespaces\":true,\"labelSelector\":\"tier=web\"}");

    connector.classify(all, cfg, policy(Env.DEV, "{}"));
    ToolResult r = run(all);

    assertThat(api.requests).extracting(FakeApiServer.Request::path).containsExactly(
        "/apis/metrics.k8s.io/v1beta1/pods", "/api/v1/pods");
    assertThat(api.requests).allSatisfy(q -> assertThat(q.query()).containsEntry("labelSelector", "tier=web"));
    assertThat(r.content().get(0).text()).startsWith("pods in all namespaces on dev-cluster · 3 pods");
  }

  @Test
  void requestsThatCantBeReadAreLeftOutWithANote() throws Exception {
    api.json("GET", POD_METRICS, METRICS);
    api.on("GET", PODS, r -> status(403, "Forbidden", "pods is forbidden"));

    ToolResult r = run(call("k8s_top", "{}"));

    assertThat(r.isError()).isFalse();
    assertThat(r.structuredContent().at("/rows/0").has("cpuRequestMillicores")).isFalse();
    assertThat(r.structuredContent().path("notes").toString()).contains("Requests and limits: not read (forbidden "
        + "by RBAC).");
  }

  // ── k8s_rollout_history ─────────────────────────────────────────────────────────────────────────────────────

  private static final String DEPLOYMENT = """
      {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"api","namespace":"app-dev","uid":"d-1",
        "annotations":{"deployment.kubernetes.io/revision":"3"}},
       "spec":{"selector":{"matchLabels":{"app":"api"}},"template":{"metadata":{"labels":{"app":"api"}},
         "spec":{"containers":[{"name":"api","image":"api:1.4.3"}]}}}}
      """;

  private static String replicaSet(String name, String revision, String owner, String image, String cause) {
    return """
        {"metadata":{"name":"%s","uid":"rs-%s","creationTimestamp":"2026-11-2%sT10:00:00Z",
          "annotations":{%s%s},
          "ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"api","uid":"%s","controller":true}]},
         "spec":{"template":{"metadata":{"labels":{"app":"api","pod-template-hash":"%s"}},
           "spec":{"containers":[{"name":"api","image":"%s","env":[{"name":"TOKEN","value":"cnry-env-%s"}]}]}}}}
        """.formatted(name, name, revision == null ? "0" : revision, revision == null ? ""
        : "\"deployment.kubernetes.io/revision\":\"" + revision + "\"", cause == null ? ""
        : ",\"kubernetes.io/change-cause\":\"" + cause + "\"", owner, name, image, name);
  }

  private void deploymentWithHistory() {
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/deployments/api", DEPLOYMENT);
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/replicasets", "{\"kind\":\"ReplicaSetList\",\"items\":["
        + replicaSet("api-7c9", "3", "d-1", "api:1.4.3", null) + ","
        + replicaSet("api-5d4", "1", "d-1", "api:1.4.1", null) + ","
        + replicaSet("api-6b2", "2", "d-1", "api:1.4.2", "kubectl set image deploy/api api=api:1.4.2") + ","
        + replicaSet("other-1", "9", "d-2", "other:1", null) + ","
        + replicaSet("api-0aa", null, "d-1", "api:0", null) + "]}");
  }

  @Test
  void aDeploymentsRevisionsAreTheReplicaSetsItControls() throws Exception {
    deploymentWithHistory();
    K8sTestKit.Ctx ctx = ctx(Env.DEV);
    ctx.clock = java.time.Clock.fixed(java.time.Instant.parse("2026-11-23T10:00:00Z"), java.time.ZoneOffset.UTC);

    ToolResult r = connector.execute(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"api\"}"),
        cfg, secrets(token), ctx);

    assertThat(api.requests("GET", "/apis/apps/v1/namespaces/app-dev/replicasets").get(0).query())
        .containsEntry("labelSelector", "app=api");
    JsonNode out = r.structuredContent();
    assertThat(out.path("current").asLong()).isEqualTo(3);
    assertThat(out.path("revisions")).extracting(n -> n.path("revision").asLong()).containsExactly(1L, 2L, 3L);
    assertThat(out.at("/revisions/1").toString()).isEqualTo("{\"revision\":2,\"name\":\"api-6b2\",\"created\":"
        + "\"2026-11-22T10:00:00Z\",\"changeCause\":\"kubectl set image deploy/api api=api:1.4.2\",\"images\":"
        + "[{\"container\":\"api\",\"image\":\"api:1.4.2\"}],\"current\":false}");
    assertThat(out.at("/revisions/2/current").asBoolean()).isTrue();
    assertThat(out.has("template")).isFalse();
    assertThat(out.toString()).doesNotContain("cnry-env");
    assertThat(r.content().get(0).text()).isEqualTo("""
        deployment/api in app-dev on dev-cluster · 3 revisions · current 3
        REVISION      AGE   CHANGE-CAUSE                                 IMAGES
        1             2d    <none>                                       api:1.4.1
        2             24h   kubectl set image deploy/api api=api:1.4.2   api:1.4.2
        3 (current)   0s    <none>                                       api:1.4.3""");
  }

  @Test
  void oneRevisionsTemplateHasNoHashAndNoEnvironmentValues() throws Exception {
    deploymentWithHistory();

    ToolResult r = run(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"api\",\"revision\":2}"));

    JsonNode template = r.structuredContent().path("template");
    assertThat(r.structuredContent().path("revision").asLong()).isEqualTo(2);
    assertThat(template.at("/metadata/labels").toString()).isEqualTo("{\"app\":\"api\"}");
    assertThat(template.at("/spec/containers/0/env/0/value").asString()).isEqualTo("‹masked›");
    assertThat(r.content().get(0).text()).contains("Pod template of revision 2 (api-6b2):\n")
        .doesNotContain("cnry-env", "pod-template-hash");
    assertThatThrownBy(() -> run(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"api\","
        + "\"revision\":7}"))).hasMessage("deployment/api in app-dev has no revision 7. Its revisions: 1, 2, 3.");
  }

  private static String controllerRevision(String name, long revision, String owner, String data) {
    return """
        {"metadata":{"name":"%s","uid":"cr-%s","creationTimestamp":"2026-11-21T10:00:00Z",
          "ownerReferences":[{"apiVersion":"apps/v1","kind":"StatefulSet","name":"db","uid":"%s","controller":true}]},
         "revision":%d,"data":%s}
        """.formatted(name, name, owner, revision, data);
  }

  private static String data(String image) {
    return "{\"spec\":{\"template\":{\"$patch\":\"replace\",\"metadata\":{\"labels\":{\"app\":\"db\"}},"
        + "\"spec\":{\"containers\":[{\"name\":\"db\",\"image\":\"" + image + "\"}]}}}}";
  }

  @Test
  void aStatefulSetsRevisionsAreItsControllerRevisions() throws Exception {
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/statefulsets/db", """
        {"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","uid":"s-1"},
         "spec":{"selector":{"matchLabels":{"app":"db"}}},
         "status":{"currentRevision":"db-1a","updateRevision":"db-2b"}}
        """);
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/controllerrevisions", "{\"items\":["
        + controllerRevision("db-1a", 1, "s-1", data("db:15")) + ","
        + controllerRevision("db-2b", 2, "s-1", data("db:16")) + ","
        + controllerRevision("db-x", 3, "s-1", "{\"spec\":{\"replicas\":9,\"template\":{}}}") + ","
        + controllerRevision("web-1", 5, "s-other", data("web:1")) + "]}");

    ToolResult r = run(call("k8s_rollout_history", "{\"kind\":\"statefulset\",\"name\":\"db\",\"revision\":3}"));

    JsonNode out = r.structuredContent();
    assertThat(out.path("revisions")).extracting(n -> n.path("revision").asLong()).containsExactly(1L, 2L, 3L);
    assertThat(out.path("current").asLong()).as("the statefulset's updateRevision").isEqualTo(2);
    assertThat(out.at("/revisions/0/images/0/image").asString()).isEqualTo("db:15");
    assertThat(out.at("/revisions/2/images").isEmpty()).isTrue();
    assertThat(out.path("template").isNull()).isTrue();
    assertThat(r.content().get(0).text()).contains("Revision 3 (db-x) holds no pod template GateRook can show.");

    ToolResult two = run(call("k8s_rollout_history", "{\"kind\":\"statefulset\",\"name\":\"db\",\"revision\":2}"));
    assertThat(two.structuredContent().path("template").toString()).isEqualTo("{\"metadata\":{\"labels\":{\"app\":"
        + "\"db\"}},\"spec\":{\"containers\":[{\"name\":\"db\",\"image\":\"db:16\"}]}}");
  }

  @Test
  void aDaemonSetsCurrentRevisionIsItsNewest() throws Exception {
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/daemonsets/agent", """
        {"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent","uid":"s-1"},
         "spec":{"selector":{"matchLabels":{"app":"agent"}}}}
        """);
    api.json("GET", "/apis/apps/v1/namespaces/app-dev/controllerrevisions", "{\"items\":["
        + controllerRevision("agent-2", 4, "s-1", data("agent:2")) + ","
        + controllerRevision("agent-1", 1, "s-1", data("agent:1")) + "]}");

    ToolResult r = run(call("k8s_rollout_history", "{\"kind\":\"daemonset\",\"name\":\"agent\"}"));

    assertThat(r.structuredContent().path("current").asLong()).isEqualTo(4);
    assertThat(r.structuredContent().path("revisions")).extracting(n -> n.path("name").asString())
        .containsExactly("agent-1", "agent-2");
  }
}
