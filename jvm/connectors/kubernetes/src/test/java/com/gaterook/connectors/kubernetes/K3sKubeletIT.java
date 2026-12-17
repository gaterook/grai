package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * The connector against the k3s of the Compose services ({@code scripts/test-services.sh up k8s}): a cluster with a
 * kubelet and controllers, which the bare kube-apiserver of {@link KubeApiServerIT} doesn't have, so {@code k8s_logs}
 * reads what a running container printed, {@code k8s_exec} runs commands in real containers through the API server's
 * own WebSocket streaming, and the revisions {@code k8s_rollout_history} and {@code k8s_rollout_undo}
 * read are the ones the deployment, statefulset and daemonset controllers made. A pod prints a numbered line every
 * 200 ms in the namespace {@code gw-logs}; the changes run in {@code gw-tools}; both are made afresh for each run. The
 * Compose k3s runs without metrics-server, so {@code k8s_top} meets a cluster without the metrics API. Skipped without
 * the services or without k3s.
 */
class K3sKubeletIT {

  private static final String K3S = "gw-test-k3s";
  private static final String TOOLS = "gw-tools";
  /**
   * The image the ticker pod pulls: the workloads below start without another pull. A k3s that can't pull runs an
   * image imported into it instead, one with a shell, {@code sleep}, {@code seq} and {@code ps}
   * ({@code -Dgateway.it.k3s.image=…}, docs/kubernetes.md).
   */
  private static final String IMAGE = System.getProperty("gateway.it.k3s.image", "busybox:1.37");
  private static String kubeconfig;

  private KubernetesConnector connector;

  @BeforeAll
  static void ticker() {
    assumeTrue(TestServices.enabled(), "the Compose services are off (-Pservices, test-services/README.md)");
    Path file = TestServices.file("run/k3s/kubeconfig.yaml");
    assumeTrue(Files.isRegularFile(file), "k3s isn't up: scripts/test-services.sh up k8s");
    try {
      kubeconfig = Files.readString(file);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    TestServices.exec(K3S, "kubectl", "delete", "namespace", "gw-logs", "--ignore-not-found", "--wait=true");
    TestServices.exec(K3S, "kubectl", "create", "namespace", "gw-logs");
    TestServices.exec(K3S, "kubectl", "-n", "gw-logs", "run", "ticker", "--image=" + IMAGE, "--restart=Never",
        "--", "sh", "-c", "i=0; while true; do i=$((i+1)); echo \"tick $i\"; sleep 0.2; done");
    TestServices.exec(K3S, "kubectl", "-n", "gw-logs", "wait", "--for=condition=Ready", "pod/ticker",
        "--timeout=180s");
    TestServices.exec(K3S, "kubectl", "delete", "namespace", TOOLS, "--ignore-not-found", "--wait=true");
    TestServices.exec(K3S, "kubectl", "create", "namespace", TOOLS);
  }

  @BeforeEach
  void connector() {
    connector = new KubernetesConnector();
  }

  @AfterEach
  void close() {
    connector.close();
  }

  private static ConnectionConfig cfg() {
    return K8sTestKit.cfg("c-k3s", Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"gw-logs\"}", null);
  }

  private static ConnectionConfig tools() {
    return K8sTestKit.cfg("c-k3s-tools", Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"" + TOOLS + "\"}", null);
  }

  private static Map<String, String> admin() {
    return Map.of(K8sSettings.KUBECONFIG, kubeconfig);
  }

  @Test
  void testConnectionReachesTheCluster() {
    TestResult t = connector.test(cfg(), secrets(admin()), ctx(Env.DEV));

    assertThat(t.ok()).as(String.valueOf(t.error())).isTrue();
    assertThat(t.serverVersion()).startsWith("v1.37.");
  }

  @Test
  void logsAreTheLinesTheRunningContainerPrinted() throws Exception {
    Thread.sleep(1_500); // a few more ticks than the pod had when it got ready

    ToolResult r = connector.execute(call("k8s_logs", "{\"pod\":\"ticker\",\"tailLines\":5}"), cfg(),
        secrets(admin()), ctx(Env.DEV));

    List<String> lines = r.content().get(0).text().lines().toList();
    assertThat(lines.getFirst()).isEqualTo("pod/ticker (ticker) in gw-logs on dev-cluster · 5 lines");
    assertThat(lines.subList(1, lines.size())).hasSize(5).allMatch(l -> l.matches("tick \\d+"));
    assertThat(r.structuredContent().path("container").asString()).isEqualTo("ticker");
    assertThat(r.structuredContent().path("lines").asLong()).isEqualTo(5);
    assertThat(r.structuredContent().path("truncated").asBoolean()).isFalse();
  }

  @Test
  void theRunningPodIsReadyOnItsNode() throws Exception {
    ToolResult pod = connector.execute(call("k8s_get", "{\"kind\":\"po\",\"name\":\"ticker\"}"), cfg(),
        secrets(admin()), ctx(Env.DEV));

    assertThat(pod.content().get(0).text()).startsWith("pod/ticker in gw-logs on dev-cluster (dev) · Running · 1/1 "
        + "ready");
  }

  // ── the changes, against real controllers ───────────────────────────────────────────────────────────────────

  private PreparedAction prepare(ToolCall call) throws ConnectorException {
    return connector.prepare(call, tools(), secrets(admin()), ctx(Env.DEV));
  }

  /** prepare → approval → execute, as the core runs a change a person approved. */
  private ToolResult approveAndRun(ToolCall call, PreparedAction p) throws ConnectorException {
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    return connector.execute(call, tools(), secrets(admin()), ctx(Env.DEV).approved(p.preview().payload(),
        p.preparedState()));
  }

  private ToolResult read(ToolCall call) throws ConnectorException {
    return connector.execute(call, tools(), secrets(admin()), ctx(Env.DEV));
  }

  private static String kubectl(String... args) {
    String[] argv = new String[args.length + 3];
    argv[0] = "kubectl";
    argv[1] = "-n";
    argv[2] = TOOLS;
    System.arraycopy(args, 0, argv, 3, args.length);
    return TestServices.exec(K3S, argv);
  }

  /** {@code kubectl apply -f -} in the k3s container, the manifest on its standard input. */
  private static void apply(String manifest) throws Exception {
    Process p = new ProcessBuilder("docker", "exec", "-i", K3S, "kubectl", "-n", TOOLS, "apply", "-f", "-")
        .redirectErrorStream(true).start();
    p.getOutputStream().write(manifest.getBytes(StandardCharsets.UTF_8));
    p.getOutputStream().close();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (!p.waitFor(60, TimeUnit.SECONDS) || p.exitValue() != 0) {
      throw new IllegalStateException("kubectl apply failed: " + out);
    }
  }

  /** A workload of busybox that sleeps, with {@code MODE} in its environment: changing it makes a revision. */
  private static String workload(String kind, String name, String mode) {
    String extra = switch (kind) {
      case "Deployment" -> "  replicas: 1\n";
      case "StatefulSet" -> "  replicas: 1\n  serviceName: " + name + "\n";
      default -> "";
    };
    return """
        apiVersion: apps/v1
        kind: %1$s
        metadata:
          name: %2$s
        spec:
        %3$s  selector: {matchLabels: {app: %2$s}}
          template:
            metadata: {labels: {app: %2$s}}
            spec:
              terminationGracePeriodSeconds: 1
              containers:
              - name: main
                image: %4$s
                command: ["sh", "-c", "sleep 3600"]
                env: [{name: MODE, value: "%5$s"}]
        """.formatted(kind, name, extra, IMAGE, mode);
  }

  private static void rolledOut(String what) {
    kubectl("rollout", "status", what, "--timeout=120s");
  }

  private static String mode(String what) {
    return kubectl("get", what, "-o", "jsonpath={.spec.template.spec.containers[0].env[0].value}");
  }

  @Test
  void aDeploymentScalesAndRollsBackToTheRevisionItsControllerMade() throws Exception {
    apply(workload("Deployment", "web", "v1"));
    rolledOut("deployment/web");
    kubectl("set", "env", "deployment/web", "MODE=v2");
    rolledOut("deployment/web");

    JsonNode history = read(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"web\"}"))
        .structuredContent();
    assertThat(history.path("revisions")).extracting(r -> r.path("revision").asLong()).containsExactly(1L, 2L);
    assertThat(history.path("current").asLong()).isEqualTo(2);
    assertThat(history.at("/revisions/0/images/0/image").asString()).isEqualTo(IMAGE);
    JsonNode one = read(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"web\",\"revision\":1}"))
        .structuredContent().path("template");
    assertThat(one.at("/spec/containers/0/env/0/value").asString()).isEqualTo("‹masked›");
    assertThat(one.at("/metadata/labels").toString()).isEqualTo("{\"app\":\"web\"}");

    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"web\"}");
    PreparedAction p = prepare(undo);
    assertThat(p.preview().text()).contains("-          value: v2\n+          value: v1\n");
    ToolResult r = approveAndRun(undo, p);
    assertThat(r.content().get(0).text()).startsWith("Rolled back deployment/web in gw-tools on dev-cluster to "
        + "revision 1");
    assertThat(mode("deployment/web")).isEqualTo("v1");
    rolledOut("deployment/web");
    // The controller rolls the old template out as the newest revision.
    JsonNode after = read(call("k8s_rollout_history", "{\"kind\":\"deployment\",\"name\":\"web\"}"))
        .structuredContent();
    assertThat(after.path("revisions")).extracting(n -> n.path("revision").asLong()).containsExactly(2L, 3L);
    assertThat(after.path("current").asLong()).isEqualTo(3);
    // The template rolled out now is the one it went back to: nothing left to roll back to that revision.
    assertThat(prepare(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"web\",\"toRevision\":3}"))
        .message()).contains("is the one deployment/web in gw-tools rolls out now");

    ToolCall scale = call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"web\",\"replicas\":2}");
    PreparedAction ps = prepare(scale);
    assertThat(ps.preview().impact()).extracting(f -> f.value()).contains("1 → 2", "none");
    ToolResult scaled = approveAndRun(scale, ps);
    assertThat(scaled.structuredContent().path("generation").asLong()).isPositive();
    assertThat(kubectl("get", "deployment/web", "-o", "jsonpath={.spec.replicas}")).isEqualTo("2");

    // Scaled by someone else after approval: the approved 2 → 3 isn't what would happen, nothing is overwritten.
    ToolCall three = call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"web\",\"replicas\":3}");
    PreparedAction p3 = prepare(three);
    kubectl("scale", "deployment/web", "--replicas=4");
    assertThatThrownBy(() -> approveAndRun(three, p3)).hasMessageContaining("has 4 replicas now, not the 2");
    assertThat(kubectl("get", "deployment/web", "-o", "jsonpath={.spec.replicas}")).isEqualTo("4");
  }

  @Test
  void aStatefulSetAndADaemonSetRollBackByTheirControllerRevisions() throws Exception {
    apply(workload("StatefulSet", "db", "v1"));
    apply(workload("DaemonSet", "agent", "v1"));
    rolledOut("statefulset/db");
    rolledOut("daemonset/agent");
    kubectl("set", "env", "statefulset/db", "MODE=v2");
    kubectl("set", "env", "daemonset/agent", "MODE=v2");
    rolledOut("statefulset/db");
    rolledOut("daemonset/agent");

    for (String kind : List.of("statefulset", "daemonset")) {
      String name = kind.equals("statefulset") ? "db" : "agent";
      JsonNode history = read(call("k8s_rollout_history", "{\"kind\":\"" + kind + "\",\"name\":\"" + name + "\"}"))
          .structuredContent();
      assertThat(history.path("revisions")).as(kind).extracting(r -> r.path("revision").asLong())
          .containsExactly(1L, 2L);
      assertThat(history.path("current").asLong()).as(kind).isEqualTo(2);

      ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"" + kind + "\",\"name\":\"" + name + "\","
          + "\"toRevision\":1}");
      PreparedAction p = prepare(undo);
      assertThat(p.preview().text()).as(kind).contains("+          value: v1\n");
      approveAndRun(undo, p);
      assertThat(mode(kind + "/" + name)).as(kind).isEqualTo("v1");
    }
  }

  @Test
  void aDeletedPodIsCreatedAgainByItsControllerAndAReplacedObjectIsNotDeleted() throws Exception {
    apply(workload("Deployment", "lone", "v1"));
    rolledOut("deployment/lone");
    String pod = kubectl("get", "pods", "-l", "app=lone", "-o", "jsonpath={.items[0].metadata.name}").strip();

    ToolCall delete = call("k8s_delete", "{\"kind\":\"pod\",\"name\":\"" + pod + "\",\"gracePeriodSeconds\":1}");
    PreparedAction p = prepare(delete);
    assertThat(p.preview().warnings()).anySatisfy(w -> assertThat(w).startsWith("Owned by replicaset/lone-")
        .endsWith(": it creates a new pod in its place."));
    // The dry run of prepare deleted nothing.
    assertThat(kubectl("get", "pod", pod, "-o", "jsonpath={.metadata.deletionTimestamp}")).isEmpty();
    approveAndRun(delete, p);
    kubectl("wait", "--for=delete", "pod/" + pod, "--timeout=60s");
    rolledOut("deployment/lone");
    assertThat(kubectl("get", "pods", "-l", "app=lone", "-o", "jsonpath={.items[*].metadata.name}"))
        .isNotBlank().doesNotContain(pod);

    kubectl("create", "configmap", "scratch", "--from-literal=k=v1");
    ToolCall cm = call("k8s_delete", "{\"kind\":\"configmap\",\"name\":\"scratch\"}");
    PreparedAction stale = prepare(cm);
    assertThat(kubectl("get", "configmap", "scratch", "-o", "jsonpath={.data.k}")).isEqualTo("v1");
    // Deleted and created again after approval: the approval was for the other one.
    kubectl("delete", "configmap", "scratch");
    kubectl("create", "configmap", "scratch", "--from-literal=k=v2");
    assertThatThrownBy(() -> approveAndRun(cm, stale)).hasMessageContaining("was replaced after approval");
    assertThat(kubectl("get", "configmap", "scratch", "-o", "jsonpath={.data.k}")).isEqualTo("v2");
    ToolResult deleted = approveAndRun(cm, prepare(cm));
    assertThat(deleted.content().get(0).text()).isEqualTo("Deleted configmap/scratch in gw-tools on dev-cluster.");
    assertThat(kubectl("get", "configmaps", "-o", "jsonpath={.items[*].metadata.name}")).doesNotContain("scratch");
  }

  // ── k8s_exec, against a real kubelet ────────────────────────────────────────────────────────────────────────

  /**
   * A pod of {@link #IMAGE} in gw-tools that sleeps, Ready; its only container has the pod's name. It stops within a
   * second, so that the next run's new namespace doesn't wait for it.
   */
  private static void sleeper(String name) {
    kubectl("run", name, "--image=" + IMAGE, "--restart=Never", "--overrides={\"spec\":"
        + "{\"terminationGracePeriodSeconds\":1}}", "--", "sh", "-c", "sleep 3600");
    kubectl("wait", "--for=condition=Ready", "pod/" + name, "--timeout=120s");
  }

  @Test
  void aCommandRunsInARealContainerAndAnswersWithItsOutputAndExitCode() throws Exception {
    sleeper("exec-target");

    ToolCall fails = call("k8s_exec", "{\"pod\":\"exec-target\",\"command\":[\"sh\",\"-c\",\"echo out; echo err >&2; "
        + "exit 3\"]}");
    PreparedAction p = prepare(fails);
    assertThat(p.preview().impact()).extracting(f -> f.value()).contains("exec-target (its only container)",
        IMAGE, "Running");
    ToolResult r = approveAndRun(fails, p);
    assertThat(r.isError()).as("a non-zero exit is the command's answer").isFalse();
    assertThat(r.structuredContent().path("exitCode").asInt()).isEqualTo(3);
    assertThat(r.structuredContent().path("protocol").asString()).isEqualTo(K8sApi.CHANNEL_V5);
    assertThat(r.content().get(1).text()).isEqualTo("stdout (4 bytes):\nout");
    assertThat(r.content().get(2).text()).isEqualTo("stderr (4 bytes):\nerr");

    ToolCall host = call("k8s_exec", "{\"pod\":\"exec-target\",\"command\":[\"cat\",\"/etc/hostname\"]}");
    ToolResult h = approveAndRun(host, prepare(host));
    assertThat(h.structuredContent().path("exitCode").asInt()).isZero();
    assertThat(h.content().get(1).text()).isEqualTo("stdout (12 bytes):\nexec-target");

    // A program that isn't there: the cluster's Status, without an exit code.
    ToolCall missing = call("k8s_exec", "{\"pod\":\"exec-target\",\"command\":[\"no-such-program\"]}");
    PreparedAction pm = prepare(missing);
    assertThatThrownBy(() -> approveAndRun(missing, pm)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
      assertThat(e.getMessage()).startsWith("The exec in container exec-target of pod/exec-target in gw-tools ended "
          + "without an exit code.").contains("no-such-program");
    });
  }

  @Test
  void theLimitsAndTheTimeoutStopReadingButNotTheCommand() throws Exception {
    sleeper("exec-long");

    ToolCall many = call("k8s_exec", "{\"pod\":\"exec-long\",\"command\":[\"seq\",\"1\",\"100000\"]}");
    PreparedAction pm = prepare(many);
    K8sTestKit.Ctx hundred = ctx(Env.DEV).approved(pm.preview().payload(), pm.preparedState());
    Limits l = hundred.limits;
    hundred.limits = new Limits(l.maxRows(), 100, l.maxResponseBytes(), l.maxRequestBytes(), l.maxOutputBytes(),
        l.maxStderrBytes(), l.maxCellChars(), l.statementTimeout(), l.commandTimeout(), l.toolTimeout(),
        l.maxRange());
    ToolResult cut = connector.execute(many, tools(), secrets(admin()), hundred);
    assertThat(cut.truncatedReason()).isEqualTo("output_limit");
    assertThat(cut.structuredContent().path("mayStillRun").asBoolean()).isTrue();
    assertThat(cut.content().get(1).text()).startsWith("stdout (the first 292 bytes of at least ")
        .endsWith("\n99\n100");

    ToolCall slow = call("k8s_exec", "{\"pod\":\"exec-long\",\"command\":[\"sh\",\"-c\",\"echo started; sleep 47\"],"
        + "\"timeoutSeconds\":2}");
    PreparedAction ps = prepare(slow);
    assertThatThrownBy(() -> approveAndRun(slow, ps)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
      assertThat(e.getMessage()).contains("didn't end within 2 s (timeoutSeconds)").endsWith("stdout (8 bytes):\n"
          + "started\n");
    });
    // Closing the stream didn't stop it: the command still runs in the container.
    assertThat(kubectl("exec", "exec-long", "--", "ps")).contains("sleep 47");
  }

  @Test
  void aPodReplacedSinceApprovalRunsNothing() throws Exception {
    sleeper("exec-replaced");
    ToolCall touch = call("k8s_exec", "{\"pod\":\"exec-replaced\",\"command\":[\"touch\",\"/tmp/ran\"]}");
    PreparedAction p = prepare(touch);
    kubectl("delete", "pod", "exec-replaced", "--grace-period=1", "--wait=true");
    sleeper("exec-replaced");

    assertThatThrownBy(() -> approveAndRun(touch, p)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
      assertThat(e.getMessage()).isEqualTo("pod/exec-replaced in gw-tools was replaced after approval: another pod "
          + "has its name now. Nothing ran.");
    });
    assertThat(kubectl("exec", "exec-replaced", "--", "ls", "/tmp")).doesNotContain("ran");
    // Approved for the pod that is there now, it runs.
    approveAndRun(touch, prepare(touch));
    assertThat(kubectl("exec", "exec-replaced", "--", "ls", "/tmp")).contains("ran");
  }

  @Test
  void topSaysWhenTheClusterHasNoMetricsApi() {
    assertThatThrownBy(() -> read(call("k8s_top", "{\"kind\":\"nodes\"}"))).isInstanceOfSatisfying(
        ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).startsWith(TopTool.NO_METRICS + ": the cluster doesn't serve metrics.k8s.io");
        });
  }
}
