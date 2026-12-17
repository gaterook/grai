package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.K8sTestKit.call;
import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.policy;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static com.gaterook.connectors.kubernetes.K8sTestKit.tokenCfg;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvFileSource;

class KubernetesConnectorTest {

  private final KubernetesConnector connector = new KubernetesConnector();
  private final ConnectionConfig dev = tokenCfg(Env.DEV, "https://k8s.dev.internal:6443");
  private final ConnectionConfig prod = tokenCfg(Env.PROD, "https://k8s.prod.internal:6443");

  @Test
  void manifestIsTheCatalogCard() {
    ConnectorManifest m = connector.manifest();

    assertThat(m.id()).isEqualTo("kubernetes");
    assertThat(m.kind()).isEqualTo(ConnectorManifest.Kind.BUILT_IN);
    assertThat(m.name()).isEqualTo("Kubernetes");
    assertThat(m.group()).isEqualTo("Kubernetes");
    assertThat(m.icon()).isEqualTo("ship-wheel");
    assertThat(m.configSchema().path("type").asString()).isEqualTo("object");
    assertThat(m.configSchema().at("/properties/insecureSkipTlsVerify/x-forbidden-env/0").asString())
        .isEqualTo("prod");
    // Each sign-in mode declares its own fields in its branch: the form shows them only for that mode.
    assertThat(declared(m.configSchema(), "pinnedCluster").path("readOnly").asBoolean()).isTrue();
    assertThat(declared(m.configSchema(), "trustedExec").path("readOnly").asBoolean()).isTrue();
    assertThat(m.configSchema().at("/allOf/0/then/properties/server/pattern").asString()).isEqualTo("^https://");
    assertThat(m.configSchema().at("/allOf/3/if/properties/auth/enum").toString())
        .isEqualTo("[\"kubeconfig\",\"kubeconfig-file\"]");
    assertThat(m.policySchema().path("x-policy-section").asString()).isEqualTo("k8s");
  }

  @Test
  void publishesTheToolsOfTheKit() {
    List<ToolDefinition> tools = connector.manifest().tools();

    assertThat(tools).extracting(ToolDefinition::name).containsExactly("k8s_get", "k8s_logs", "k8s_top",
        "k8s_rollout_history", "k8s_rollout_restart", "k8s_rollout_undo", "k8s_scale", "k8s_apply", "k8s_delete",
        "k8s_exec", "k8s_api_resources", "k8s_patch", "k8s_job_from_cronjob");
    assertTool(tools.get(0), "k8s_get", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertTool(tools.get(1), "k8s_logs", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, false);
    assertTool(tools.get(2), "k8s_top", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertTool(tools.get(3), "k8s_rollout_history", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertTool(tools.get(4), "k8s_rollout_restart", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(5), "k8s_rollout_undo", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(6), "k8s_scale", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(7), "k8s_apply", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(8), "k8s_delete", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(9), "k8s_exec", Nature.MUTATION, Mode.APPROVAL, Mode.APPROVAL, false);
    assertTool(tools.get(10), "k8s_api_resources", Nature.READ, Mode.READ_ONLY, Mode.READ_ONLY, true);
    assertThat(tools.get(0).outputSchema().at("/properties/cursor/type").toString()).contains("null");
    assertThat(tools.get(2).outputSchema().at("/properties/rows/items/required").toString())
        .isEqualTo("[\"name\",\"cpuMillicores\",\"memoryBytes\"]");
    assertThat(tools.get(3).outputSchema().at("/properties/template/type").toString()).contains("null");
    // Every change replaces or stops pods, or removes what they use: destructive, as a restart is.
    assertThat(tools).filteredOn(ToolDefinition::mutating)
        .allSatisfy(t -> assertThat(t.annotations().destructiveHint()).as(t.name()).isTrue());
    assertThat(tools.get(6).annotations().idempotentHint()).as("the same count again changes nothing").isTrue();
    // A command reaches whatever the container reaches, and answers with what the container holds.
    assertThat(tools.get(9).annotations().openWorldHint()).isTrue();
    assertThat(tools.get(9).annotations().idempotentHint()).isFalse();
    assertThat(tools.get(9).risk()).isEqualTo(new ToolDefinition.Risk(true, true, ToolDefinition.Egress.CHANNEL));
    assertThat(tools.get(9).resultShape()).isEqualTo(ToolDefinition.ResultShape.TEXT);
    assertThat(tools.get(9).inputSchema().at("/required").toString())
        .isEqualTo("[\"connection\",\"pod\",\"command\"]");
    assertThat(tools.get(9).inputSchema().at("/properties/note").toString()).isEqualTo("{\"type\":\"string\","
        + "\"maxLength\":500,\"description\":\"Why you need this change. Shown to the approver as unverified.\"}");
    assertThat(tools.get(9).inputSchema().at("/properties/command/maxItems").asInt()).isEqualTo(64);
    assertThat(tools.get(9).inputSchema().at("/properties/command/items/maxLength").asInt()).isEqualTo(4096);
    assertThat(tools.get(9).description()).contains("A command in a container can read the Secrets mounted in it");
    assertThat(tools.get(8).inputSchema().at("/properties/propagationPolicy/enum").toString())
        .isEqualTo("[\"Background\",\"Foreground\",\"Orphan\"]");
    assertThat(KubernetesTools.CHANGES).containsExactlyInAnyOrderElementsOf(tools.stream()
        .filter(ToolDefinition::mutating).map(ToolDefinition::name).toList());
    assertThat(tools).allSatisfy(t -> {
      assertThat(t.name()).matches("^k8s_[a-z0-9_]{1,60}$");
      assertThat(t.title()).isNotEqualTo(t.name());
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection").toString()).isEqualTo("{\"type\":\"string\"}");
    });
  }

  /**
   * Each tool has its verb, and the default list holds them all: a policy that was never edited gets the new tools,
   * an edited list keeps what the person chose. The list's merge and its empty meaning stay as they were.
   */
  @Test
  void theVerbsOfThePolicyNameEveryTool() {
    tools.jackson.databind.JsonNode verbs = connector.manifest().policySchema().at("/properties/verbs");
    List<String> all = List.of("get", "list", "describe", "logs", "top", "rollout-restart", "rollout-undo", "scale",
        "apply", "delete", "exec", "patch", "create-job");

    assertThat(verbs.at("/items/enum").valueStream().map(v -> v.asString()).toList()).isEqualTo(all);
    assertThat(verbs.path("default").valueStream().map(v -> v.asString()).toList()).isEqualTo(all);
    assertThat(verbs.path("x-stricter").asString()).isEqualTo("intersect");
    assertThat(verbs.path("x-empty").asString()).isEqualTo("all");
    assertThat(List.of(K8sPolicy.GET, K8sPolicy.LIST, K8sPolicy.DESCRIBE, K8sPolicy.LOGS, K8sPolicy.TOP,
        K8sPolicy.RESTART, K8sPolicy.UNDO, K8sPolicy.SCALE, K8sPolicy.APPLY, K8sPolicy.DELETE, K8sPolicy.EXEC,
        K8sPolicy.PATCH, K8sPolicy.CREATE_JOB))
        .isEqualTo(all);
  }

  /** The definition of a config field in the {@code then} branch that declares it ({@code properties} names it true). */
  private static tools.jackson.databind.JsonNode declared(tools.jackson.databind.JsonNode schema, String field) {
    assertThat(schema.at("/properties/" + field).asBoolean(false)).as(field + " is named by the object").isTrue();
    for (tools.jackson.databind.JsonNode branch : schema.path("allOf")) {
      if (branch.at("/then/properties/" + field).isObject()) {
        return branch.at("/then/properties/" + field);
      }
    }
    throw new AssertionError(field + " is declared by no branch");
  }

  private static void assertTool(ToolDefinition t, String name, Nature nature, Mode dev, Mode prod, boolean output) {
    assertThat(t.name()).isEqualTo(name);
    assertThat(t.nature()).as(name).isEqualTo(nature);
    assertThat(t.defaultMode()).as(name + " dev/stage mode").isEqualTo(dev);
    assertThat(t.prodDefaultMode()).as(name + " prod mode").isEqualTo(prod);
    assertThat(t.outputSchema() != null).as(name + " outputSchema").isEqualTo(output);
    assertThat(t.inputSchema().at("/properties/connection/type").asString()).as(name).isEqualTo("string");
    assertThat(t.inputSchema().at("/required").toString()).as(name).contains("\"connection\"");
    assertThat(t.annotations().readOnlyHint()).as(name + " readOnlyHint").isEqualTo(nature == Nature.READ);
  }

  // ── classify: the policy without I/O ────────────────────────────────────────────────────────────────────────

  /** One row per call: env, policy section, tool, arguments, the expected kind and rule (k8s/classify.csv). */
  @ParameterizedTest(name = "[{index}] {0} {1} {2} {3} → {4} {5}")
  @CsvFileSource(resources = "/k8s/classify.csv", delimiter = '|', quoteCharacter = '`', numLinesToSkip = 1)
  void classifiesWithoutIo(String env, String section, String tool, String args, String kind, String rule) {
    Env e = Env.valueOf(env.toUpperCase(java.util.Locale.ROOT));
    ConnectionConfig cfg = e == Env.PROD ? prod : dev;
    Classification c = connector.classify(call(tool, args), cfg, policy(e, section));

    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.valueOf(kind));
    if (!rule.equals("-")) {
      assertThat(c.ruleId()).as(c.reason()).isEqualTo(rule);
    }
  }

  @Test
  void secretsAreRefusedInTheKitsWords() {
    Classification c = connector.classify(call("k8s_get", "{\"kind\":\"secret\",\"name\":\"db\"}"), dev,
        policy(Env.DEV, "{}"));

    assertThat(c.reason()).isEqualTo("secrets is not on the list, so agents can't read Kubernetes Secrets.");
  }

  @Test
  void aMutationNamesWhatItTouches() {
    Classification c = connector.classify(call("k8s_rollout_restart", "{\"kind\":\"deployment\",\"name\":\"api\"}"),
        dev, policy(Env.DEV, "{}"));

    assertThat(c.reason()).isEqualTo("Restarts deployment/api in app-dev");
    assertThat(c.facts().path("k8s.kind").asString()).isEqualTo("deployment");
    assertThat(c.facts().path("k8s.namespace").asString()).isEqualTo("app-dev");
  }

  @Test
  void anInvalidConnectionIsDeniedByItsOwnRule() {
    ConnectionConfig broken = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"token\",\"server\":\"http://plain:8080\"}");

    Classification c = connector.classify(call("k8s_get", "{\"kind\":\"pods\"}"), broken, policy(Env.DEV, "{}"));

    assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).isEqualTo("dev.k8s.config-invalid");
  }

  // ── the exact action and execute without approval ───────────────────────────────────────────────────────────

  @Test
  void theRestartActionIsTheCommandAPersonKnows() {
    ToolCall restart = call("k8s_rollout_restart", "{\"kind\":\"deployment\",\"name\":\"api\"}");

    ActionPreview p = connector.describeAction(restart, dev);

    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.COMMAND);
    assertThat(p.text()).isEqualTo("kubectl rollout restart deployment/api --namespace app-dev");
    assertThat(p.target()).isEqualTo("dev-cluster · k8s.dev.internal:6443 · ns app-dev");
    assertThat(p.payload().toString()).isEqualTo(
        "{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"namespace\":\"app-dev\",\"name\":\"api\"}");
  }

  @Test
  void theApplyActionWithoutIoIsTheManifestAsItWillBeSent() {
    ToolCall apply = call("k8s_apply", "{\"manifest\":\"kind: ConfigMap\\napiVersion: v1\\nmetadata: {name: cfg}"
        + "\\ndata: {enabled: 'true'}\"}");

    ActionPreview p = connector.describeAction(apply, dev);

    assertThat(p.text()).isEqualTo("""
        apiVersion: v1
        data:
          enabled: "true"
        kind: ConfigMap
        metadata:
          name: cfg
          namespace: app-dev
        """);
    assertThat(p.auditFacets()).containsEntry("k8s.kind", "configmap").containsEntry("k8s.namespace", "app-dev");
  }

  @Test
  void aChangeNeverRunsWithoutApproval() {
    ToolCall restart = call("k8s_rollout_restart", "{\"kind\":\"deployment\",\"name\":\"api\"}");

    assertThatThrownBy(() -> connector.execute(restart, dev, secrets(Map.of(K8sSettings.TOKEN, "t")), ctx(Env.DEV)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("runs only after a person approved it");
        });
    ToolCall apply = call("k8s_apply", "{\"manifest\":\"apiVersion: v1\\nkind: ConfigMap\\nmetadata: {name: c}\"}");
    assertThatThrownBy(() -> connector.execute(apply, dev, secrets(Map.of(K8sSettings.TOKEN, "t")), ctx(Env.DEV)))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    for (ToolCall change : List.of(
        call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\"}"),
        call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":2}"),
        call("k8s_delete", "{\"kind\":\"configmap\",\"name\":\"cfg\"}"),
        call("k8s_exec", "{\"pod\":\"api-1\",\"command\":[\"id\"]}"))) {
      assertThatThrownBy(() -> connector.execute(change, dev, secrets(Map.of(K8sSettings.TOKEN, "t")),
          ctx(Env.DEV))).as(change.tool()).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).contains("runs only after a person approved it");
          });
    }
  }

  @Test
  void anApprovalOfOtherOptionsDoesNotRunThisChange() {
    ToolCall scale = call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\",\"replicas\":2}");
    ToolCall delete = call("k8s_delete", "{\"kind\":\"deployment\",\"name\":\"api\"}");
    ToolCall undo = call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\",\"toRevision\":2}");
    var otherCount = connector.describeAction(call("k8s_scale", "{\"kind\":\"deployment\",\"name\":\"api\","
        + "\"replicas\":20}"), dev).payload();
    var orphan = connector.describeAction(call("k8s_delete", "{\"kind\":\"deployment\",\"name\":\"api\","
        + "\"propagationPolicy\":\"Orphan\"}"), dev).payload();
    var previous = connector.describeAction(call("k8s_rollout_undo", "{\"kind\":\"deployment\",\"name\":\"api\"}"),
        dev).payload();

    for (var run : List.<org.assertj.core.api.ThrowableAssert.ThrowingCallable>of(
        () -> connector.execute(scale, dev, secrets(Map.of(K8sSettings.TOKEN, "t")), ctx(Env.DEV).approved(otherCount,
            K8sTestKit.json("{\"uid\":\"u1\",\"replicas\":1}"))),
        () -> connector.execute(delete, dev, secrets(Map.of(K8sSettings.TOKEN, "t")), ctx(Env.DEV).approved(orphan,
            K8sTestKit.json("{\"uid\":\"u1\"}"))),
        () -> connector.execute(undo, dev, secrets(Map.of(K8sSettings.TOKEN, "t")), ctx(Env.DEV).approved(previous,
            K8sTestKit.json("{\"uid\":\"u1\",\"revisionName\":\"api-1\",\"revisionSha256\":\"x\"}"))))) {
      assertThatThrownBy(run).isInstanceOfSatisfying(ConnectorException.class, e -> {
        assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
        assertThat(e.getMessage()).contains("doesn't match the action that was approved");
      });
    }
  }

  @Test
  void theScaleAndDeleteActionsAreTheCommandsAPersonKnows() {
    ActionPreview scale = connector.describeAction(call("k8s_scale", "{\"kind\":\"statefulset\",\"name\":\"db\","
        + "\"replicas\":0,\"namespace\":\"data\"}"), dev);
    ActionPreview delete = connector.describeAction(call("k8s_delete", "{\"kind\":\"pod\",\"name\":\"api-1\","
        + "\"propagationPolicy\":\"Foreground\",\"gracePeriodSeconds\":30}"), dev);

    assertThat(scale.text()).isEqualTo("kubectl scale statefulset/db --replicas=0 --namespace data");
    assertThat(scale.target()).isEqualTo("dev-cluster · k8s.dev.internal:6443 · ns data");
    assertThat(scale.fields()).extracting(ActionPreview.Field::value).contains("PATCH "
        + "apis/apps/v1/namespaces/data/statefulsets/db/scale · merge patch · field manager gaterook-scale");
    assertThat(scale.payload().toString()).isEqualTo("{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSet\","
        + "\"namespace\":\"data\",\"name\":\"db\",\"replicas\":0}");
    assertThat(delete.text()).isEqualTo("kubectl delete pod/api-1 --namespace app-dev --cascade=foreground "
        + "--grace-period=30");
    assertThat(delete.fields()).extracting(ActionPreview.Field::value).contains("{\"apiVersion\":\"v1\",\"kind\":"
        + "\"DeleteOptions\",\"propagationPolicy\":\"Foreground\",\"gracePeriodSeconds\":30,\"preconditions\":"
        + "{\"uid\":\"<uid of the approved object>\"}}");
    assertThat(delete.payload().toString()).isEqualTo("{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"namespace\":"
        + "\"app-dev\",\"name\":\"api-1\",\"propagationPolicy\":\"Foreground\",\"gracePeriodSeconds\":30}");
    assertThat(connector.classify(call("k8s_delete", "{\"kind\":\"pod\",\"name\":\"api-1\"}"), dev,
        policy(Env.DEV, "{}")).reason()).isEqualTo("Deletes pod/api-1 in app-dev");
    assertThat(connector.classify(call("k8s_scale", "{\"kind\":\"statefulset\",\"name\":\"db\",\"replicas\":1}"),
        dev, policy(Env.DEV, "{}")).reason()).isEqualTo("Scales statefulset/db in app-dev to 1 replica");
  }

  @Test
  void deleteRefusesWhatReachesPastTheObjectInTheClustersOwnTerms() {
    Classification crd = connector.classify(call("k8s_delete", "{\"kind\":\"crd\",\"name\":\"widgets.example.com\"}"),
        dev, policy(Env.DEV, "{}"));
    Classification ns = connector.classify(call("k8s_delete", "{\"kind\":\"ns\",\"name\":\"app-dev\"}"), dev,
        policy(Env.DEV, "{}"));

    assertThat(crd.reason()).isEqualTo("k8s_delete can't delete CustomResourceDefinition: every custom resource of "
        + "it goes with it, in every namespace.");
    assertThat(ns.reason()).isEqualTo("k8s_delete can't delete Namespace: it deletes every object in the "
        + "namespace.");
    for (KindInfo k : Kinds.BUILT_IN) {
      boolean refused = K8sRequests.deleteRefusal(k) != null;
      assertThat(refused).as(k.rbacName()).isEqualTo(K8sRequests.forbiddenForApply(k) && !K8sPolicy.secret(k));
    }
  }

  @Test
  void anApprovalOfAnotherActionDoesNotRunThisOne() {
    ToolCall restart = call("k8s_rollout_restart", "{\"kind\":\"deployment\",\"name\":\"api\"}");
    ToolCall other = call("k8s_rollout_restart", "{\"kind\":\"deployment\",\"name\":\"web\"}");
    var approvedOther = connector.describeAction(other, dev).payload();

    assertThatThrownBy(() -> connector.execute(restart, dev, secrets(Map.of(K8sSettings.TOKEN, "t")),
        ctx(Env.DEV).approved(approvedOther, K8sTestKit.json("{\"uid\":\"u1\"}"))))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("doesn't match the action that was approved");
        });
  }

  @Test
  void prepareRefusesABrokenManifestWithoutARequest() throws Exception {
    ToolCall apply = call("k8s_apply", "{\"manifest\":\"a: &x 1\\nb: *x\"}");

    PreparedAction p = connector.prepare(apply, dev, secrets(Map.of()), ctx(Env.DEV));

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(p.message()).contains("alias");

    PreparedAction hidden = connector.prepare(call("k8s_apply", "{\"manifest\":\"apiVersion: v1\\nkind: ConfigMap\\n"
        + "metadata:\\n  name: cfg\\n  annotations:\\n    kubectl.kubernetes.io/last-applied-configuration: '{}'\\n\"}"),
        dev, secrets(Map.of()), ctx(Env.DEV));
    assertThat(hidden.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(hidden.message()).contains("last-applied-configuration");
  }

  @Test
  void describeConnectionListsTheKindsWithoutIo() throws Exception {
    var out = connector.describe(dev, secrets(Map.of()), ctx(Env.DEV), null).orElseThrow();

    assertThat(out.path("server").asString()).isEqualTo("k8s.dev.internal:6443");
    assertThat(out.path("defaultNamespace").asString()).isEqualTo("app-dev");
    assertThat(out.path("kindsFrom").asString()).contains("built-in list");
    assertThat(out.path("kinds").toString()).contains("\"deployments\"", "\"pods\"");

    var one = connector.describe(dev, secrets(Map.of()), ctx(Env.DEV), "deploy").orElseThrow();
    assertThat(one.path("kind").toString())
        .isEqualTo("{\"kind\":\"Deployment\",\"apiVersion\":\"apps/v1\",\"resource\":\"deployments.apps\","
            + "\"namespaced\":true}");
  }

  @Test
  void theReadOfAnApprovalEndpointIsItsArguments() throws Exception {
    PreparedAction p = connector.prepare(call("k8s_get", "{\"kind\":\"pods\"}"), dev, secrets(Map.of()),
        ctx(Env.DEV));

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().kind()).isEqualTo(ActionPreview.Kind.JSON);
  }

  @Test
  void policyViewWithoutASectionStillClassifies() {
    Classification c = connector.classify(call("k8s_get", "{\"kind\":\"pods\"}"), dev,
        new PolicyView(Env.DEV, "dev.k8s", null, null));

    assertThat(c.kind()).isEqualTo(Classification.Kind.READ);
  }
}
