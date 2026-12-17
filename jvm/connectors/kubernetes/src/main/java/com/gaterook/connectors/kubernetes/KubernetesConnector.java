package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.ConnectorManifest.RequiredAccess;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.kubernetes.K8sApi.StatusException;
import com.gaterook.connectors.kubernetes.K8sRequests.Apply;
import com.gaterook.connectors.kubernetes.K8sRequests.Change;
import com.gaterook.connectors.kubernetes.K8sRequests.Delete;
import com.gaterook.connectors.kubernetes.K8sRequests.Exec;
import com.gaterook.connectors.kubernetes.K8sRequests.Get;
import com.gaterook.connectors.kubernetes.K8sRequests.History;
import com.gaterook.connectors.kubernetes.K8sRequests.Logs;
import com.gaterook.connectors.kubernetes.K8sRequests.Plan;
import com.gaterook.connectors.kubernetes.K8sRequests.Refusal;
import com.gaterook.connectors.kubernetes.K8sRequests.Restart;
import com.gaterook.connectors.kubernetes.K8sRequests.Resources;
import com.gaterook.connectors.kubernetes.K8sRequests.Patch;
import com.gaterook.connectors.kubernetes.K8sRequests.CreateJob;
import com.gaterook.connectors.kubernetes.K8sRequests.Scale;
import com.gaterook.connectors.kubernetes.K8sRequests.Top;
import com.gaterook.connectors.kubernetes.K8sRequests.Undo;
import com.gaterook.connectors.kubernetes.K8sSettings.Auth;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.SchemaResources;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The Kubernetes connector (report 08, ARCHITECTURE.md §3): {@code k8s_get}, {@code k8s_logs}, {@code k8s_top} and
 * {@code k8s_rollout_history} read; {@code k8s_rollout_restart}, {@code k8s_rollout_undo}, {@code k8s_scale},
 * {@code k8s_apply}, {@code k8s_delete} and {@code k8s_exec} (one command in a container, no stdin, no TTY) change the
 * cluster and always wait for a person. There is no attach, cp, port-forward or proxy: those requests can't be built.
 *
 * <p>What makes it safe: the connection's own credentials only ({@code Config.empty()}, no kubeconfig of the
 * process, no environment); namespaces, resources and verbs checked by {@code classify} against the environment's
 * policy without I/O; Secrets and the {@code last-applied-configuration} that copies them never shown; the approver
 * reads the command, the pod template's diff or the API server's own dry-run diff, and what runs after approval is
 * that object — held to it by the uid (restart, undo, scale, delete, the pod of an exec), the hashes of both templates
 * (undo), the {@code resourceVersion} read right before (scale) or the {@code resourceVersion} and hash of the dry run
 * (apply). The approver of an exec reads its argv and request exactly as they are sent.
 */
public final class KubernetesConnector implements Connector {

  public static final String TYPE = "kubernetes";

  private final ConnectorManifest manifest;
  private final K8sClients clients;
  private final ClassifiedScopes scopes = new ClassifiedScopes();
  private final ClassifiedScopes resourceScopes = new ClassifiedScopes();

  public KubernetesConnector() {
    this(Clock.systemUTC());
  }

  KubernetesConnector(Clock clock) {
    SchemaResources schemas = SchemaResources.of(KubernetesConnector.class, "kubernetes");
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("Kubernetes")
        .icon("ship-wheel")
        .group("Kubernetes")
        .description("Read resources, events, pod logs, resource usage and rollout history. Restarts, rollbacks, "
            + "scaling, apply, delete and commands in containers wait for approval.")
        .configSchema(schemas.load("config"))
        .policySchema(schemas.load("policy"))
        .tools(KubernetesTools.definitions(schemas))
        // Files this connector may read outside its own config ("Needs access to" on the catalog card).
        .access(new RequiredAccess(List.of(), List.of(), List.of("~/.kube/config")))
        .build();
    this.clients = new K8sClients(BuiltIn.VERSION, clock);
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  // ── classify ────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    if (KubernetesTools.RESOURCES.equals(call.tool())) {
      resourceScopes.take(resourceScopeKey(call, cfg));
    }
    K8sSettings s;
    try {
      s = K8sSettings.of(cfg);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("config-invalid"), e.getMessage(), "Fix the connection in GateRook.");
    }
    Plan plan;
    try {
      plan = K8sRequests.plan(call, s, Kinds.of(cfg.metadata()), new K8sPolicy(policy));
    } catch (Refusal r) {
      if (r.problem.deny()) {
        return Classification.deny(r.problem.ruleId(), r.problem.reason(), r.problem.hint());
      }
      // Wrong arguments: a read answers with the error, a change is refused by prepare before any request.
      return KubernetesTools.CHANGES.contains(call.tool()) ? Classification.mutation(r.problem.reason())
          : Classification.read();
    }
    return switch (plan) {
      case Get g -> {
        if (g.allNamespaces()) {
          scopes.put(call.callId(), g.namespaces());
        }
        yield Classification.read();
      }
      case Resources r -> {
        resourceScopes.put(resourceScopeKey(call, cfg), r.visible().stream().map(ResourceSchema::key).toList());
        yield Classification.read();
      }
      case Logs l -> Classification.read();
      case Top t -> {
        if (t.allNamespaces()) {
          scopes.put(call.callId(), t.namespaces());
        }
        yield Classification.read();
      }
      case History h -> Classification.read();
      case Restart r -> Classification.mutation("Restarts " + r.kind().display(r.name()) + " in " + r.namespace(),
          facts(r.kind(), r.namespace(), r.name()));
      case Undo u -> Classification.mutation("Rolls back " + u.kind().display(u.name()) + " in " + u.namespace()
          + (u.toRevision() == null ? " to its previous revision" : " to revision " + u.toRevision()),
          facts(u.kind(), u.namespace(), u.name()));
      case Scale sc -> Classification.mutation("Scales " + sc.kind().display(sc.name()) + " in " + sc.namespace()
          + " to " + K8sText.plural(sc.replicas(), "replica", "replicas"), facts(sc.kind(), sc.namespace(),
              sc.name()));
      case Patch p -> Classification.mutation("Patches " + p.kind().display(p.name()) + " in " + p.namespace(),
          facts(p.kind(), p.namespace(), p.name()));
      case CreateJob j -> Classification.mutation("Creates Job " + j.name() + " from CronJob " + j.cronJob()
          + " in " + j.namespace(), facts(Kinds.builtIn().resolve("jobs").orElseThrow(), j.namespace(), j.name()));
      case Apply a -> Classification.mutation("Applies " + K8sText.plural(a.items().size(), "object", "objects")
          + (a.force() ? " with force" : ""), facts(a.items().get(0).kind(), a.items().get(0).namespace(),
              a.items().get(0).name()));
      case Delete d -> Classification.mutation("Deletes " + d.what()
          + (d.propagationPolicy().equals("Background") ? "" : " (" + d.propagationPolicy() + ")"),
          facts(d.kind(), d.namespace(), d.name()));
      // The argv stays out of the reason and the facts: the approver reads it in the exact action.
      case Exec x -> Classification.mutation("Runs a command in " + (x.container() == null ? ""
          : "container " + x.container() + " of ") + x.what(), facts(Kinds.builtIn().resolve("pods").orElseThrow(),
              x.namespace(), x.pod()));
    };
  }

  private static JsonNode facts(KindInfo kind, String ns, String name) {
    ObjectNode f = JsonNodeFactory.instance.objectNode();
    f.put("k8s.kind", kind.singular()).put("k8s.name", name);
    if (ns != null) {
      f.put("k8s.namespace", ns);
    }
    return f;
  }

  // ── the exact action ────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    try {
      K8sSettings s = K8sSettings.of(cfg);
      return planUnchecked(call, s, cfg) instanceof Change c ? exact(c, cfg, configuredTarget(s))
          : arguments(call, cfg);
    } catch (ConnectorException | Refusal e) {
      return arguments(call, cfg);
    }
  }

  /** The exact action of a change, without I/O: its payload is what an approval holds the change to. */
  private static ActionPreview exact(Change plan, ConnectionConfig cfg, String target) {
    return switch (plan) {
      case Restart r -> RestartTool.describe(r, cfg, target);
      case Undo u -> UndoTool.describe(u, cfg, target);
      case Scale sc -> ScaleTool.describe(sc, cfg, target);
      case Patch p -> ReviewedChanges.describe(p, cfg, target);
      case CreateJob j -> ReviewedChanges.describe(j, cfg, target);
      case Apply a -> ApplyTool.describe(a, cfg, target);
      case Delete d -> DeleteTool.describe(d, cfg, target);
      case Exec x -> ExecTool.describe(x, cfg, target);
    };
  }

  private static ActionPreview arguments(ToolCall call, ConnectionConfig cfg) {
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", call.arguments().toString(), cfg.name(),
        call.tool() + " on " + cfg.name());
  }

  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    K8sSettings s = K8sSettings.of(cfg);
    Plan plan;
    try {
      plan = planUnchecked(call, s, cfg);
    } catch (Refusal r) {
      return PreparedAction.reject(r.problem.reason());
    }
    if (!(plan instanceof Change change)) {
      // A read the endpoint sends through approval (mode Approval): its arguments are the action.
      return PreparedAction.approval(arguments(call, cfg), null);
    }
    K8sClients.Client client = client(cfg, s, secrets, ctx);
    try {
      String target = client.access().target();
      return switch (change) {
        case Restart r -> RestartTool.prepare(r, client.api(), cfg, target, ctx);
        case Undo u -> UndoTool.prepare(u, client.api(), cfg, target, ctx);
        case Scale sc -> ScaleTool.prepare(sc, client.api(), cfg, target, ctx);
        case Patch p -> ReviewedChanges.prepare(p, client.api(), cfg, target, ctx);
        case CreateJob j -> ReviewedChanges.prepare(j, client.api(), cfg, target, ctx);
        case Apply a -> ApplyTool.prepare(a, client.api(), cfg, target, ctx);
        case Delete d -> DeleteTool.prepare(d, client.api(), cfg, target, ctx);
        case Exec x -> ExecTool.prepare(x, client.api(), cfg, target, ctx);
      };
    } finally {
      release(cfg, client, ctx);
    }
  }

  // ── execute ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (("k8s_patch".equals(call.tool()) || "k8s_job_from_cronjob".equals(call.tool()))
        && (!ctx.approved() || ctx.approvalId().filter(id -> !id.isBlank()).isEmpty())) {
      throw ConnectorException.denied("Not approved: a person must approve " + call.tool() + ".");
    }
    K8sSettings s = K8sSettings.of(cfg);
    Plan plan;
    try {
      plan = planUnchecked(call, s, cfg);
    } catch (Refusal r) {
      throw ConnectorException.badInput(r.problem.reason());
    }
    if (plan instanceof Change change) {
      if (!ctx.approved()) {
        // Defence in depth: the policy sends every change to a person first; without that approval nothing changes.
        throw ConnectorException.denied(call.tool() + " changes the cluster and runs only after a person approved "
            + "it.");
      }
      // What runs is what was approved: the plan of the stored call must give the stored payload, byte for byte.
      if (!samePayload(exact(change, cfg, "").payload(), ctx)) {
        throw ConnectorException.denied("The call doesn't match the action that was approved. Not executed.");
      }
    }
    if (plan instanceof Get g && g.allNamespaces()) {
      plan = new Get(g.kind(), g.name(), classified(call), true, g.labelSelector(), g.fieldSelector(), g.limit(),
          g.cursor(), g.wide(), g.events());
    } else if (plan instanceof Top t && t.allNamespaces()) {
      plan = new Top(t.kind(), t.name(), classified(call), true, t.labelSelector(), t.containers(), t.sortBy(),
          t.limit());
    }
    if (plan instanceof Resources r) {
      List<String> allowed = resourceScopes.take(resourceScopeKey(call, cfg));
      if (allowed == null) {
        throw ConnectorException.denied("Classify this API resource request again before reading the schema.");
      }
      if (r.kind() == null) {
        return ResourceSchema.inventory(Kinds.of(cfg.metadata()), allowed, r.limit(), ctx);
      }
      if (!allowed.contains(ResourceSchema.key(r.kind()))) {
        throw ConnectorException.denied("The resource schema is outside this call's scope.");
      }
    }
    K8sClients.Client client = client(cfg, s, secrets, ctx);
    try {
      return switch (plan) {
        case Resources r -> ResourceSchema.describe(r, client.api(), ctx);
        case Get g -> GetTool.run(g, client.api(), cfg, ctx);
        case Logs l -> LogsTool.run(l, client.api(), cfg, ctx);
        case Top t -> TopTool.run(t, client.api(), cfg, ctx);
        case History h -> HistoryTool.run(h, client.api(), cfg, ctx);
        case Restart r -> RestartTool.execute(r, client.api(), cfg, ctx);
        case Undo u -> UndoTool.execute(u, client.api(), cfg, ctx);
        case Scale sc -> ScaleTool.execute(sc, client.api(), cfg, ctx);
        case Patch p -> ReviewedChanges.execute(p, client.api(), cfg, ctx);
        case CreateJob j -> ReviewedChanges.execute(j, client.api(), cfg, ctx);
        case Apply a -> ApplyTool.execute(a, client.api(), cfg, ctx);
        case Delete d -> DeleteTool.execute(d, client.api(), cfg, ctx);
        case Exec x -> ExecTool.execute(x, client.api(), cfg, ctx);
      };
    } finally {
      release(cfg, client, ctx);
    }
  }

  private static String resourceScopeKey(ToolCall call, ConnectionConfig cfg) {
    return cfg.id() + "\0" + cfg.version() + "\0" + call.callId() + "\0" + K8sText.sha256(call.arguments());
  }

  private static boolean samePayload(JsonNode expected, ExecContext ctx) {
    return ctx.approvedPayload().map(p -> p.equals(expected)).orElse(false);
  }

  /** The namespaces {@code classify} allowed for this listing across namespaces ({@link ClassifiedScopes}). */
  private List<String> classified(ToolCall call) throws ConnectorException {
    List<String> allowed = scopes.take(call.callId());
    if (allowed == null) {
      // Refused, not guessed: any namespace listed instead, the connection's own included, may be one the policy
      // closes.
      throw ConnectorException.denied("GateRook no longer holds the namespaces this listing was allowed for, so "
          + "nothing was listed. Call " + call.tool() + " again.");
    }
    return allowed;
  }

  /**
   * The plan of a call {@code classify} already let through: the checks against the environment's policy ran there
   * (and run again before an approved call executes); here only the arguments and the connection count.
   */
  private static Plan planUnchecked(ToolCall call, K8sSettings s, ConnectionConfig cfg) throws Refusal {
    return K8sRequests.plan(call, s, Kinds.of(cfg.metadata()), K8sPolicy.unrestricted(cfg.env()));
  }

  // ── test, health, describe ──────────────────────────────────────────────────────────────────────────────────

  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    K8sSettings s;
    ClusterAccess access;
    try {
      s = K8sSettings.of(cfg);
      access = ClusterAccess.resolve(s, secrets, cfg.env(), ctx::taint);
    } catch (ConnectorException e) {
      return TestResult.failure("k8s.config", e.getMessage(), null);
    }
    JsonNode contexts = access.contexts().isEmpty() ? null : JsonNodeFactory.instance.objectNode()
        .set("kubeconfigContexts", Kubeconfig.contextsTree(access.contexts()));
    if (s.auth() == Auth.KUBECONFIG_FILE && !access.matchesPin(s)) {
      return TestResult.confirm(pinConfirmation(s, access), List.of()).withMetadata(contexts);
    }
    if (access.exec() != null) {
      // The person allows this exact command. While "Run the credential command from kubeconfig" is off, allowing it
      // turns that on too: one decision, with the command in front of them, instead of a checkbox and then this.
      String fp = ExecCredentials.fingerprint(access.exec());
      if (!s.allowExecPlugin() || !fp.equals(s.trustedExec())) {
        return TestResult.confirm(execConfirmation(cfg, access, fp, !s.allowExecPlugin()), List.of())
            .withMetadata(contexts);
      }
    }
    K8sClients.Client client;
    try {
      client = clients.client(cfg.id(), cfg.version(), access, s.requestTimeoutMs(), ctx);
    } catch (ConnectorException e) {
      return TestResult.failure(Probe.code(e, "k8s.config"), e.getMessage(), null).withMetadata(contexts);
    }
    try {
      TestResult r = Probe.test(cfg, s, access, client.api(), ctx);
      return r.ok() || contexts == null ? r : r.withMetadata(contexts);
    } finally {
      release(cfg, client, ctx);
    }
  }

  /** Contexts, servers and the context's namespace from the kubeconfig; the cluster's namespaces once signed in. */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return K8sSuggestions.suggest(cfg, secrets, ctx, scope, clients);
  }

  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    try {
      K8sSettings s = K8sSettings.of(cfg);
      K8sClients.Client client = client(cfg, s, secrets, ctx);
      try {
        return HealthResult.healthy(Probe.health(client.api(), ctx));
      } finally {
        release(cfg, client, ctx);
      }
    } catch (StatusException e) {
      return HealthResult.unreachable(e.code == 401 ? "Credentials rejected (401)" : "HTTP " + e.code);
    } catch (ConnectorException e) {
      return HealthResult.unreachable(K8sText.cut(e.getMessage(), 200));
    }
  }

  /**
   * What {@code describe_connection} adds, without I/O: where the connection points, its default namespace and the
   * kinds it knows; with {@code object}, how that kind resolves.
   */
  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object)
      throws ConnectorException {
    K8sSettings s = K8sSettings.of(cfg);
    Kinds kinds = Kinds.of(cfg.metadata());
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    out.put("server", configuredTarget(s));
    out.put("defaultNamespace", s.namespace());
    if (cfg.metadata() != null && cfg.metadata().has("serverVersion")) {
      out.put("version", cfg.metadata().path("serverVersion").asString());
    }
    if (object != null && !object.isBlank()) {
      KindInfo k = kinds.resolve(object).orElseThrow(() -> ConnectorException.badInput("No kind " + object
          + ". Known: " + kinds.known(24) + "."));
      out.putObject("kind").put("kind", k.kind()).put("apiVersion", k.apiVersion()).put("resource", k.rbacName())
          .put("namespaced", k.namespaced());
      return Optional.of(out);
    }
    out.put("kindsFrom", kinds.discovered() ? "the cluster's discovery (last Test connection)"
        : "the built-in list (test the connection to load custom resources)");
    ArrayNode names = out.putArray("kinds");
    kinds.all().stream().map(k -> k.plainGroup() ? k.plural() : k.rbacName()).distinct().limit(200)
        .forEach(names::add);
    return Optional.of(out);
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    clients.evict(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    clients.evict(connectionId);
  }

  @Override
  public void close() {
    clients.close();
  }

  // ── access ──────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The client of this call: credentials resolved and tainted, a kubeconfig file still pointing at the cluster the
   * person trusted, its credential command still the one they allowed.
   */
  private K8sClients.Client client(ConnectionConfig cfg, K8sSettings s, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    ClusterAccess access = ClusterAccess.resolve(s, secrets, cfg.env(), ctx::taint);
    if (s.auth() == Auth.KUBECONFIG_FILE && !access.matchesPin(s)) {
      throw ConnectorException.denied(s.pinnedServer() == null
          ? "Test " + cfg.name() + " once: GateRook pins the cluster its kubeconfig file points to."
          : "Kubeconfig changed: " + cfg.name() + " now points to " + access.server() + ". Test the connection again.");
    }
    if (access.exec() != null) {
      if (!s.allowExecPlugin()) {
        throw ConnectorException.denied(execOff(access));
      }
      if (!ExecCredentials.fingerprint(access.exec()).equals(s.trustedExec())) {
        throw ConnectorException.denied("The credential command of " + cfg.name() + "'s kubeconfig isn't the one "
            + "that was allowed. Test the connection to review it.");
      }
    }
    return clients.client(cfg.id(), cfg.version(), access, s.requestTimeoutMs(), ctx);
  }

  /**
   * After a call: a token the credential command printed is tainted (it may have been refreshed during the call); a
   * draft's client is closed, a saved connection's is kept for the next call.
   */
  private static void release(ConnectionConfig cfg, K8sClients.Client client, ExecContext ctx) {
    if (client.exec() != null && client.exec().current() != null) {
      ctx.taint(client.exec().current());
    }
    if (!K8sClients.cached(cfg.id())) {
      client.close();
    }
  }

  private static String execOff(ClusterAccess access) {
    return "This kubeconfig signs in with the command " + access.exec().command().getFileName() + ", which this "
        + "connection doesn't run yet: test the connection to allow it.";
  }

  private static TestResult.Confirmation pinConfirmation(K8sSettings s, ClusterAccess access) {
    String ca = access.caSha256();
    String text = (s.pinnedServer() == null ? "Context " + access.contextName() + " of " + s.kubeconfigPath()
        + " points to " : "Kubeconfig changed: context " + access.contextName() + " now points to ")
        + access.server() + (ca.isEmpty() ? " (the OS trust store)" : " (CA SHA-256 " + ca.substring(0, 16) + "…)")
        + ". Use this cluster for the connection?";
    ObjectNode data = JsonNodeFactory.instance.objectNode();
    data.put("file", s.kubeconfigPath().toString()).put("context", access.contextName())
        .put("server", access.server().toString()).put("caSha256", ca);
    if (s.pinnedServer() != null) {
      data.put("previousServer", s.pinnedServer());
    }
    ObjectNode patch = JsonNodeFactory.instance.objectNode();
    patch.putObject("pinnedCluster").put("serverUrl", access.server().toString()).put("caSha256", ca);
    return new TestResult.Confirmation("kubeconfig-cluster", text, data, patch);
  }

  /** @param turnOn whether allowing the command also turns on "Run the credential command from kubeconfig" */
  private static TestResult.Confirmation execConfirmation(ConnectionConfig cfg, ClusterAccess access, String fp,
      boolean turnOn) {
    ExecCredentials.Spec spec = access.exec();
    // The program by name, before the word token: its whole path is the Command fact, a long path reads like a random
    // token to the masker, and "token: <value>" reads like a secret. A draft is "draft" to the core: it has no name.
    String who = cfg.id().startsWith("draft-") ? "this connection" : cfg.name();
    String text = "Run " + spec.programLine() + " on this computer, with your user rights, whenever " + who
        + " needs a new token.";
    ObjectNode data = JsonNodeFactory.instance.objectNode();
    data.put("command", spec.command().toString());
    ArrayNode args = data.putArray("args");
    spec.args().forEach(args::add);
    ArrayNode env = data.putArray("env");
    spec.env().keySet().stream().sorted().forEach(env::add);
    data.put("fingerprint", fp);
    ObjectNode patch = JsonNodeFactory.instance.objectNode();
    if (turnOn) {
      patch.put("allowExecPlugin", true);
    }
    patch.put("trustedExec", fp);
    return new TestResult.Confirmation("exec-plugin", text, data, patch);
  }

  /** Where the form says the connection points, for texts written without I/O. */
  private static String configuredTarget(K8sSettings s) {
    return switch (s.auth()) {
      case TOKEN -> K8sSettings.hostPort(s.server());
      case KUBECONFIG -> "kubeconfig" + (s.context() == null ? "" : " context " + s.context());
      case KUBECONFIG_FILE -> s.pinnedServer() != null ? hostOf(s.pinnedServer())
          : "kubeconfig " + s.kubeconfigPath();
    };
  }

  private static String hostOf(String url) {
    try {
      return K8sSettings.hostPort(java.net.URI.create(url));
    } catch (IllegalArgumentException e) {
      return url;
    }
  }
}
