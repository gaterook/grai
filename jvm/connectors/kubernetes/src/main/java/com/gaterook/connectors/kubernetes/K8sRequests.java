package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.kubernetes.ManifestParser.ManifestException;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * A tool call read into what it will do, without I/O: which kinds, names and namespaces it touches, under which
 * verb of the policy (report 08 §3.5). {@code classify} turns a refusal into DENY; {@code prepare} and
 * {@code execute} plan the same call again, so what is checked is what runs.
 */
final class K8sRequests {

  /**
   * Kinds {@code k8s_apply} never changes, whatever the policy (report 08 §3.5): they hand out credentials or access
   * (Secret, ServiceAccount, RBAC, certificate requests), or reshape the cluster (namespaces, nodes, CRDs, webhooks
   * and admission policies, API services, priority classes). Whole groups by name, single kinds as group/Kind.
   */
  private static final Set<String> FORBIDDEN_APPLY = Set.of("/Secret", "/ServiceAccount", "/Namespace", "/Node",
      "scheduling.k8s.io/PriorityClass", "certificates.k8s.io/CertificateSigningRequest");
  private static final Set<String> FORBIDDEN_APPLY_GROUPS = Set.of("rbac.authorization.k8s.io",
      "admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io");
  /**
   * Workloads with rollouts: what {@code k8s_rollout_restart}, {@code k8s_rollout_history} and
   * {@code k8s_rollout_undo} name, and {@code deployment/<name>} of {@code k8s_logs}.
   */
  static final Set<String> RESTARTABLE = Set.of("Deployment", "StatefulSet", "DaemonSet");
  /** Workloads {@code k8s_scale} scales, through their {@code scale} subresource. */
  static final Set<String> SCALABLE = Set.of("Deployment", "StatefulSet", "ReplicaSet");
  static final int MAX_REPLICAS = 1000;
  /** {@code DeleteOptions.propagationPolicy}: what happens to the objects the deleted one owns. */
  static final Set<String> PROPAGATION = Set.of("Background", "Foreground", "Orphan");
  static final int MAX_GRACE_SECONDS = 3600;
  /** {@code k8s_exec}'s argv: at most this many arguments, each at most this many bytes of UTF-8. */
  static final int MAX_EXEC_ARGS = 64;
  static final int MAX_EXEC_ARG_BYTES = 4096;
  /** {@code k8s_exec}'s {@code timeoutSeconds}: its default and the longest tool timeout a policy can set. */
  static final int DEFAULT_EXEC_TIMEOUT = 30;
  static final int MAX_EXEC_TIMEOUT = 300;
  private static final Set<String> LOG_OWNERS = Set.of("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job",
      "ReplicationController");

  private K8sRequests() {}

  /**
   * Why a call doesn't run. {@code ruleId} set: a DENY of the policy or of a fixed rule; {@code ruleId} null: the
   * arguments are wrong (the agent can fix them), told as an error, not as a policy.
   */
  record Problem(String ruleId, String reason, String hint) {
    boolean deny() {
      return ruleId != null;
    }
  }

  /** A refusal while planning. */
  static final class Refusal extends Exception {
    private static final long serialVersionUID = 1L;
    final transient Problem problem;

    Refusal(Problem problem) {
      super(problem.reason());
      this.problem = problem;
    }
  }

  sealed interface Plan permits Read, Change {}

  /** A call that only reads: it runs at once, or after approval when the endpoint sends reads through one. */
  sealed interface Read extends Plan permits Get, Logs, Top, History, Resources {}

  record Resources(KindInfo kind, String field, int limit, List<KindInfo> visible, boolean discovered) implements Read {}

  /** A call that changes the cluster: it runs only after a person approved its exact action. */
  sealed interface Change extends Plan permits Restart, Undo, Scale, Apply, Delete, Exec, Patch, CreateJob {}

  record Patch(KindInfo kind, String name, String namespace, ObjectNode patch) implements Change {}
  record CreateJob(String cronJob, String name, String namespace) implements Change {}

  /**
   * @param namespaces where to look: one namespace, every allowed one for {@code allNamespaces} ({@link K8sPolicy#ALL}
   *     when the policy allows every namespace), none for a cluster-scoped kind
   * @param events whether the events of the object are wanted and allowed ({@code describe})
   */
  record Get(KindInfo kind, String name, List<String> namespaces, boolean allNamespaces, String labelSelector,
      String fieldSelector, int limit, String cursor, boolean wide, boolean events) implements Read {}

  /** {@code owner} is set for {@code deployment/api}: one of its pods is picked, like kubectl does. */
  record Logs(String namespace, String pod, KindInfo owner, String ownerName, String selector, int podLimit,
      String container, int tailLines,
      Integer sinceSeconds, boolean previous, boolean timestamps, int maxBytes) implements Read {}

  /**
   * The usage of pods or nodes ({@code kind}: the core pods or nodes, whose policy rules apply).
   *
   * @param namespaces as for {@link Get}: one, every allowed one for {@code allNamespaces}, none for nodes
   * @param containers one row per container of a pod
   * @param sortBy {@code cpu}, {@code memory} or {@code null} (by namespace and name)
   */
  record Top(KindInfo kind, String name, List<String> namespaces, boolean allNamespaces, String labelSelector,
      boolean containers, String sortBy, int limit) implements Read {}

  /**
   * @param revisions where the workload keeps its revisions: replicasets for a deployment, controllerrevisions else
   * @param revision the one whose pod template is wanted, or {@code null} for the list
   */
  record History(KindInfo kind, String name, String namespace, KindInfo revisions, Long revision) implements Read {}

  record Restart(KindInfo kind, String name, String namespace) implements Change {}

  /**
   * @param revisions where the workload keeps its revisions, as for {@link History}
   * @param toRevision the revision to go back to, or {@code null} for the one before the current one
   */
  record Undo(KindInfo kind, String name, String namespace, KindInfo revisions, Long toRevision) implements Change {}

  record Scale(KindInfo kind, String name, String namespace, int replicas) implements Change {}

  /**
   * @param namespace {@code null} for a cluster-scoped kind
   * @param gracePeriodSeconds {@code null}: the object's own
   */
  record Delete(KindInfo kind, String name, String namespace, String propagationPolicy, Integer gracePeriodSeconds)
      implements Change {

    /** {@code deployment/api in app-dev}, {@code persistentvolume/data-1}. */
    String what() {
      return kind.display(name) + (namespace == null ? "" : " in " + namespace);
    }
  }

  /**
   * One command in one pod: the argv as the agent gave it, no stdin, no TTY.
   *
   * @param container the container the call names, or {@code null}: {@code prepare} picks the pod's only or default
   *     container and the approval holds the one it picked
   * @param timeoutSeconds as asked; the call's tool timeout may cut it shorter when it runs
   */
  record Exec(String namespace, String pod, String container, List<String> command, int timeoutSeconds)
      implements Change {

    /** {@code pod/api-7d9c in app-dev}. */
    String what() {
      return "pod/" + pod + " in " + namespace;
    }
  }

  record Apply(List<Item> items, boolean force) implements Change {
    /** One object of the manifest, its namespace set explicitly (an object without one would land in default). */
    record Item(KindInfo kind, ObjectNode object, String namespace, String name) {
      String key() {
        return kind.apiVersion() + "/" + kind.kind() + "/" + (namespace == null ? "" : namespace) + "/" + name;
      }

      String display() {
        return kind.display(name);
      }
    }
  }

  static Plan plan(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    return switch (call.tool()) {
      case KubernetesTools.RESOURCES -> resources(call, kinds, policy);
      case KubernetesTools.GET -> get(call, s, kinds, policy);
      case KubernetesTools.LOGS -> logs(call, s, kinds, policy);
      case KubernetesTools.TOP -> top(call, s, policy);
      case KubernetesTools.HISTORY -> history(call, s, kinds, policy);
      case KubernetesTools.RESTART -> restart(call, s, kinds, policy);
      case KubernetesTools.UNDO -> undo(call, s, kinds, policy);
      case KubernetesTools.SCALE -> scale(call, s, kinds, policy);
      case KubernetesTools.PATCH -> patch(call, s, kinds, policy);
      case KubernetesTools.CREATE_JOB -> createJob(call, s, policy);
      case KubernetesTools.APPLY -> apply(call, s, kinds, policy);
      case KubernetesTools.DELETE -> delete(call, s, kinds, policy);
      case KubernetesTools.EXEC -> exec(call, s, policy);
      default -> throw new Refusal(new Problem(policy.rule("unknown-tool"), "Kubernetes has no tool " + call.tool()
          + ".", null));
    };
  }

  // ── k8s_get ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static Resources resources(ToolCall call, Kinds kinds, K8sPolicy policy) throws Refusal {
    String field = call.string("field");
    String name = call.string("kind");
    if (field != null && (name == null || !ResourceSchema.validField(field))) {
      throw bad("field requires kind and a dotted field name, such as spec.containers.image.");
    }
    int limit = call.integer("limit", 50);
    if (limit < 1 || limit > 500) {
      throw bad("limit must be between 1 and 500.");
    }
    if (limit > policy.listMax()) {
      throw new Refusal(new Problem(policy.rule("list-max"), "limit exceeds the policy's " + policy.listMax()
          + " rows per list.", "Specify a smaller limit."));
    }
    verb(name == null ? K8sPolicy.LIST : K8sPolicy.DESCRIBE, policy);
    KindInfo selected = name == null ? null : kind(name, kinds, policy);
    List<KindInfo> visible = selected == null ? kinds.all().stream().filter(policy::resource)
        .filter(ResourceSchema::validKind).limit(limit + 1L).toList() : List.of(selected);
    if (selected != null && !ResourceSchema.validKind(selected)) {
      throw bad("Invalid group or version in the discovery snapshot. Test the connection again.");
    }
    return new Resources(selected, field, limit, visible, kinds.discovered());
  }

  private static Get get(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = kind(call.string("kind"), kinds, policy);
    String name = call.string("name");
    if (name != null && !K8sNames.object(name)) {
      throw bad("name must be the name of one object, like api.");
    }
    boolean all = bool(call, "allNamespaces", false);
    String ns = call.string("namespace");
    if (all && name != null) {
      throw bad("allNamespaces lists objects; leave it out to get one object by name.");
    }
    if (all && ns != null) {
      throw bad("Give namespace or allNamespaces, not both.");
    }
    String label = call.string("labelSelector");
    String field = call.string("fieldSelector");
    if (!K8sNames.selector(label) || !K8sNames.selector(field)) {
      throw bad("Selectors are one line of at most 1,024 characters.");
    }
    String verb = name == null ? K8sPolicy.LIST : K8sPolicy.GET;
    verb(verb, policy);
    List<String> namespaces = namespaces(kind, ns, all, s, policy);
    String cursor = call.string("cursor");
    if (cursor != null && name != null) {
      throw bad("cursor continues a list; leave it out to get one object.");
    }
    // Events are the describe verb: refused rather than dropped quietly, so that execute (which has no policy) and
    // classify agree on what the call reads.
    boolean events = name != null && bool(call, "events", true);
    if (events && !policy.verb(K8sPolicy.DESCRIBE)) {
      throw new Refusal(new Problem(policy.rule("verb-not-allowed"), "describe (an object's events) isn't allowed "
          + "on " + policy.env().id() + ".", "Call again with events=false."));
    }
    if (events && !policy.resource(Kinds.builtIn().resolve("events").orElseThrow())) {
      throw new Refusal(new Problem(policy.rule("resource-not-allowed"), "events is not on the list of Allowed "
          + "resources of the " + policy.env().id() + " policy.", "Call again with events=false."));
    }
    int limit = call.integer("limit", 50);
    if (limit > policy.listMax()) {
      throw new Refusal(new Problem(policy.rule("list-max"), "limit " + limit + " is above the "
          + policy.env().id() + " policy's " + policy.listMax() + " objects per list.", "Ask for at most "
          + policy.listMax() + " and page with cursor."));
    }
    return new Get(kind, name, namespaces, all, label, field, limit, cursor, bool(call, "wide", false), events);
  }

  // ── k8s_logs ────────────────────────────────────────────────────────────────────────────────────────────────

  private static Logs logs(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    String podArg = call.string("pod");
    String selector = call.string("labelSelector");
    if ((podArg == null) == (selector == null)) {
      throw bad("Give one pod or one labelSelector.");
    }
    int podLimit = call.integer("podLimit", 5);
    if (selector != null) {
      if (selector.isBlank() || !K8sNames.selector(selector)) {
        throw bad("labelSelector must be a nonempty line of at most 1,024 characters.");
      }
      verb(K8sPolicy.LIST, policy);
      if (podLimit < 1 || podLimit > 5) {
        throw bad("podLimit must be between 1 and 5.");
      }
      if (podLimit > policy.listMax()) {
        throw new Refusal(new Problem(policy.rule("list-max"), "podLimit exceeds the policy's list limit.",
            "Ask for at most " + policy.listMax() + " pods."));
      }
    } else if (call.arguments().has("podLimit")) {
      throw bad("podLimit applies only to labelSelector.");
    }
    KindInfo pods = kinds.resolve("pods").orElseThrow();
    KindInfo owner = null;
    String ownerName = null;
    String pod = podArg;
    int slash = podArg == null ? -1 : podArg.indexOf('/');
    if (slash >= 0) {
      String kindText = podArg.substring(0, slash);
      ownerName = podArg.substring(slash + 1);
      KindInfo k = kinds.resolve(kindText).orElseThrow(() -> new Refusal(new Problem(null, kindText
          + " isn't a kind whose pods have logs. Use a pod name, or deployment/, statefulset/, daemonset/, job/ "
          + "and a name.", null)));
      if (!k.group().isEmpty() || !k.plural().equals("pods")) {
        if (!LOG_OWNERS.contains(k.kind())) {
          throw bad(kindText + " has no pods of its own. Use deployment/, statefulset/, daemonset/, replicaset/ or "
              + "job/ and a name.");
        }
        owner = k;
        pod = null;
      } else {
        pod = ownerName;
        ownerName = null;
      }
      if (!K8sNames.object(owner == null ? pod : ownerName)) {
        throw bad("The name after the / must be the name of one object.");
      }
    } else if (selector == null && !K8sNames.object(pod)) {
      throw bad("pod must be the name of one pod, like api-7d9c-xk2.");
    }
    verb(K8sPolicy.LOGS, policy);
    allowed(pods, policy);
    if (owner != null) {
      allowed(owner, policy);
    }
    String ns = namespaces(pods, call.string("namespace"), false, s, policy).get(0);
    String container = call.string("container");
    if (container != null && !K8sNames.container(container)) {
      throw bad("container is the name of one container of the pod.");
    }
    int tail = call.integer("tailLines", 200);
    if (tail < 1) {
      throw bad("tailLines is at least 1.");
    }
    if (tail > policy.logsTailMax()) {
      throw new Refusal(new Problem(policy.rule("logs-tail-max"), "tailLines " + tail + " is above the "
          + policy.env().id() + " policy's " + policy.logsTailMax() + " lines.", "Ask for at most "
          + policy.logsTailMax() + " lines, or narrow with sinceSeconds."));
    }
    JsonNode since = call.arguments().get("sinceSeconds");
    return new Logs(ns, pod, owner, ownerName, selector, podLimit, container, tail, since == null || since.isNull() ? null
        : since.asInt(), bool(call, "previous", false), bool(call, "timestamps", false),
        call.integer("maxBytes", 262_144));
  }

  // ── k8s_top ─────────────────────────────────────────────────────────────────────────────────────────────────

  /** The core pods or nodes, whatever the discovery says: their rules are the ones a usage read answers to. */
  private static Top top(ToolCall call, K8sSettings s, K8sPolicy policy) throws Refusal {
    String kindText = call.string("kind") == null ? "pods" : call.string("kind");
    if (!kindText.equals("pods") && !kindText.equals("nodes")) {
      throw bad("kind is pods or nodes.");
    }
    KindInfo kind = Kinds.builtIn().resolve(kindText).orElseThrow();
    String name = call.string("name");
    if (name != null && !K8sNames.object(name)) {
      throw bad("name must be the name of one " + kind.singular() + ".");
    }
    boolean all = bool(call, "allNamespaces", false);
    String ns = call.string("namespace");
    if (all && name != null) {
      throw bad("allNamespaces lists; leave it out to read one " + kind.singular() + " by name.");
    }
    if (all && ns != null) {
      throw bad("Give namespace or allNamespaces, not both.");
    }
    String label = call.string("labelSelector");
    if (!K8sNames.selector(label)) {
      throw bad("labelSelector is one line of at most 1,024 characters.");
    }
    if (label != null && name != null) {
      throw bad("Give name or labelSelector, not both.");
    }
    boolean containers = bool(call, "containers", false);
    if (containers && !kind.namespaced()) {
      throw bad("containers splits pods into their containers; leave it out for nodes.");
    }
    String sortBy = call.string("sortBy");
    if (sortBy != null && !sortBy.equals("cpu") && !sortBy.equals("memory")) {
      throw bad("sortBy is cpu or memory.");
    }
    int limit = call.integer("limit", 50);
    if (limit < 1) {
      throw bad("limit is at least 1.");
    }
    verb(K8sPolicy.TOP, policy);
    allowed(kind, policy);
    List<String> namespaces = namespaces(kind, ns, all, s, policy);
    if (limit > policy.listMax()) {
      throw new Refusal(new Problem(policy.rule("list-max"), "limit " + limit + " is above the "
          + policy.env().id() + " policy's " + policy.listMax() + " objects per list.", "Ask for at most "
          + policy.listMax() + "."));
    }
    return new Top(kind, name, namespaces, all, label, containers, sortBy, limit);
  }

  // ── k8s_rollout_history ─────────────────────────────────────────────────────────────────────────────────────

  /** Reads the workload (get) and its revisions (list): both verbs, and the revisions' resource too. */
  private static History history(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = rolloutKind(call, kinds, policy, "k8s_rollout_history shows the revisions of");
    String name = call.string("name");
    if (!K8sNames.object(name)) {
      throw bad("name must be the name of the " + kind.singular() + ".");
    }
    Long revision = revision(call, "revision");
    verb(K8sPolicy.GET, policy);
    verb(K8sPolicy.LIST, policy);
    KindInfo revisions = revisionKind(kind, kinds);
    allowed(revisions, policy);
    String ns = namespaces(kind, call.string("namespace"), false, s, policy).get(0);
    return new History(kind, name, ns, revisions, revision);
  }

  /** A deployment, statefulset or daemonset: the workloads that keep the revisions of their rollouts. */
  private static KindInfo rolloutKind(ToolCall call, Kinds kinds, K8sPolicy policy, String what) throws Refusal {
    KindInfo kind = kind(call.string("kind"), kinds, policy);
    if (!kind.group().equals("apps") || !RESTARTABLE.contains(kind.kind())) {
      throw bad(what + " a deployment, statefulset or daemonset.");
    }
    return kind;
  }

  /** Where a workload keeps its revisions: a deployment in ReplicaSets, the others in ControllerRevisions. */
  static KindInfo revisionKind(KindInfo workload, Kinds kinds) {
    String name = (workload.kind().equals("Deployment") ? "replicasets" : "controllerrevisions") + ".apps";
    return kinds.resolve(name).or(() -> Kinds.builtIn().resolve(name)).orElseThrow();
  }

  private static Long revision(ToolCall call, String field) throws Refusal {
    JsonNode n = call.arguments().get(field);
    if (n == null || n.isNull()) {
      return null;
    }
    if (!n.isIntegralNumber() || n.asLong() < 1) {
      throw bad(field + " is a revision number: 1 or more.");
    }
    return n.asLong();
  }

  // ── k8s_rollout_restart ─────────────────────────────────────────────────────────────────────────────────────

  private static Restart restart(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    String kindText = call.string("kind");
    KindInfo kind = kind(kindText, kinds, policy);
    if (!kind.group().equals("apps") || !RESTARTABLE.contains(kind.kind())) {
      throw bad("k8s_rollout_restart restarts a deployment, statefulset or daemonset.");
    }
    String name = call.string("name");
    if (!K8sNames.object(name)) {
      throw bad("name must be the name of the " + kind.singular() + ".");
    }
    verb(K8sPolicy.RESTART, policy);
    String ns = namespaces(kind, call.string("namespace"), false, s, policy).get(0);
    return new Restart(kind, name, ns);
  }

  // ── k8s_rollout_undo ────────────────────────────────────────────────────────────────────────────────────────

  /**
   * A change of the workload under its own verb: the revisions it reads stay with the approver, who sees their
   * template in the diff, so their resource needn't be on the list as it must for {@code k8s_rollout_history}.
   */
  private static Undo undo(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = rolloutKind(call, kinds, policy, "k8s_rollout_undo rolls back");
    String name = call.string("name");
    if (!K8sNames.object(name)) {
      throw bad("name must be the name of the " + kind.singular() + ".");
    }
    Long to = revision(call, "toRevision");
    verb(K8sPolicy.UNDO, policy);
    String ns = namespaces(kind, call.string("namespace"), false, s, policy).get(0);
    return new Undo(kind, name, ns, revisionKind(kind, kinds), to);
  }

  // ── k8s_scale ───────────────────────────────────────────────────────────────────────────────────────────────

  private static Scale scale(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = kind(call.string("kind"), kinds, policy);
    if (!kind.group().equals("apps") || !SCALABLE.contains(kind.kind())) {
      throw bad("k8s_scale scales a deployment, statefulset or replicaset.");
    }
    String name = call.string("name");
    if (!K8sNames.object(name)) {
      throw bad("name must be the name of the " + kind.singular() + ".");
    }
    JsonNode replicas = call.arguments().get("replicas");
    if (replicas == null || !replicas.isIntegralNumber() || replicas.asLong() < 0
        || replicas.asLong() > MAX_REPLICAS) {
      throw bad("replicas is a whole number from 0 to 1,000.");
    }
    verb(K8sPolicy.SCALE, policy);
    String ns = namespaces(kind, call.string("namespace"), false, s, policy).get(0);
    return new Scale(kind, name, ns, replicas.asInt());
  }

  // ── k8s_delete ──────────────────────────────────────────────────────────────────────────────────────────────

  private static Delete delete(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = resolve(call.string("kind"), kinds, policy);
    String refused = deleteRefusal(kind);
    if (refused != null) {
      throw new Refusal(new Problem(policy.rule("kind-forbidden"), "k8s_delete can't delete " + kind.kind() + ": "
          + refused + ".", "Use your GitOps pipeline."));
    }
    allowed(kind, policy, "delete");
    String name = call.string("name");
    if (!K8sNames.object(name)) {
      throw bad("name must be the name of the " + kind.singular() + " to delete.");
    }
    String propagation = call.string("propagationPolicy");
    if (propagation == null) {
      propagation = "Background";
    }
    if (!PROPAGATION.contains(propagation)) {
      throw bad("propagationPolicy is Background, Foreground or Orphan.");
    }
    Integer grace = null;
    JsonNode g = call.arguments().get("gracePeriodSeconds");
    if (g != null && !g.isNull()) {
      if (!g.isIntegralNumber() || g.asLong() < 1 || g.asLong() > MAX_GRACE_SECONDS) {
        throw bad("gracePeriodSeconds is a whole number from 1 to 3,600.");
      }
      grace = g.asInt();
    }
    verb(K8sPolicy.DELETE, policy);
    List<String> ns = namespaces(kind, call.string("namespace"), false, s, policy);
    return new Delete(kind, name, ns.isEmpty() ? null : ns.get(0), propagation, grace);
  }

  /**
   * Why {@code k8s_delete} never deletes this kind, or {@code null}: what {@code k8s_apply} never changes, because a
   * deletion of it reaches past its own namespace or the policy (a namespace's every object, a CRD's resources in every
   * namespace, a node's pods), changes who may do what (RBAC, service accounts, certificate requests), removes a
   * check or an API of the cluster (webhooks, admission policies, API services) or the cluster's scheduling (priority
   * classes). A Secret is the exception: deleting one neither shows nor writes a value, which is why apply refuses
   * Secrets, so a policy whose resources name {@code secrets} lets agents delete them as it lets them read them.
   */
  static String deleteRefusal(KindInfo kind) {
    if (!forbiddenForApply(kind) || K8sPolicy.secret(kind)) {
      return null;
    }
    return switch (kind.group() + "/" + kind.kind()) {
      case "/Namespace" -> "it deletes every object in the namespace";
      case "/Node" -> "the pods on the node go with it, whatever their namespace";
      case "/ServiceAccount" -> "its tokens stop working and its pods lose their identity";
      default -> switch (kind.group()) {
        case "apiextensions.k8s.io" -> "every custom resource of it goes with it, in every namespace";
        case "rbac.authorization.k8s.io" -> "it changes who may do what in the cluster";
        case "admissionregistration.k8s.io" -> "it removes a check that guards the cluster";
        case "apiregistration.k8s.io" -> "it takes an API of the cluster offline";
        default -> "it hands out access or reshapes the cluster";
      };
    };
  }

  // ── k8s_exec ────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The policy first — its verb {@code exec}, the pods resource and the namespace, as for {@code k8s_logs} — so that
   * a policy without {@code exec} denies the call whatever its arguments; then the argv, which is never changed.
   */
  private static Exec exec(ToolCall call, K8sSettings s, K8sPolicy policy) throws Refusal {
    verb(K8sPolicy.EXEC, policy);
    KindInfo pods = Kinds.builtIn().resolve("pods").orElseThrow();
    allowed(pods, policy);
    String ns = namespaces(pods, call.string("namespace"), false, s, policy).get(0);
    String pod = call.string("pod");
    if (!K8sNames.object(pod)) {
      throw bad("pod must be the name of one pod, like api-7d9c-xk2: find it with k8s_get(kind=pods).");
    }
    String container = call.string("container");
    if (container != null && !K8sNames.container(container)) {
      throw bad("container is the name of one container of the pod.");
    }
    List<String> command = command(call.arguments().get("command"));
    int timeout = DEFAULT_EXEC_TIMEOUT;
    JsonNode t = call.arguments().get("timeoutSeconds");
    if (t != null && !t.isNull()) {
      if (!t.isIntegralNumber() || t.asLong() < 1 || t.asLong() > MAX_EXEC_TIMEOUT) {
        throw bad("timeoutSeconds is a whole number from 1 to " + MAX_EXEC_TIMEOUT + ".");
      }
      timeout = t.asInt();
    }
    return new Exec(ns, pod, container, command, timeout);
  }

  /**
   * The argv of {@code k8s_exec} exactly as given: 1 to 64 strings of at most 4 KB of UTF-8, the first one not empty.
   * Tab and newline may appear inside an argument (a script for {@code sh -c}). Other control characters, the line
   * separators and invisible characters that reorder or hide text, and a lone surrogate (sent, it would become
   * {@code ?}) are refused, so that what the approver reads is what runs.
   */
  static List<String> command(JsonNode n) throws Refusal {
    if (n == null || !n.isArray() || n.isEmpty() || n.size() > MAX_EXEC_ARGS) {
      throw bad("command is the program and its arguments: an array of 1 to " + MAX_EXEC_ARGS + " strings, like "
          + "[\"cat\", \"/etc/hostname\"]. There is no shell unless you name one: [\"sh\", \"-c\", \"…\"].");
    }
    List<String> argv = new ArrayList<>();
    for (int i = 0; i < n.size(); i++) {
      JsonNode a = n.get(i);
      if (!a.isString()) {
        throw bad("command[" + i + "] must be a string.");
      }
      String arg = a.asString();
      int at = unreadable(arg);
      if (at >= 0) {
        throw bad("command[" + i + "] has " + String.format(Locale.ROOT, "U+%04X", (int) arg.charAt(at)) + ", a "
            + (Character.isSurrogate(arg.charAt(at)) ? "lone surrogate" : "control or invisible character")
            + ": only tab and newline may appear inside an argument.");
      }
      if (arg.getBytes(StandardCharsets.UTF_8).length > MAX_EXEC_ARG_BYTES) {
        throw bad("command[" + i + "] is longer than 4 KB.");
      }
      argv.add(arg);
    }
    if (argv.getFirst().isEmpty()) {
      throw bad("command[0] is the program to run and can't be empty.");
    }
    return List.copyOf(argv);
  }

  /** The index of the first character the approver couldn't read as it runs, or -1. */
  private static int unreadable(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        i++;
      } else if (Character.isSurrogate(c) || c == ' ' || c == ' '
          || !OutputSanitizer.isClean(String.valueOf(c))) {
        return i;
      }
    }
    return -1;
  }

  // ── k8s_apply ───────────────────────────────────────────────────────────────────────────────────────────────

  private static Patch patch(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    verb(K8sPolicy.PATCH, policy);
    verb(K8sPolicy.GET, policy);
    KindInfo kind = kind(call.string("kind"), kinds, policy);
    if (!kind.namespaced() || forbiddenForApply(kind) || Kinds.builtIn().all().stream().noneMatch(k ->
        k.kind().equals(kind.kind()) && k.group().equals(kind.group()) && k.plural().equals(kind.plural())
            && k.version().equals(kind.version()) && k.namespaced())) {
      throw new Refusal(new Problem(policy.rule("kind-forbidden"), "Patch requires a supported namespaced "
          + "built-in resource that does not grant access.", null));
    }
    String name = call.string("name");
    if (!K8sNames.object(name)) throw bad("name must identify one existing object.");
    String ns = namespaces(kind, call.string("namespace"), false, s, policy).getFirst();
    if (!(call.arguments().get("patch") instanceof ObjectNode patch) || patch.isEmpty()
        || patch.toString().getBytes(StandardCharsets.UTF_8).length > 65536) {
      throw bad("patch must be a nonempty JSON merge patch of at most 64 KiB.");
    }
    if (patch.has("apiVersion") || patch.has("kind") || patch.has("status")) {
      throw bad("A patch may not replace apiVersion, kind or status.");
    }
    if (patch.has("metadata") && (!(patch.get("metadata") instanceof ObjectNode metadata)
        || !Set.of("labels", "annotations").containsAll(metadata.propertyNames())
        || metadata.has("annotations") && !metadata.get("annotations").isObject()
        || metadata.path("annotations").has(ObjectNormalizer.LAST_APPLIED))) {
      throw new Refusal(new Problem(policy.rule("protected-metadata"), "A metadata patch may edit named labels or "
          + "annotations. Ownership and saved manifests are protected.", null));
    }
    return new Patch(kind, name, ns, patch.deepCopy());
  }

  private static CreateJob createJob(ToolCall call, K8sSettings s, K8sPolicy policy) throws Refusal {
    verb(K8sPolicy.CREATE_JOB, policy);
    verb(K8sPolicy.GET, policy);
    KindInfo cron = Kinds.builtIn().resolve("cronjobs.batch").orElseThrow();
    allowed(cron, policy);
    allowed(Kinds.builtIn().resolve("jobs.batch").orElseThrow(), policy);
    String ns = namespaces(cron, call.string("namespace"), false, s, policy).getFirst();
    if (!K8sNames.namespace(call.string("cronJob")) || !K8sNames.namespace(call.string("name"))) {
      throw bad("cronJob and name must be DNS labels identifying the source CronJob and the new Job.");
    }
    return new CreateJob(call.string("cronJob"), call.string("name"), ns);
  }

  private static Apply apply(ToolCall call, K8sSettings s, Kinds kinds, K8sPolicy policy) throws Refusal {
    List<ObjectNode> objects;
    try {
      objects = ManifestParser.parse(call.string("manifest"));
    } catch (ManifestException e) {
      throw bad(e.getMessage());
    }
    verb(K8sPolicy.APPLY, policy);
    if (objects.size() > policy.applyMaxObjects()) {
      throw new Refusal(new Problem(policy.rule("too-many-objects"), "The manifest has " + objects.size()
          + " objects; the " + policy.env().id() + " policy applies at most " + policy.applyMaxObjects()
          + " per call.", "Split the manifest."));
    }
    String nsArg = call.string("namespace");
    List<Apply.Item> items = new ArrayList<>();
    for (ObjectNode o : objects) {
      String apiVersion = o.path("apiVersion").asString();
      String kindName = o.path("kind").asString();
      String name = o.path("metadata").path("name").asString();
      KindInfo kind = kinds.byApiVersion(apiVersion, kindName).orElseThrow(() -> new Refusal(new Problem(
          policy.rule("kind-unknown"), "The cluster doesn't serve " + apiVersion + " " + kindName + ".",
          kinds.discovered() ? "Check apiVersion and kind."
              : "Test the connection so GateRook knows the cluster's custom resources.")));
      if (forbiddenForApply(kind)) {
        throw new Refusal(new Problem(policy.rule("kind-forbidden"), "k8s_apply can't change " + kind.kind()
            + ": it hands out access or reshapes the cluster.", "Use your GitOps pipeline."));
      }
      allowed(kind, policy);
      String ns = null;
      if (kind.namespaced()) {
        String own = o.path("metadata").path("namespace").asString(null);
        if (own != null && nsArg != null && !own.equals(nsArg)) {
          throw bad(kind.display(name) + " says namespace " + own + " but the call says " + nsArg
              + ". Leave namespace out or make them the same.");
        }
        ns = own != null ? own : nsArg != null ? nsArg : s.namespace();
        namespace(ns, policy);
        ((ObjectNode) o.get("metadata")).put("namespace", ns);
      } else if (o.path("metadata").has("namespace")) {
        throw bad(kind.display(name) + " is cluster-scoped: remove metadata.namespace.");
      }
      List<String> escapes = PodSpecs.escapes(o);
      if (!escapes.isEmpty() && policy.denyPrivileged()) {
        throw new Refusal(new Problem(policy.rule("privileged-deny"), kind.display(name) + " reaches the node ("
            + String.join(", ", escapes) + "), which the " + policy.env().id() + " policy doesn't allow.", null));
      }
      items.add(new Apply.Item(kind, o, ns, name));
    }
    return new Apply(List.copyOf(items), bool(call, "force", false));
  }

  static boolean forbiddenForApply(KindInfo kind) {
    return FORBIDDEN_APPLY.contains(kind.group() + "/" + kind.kind()) || FORBIDDEN_APPLY_GROUPS.contains(kind.group());
  }

  // ── shared checks ───────────────────────────────────────────────────────────────────────────────────────────

  /** The kind an argument names, on the policy's list of allowed resources. */
  private static KindInfo kind(String text, Kinds kinds, K8sPolicy policy) throws Refusal {
    KindInfo kind = resolve(text, kinds, policy);
    allowed(kind, policy);
    return kind;
  }

  private static KindInfo resolve(String text, Kinds kinds, K8sPolicy policy) throws Refusal {
    if (text == null || text.isBlank()) {
      throw bad("kind is required, like deployments or pods.");
    }
    if (text.contains("/")) {
      String sub = text.toLowerCase(Locale.ROOT);
      throw new Refusal(new Problem(policy.rule("kind-unknown"), "Subresources (" + text + ") aren't reachable: "
          + (sub.endsWith("/log") ? "use k8s_logs for logs." : sub.endsWith("/scale") ? "use k8s_scale."
              : "use the resource itself."), null));
    }
    return kinds.resolve(text).orElseThrow(() -> new Refusal(new Problem(policy.rule("kind-unknown"),
        "No kind " + text + ". Known: " + kinds.known(24) + ".", kinds.discovered() ? null
            : "Test the connection so GateRook knows the cluster's custom resources.")));
  }

  private static void allowed(KindInfo kind, K8sPolicy policy) throws Refusal {
    allowed(kind, policy, "read");
  }

  /** @param action what agents can't do with Secrets when the list leaves them out: read, delete */
  private static void allowed(KindInfo kind, K8sPolicy policy, String action) throws Refusal {
    if (policy.resource(kind)) {
      return;
    }
    String name = kind.plainGroup() ? kind.plural() : kind.rbacName();
    if (!kind.namespaced()) {
      throw new Refusal(new Problem(policy.rule("cluster-scoped"), name + " is cluster-scoped and not on the list of "
          + "Allowed resources of the " + policy.env().id() + " policy: " + policy.resourcesText() + ".", null));
    }
    String reason = K8sPolicy.secret(kind) ? "secrets is not on the list, so agents can't " + action
        + " Kubernetes Secrets." : name + " is not on the list of Allowed resources of the " + policy.env().id()
            + " policy: " + policy.resourcesText() + ".";
    throw new Refusal(new Problem(policy.rule("resource-not-allowed"), reason, null));
  }

  private static void verb(String verb, K8sPolicy policy) throws Refusal {
    if (!policy.verb(verb)) {
      throw new Refusal(new Problem(policy.rule("verb-not-allowed"), verb + " isn't allowed on "
          + policy.env().id() + ".", null));
    }
  }

  private static List<String> namespaces(KindInfo kind, String ns, boolean all, K8sSettings s, K8sPolicy policy)
      throws Refusal {
    if (!kind.namespaced()) {
      if (ns != null || all) {
        throw bad(kind.plural() + " is cluster-scoped: leave namespace and allNamespaces out.");
      }
      return List.of();
    }
    if (all) {
      List<String> allowed = policy.namespaces();
      if (allowed.isEmpty()) {
        throw new Refusal(new Problem(policy.rule("namespace-not-allowed"), "No namespace is allowed on "
            + policy.env().id() + ": the policies of this call have none in common.", null));
      }
      return allowed;
    }
    String n = ns != null ? ns : s.namespace();
    namespace(n, policy);
    return List.of(n);
  }

  private static void namespace(String ns, K8sPolicy policy) throws Refusal {
    if (!K8sNames.namespace(ns)) {
      throw bad("namespace must be a DNS label, like app-dev.");
    }
    if (!policy.namespace(ns)) {
      throw new Refusal(new Problem(policy.rule("namespace-not-allowed"), ns + " isn't allowed on "
          + policy.env().id() + ". Namespaces: " + policy.namespacesText() + ".", null));
    }
  }

  private static boolean bool(ToolCall call, String field, boolean dflt) {
    JsonNode n = call.arguments().get(field);
    return n == null || n.isNull() ? dflt : n.asBoolean(dflt);
  }

  private static Refusal bad(String message) {
    return new Refusal(new Problem(null, message, null));
  }
}
