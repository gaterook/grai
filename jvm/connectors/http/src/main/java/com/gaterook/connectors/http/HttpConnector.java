package com.gaterook.connectors.http;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TemplateKind;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.SchemaResources;
import com.gaterook.connectors.support.TemplateImporter;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The HTTP API connector (report 10): {@code http_get} (GET and HEAD, Read only) and {@code http_request} (any
 * method; POST, PUT, PATCH and DELETE always wait for a person, who approves the exact request), plus the
 * {@code openapi} template kind — one tool per operation of an OpenAPI 3 file.
 *
 * <p>On the GraphQL paths a person declared ({@code graphqlPaths}, person-only: an agent or an import never widens
 * them), {@code http_graphql} POSTs a document whose operations are all queries as a read, Read only on every
 * environment; {@code http_graphql_mutation} POSTs one mutation, which a person approves; {@code http_graphql_schema}
 * summarizes the schema by introspection. {@code classify} parses the document ({@link GraphqlDocument}) without I/O;
 * the request is judged like every other one, and {@code http_get} refuses GraphQL parameters on those paths.
 *
 * <p>Every request goes through the core's egress guard ({@code ctx.egress()}: the environment's address policy,
 * metadata and unapproved private addresses refused at connect time, no proxy, no automatic redirects or retries)
 * and must lie under a base URL of the connection <em>and</em> of the environment's allowlist. The approver sees the
 * request line, the headers, the credentials as {@code ‹masked›} and the body byte for byte; after Approve the stored
 * canonical request is sent, not a new build from the arguments.
 */
public final class HttpConnector implements Connector {

  public static final String TYPE = "http";

  private final ConnectorManifest manifest;
  private final OpenApiTemplateKind openApi;
  /** Calls running per connection version: {@code advanced.maxConcurrentCalls} (prod 2 by default). */
  private final Map<String, Semaphore> slots = new ConcurrentHashMap<>();
  /** The setup form's help; keeps what an API's OpenAPI document said for a short while. */
  private final HttpSuggestions suggestions = new HttpSuggestions();

  public HttpConnector() {
    SchemaResources schemas = SchemaResources.of(HttpConnector.class, "http");
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("HTTP API")
        .icon("globe")
        .group("HTTP and MCP")
        .description("One base URL with an allowlist. GET reads, and GraphQL queries on the paths you declare; every "
            + "other request waits for approval.")
        .configSchema(schemas.load("config"))
        .policySchema(schemas.load("policy"))
        .tools(HttpTools.definitions(schemas))
        .build();
    this.openApi = new OpenApiTemplateKind(schemas.load("openapi.definition"));
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  /**
   * The GraphQL tools only on a connection where a person declared a GraphQL path: elsewhere every call of theirs is
   * refused, and a REST API's endpoint would publish three tools that can't run. No I/O; classify still refuses them.
   */
  @Override
  public boolean supportsTool(String tool, ConnectionConfig cfg) {
    if (!HttpTools.graphql(tool)) {
      return true;
    }
    JsonNode paths = cfg.config() == null ? null : cfg.config().path("graphqlPaths");
    return paths != null && paths.isArray() && !paths.isEmpty();
  }

  @Override
  public List<TemplateKind> templateKinds() {
    return List.of(openApi);
  }

  /** The OpenAPI import of {@code POST /api/templates/openapi/parse}. */
  public TemplateImporter openApiImporter() {
    return openApi;
  }

  /** The bulkhead of the core is per connector; each connection's own limit is {@link #slots}. */
  @Override
  public int maxConcurrency() {
    return 16;
  }

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    HttpSettings s;
    try {
      ResponseChecks.validate(call);
      s = HttpSettings.of(cfg);
    } catch (Refusal refusal) {
      return refusal.deny(policy);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("invalid-config"), e.getMessage(), "A person fixes the connection "
          + cfg.name() + " in Connections.");
    }
    if (call.template() == null && HttpTools.graphql(call.tool())) {
      return classifyGraphql(call, cfg, s, policy);
    }
    PlannedRequest r;
    boolean read;
    try {
      r = RequestPlanner.plan(call, cfg, s);
      RequestPlanner.checkConnection(r, s, cfg);
      read = declaredRead(call, r);
      RequestPlanner.checkPolicy(r, s, cfg, policy, read && !call.tool().equals(HttpTools.REQUEST));
    } catch (Refusal refusal) {
      return refusal.deny(policy);
    }
    ObjectNode facts = JsonNodeFactory.instance.objectNode();
    facts.put("method", r.method());
    facts.put("host", r.url().host());
    facts.put("path", r.relativePath());
    boolean mutatingGet = RequestPlanner.mutatingGet(r, s);
    if (mutatingGet && call.template() == null && call.tool().equals(HttpTools.GET)) {
      return Classification.deny(policy.rule("mutating-get"), r.method() + " " + r.url().encodedPath()
          + " changes state on " + cfg.name() + ".", "Use http_request; it asks first.");
    }
    if (call.template() == null && call.tool().equals(HttpTools.GET) && GraphqlCall.overGet(r, s)) {
      return Classification.deny(policy.rule("graphql-over-get"), graphqlOverGet(r, cfg), "Use http_graphql for a "
          + "query; a mutation goes through http_graphql_mutation, which asks first.");
    }
    if ((mutatingGet || !read) && protectedMutation(call, s)) facts.put("requiresHumanApproval", true);
    if (mutatingGet) {
      return Classification.mutation(r.method() + " " + r.url().encodedPath() + " changes state on " + cfg.name(),
          facts);
    }
    if (!read) {
      return Classification.mutation(r.method() + " changes data on " + cfg.name(), facts);
    }
    return new Classification(Classification.Kind.READ, null, null, null, facts);
  }

  /**
   * A GraphQL tool's call: its request planned and its document parsed (no I/O), judged by the connection and the
   * environment's policy like every request, and never as one that follows redirects. A query is a read; a mutation
   * of {@code http_graphql_mutation} a change; anything else a DENY with its rule.
   */
  private static Classification classifyGraphql(ToolCall call, ConnectionConfig cfg, HttpSettings s,
      PolicyView policy) {
    GraphqlCall.Planned g;
    try {
      g = GraphqlCall.plan(call, s, cfg, GraphqlCall.documentLimit(policy.limits()));
      RequestPlanner.checkConnection(g.request(), s, cfg);
      RequestPlanner.checkPolicy(g.request(), s, cfg, policy, false);
    } catch (Refusal refusal) {
      return refusal.deny(policy);
    }
    ObjectNode facts = GraphqlCall.facts(g);
    if (g.operation().type() == GraphqlDocument.Type.MUTATION) {
      if (protectedMutation(call, s)) facts.put("requiresHumanApproval", true);
      return Classification.mutation("GraphQL " + g.operation().label() + " changes data on " + cfg.name(), facts);
    }
    return new Classification(Classification.Kind.READ, null, null, null, facts);
  }

  private static String graphqlOverGet(PlannedRequest r, ConnectionConfig cfg) {
    return r.method() + " " + r.url().encodedPath() + " is GraphQL on " + cfg.name() + ": GraphQL to one of its "
        + "GraphQL paths goes through the GraphQL tools, which judge the document.";
  }

  /**
   * Whether the call is a read by what it says: GET or HEAD of {@code http_get} and {@code http_request}, the nature
   * of a template operation (a person may mark a GET as changing state, or a POST that searches as a read).
   */
  private static boolean declaredRead(ToolCall call, PlannedRequest r) {
    if (call.template() != null) {
      return "read".equals(call.template().binding().path("nature").asString(""));
    }
    return r.readMethod();
  }

  private static boolean protectedMutation(ToolCall call, HttpSettings settings) {
    return settings.auth().type() == HttpSettings.AuthType.OAUTH_CLIENT || settings.auth().type() == HttpSettings.AuthType.SIGV4
        || call.template() == null && (call.arguments().has("base64") || call.arguments().has("multipart"));
  }

  private static ActionPreview markReviewed(ActionPreview preview, boolean mandatory) {
    if (!mandatory) return preview;
    var payload = (ObjectNode) preview.payload().deepCopy();
    return preview.withPayload(payload.put("requiresHumanApproval", true));
  }

  private static void checkReviewed(ToolCall call, HttpSettings settings, ExecContext ctx, boolean mutation)
      throws ConnectorException {
    if (ctx.approvalId().isEmpty() && ((mutation && protectedMutation(call, settings))
        || ctx.approvedPayload().map(p -> p.path("requiresHumanApproval").asBoolean(false)).orElse(false))) {
      throw ConnectorException.denied("A person must approve this HTTP change.");
    }
  }

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    try {
      HttpSettings s = HttpSettings.of(cfg);
      if (call.template() == null && HttpTools.graphql(call.tool())) {
        GraphqlCall.Planned g = GraphqlCall.plan(call, s, cfg, GraphqlDocument.MAX_BYTES);
        RequestPlanner.checkConnection(g.request(), s, cfg);
        return markReviewed(GraphqlCall.preview(g, s, cfg, null),
            g.operation().type() == GraphqlDocument.Type.MUTATION && protectedMutation(call, s));
      }
      PlannedRequest r = RequestPlanner.plan(call, cfg, s);
      RequestPlanner.checkConnection(r, s, cfg);
      return markReviewed(ActionText.of(r, s, cfg, null),
          (!declaredRead(call, r) || RequestPlanner.mutatingGet(r, s)) && protectedMutation(call, s));
    } catch (ConnectorException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    } catch (Refusal e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * The exact request, no I/O: the credentials it needs must be set (a request no one can send is not worth a
   * person's approval), and the tool timeout is part of what the approver sees.
   */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    HttpSettings s = HttpSettings.of(cfg);
    PlannedRequest r;
    GraphqlCall.Planned g = null;
    try {
      ResponseChecks.validate(call);
      if (call.template() == null && HttpTools.graphql(call.tool())) {
        g = GraphqlCall.plan(call, s, cfg, GraphqlCall.documentLimit(ctx.limits()));
        r = g.request();
      } else {
        r = RequestPlanner.plan(call, cfg, s);
      }
      RequestPlanner.checkConnection(r, s, cfg);
    } catch (Refusal e) {
      return PreparedAction.reject(e.getMessage());
    }
    String missing = missingCredential(r, s, cfg, secrets);
    if (missing != null) {
      return PreparedAction.reject(missing);
    }
    Duration timeout = ctx.limits().toolTimeout();
    boolean mutation = g != null ? g.operation().type() == GraphqlDocument.Type.MUTATION
        : !declaredRead(call, r) || RequestPlanner.mutatingGet(r, s);
    var preview = g != null ? GraphqlCall.preview(g, s, cfg, timeout) : ActionText.of(r, s, cfg, timeout);
    return PreparedAction.approval(markReviewed(preview, mutation && protectedMutation(call, s)), null);
  }

  /** Why the request can't be signed (a credential it needs isn't set), or {@code null}. */
  private static String missingCredential(PlannedRequest r, HttpSettings s, ConnectionConfig cfg,
      SecretResolver secrets) {
    if (s.auth().field() != null && !secrets.isSet(s.auth().field())) {
      return cfg.name() + " has no " + switch (s.auth().type()) {
        case OAUTH_CLIENT -> "OAuth client secret";
        case SIGV4 -> "AWS signing key";
        case BEARER -> "token";
        case BASIC -> "password";
        default -> "API key";
      } + " set, so the request can't be sent. A person sets it under Credentials. Nothing was asked.";
    }
    for (HttpSettings.SecretHeader h : s.secretHeaders()) {
      if (h.appliesTo(r.method()) && !secrets.isSet(h.field())) {
        return cfg.name() + " has no value for " + h.name() + ", so the request can't be sent. A person sets it "
            + "under More secret headers. Nothing was asked.";
      }
    }
    return null;
  }

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    HttpSettings s = HttpSettings.of(cfg);
    JsonNode checks;
    try {
      checks = ResponseChecks.validate(call);
    } catch (Refusal invalid) {
      throw invalid.toException();
    }
    if (call.template() == null && HttpTools.graphql(call.tool())) {
      return executeGraphql(call, cfg, s, secrets, ctx, checks);
    }
    PlannedRequest r;
    boolean follow;
    try {
      if (ctx.approved()) {
        JsonNode payload = ctx.approvedPayload().orElseThrow(() -> ConnectorException.denied(
            "The approval holds no request. Not executed."));
        r = PlannedRequest.fromPayload(payload, s, operation(call));
        RequestPlanner.checkConnection(r, s, cfg);
        follow = false;
      } else {
        r = RequestPlanner.plan(call, cfg, s);
        RequestPlanner.checkConnection(r, s, cfg);
        // Defence in depth: a request that changes data runs only from an approval, whatever the caller did.
        if (!declaredRead(call, r) || RequestPlanner.mutatingGet(r, s)) {
          throw ConnectorException.denied(r.method() + " " + r.url().encodedPath() + " changes data on " + cfg.name()
              + ": it runs only after a person approves it.");
        }
        if (call.template() == null && call.tool().equals(HttpTools.GET) && GraphqlCall.overGet(r, s)) {
          throw ConnectorException.denied(graphqlOverGet(r, cfg) + " Use http_graphql.");
        }
        follow = !call.tool().equals(HttpTools.REQUEST);
      }
    } catch (Refusal e) {
      throw e.toException();
    }
    checkReviewed(call, s, ctx, !declaredRead(call, r) || RequestPlanner.mutatingGet(r, s));
    checkBody(r, cfg, ctx);
    Semaphore slot = acquire(cfg, s, ctx);
    try {
      ResponseReader.Answer answer = HttpExecutor.send(r, s, secrets, ctx, follow);
      PlannedRequest last = answer.url() == null ? r : new PlannedRequest(r.method(), answer.url(), r.base(),
          r.headers(), r.body(), r.contentType(), r.operation());
      ToolResult result = ResponseReader.read(r.method(), ActionText.shownUrl(last, s), answer,
          ctx.limits().maxResponseBytes());
      return ResponseChecks.apply(checks, result, ctx);
    } finally {
      slot.release();
    }
  }

  /**
   * A GraphQL tool's call: from the approved request when a person approved it (or the pair uses Bypass), judged
   * again as {@code classify} judged it; otherwise planned from the arguments, and only a query runs. One request, no
   * redirect followed, never retried: a mutation whose answer is lost is an unknown outcome.
   */
  private ToolResult executeGraphql(ToolCall call, ConnectionConfig cfg, HttpSettings s, SecretResolver secrets,
      ExecContext ctx, JsonNode checks) throws ConnectorException {
    long limit = GraphqlCall.documentLimit(ctx.limits());
    GraphqlCall.Planned g;
    try {
      if (ctx.approved()) {
        JsonNode payload = ctx.approvedPayload().orElseThrow(() -> ConnectorException.denied(
            "The approval holds no request. Not executed."));
        PlannedRequest stored = PlannedRequest.fromPayload(payload, s, null);
        RequestPlanner.checkConnection(stored, s, cfg);
        g = GraphqlCall.fromStored(stored, s, cfg, call.tool(), limit);
      } else {
        g = GraphqlCall.plan(call, s, cfg, limit);
        RequestPlanner.checkConnection(g.request(), s, cfg);
        // Defence in depth: a mutation runs only from an approval, whatever the caller did.
        if (g.operation().type() != GraphqlDocument.Type.QUERY) {
          throw ConnectorException.denied("GraphQL " + g.operation().label() + " changes data on " + cfg.name()
              + ": it runs only after a person approves it.");
        }
      }
    } catch (Refusal e) {
      throw e.toException();
    }
    PlannedRequest r = g.request();
    checkReviewed(call, s, ctx, g.operation().type() == GraphqlDocument.Type.MUTATION);
    checkBody(r, cfg, ctx);
    Semaphore slot = acquire(cfg, s, ctx);
    try {
      boolean read = g.operation().type() == GraphqlDocument.Type.QUERY;
      ResponseReader.Answer answer = GraphqlCall.unfollowed(HttpExecutor.send(r, s, secrets, ctx, false, read));
      String shown = ActionText.shownUrl(r, s);
      if (call.tool().equals(HttpTools.GRAPHQL_SCHEMA)) {
        JsonNode variables = g.variables();
        return GraphqlSchema.read(shown, answer, ctx.limits(), variables == null ? null
            : variables.path("name").asString(null));
      }
      return GraphqlAnswer.read(shown, answer, ctx.limits().maxResponseBytes(), g.operation(), checks, ctx);
    } finally {
      slot.release();
    }
  }

  private static void checkBody(PlannedRequest r, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    if (r.body() != null && r.body().length > ctx.limits().maxRequestBytes()) {
      throw ConnectorException.denied(Sizes.tooLarge(r.body().length, ctx.limits().maxRequestBytes(),
          cfg.env().id()) + ".");
    }
  }

  /** A slot of the connection's concurrent calls, waited for at most 2 s. */
  private Semaphore acquire(ConnectionConfig cfg, HttpSettings s, ExecContext ctx) throws ConnectorException {
    Semaphore slot = slots.computeIfAbsent(cfg.id() + ":" + s.maxConcurrentCalls(),
        k -> new Semaphore(s.maxConcurrentCalls()));
    try {
      if (!slot.tryAcquire(Math.min(2_000, Math.max(1, ctx.remaining().toMillis())), TimeUnit.MILLISECONDS)) {
        throw new ConnectorException(ConnectorException.Kind.RESOURCE_ERROR, cfg.name() + " already has "
            + s.maxConcurrentCalls() + " calls running. Try again in a moment.", null);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw ConnectorException.timeout("The call to " + cfg.name() + " was cancelled.");
    }
    return slot;
  }

  /** The operation of a template call, for the approver's "Operation" line and the payload. */
  static PlannedRequest.Operation operation(ToolCall call) {
    if (call.template() == null) {
      return null;
    }
    JsonNode b = call.template().binding();
    String template = b.path("template").asString("template");
    String op = b.path("operationId").asString(call.template().opKey());
    String label = op + " · " + template + " (template v" + call.template().version() + ")";
    return new PlannedRequest.Operation(call.template().templateId(), call.template().version(),
        call.template().opKey(), label, template + "@v" + call.template().version());
  }

  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return TestProbe.test(cfg, secrets, ctx);
  }

  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return TestProbe.health(cfg, secrets, ctx);
  }

  /**
   * Local: how a well-known API signs in, the usual key header and parameter names, Allow plain HTTP for an
   * {@code http://} base URL. Service: the API's own OpenAPI document, fetched without credentials
   * ({@link HttpSuggestions}).
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return scope == Suggestions.Scope.LOCAL ? HttpSuggestions.local(cfg, secrets)
        : suggestions.service(cfg, secrets, ctx);
  }

  /** {@code describe_connection}: where requests may go and what needs approval; no I/O, no secret. */
  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object)
      throws ConnectorException {
    HttpSettings s = HttpSettings.of(cfg);
    ObjectNode d = JsonNodeFactory.instance.objectNode();
    ArrayNode bases = d.putArray("baseUrls");
    s.baseUrls().forEach(b -> bases.add(b.toString()));
    ArrayNode paths = d.putArray("allowedPaths");
    s.allowedPaths().forEach(paths::add);
    ArrayNode mutating = d.putArray("mutatingGetPaths");
    s.mutatingGetPaths().forEach(mutating::add);
    ArrayNode graphql = d.putArray("graphqlPaths");
    s.graphqlPaths().forEach(graphql::add);
    d.put("auth", s.auth().type().id);
    d.put("followRedirects", s.followSameOrigin() ? "same-origin" : "off");
    d.put("note", "Paths are relative to the first base URL. GET and HEAD read; POST, PUT, PATCH and DELETE wait for "
        + "a person. On graphqlPaths, http_graphql reads a query and http_graphql_mutation asks a person for a "
        + "mutation" + (s.graphqlPaths().isEmpty() ? "; none is declared, a person adds them" : "") + ". The gateway "
        + "adds the credentials itself.");
    return Optional.of(d);
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    slots.keySet().removeIf(k -> k.startsWith(connectionId + ":"));
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    slots.keySet().removeIf(k -> k.startsWith(connectionId + ":"));
  }
}
