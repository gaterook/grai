package com.gaterook.connectors.http;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.http.GraphqlDocument.Operation;
import com.gaterook.connectors.http.GraphqlDocument.Type;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The requests of the GraphQL tools ({@code http_graphql}, {@code http_graphql_mutation}, {@code http_graphql_schema})
 * and what is judged before one is sent, without I/O: the path is a GraphQL path a person declared
 * ({@code graphqlPaths}, as written and as routed), the document parses ({@link GraphqlDocument}) within the call's
 * request size, and the operation the server will run is the kind the tool sends. {@code http_graphql} sends only
 * documents whose every operation is a query, so no spelling of the request can make the server run a mutation it
 * judged as a read; {@code http_graphql_mutation} sends exactly one mutation, which a person approves.
 *
 * <p>The request is GraphQL over HTTP: {@code POST} with {@code Content-Type: application/json}, an {@code Accept} of
 * {@value #ACCEPT} (replacing a default {@code Accept} of the connection), the body {@code {"query", "variables",
 * "operationName"}} serialized once as two-space JSON, and the connection's default headers. The name of the chosen
 * operation always goes in {@code operationName}, so a server runs the operation that was judged. The URL has no
 * query: some servers read {@code query} or {@code operationName} from it before the body, even on a POST. Batched
 * documents, persisted queries, file uploads and subscriptions aren't supported.
 */
final class GraphqlCall {

  /** GraphQL over HTTP's preferred answer first. */
  static final String ACCEPT = "application/graphql-response+json, application/json;q=0.9";
  static final String CONTENT_TYPE = "application/json";

  private static final Pattern NAME = Pattern.compile("[_A-Za-z][_0-9A-Za-z]*");
  private static final Set<String> BODY_KEYS = Set.of("query", "variables", "operationName");
  /** The parameters that make a GET a GraphQL request (GraphQL over HTTP), compared in lower case. */
  private static final Set<String> GET_PARAMETERS = Set.of("query", "operationname", "variables", "extensions");
  /** The variables an approver reads in their own field, in characters. */
  private static final int VARIABLES_SHOWN = 2_000;

  /** A GraphQL request as it will be sent, and what its document says. */
  record Planned(PlannedRequest request, GraphqlDocument document, Operation operation, JsonNode variables) {}

  private GraphqlCall() {}

  /** The size a document may have: the call's request size, at most {@link GraphqlDocument#MAX_BYTES}. */
  static long documentLimit(Limits limits) {
    return limits == null ? GraphqlDocument.MAX_BYTES
        : Math.max(1, Math.min(GraphqlDocument.MAX_BYTES, limits.maxRequestBytes()));
  }

  /** The request of a call of one of the GraphQL tools, checked as far as it can be without the policy and I/O. */
  static Planned plan(ToolCall call, HttpSettings s, ConnectionConfig cfg, long maxDocumentBytes) throws Refusal {
    JsonNode args = call.arguments();
    RequestPlanner.Target target = RequestPlanner.target(call.string("path"), s);
    String query;
    JsonNode variables;
    String operationName;
    if (call.tool().equals(HttpTools.GRAPHQL_SCHEMA)) {
      String type = name(args.get("type"), "type");
      query = GraphqlSchema.document(type);
      variables = GraphqlSchema.variables(type);
      operationName = null;
    } else {
      query = document(args.get("query"));
      variables = variables(args.get("variables"));
      operationName = name(args.get("operationName"), "operationName");
    }
    if (target.url().encodedQuery() != null) {
      // Some servers read query, operationName or variables from the URL before the body, even on a POST.
      throw Refusal.of("invalid-request", "A GraphQL request carries its document, variables and operation name in "
          + "its body only: leave the ?… out of the path.");
    }
    PlannedRequest probe = new PlannedRequest("POST", target.url(), target.base(), List.of(), null, CONTENT_TYPE,
        null);
    checkPath(probe, s, cfg, call.tool());
    GraphqlDocument document = parse(query, maxDocumentBytes);
    Operation operation = choose(document, operationName);
    checkKind(call.tool(), document, operation);
    ObjectNode body = JsonNodeFactory.instance.objectNode();
    body.put("query", query);
    if (variables != null) {
      body.set("variables", variables);
    }
    if (operation.name() != null) {
      body.put("operationName", operation.name());
    }
    PlannedRequest request = new PlannedRequest("POST", probe.url(), probe.base(), headers(s), JsonText.pretty(body),
        CONTENT_TYPE, null);
    return new Planned(request, document, operation, variables);
  }

  /**
   * An approved request read back for one of the GraphQL tools, judged again as {@link #plan} judged it: a POST of
   * JSON to a declared GraphQL path, a body of {@code query}, {@code variables} and {@code operationName} only, and a
   * document whose operation is the tool's kind. The body is what was approved; it is sent as it is stored.
   */
  static Planned fromStored(PlannedRequest r, HttpSettings s, ConnectionConfig cfg, String tool,
      long maxDocumentBytes) throws Refusal {
    if (!r.method().equals("POST") || !CONTENT_TYPE.equals(r.contentType()) || r.body() == null
        || r.url().encodedQuery() != null) {
      throw Refusal.of("invalid-request", "The approved request isn't a GraphQL request. Not executed.");
    }
    JsonNode body;
    try {
      // A key given twice is read one way here and maybe another way by the server: no such body is sent.
      body = JsonText.JSON.reader().with(StreamReadFeature.STRICT_DUPLICATE_DETECTION).readTree(r.body());
    } catch (RuntimeException e) {
      throw Refusal.of("invalid-request", "The approved request's body isn't JSON, or gives a key twice. Not "
          + "executed.");
    }
    if (!body.isObject() || !body.path("query").isString()
        || body.propertyNames().stream().anyMatch(k -> !BODY_KEYS.contains(k))) {
      throw Refusal.of("invalid-request", "The approved request's body isn't a GraphQL request. Not executed.");
    }
    JsonNode variables = body.get("variables");
    JsonNode operationName = body.get("operationName");
    if ((variables != null && !variables.isObject() && !variables.isNull())
        || (operationName != null && !operationName.isString() && !operationName.isNull())) {
      throw Refusal.of("invalid-request", "The approved request's body isn't a GraphQL request. Not executed.");
    }
    String query = body.get("query").asString();
    if (tool.equals(HttpTools.GRAPHQL_SCHEMA) && !GraphqlSchema.own(query)) {
      throw Refusal.of("invalid-request", "The approved request isn't the schema's introspection. Not executed.");
    }
    checkPath(r, s, cfg, tool);
    GraphqlDocument document = parse(query, maxDocumentBytes);
    Operation operation = choose(document, operationName == null || operationName.isNull() ? null
        : operationName.asString());
    checkKind(tool, document, operation);
    return new Planned(r, document, operation, variables == null || variables.isNull() ? null : variables);
  }

  /** The connection's default headers but its {@code Accept}, then GraphQL's {@code Accept}. */
  private static List<PlannedRequest.Header> headers(HttpSettings s) {
    List<PlannedRequest.Header> out = new ArrayList<>();
    s.defaultHeaders().forEach((name, value) -> {
      if (!name.equalsIgnoreCase("Accept")) {
        out.add(new PlannedRequest.Header(name, value));
      }
    });
    out.add(new PlannedRequest.Header("Accept", ACCEPT));
    return out;
  }

  private static String document(JsonNode query) throws Refusal {
    if (query == null || query.isNull()) {
      throw Refusal.of("invalid-request", "Give the GraphQL document in query. Persisted queries (a hash without "
          + "the document) aren't supported.");
    }
    if (query.isArray()) {
      throw Refusal.of("invalid-request", "Batched documents aren't supported: send one document per call.");
    }
    if (!query.isString() || query.asString().isBlank()) {
      throw Refusal.of("invalid-request", "query is the GraphQL document, as text.");
    }
    return query.asString();
  }

  private static JsonNode variables(JsonNode variables) throws Refusal {
    if (variables == null || variables.isNull()) {
      return null;
    }
    if (!variables.isObject()) {
      throw Refusal.of("invalid-request", variables.isArray() ? "Batched requests aren't supported: variables is "
          + "one object of the operation's variables, by name." : "variables is an object of the operation's "
          + "variables, by name.");
    }
    return variables.deepCopy();
  }

  /** A GraphQL name an argument gives, or {@code null} without one. */
  private static String name(JsonNode value, String argument) throws Refusal {
    if (value == null || value.isNull()) {
      return null;
    }
    if (!value.isString() || value.asString().length() > 256 || !NAME.matcher(value.asString()).matches()) {
      throw Refusal.of("invalid-request", argument + " is a GraphQL name: letters, digits and _, not starting with a "
          + "digit.");
    }
    return value.asString();
  }

  private static GraphqlDocument parse(String query, long maxDocumentBytes) throws Refusal {
    try {
      return GraphqlDocument.parse(query, maxDocumentBytes);
    } catch (GraphqlDocument.Rejected e) {
      throw refusal(e, maxDocumentBytes);
    }
  }

  private static Operation choose(GraphqlDocument document, String operationName) throws Refusal {
    try {
      return document.operation(operationName);
    } catch (GraphqlDocument.Rejected e) {
      throw refusal(e, GraphqlDocument.MAX_BYTES);
    }
  }

  private static Refusal refusal(GraphqlDocument.Rejected e, long maxDocumentBytes) {
    return switch (e.reason) {
      case SIZE -> {
        long limit = Math.min(maxDocumentBytes, GraphqlDocument.MAX_BYTES);
        yield new Refusal("body-too-large", String.format(Locale.US, "The GraphQL document has %,d bytes; this call "
            + "reads at most %,d (%s), its request size and never more than 256 KB.", e.bytes, limit,
            Sizes.text(limit)), "Send a smaller document.");
      }
      case SYNTAX, DEPTH -> Refusal.of("invalid-request", "GraphQL syntax error at " + e.where() + ": "
          + e.getMessage());
      case OPERATION -> Refusal.of("invalid-request", e.getMessage());
    };
  }

  /** The path is one the connection declares for GraphQL, as written and as routed. */
  private static void checkPath(PlannedRequest r, HttpSettings s, ConnectionConfig cfg, String tool) throws Refusal {
    if (s.graphqlPaths().isEmpty()) {
      throw new Refusal("graphql-path-not-declared", cfg.name() + " declares no GraphQL path, so " + tool
          + " can't send anything.", "A person adds the GraphQL endpoint's path, such as /graphql, under Connections "
          + "› " + cfg.name() + " › GraphQL paths. Until then, http_request sends GraphQL with approval.");
    }
    if (!RequestPlanner.graphqlPath(r, s)) {
      throw new Refusal("graphql-path-not-declared", r.relativePath() + " isn't a GraphQL path of " + cfg.name()
          + " (GraphQL paths: " + String.join(", ", s.graphqlPaths()) + ").", "Send it to a GraphQL path, or a person "
          + "adds this one under Connections › " + cfg.name() + " › GraphQL paths.");
    }
  }

  /**
   * The operation is the tool's kind: a query for {@code http_graphql} and {@code http_graphql_schema} (and then no
   * other operation of the document may be anything else), a mutation for {@code http_graphql_mutation}.
   */
  private static void checkKind(String tool, GraphqlDocument document, Operation operation) throws Refusal {
    if (operation.type() == Type.SUBSCRIPTION) {
      throw Refusal.of("graphql-subscription", operation.label() + " is a subscription: subscriptions aren't "
          + "supported, GateRook sends one request and reads one answer.");
    }
    if (tool.equals(HttpTools.GRAPHQL_MUTATION)) {
      if (operation.type() != Type.MUTATION) {
        throw new Refusal("graphql-query", operation.label() + " is a query: http_graphql_mutation sends mutations.",
            "Use http_graphql; it reads without approval.");
      }
      return;
    }
    if (operation.type() != Type.QUERY) {
      throw new Refusal("graphql-mutation", operation.label() + " changes data: " + tool + " runs queries only.",
          "Use http_graphql_mutation; it asks first.");
    }
    for (Operation other : document.operations()) {
      if (other.type() != Type.QUERY) {
        throw new Refusal("graphql-mutation", "The document also holds " + other.label() + ": " + tool + " sends "
            + "documents of queries only.", "Leave it out, or run it with http_graphql_mutation.");
      }
    }
  }

  /**
   * Whether a request of {@code http_get} is GraphQL over GET on a declared GraphQL path: it carries a GraphQL
   * parameter ({@code query}, {@code operationName}, {@code variables}, {@code extensions}, in any case). GraphQL on a
   * declared path goes through the tools that judge its document.
   */
  static boolean overGet(PlannedRequest r, HttpSettings s) {
    if (!RequestPlanner.nearGraphqlPath(r, s)) {
      return false;
    }
    for (String name : r.url().queryParameterNames()) {
      if (GET_PARAMETERS.contains(name.toLowerCase(Locale.ROOT))) {
        return true;
      }
    }
    return false;
  }

  /** What the agent learns from {@code classify}: no document, no variable. */
  static ObjectNode facts(Planned g) {
    ObjectNode facts = JsonNodeFactory.instance.objectNode();
    facts.put("method", g.request().method());
    facts.put("host", g.request().url().host());
    facts.put("path", g.request().relativePath());
    facts.put("operation", g.operation().type().keyword);
    if (g.operation().name() != null) {
      facts.put("operationName", g.operation().name());
    }
    return facts;
  }

  /**
   * What the approver reads: the exact request of {@link ActionText} (the document is the body's {@code query}, as
   * it is sent), with the operation, the fields it runs at its top and the variables named apart, and warnings for
   * what the server ignores but a reader may not: other operations of the document and comments.
   */
  static ActionPreview preview(Planned g, HttpSettings s, ConnectionConfig cfg, Duration timeout) {
    ActionPreview p = ActionText.of(g.request(), s, cfg, timeout);
    Operation op = g.operation();
    List<ActionPreview.Field> fields = new ArrayList<>();
    fields.add(new ActionPreview.Field("Operation", op.label()));
    String root = String.join(", ", g.document().rootFields(op));
    fields.add(new ActionPreview.Field(op.type() == Type.MUTATION ? "Mutation fields, run in this order"
        : "Query fields", root.isEmpty() ? "none" : root));
    if (g.variables() != null) {
      fields.add(new ActionPreview.Field("Variables", shorten(JsonText.compact(g.variables()))));
    }
    fields.addAll(p.fields());
    List<String> warnings = new ArrayList<>(p.warnings());
    int operations = g.document().operations().size();
    if (operations > 1) {
      warnings.add("The document holds " + operations + " operations; the server runs only " + op.label()
          + ", which operationName names.");
    }
    if (g.document().comments() > 0) {
      warnings.add("The document has comments (# …), which the server ignores: read the operation, not what its "
          + "comments say.");
    }
    Map<String, String> facets = new LinkedHashMap<>(p.auditFacets());
    facets.put("graphql.operation", op.type().keyword);
    if (op.name() != null) {
      facets.put("graphql.name", op.name());
    }
    String summary = "GraphQL " + op.label() + " · " + cfg.name() + " (" + cfg.env().id() + ")";
    if (summary.length() > 120) {
      summary = summary.substring(0, 119) + "…";
    }
    return new ActionPreview(p.kind(), p.language(), p.text(), p.target(), summary, fields, p.impact(), warnings,
        facets, p.payload(), p.extra());
  }

  /** A field's value of at most 2,000 characters; the request above holds all of it. */
  private static String shorten(String text) {
    if (text.length() <= VARIABLES_SHOWN) {
      return text;
    }
    int cut = Character.isHighSurrogate(text.charAt(VARIABLES_SHOWN - 1)) ? VARIABLES_SHOWN - 1 : VARIABLES_SHOWN;
    return text.substring(0, cut) + "… (all of them are in the request's body)";
  }

  /** A redirect of a GraphQL request is data: it is never followed, and the answer says why. */
  static ResponseReader.Answer unfollowed(ResponseReader.Answer a) {
    if (!HttpExecutor.isRedirect(a.status())) {
      return a;
    }
    return new ResponseReader.Answer(a.status(), a.reason(), a.headers(), a.body(), a.truncated(), a.elapsedMs(), 0,
        "not followed: a GraphQL request goes only to its GraphQL path.", a.url());
  }
}
