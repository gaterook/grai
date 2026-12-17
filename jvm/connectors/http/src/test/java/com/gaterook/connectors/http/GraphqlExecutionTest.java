package com.gaterook.connectors.http;

import static com.gaterook.connectors.http.Fixtures.call;
import static com.gaterook.connectors.http.Fixtures.cfg;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.egress.EgressClients;
import com.gaterook.connectors.support.egress.GuardedEgress;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import mockwebserver3.SocketEffect;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * GraphQL requests on the wire against MockWebServer over TLS with a private CA: the exact GraphQL over HTTP request
 * that reaches the server, its answer as the agent gets it (data, errors, anything else as {@code http_get} reports
 * it), no redirect followed, a mutation sent once and only from an approval, and a lost answer reported for what it
 * may mean. The guard allows only {@code 127.0.0.1/32}; names resolve through a fake resolver.
 */
class GraphqlExecutionTest {

  private static final HeldCertificate CA = new HeldCertificate.Builder().certificateAuthority(0)
      .commonName("GateRook test CA").build();
  private static final HeldCertificate LEAF = new HeldCertificate.Builder().commonName("api.test")
      .addSubjectAlternativeName("api.test").signedBy(CA).build();
  private static final String GRAPHQL_JSON = "application/graphql-response+json";
  private static final String REFUND = "{\"path\":\"/graphql\",\"query\":\"mutation CreateRefund($input: "
      + "RefundInput!) { createRefund(input: $input) { id } }\",\"variables\":{\"input\":{\"amount\":1999}},"
      + "\"note\":\"Charged twice.\"}";

  private MockWebServer server;
  private EgressClients clients;
  private GuardedEgress guard;
  private final HttpConnector connector = new HttpConnector();
  private final Fixtures.Secrets secrets = Fixtures.Secrets.of(HttpSettings.TOKEN, "tok-cnry-4f2a9c");

  @BeforeEach
  void start() throws IOException {
    server = new MockWebServer();
    server.useHttps(new HandshakeCertificates.Builder().heldCertificate(LEAF, CA.certificate()).build()
        .sslSocketFactory());
    server.start(Fixtures.ip("127.0.0.1"), 0);
    clients = Fixtures.clients(new Fixtures.Names().answer("api.test", "127.0.0.1"), Set.of(7465, 7466));
    guard = Fixtures.guard(clients, "conn-1", "127.0.0.1/32");
  }

  @AfterEach
  void stop() {
    clients.close();
    server.close();
  }

  private ConnectionConfig shop(String extra) {
    return cfg("shop-api", Env.DEV, "{\"baseUrls\":[\"https://api.test:" + server.getPort() + "/v1\"],"
        + "\"auth\":{\"type\":\"bearer\"},\"graphqlPaths\":[\"/graphql\"],\"tls\":{\"caCertificates\":"
        + Fixtures.JSON.writeValueAsString(CA.certificatePem()) + "}" + (extra.isEmpty() ? "" : "," + extra) + "}");
  }

  private ToolResult run(String tool, ConnectionConfig cfg, String args) throws ConnectorException {
    return connector.execute(call(tool, args), cfg, secrets, Fixtures.Context.of(guard));
  }

  private ToolResult approved(String tool, ConnectionConfig cfg, JsonNode payload) throws ConnectorException {
    return connector.execute(call(tool, "{}"), cfg, secrets, Fixtures.Context.approved(guard, payload));
  }

  private static MockResponse json(int code, String contentType, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", contentType).body(body).build();
  }

  private String url(String path) {
    return "https://api.test:" + server.getPort() + path;
  }

  // ── Queries ──

  @Test
  void checksGraphqlDataOnTheSameHttpResponse() throws Exception {
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"orders\":[{\"id\":\"o1\"}]}}"));
    var result = run("http_graphql", shop(""), """
        {"path":"/graphql","query":"{ orders { id } }","expect":{"status":200,
        "json":[{"path":"$.data.orders[0].id","equals":"o1"}]}}
        """);
    assertThat(result.structuredContent().path("checks").valueStream().map(n -> n.path("passed").asBoolean()))
        .containsExactly(true, true);
    assertThat(server.getRequestCount()).isOne();
  }

  @Test
  void aQueryGoesOutAsGraphqlOverHttpAndItsAnswerComesBack() throws Exception {
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"orders\":[{\"id\":\"o1\"},{\"id\":\"o2\"}]}}"));

    ToolResult r = run("http_graphql", shop("\"defaultHeaders\":{\"Accept\":\"application/json\",\"X-Region\":"
        + "\"eu\"}"), "{\"connection\":\"shop-api\",\"path\":\"/graphql\",\"query\":\"query Orders($first: Int) "
        + "{ orders(first: $first) { id } }\",\"variables\":{\"first\":2}}");

    JsonNode s = r.structuredContent();
    assertThat(r.isError()).isFalse();
    assertThat(s.path("status").asInt()).isEqualTo(200);
    assertThat(s.path("ok").asBoolean()).isTrue();
    assertThat(s.path("method").asString()).isEqualTo("POST");
    assertThat(s.path("url").asString()).isEqualTo(url("/v1/graphql"));
    assertThat(s.path("operation").toString()).isEqualTo("{\"type\":\"query\",\"name\":\"Orders\"}");
    assertThat(s.path("contentType").asString()).isEqualTo(GRAPHQL_JSON);
    assertThat(s.path("data").toString()).isEqualTo("{\"orders\":[{\"id\":\"o1\"},{\"id\":\"o2\"}]}");
    assertThat(s.path("errors").isNull()).isTrue();
    assertThat(s.path("json").isNull()).isTrue();
    assertThat(s.path("text").isNull()).isTrue();
    String text = r.content().getFirst().text();
    assertThat(text).startsWith("POST " + url("/v1/graphql") + " → 200 OK · " + GRAPHQL_JSON + " · ")
        .contains("\nGraphQL query Orders: data, no errors.\n");

    RecordedRequest seen = server.takeRequest(5, TimeUnit.SECONDS);
    assertThat(seen.getMethod()).isEqualTo("POST");
    assertThat(seen.getTarget()).isEqualTo("/v1/graphql");
    assertThat(seen.getHeaders().get("Content-Type")).isEqualTo("application/json");
    assertThat(seen.getHeaders().values("Accept")).containsExactly(GraphqlCall.ACCEPT);
    assertThat(seen.getHeaders().get("X-Region")).isEqualTo("eu");
    assertThat(seen.getHeaders().get("Authorization")).isEqualTo("Bearer tok-cnry-4f2a9c");
    assertThat(seen.getHeaders().get("User-Agent")).isEqualTo("GateRook/test");
    assertThat(seen.getBody().utf8()).isEqualTo("""
        {
          "query": "query Orders($first: Int) { orders(first: $first) { id } }",
          "variables": {
            "first": 2
          },
          "operationName": "Orders"
        }""");
  }

  @Test
  void a200WithErrorsIsAnAnswerNotAFailure() throws Exception {
    server.enqueue(json(200, "application/json", "{\"errors\":[{\"message\":\"Cannot query field \\\"x\\\" on type "
        + "\\\"Query\\\".\",\"locations\":[{\"line\":1,\"column\":3}]}],\"data\":null}"));

    ToolResult r = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ x }\"}");

    JsonNode s = r.structuredContent();
    assertThat(r.isError()).isFalse();
    assertThat(s.path("status").asInt()).isEqualTo(200);
    assertThat(s.path("data").isNull()).isTrue();
    assertThat(s.path("errors").size()).isEqualTo(1);
    assertThat(s.path("errors").get(0).path("locations").get(0).path("column").asInt()).isEqualTo(3);
    assertThat(r.content().getFirst().text()).contains("\nGraphQL query (anonymous): no data, 1 error. First: Cannot "
        + "query field \"x\" on type \"Query\".");
    assertThat(server.takeRequest(5, TimeUnit.SECONDS).getBody().utf8()).doesNotContain("operationName");
  }

  @Test
  void aRequestErrorStatusWithGraphqlErrorsIsDataToo() throws Exception {
    server.enqueue(json(400, GRAPHQL_JSON, "{\"errors\":[{\"message\":\"Syntax Error\"}],"
        + "\"extensions\":{\"cost\":{\"requested\":3}}}"));

    ToolResult r = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ x }\"}");

    assertThat(r.isError()).isFalse();
    assertThat(r.structuredContent().path("ok").asBoolean()).isFalse();
    assertThat(r.structuredContent().path("errors").get(0).path("message").asString()).isEqualTo("Syntax Error");
    assertThat(r.structuredContent().path("extensions").path("cost").path("requested").asInt()).isEqualTo(3);
  }

  @Test
  void anAnswerThatIsntAGraphqlResponseIsReportedLikeHttpGetReportsIt() throws Exception {
    server.enqueue(json(502, "text/html; charset=utf-8", "<html><body>Bad gateway\u001b[31m</body></html>"));
    ToolResult html = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ a }\"}");
    assertThat(html.isError()).isFalse();
    assertThat(html.structuredContent().path("status").asInt()).isEqualTo(502);
    assertThat(html.structuredContent().path("data").isNull()).isTrue();
    assertThat(html.structuredContent().path("errors").isNull()).isTrue();
    assertThat(html.structuredContent().path("text").asString()).startsWith("<html><body>Bad gateway")
        .doesNotContain("\u001b");
    assertThat(html.content().getFirst().text()).doesNotContain("GraphQL query");

    server.enqueue(json(200, "application/json", "{\"message\":\"hello\",\"errors\":{\"not\":\"a list\"}}"));
    ToolResult other = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ a }\"}");
    assertThat(other.structuredContent().path("json").path("message").asString()).isEqualTo("hello");
    assertThat(other.structuredContent().path("data").isNull()).isTrue();
    assertThat(other.content().getFirst().text()).contains("\nThe answer is JSON but not a GraphQL response: it has "
        + "neither data nor a list of errors.");

    server.enqueue(new MockResponse.Builder().code(200).addHeader("Content-Type", "image/png")
        .body(new okio.Buffer().write(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0, 1})).build());
    ToolResult binary = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ a }\"}");
    assertThat(binary.structuredContent().path("binary").path("bytes").asInt()).isEqualTo(6);
  }

  @Test
  void theAnswerIsBoundedByTheSizeLimit() throws Exception {
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"blob\":\"" + "a".repeat(600 * 1024) + "\"}}"));

    ToolResult r = run("http_graphql", shop(""), "{\"path\":\"/graphql\",\"query\":\"{ blob }\"}");

    JsonNode s = r.structuredContent();
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(s.path("truncatedReason").asString()).isEqualTo("size_limit");
    assertThat(s.path("bytes").asLong()).isEqualTo(512 * 1024);
    assertThat(s.path("data").isNull()).isTrue();
    assertThat(s.path("text").asString()).startsWith("{\"data\":{\"blob\":\"aaa");
  }

  @Test
  void theRequestSizeIsCheckedAgainWhenTheCallRuns() {
    Fixtures.Context small = Fixtures.Context.of(guard).withLimits(Fixtures.limits(512 * 1024, 1_024,
        Duration.ofSeconds(10)));
    ObjectNode args = Fixtures.object("{\"path\":\"/graphql\",\"query\":\"query Q($t: String) { a(t: $t) }\"}");
    args.putObject("variables").put("t", "x".repeat(2_000));

    assertThatThrownBy(() -> connector.execute(call("http_graphql", args.toString()), shop(""), secrets, small))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).startsWith("The body has 2,");
          assertThat(e.getMessage()).endsWith("dev allows 1,024 (1 KB).");
        });
    assertThat(server.getRequestCount()).isZero();
  }

  /** A redirect of a GraphQL POST is data, whatever the connection's Follow redirects says. */
  @Test
  void aRedirectIsNeverFollowed() throws Exception {
    ConnectionConfig follows = shop("\"advanced\":{\"followRedirects\":\"same-origin\"}");
    server.enqueue(new MockResponse.Builder().code(307).addHeader("Location", "/v1/graphql").build());
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"a\":1}}"));

    ToolResult r = run("http_graphql", follows, "{\"path\":\"/graphql\",\"query\":\"{ a }\"}");

    assertThat(r.structuredContent().path("status").asInt()).isEqualTo(307);
    assertThat(r.structuredContent().path("redirect").asString()).isEqualTo("/v1/graphql");
    assertThat(r.content().getFirst().text()).contains("Redirect to /v1/graphql: not followed: a GraphQL request goes "
        + "only to its GraphQL path.");
    assertThat(server.getRequestCount()).isEqualTo(1);
    // The answer a followed redirect would have had, still waiting.
    assertThat(run("http_graphql", follows, "{\"path\":\"/graphql\",\"query\":\"{ a }\"}").structuredContent()
        .path("status").asInt()).isEqualTo(200);

    ActionPreview mutation = connector.describeAction(call("http_graphql_mutation", REFUND), follows);
    server.enqueue(new MockResponse.Builder().code(308).addHeader("Location", "/v1/graphql").build());
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"createRefund\":{\"id\":\"re_2\"}}}"));
    ToolResult approved = approved("http_graphql_mutation", follows, mutation.payload());
    assertThat(approved.structuredContent().path("status").asInt()).isEqualTo(308);
    assertThat(server.getRequestCount()).isEqualTo(3);
  }

  @Test
  void aDocumentTheReadRefusesNeverLeaves() {
    for (String query : new String[] {"mutation M { a }", "query Q { a } mutation M { b }", "subscription S { a }",
        "{ a"}) {
      ObjectNode args = Fixtures.object("{\"path\":\"/graphql\"}");
      args.put("query", query);
      assertThatThrownBy(() -> run("http_graphql", shop(""), args.toString())).as(query)
          .isInstanceOf(ConnectorException.class);
    }
    assertThat(server.getRequestCount()).isZero();
  }

  // ── Mutations ──

  @Test
  void aMutationWithoutApprovalNeverLeaves() {
    assertThatThrownBy(() -> run("http_graphql_mutation", shop(""), REFUND))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).isEqualTo("GraphQL mutation CreateRefund changes data on shop-api: it runs only "
              + "after a person approves it.");
        });
    assertThatThrownBy(() -> connector.execute(call("http_graphql_mutation", REFUND), shop(""), secrets,
        Fixtures.Context.approved(guard, null))).hasMessage("The approval holds no request. Not executed.");
    assertThat(server.getRequestCount()).isZero();
  }

  @Test
  void anApprovedMutationSendsTheApprovedBytesNotTheArguments() throws Exception {
    ConnectionConfig cfg = shop("");
    ActionPreview approval = connector.describeAction(call("http_graphql_mutation", REFUND), cfg);
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"createRefund\":{\"id\":\"re_1\"}}}"));

    // The agent's arguments differ by now; the person approved the payload, and that is what runs.
    ToolResult r = connector.execute(call("http_graphql_mutation", REFUND.replace("1999", "999999")), cfg, secrets,
        Fixtures.Context.approved(guard, approval.payload()));

    assertThat(r.structuredContent().path("operation").toString()).isEqualTo("{\"type\":\"mutation\","
        + "\"name\":\"CreateRefund\"}");
    assertThat(r.structuredContent().path("data").path("createRefund").path("id").asString()).isEqualTo("re_1");
    assertThat(r.content().getFirst().text()).contains("GraphQL mutation CreateRefund: data, no errors.");
    RecordedRequest seen = server.takeRequest(5, TimeUnit.SECONDS);
    String shown = approval.text().substring(approval.text().indexOf("\n\n") + 2);
    assertThat(seen.getBody().utf8()).isEqualTo(shown).contains("\"amount\": 1999").doesNotContain("Charged twice");
    assertThat(seen.getHeaders().get("Authorization")).isEqualTo("Bearer tok-cnry-4f2a9c");
    assertThat(seen.getHeaders().values("Accept")).containsExactly(GraphqlCall.ACCEPT);
  }

  /** A payload edited after approval is judged again as the tool judges a call, and nothing is sent. */
  @Test
  void aTamperedApprovalNeverLeaves() {
    ConnectionConfig cfg = shop("");
    JsonNode payload = connector.describeAction(call("http_graphql_mutation", REFUND), cfg).payload();
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "{\"query\":\"{ orders { id } }\"}"),
        "is a query: http_graphql_mutation sends mutations.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "{\"query\":\"mutation M { a }\","
        + "\"extensions\":{\"persistedQuery\":{}}}"), "The approved request's body isn't a GraphQL request.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "{\"query\":[\"mutation M { a }\"]}"),
        "The approved request's body isn't a GraphQL request.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "not json"),
        "The approved request's body isn't JSON, or gives a key twice.");
    // Read here as one document and, by a server that keeps the first key, as another.
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "{\"query\":\"{ orders { id } }\","
        + "\"query\":\"mutation M { a }\"}"), "The approved request's body isn't JSON, or gives a key twice.");
    assertTampered("http_graphql", cfg, payload, p -> body(p, "{\"query\":\"mutation M { a }\","
        + "\"query\":\"{ orders { id } }\"}"), "The approved request's body isn't JSON, or gives a key twice.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> body(p, "{\"query\":\"mutation M { a\"}"),
        "GraphQL syntax error at line 1, column 15: Expected Name, found <EOF>.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> p.put("url", url("/v1/other")),
        "/other isn't a GraphQL path of shop-api (GraphQL paths: /graphql).");
    assertTampered("http_graphql_mutation", cfg, payload, p -> p.put("url", url("/v1/graphql?query=mutation"
        + "%7Bwipe%7D")), "The approved request isn't a GraphQL request.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> p.put("method", "PUT"),
        "The approved request isn't a GraphQL request.");
    assertTampered("http_graphql_mutation", cfg, payload, p -> p.put("contentType", "text/plain"),
        "The approved request isn't a GraphQL request.");
    // A read put in Approval runs only a query, and the schema tool only its own introspection.
    assertTampered("http_graphql", cfg, payload, UnaryOperator.identity(),
        "mutation CreateRefund changes data: http_graphql runs queries only.");
    assertTampered("http_graphql_schema", cfg, payload, p -> body(p, "{\"query\":\"{ __schema { types { name } } "
        + "}\"}"), "The approved request isn't the schema's introspection.");
    // The connection itself changed after approval.
    ConnectionConfig undeclared = cfg("shop-api", Env.DEV, cfg.config().toString().replace(
        "\"graphqlPaths\":[\"/graphql\"],", ""));
    assertThatThrownBy(() -> approved("http_graphql_mutation", undeclared, payload))
        .hasMessageContaining("shop-api declares no GraphQL path");
    ConnectionConfig rekeyed = cfg("shop-api", Env.DEV, cfg.config().toString().replace("{\"type\":\"bearer\"}",
        "{\"type\":\"apiKeyHeader\",\"headerName\":\"X-Api-Key\"}"));
    assertThatThrownBy(() -> approved("http_graphql_mutation", rekeyed, payload))
        .hasMessage("The credentials of the connection changed after approval. Not executed.");
    assertThat(server.getRequestCount()).isZero();
  }

  private void assertTampered(String tool, ConnectionConfig cfg, JsonNode payload, UnaryOperator<ObjectNode> edit,
      String message) {
    ObjectNode tampered = edit.apply((ObjectNode) payload.deepCopy());
    assertThatThrownBy(() -> approved(tool, cfg, tampered)).as(message)
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage()).contains(message));
  }

  private static ObjectNode body(ObjectNode payload, String body) {
    return payload.put("body", Base64.getEncoder().encodeToString(body.getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void aMutationWhoseAnswerIsLostIsAnUnknownOutcomeAndIsNeverSentAgain() throws Exception {
    ConnectionConfig cfg = shop("");
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"a\":1}}"));
    // The server reads the whole request, then the socket closes before a byte of the answer.
    server.enqueue(new MockResponse.Builder().onResponseStart(new SocketEffect.CloseSocket()).build());
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"createRefund\":{\"id\":\"a second refund\"}}}"));
    run("http_graphql", cfg, "{\"path\":\"/graphql\",\"query\":\"{ a }\"}"); // a pooled connection, the one that drops

    ActionPreview approval = connector.describeAction(call("http_graphql_mutation", REFUND), cfg);
    assertThatThrownBy(() -> approved("http_graphql_mutation", cfg, approval.payload()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).isEqualTo("Outcome unknown: the connection to api.test:" + server.getPort()
              + " dropped after the POST was sent. Check before retrying.");
        });

    server.takeRequest(5, TimeUnit.SECONDS);
    assertThat(server.takeRequest(5, TimeUnit.SECONDS).getBody().utf8()).contains("CreateRefund");
    Thread.sleep(300);
    assertThat(server.getRequestCount()).as("never sent again").isEqualTo(2);
  }

  /** A query changes nothing: an answer lost after it was sent is a failed read, never an unknown outcome. */
  @Test
  void aQueryWhoseAnswerIsLostIsAFailedReadAndAMutationsAnUnknownOutcome() throws Exception {
    ConnectionConfig cfg = shop("");
    server.enqueue(json(200, GRAPHQL_JSON, "{\"data\":{\"a\":1}}"));
    server.enqueue(new MockResponse.Builder().onResponseStart(new SocketEffect.CloseSocket()).build());
    run("http_graphql", cfg, "{\"path\":\"/graphql\",\"query\":\"{ a }\"}");
    assertThatThrownBy(() -> run("http_graphql", cfg, "{\"path\":\"/graphql\",\"query\":\"{ b }\"}"))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE));

    server.enqueue(new MockResponse.Builder().onResponseStart(SocketEffect.Stall.INSTANCE).build());
    server.enqueue(new MockResponse.Builder().onResponseStart(SocketEffect.Stall.INSTANCE).build());
    Fixtures.Context oneSecond = Fixtures.Context.of(guard).withLimits(Fixtures.limits(512 * 1024, 256 * 1024,
        Duration.ofSeconds(1)));
    assertThatThrownBy(() -> connector.execute(call("http_graphql", "{\"path\":\"/graphql\",\"query\":\"{ c }\"}"),
        cfg, secrets, oneSecond)).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT);
          assertThat(e.getMessage()).doesNotContain("Outcome unknown");
        });
    ActionPreview approval = connector.describeAction(call("http_graphql_mutation", REFUND), cfg);
    Fixtures.Context approvedOneSecond = Fixtures.Context.approved(guard, approval.payload())
        .withLimits(Fixtures.limits(512 * 1024, 256 * 1024, Duration.ofSeconds(1)));
    assertThatThrownBy(() -> connector.execute(call("http_graphql_mutation", "{}"), cfg, secrets, approvedOneSecond))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).isEqualTo("Outcome unknown: api.test:" + server.getPort() + " didn't answer in "
              + "time after the POST was sent. Check before retrying.");
        });
  }

  // ── Schema ──

  private static final String SCHEMA = """
      {"data":{"__schema":{
        "queryType":{"name":"Query","fields":[
          {"name":"orders","args":[
            {"name":"first","defaultValue":"10","type":{"kind":"SCALAR","name":"Int","ofType":null}},
            {"name":"status","defaultValue":null,"type":{"kind":"ENUM","name":"Status","ofType":null}}],
           "type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"LIST","name":null,"ofType":
             {"kind":"NON_NULL","name":null,"ofType":{"kind":"OBJECT","name":"Order","ofType":null}}}}},
          {"name":"order","args":[{"name":"id","defaultValue":null,"type":{"kind":"NON_NULL","name":null,
             "ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
           "type":{"kind":"OBJECT","name":"Order","ofType":null}}]},
        "mutationType":{"name":"Mutation","fields":[
          {"name":"createRefund","args":[{"name":"input","defaultValue":null,"type":{"kind":"NON_NULL","name":null,
             "ofType":{"kind":"INPUT_OBJECT","name":"RefundInput","ofType":null}}}],
           "type":{"kind":"OBJECT","name":"Refund","ofType":null}}]},
        "subscriptionType":null,
        "types":[{"name":"Query","kind":"OBJECT"},{"name":"Mutation","kind":"OBJECT"},
          {"name":"Order","kind":"OBJECT"},{"name":"Refund","kind":"OBJECT"},
          {"name":"RefundInput","kind":"INPUT_OBJECT"},{"name":"Status","kind":"ENUM"},
          {"name":"String","kind":"SCALAR"},{"name":"Int","kind":"SCALAR"},{"name":"__Schema","kind":"OBJECT"},
          {"name":"__Type","kind":"OBJECT"}]}}}""";

  @Test
  void theSchemaSummaryNamesTheRootFieldsWithTheirArgumentsAndTheTypes() throws Exception {
    server.enqueue(json(200, "application/json", SCHEMA));

    ToolResult r = run("http_graphql_schema", shop(""), "{\"path\":\"/graphql\"}");

    JsonNode s = r.structuredContent();
    assertThat(r.isError()).isFalse();
    assertThat(s.path("queryType").asString()).isEqualTo("Query");
    assertThat(s.path("mutationType").asString()).isEqualTo("Mutation");
    assertThat(s.path("subscriptionType").isNull()).isTrue();
    assertThat(s.path("query").toString()).isEqualTo("[{\"name\":\"orders\",\"type\":\"[Order!]!\",\"args\":["
        + "{\"name\":\"first\",\"type\":\"Int\",\"defaultValue\":\"10\"},{\"name\":\"status\",\"type\":\"Status\"}]},"
        + "{\"name\":\"order\",\"type\":\"Order\",\"args\":[{\"name\":\"id\",\"type\":\"ID!\"}]}]");
    assertThat(s.path("mutation").get(0).path("type").asString()).isEqualTo("Refund");
    assertThat(s.path("types").toString()).isEqualTo("[{\"name\":\"Query\",\"kind\":\"OBJECT\"},{\"name\":"
        + "\"Mutation\",\"kind\":\"OBJECT\"},{\"name\":\"Order\",\"kind\":\"OBJECT\"},{\"name\":\"Refund\",\"kind\":"
        + "\"OBJECT\"},{\"name\":\"RefundInput\",\"kind\":\"INPUT_OBJECT\"},{\"name\":\"Status\",\"kind\":\"ENUM\"}]");
    assertThat(s.path("typeCount").asInt()).isEqualTo(6);
    assertThat(s.path("truncated").asBoolean()).isFalse();
    assertThat(s.path("notes").isEmpty()).isTrue();
    assertThat(r.content().getFirst().text())
        .contains("\nQuery (Query): orders(first: Int = 10, status: Status): [Order!]!; order(id: ID!): Order")
        .contains("\nMutation (Mutation): createRefund(input: RefundInput!): Refund")
        .contains("\nTypes (6, introspection types and built-in scalars left out): Query OBJECT, Mutation OBJECT, "
            + "Order OBJECT, Refund OBJECT, RefundInput INPUT_OBJECT, Status ENUM. Ask for one with type.");

    JsonNode sent = Fixtures.JSON.readTree(server.takeRequest(5, TimeUnit.SECONDS).getBody().utf8());
    assertThat(sent.path("query").asString()).isEqualTo(GraphqlSchema.SUMMARY);
    assertThat(sent.path("operationName").asString()).isEqualTo("GateRookSchema");
    assertThat(sent.has("variables")).isFalse();
  }

  @Test
  void oneTypeComesInFull() throws Exception {
    server.enqueue(json(200, "application/json", """
        {"data":{"__type":{"kind":"OBJECT","name":"Order","description":"An order.",
          "fields":[
            {"name":"id","description":null,"isDeprecated":false,"deprecationReason":null,"args":[],
             "type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}},
            {"name":"total","description":"The total.","isDeprecated":true,"deprecationReason":"Use amount.",
             "args":[{"name":"currency","description":"ISO code","defaultValue":"EUR",
                      "type":{"kind":"ENUM","name":"Currency","ofType":null}}],
             "type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"Money","ofType":null}}}],
          "inputFields":null,"interfaces":[{"name":"Node"}],"possibleTypes":null,"enumValues":null}}}"""));

    ToolResult r = run("http_graphql_schema", shop(""), "{\"path\":\"/graphql\",\"type\":\"Order\"}");

    JsonNode type = r.structuredContent().path("type");
    assertThat(type.path("name").asString()).isEqualTo("Order");
    assertThat(type.path("kind").asString()).isEqualTo("OBJECT");
    assertThat(type.path("description").asString()).isEqualTo("An order.");
    assertThat(type.path("fields").toString()).isEqualTo("[{\"name\":\"id\",\"type\":\"ID!\",\"args\":[]},"
        + "{\"name\":\"total\",\"type\":\"Money!\",\"description\":\"The total.\",\"deprecated\":\"Use amount.\","
        + "\"args\":[{\"name\":\"currency\",\"type\":\"Currency\",\"defaultValue\":\"EUR\",\"description\":"
        + "\"ISO code\"}]}]");
    assertThat(type.path("interfaces").toString()).isEqualTo("[\"Node\"]");
    assertThat(type.has("inputFields")).isFalse();
    assertThat(r.content().getFirst().text()).contains("\nOBJECT Order: An order.\n  id: ID!\n"
        + "  total(currency: Currency = EUR): Money! (deprecated: Use amount.)\nImplements: Node");

    JsonNode sent = Fixtures.JSON.readTree(server.takeRequest(5, TimeUnit.SECONDS).getBody().utf8());
    assertThat(sent.path("query").asString()).isEqualTo(GraphqlSchema.TYPE);
    assertThat(sent.path("variables").toString()).isEqualTo("{\"name\":\"Order\"}");
    assertThat(sent.path("operationName").asString()).isEqualTo("GateRookType");

    server.enqueue(json(200, "application/json", "{\"data\":{\"__type\":null}}"));
    ToolResult none = run("http_graphql_schema", shop(""), "{\"path\":\"/graphql\",\"type\":\"Nope\"}");
    assertThat(none.structuredContent().path("type").isNull()).isTrue();
    assertThat(none.structuredContent().path("notes").toString()).isEqualTo("[\"The schema has no type named "
        + "Nope.\"]");
  }

  @Test
  void introspectionTurnedOffIsReportedAsTheServerSaidIt() throws Exception {
    server.enqueue(json(200, GRAPHQL_JSON, "{\"errors\":[{\"message\":\"GraphQL introspection is not allowed\"}],"
        + "\"data\":null}"));

    ToolResult r = run("http_graphql_schema", shop(""), "{\"path\":\"/graphql\"}");

    JsonNode s = r.structuredContent();
    assertThat(r.isError()).isFalse();
    assertThat(s.path("queryType").isNull()).isTrue();
    assertThat(s.path("errors").get(0).path("message").asString()).isEqualTo("GraphQL introspection is not allowed");
    assertThat(s.path("notes").get(0).asString()).startsWith("No schema came back: the server may not allow "
        + "introspection");
    assertThat(r.content().getFirst().text()).contains("\nErrors: 1. First: GraphQL introspection is not allowed");
  }

  @Test
  void theRowLimitCutsTheSchemasLists() throws Exception {
    server.enqueue(json(200, "application/json", SCHEMA));
    Limits oneRow = new Limits(1, 1_000, 512 * 1024, 256 * 1024, 256 * 1024, 64 * 1024, 8 * 1024,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), Duration.ofHours(168));

    ToolResult r = connector.execute(call("http_graphql_schema", "{\"path\":\"/graphql\"}"), shop(""), secrets,
        Fixtures.Context.of(guard).withLimits(oneRow));

    JsonNode s = r.structuredContent();
    assertThat(s.path("query").size()).isEqualTo(1);
    assertThat(s.path("types").size()).isEqualTo(1);
    assertThat(s.path("typeCount").asInt()).isEqualTo(6);
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(s.path("truncatedReason").asString()).isEqualTo("row_limit");
    assertThat(s.path("notes").toString()).contains("Query fields: the first 1 of 2 (the call's row limit).")
        .contains("Types: the first 1 of 6 (the call's row limit).");
  }
}
