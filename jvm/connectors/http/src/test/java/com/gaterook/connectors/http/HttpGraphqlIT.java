package com.gaterook.connectors.http;

import static com.gaterook.connectors.http.Fixtures.call;
import static com.gaterook.connectors.http.Fixtures.cfg;
import static com.gaterook.connectors.http.Fixtures.policy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.egress.EgressClients;
import com.gaterook.connectors.support.egress.GuardedEgress;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The GraphQL tools against a GraphQL API on this computer ({@link FakeGraphql}), each call played as the core plays
 * it: {@code classify} first, then a read runs at once, a change is prepared, approved and run from its payload, and a
 * DENY never reaches the server. Over TLS with a private CA, through the core's egress guard (only
 * {@code 127.0.0.1/32} allowed).
 */
class HttpGraphqlIT {

  private FakeGraphql api;
  private EgressClients clients;
  private GuardedEgress guard;
  private final HttpConnector connector = new HttpConnector();
  private final Fixtures.Secrets secrets = Fixtures.Secrets.of(HttpSettings.TOKEN, FakeGraphql.TOKEN);
  private PolicyView dev;

  @BeforeEach
  void start() throws Exception {
    api = new FakeGraphql();
    clients = Fixtures.clients(new Fixtures.Names().answer("shop.test", "127.0.0.1"), Set.of(7465, 7466));
    guard = Fixtures.guard(clients, "shop", "127.0.0.1/32");
    dev = policy(Env.DEV, api.base());
  }

  @AfterEach
  void stop() {
    clients.close();
    api.close();
  }

  private ConnectionConfig shop(String graphqlPaths) {
    return cfg("shop-api", Env.DEV, "{\"baseUrls\":[\"" + api.base() + "\"],\"auth\":{\"type\":\"bearer\"},"
        + (graphqlPaths == null ? "" : "\"graphqlPaths\":" + graphqlPaths + ",") + "\"tls\":{\"caCertificates\":"
        + Fixtures.JSON.writeValueAsString(FakeGraphql.CA.certificatePem()) + "}}");
  }

  /** A call as the core runs it; a change runs only from the payload a person approved. */
  private ToolResult agent(String tool, ConnectionConfig cfg, String args) throws ConnectorException {
    ToolCall call = call(tool, args);
    Classification c = connector.classify(call, cfg, dev);
    switch (c.kind()) {
      case DENY -> throw ConnectorException.denied("Denied by policy " + c.ruleId() + ": " + c.reason());
      case READ -> {
        return connector.execute(call, cfg, secrets, Fixtures.Context.of(guard));
      }
      default -> {
        PreparedAction prepared = connector.prepare(call, cfg, secrets, Fixtures.Context.of(guard));
        assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
        JsonNode approved = prepared.preview().payload();
        return connector.execute(call, cfg, secrets, Fixtures.Context.approved(guard, approved));
      }
    }
  }

  private static String args(String path, String query, String variables) {
    ObjectNode a = Fixtures.object("{}");
    a.put("connection", "shop-api").put("path", path).put("query", query);
    if (variables != null) {
      a.set("variables", Fixtures.tree(variables));
    }
    return a.toString();
  }

  @Test
  void anAgentReadsWithQueriesAndChangesOnlyWithAnApproval() throws Exception {
    ConnectionConfig cfg = shop("[\"/graphql\"]");

    ToolResult orders = agent("http_graphql", cfg, args("/graphql", "query Orders { orders { id total } }", null));
    assertThat(orders.isError()).isFalse();
    assertThat(orders.structuredContent().path("data").path("orders").size()).isEqualTo(2);
    assertThat(orders.structuredContent().path("data").path("orders").get(1).path("total").asInt()).isEqualTo(4500);

    String refund = "mutation CreateRefund($input: RefundInput!) { createRefund(input: $input) { id status } }";
    assertThatThrownBy(() -> agent("http_graphql", cfg, args("/graphql", refund, "{\"input\":{\"order\":\"o_1\"}}")))
        .hasMessage("Denied by policy dev.http.graphql-mutation: mutation CreateRefund changes data: http_graphql "
            + "runs queries only.");
    assertThat(api.mutations.get()).isZero();

    ToolResult created = agent("http_graphql_mutation", cfg, args("/graphql", refund,
        "{\"input\":{\"order\":\"o_1\",\"amount\":1999}}"));
    assertThat(created.structuredContent().path("data").path("createRefund").path("id").asString()).isEqualTo("re_1");
    assertThat(created.structuredContent().path("operation").path("type").asString()).isEqualTo("mutation");
    assertThat(api.mutations.get()).isEqualTo(1);

    ToolResult refunds = agent("http_graphql", cfg, args("/graphql", "{ refunds { id order amount } }", null));
    assertThat(refunds.structuredContent().path("data").path("refunds").toString())
        .isEqualTo("[{\"id\":\"re_1\",\"order\":\"o_1\",\"amount\":1999}]");
    assertThat(api.requests).hasSize(3);
  }

  @Test
  void theSchemaToolSummarizesTheApisSchemaAndOneType() throws Exception {
    ConnectionConfig cfg = shop("[\"/graphql\"]");

    ToolResult schema = agent("http_graphql_schema", cfg, "{\"path\":\"/graphql\"}");
    JsonNode s = schema.structuredContent();
    assertThat(s.path("queryType").asString()).isEqualTo("Query");
    assertThat(s.path("query").get(0).path("type").asString()).isEqualTo("[Order]!");
    assertThat(s.path("mutation").get(0).path("args").get(0).toString())
        .isEqualTo("{\"name\":\"input\",\"type\":\"RefundInput!\"}");
    assertThat(s.path("typeCount").asInt()).isEqualTo(5);

    ToolResult type = agent("http_graphql_schema", cfg, "{\"path\":\"/graphql\",\"type\":\"RefundInput\"}");
    assertThat(type.structuredContent().path("type").path("inputFields").toString())
        .isEqualTo("[{\"name\":\"order\",\"type\":\"ID!\",\"description\":\"The order's id.\"},"
            + "{\"name\":\"amount\",\"type\":\"Int\",\"defaultValue\":\"0\"}]");
    assertThat(type.content().getFirst().text()).contains("\nINPUT_OBJECT RefundInput: What to refund.\n"
        + "  order: ID!\n  amount: Int = 0");
  }

  /** Until a person declares the path, nothing goes out as a read; http_request still asks for each request. */
  @Test
  void withoutADeclaredPathGraphqlWaitsForAPerson() throws Exception {
    ConnectionConfig cfg = shop(null);

    assertThatThrownBy(() -> agent("http_graphql", cfg, args("/graphql", "{ orders { id } }", null)))
        .hasMessageStartingWith("Denied by policy dev.http.graphql-path-not-declared: shop-api declares no GraphQL "
            + "path");
    assertThat(api.requests).isEmpty();

    ObjectNode request = Fixtures.object("{\"method\":\"POST\",\"path\":\"/graphql\"}");
    request.putObject("json").put("query", "{ orders { id } }");
    assertThat(connector.classify(call("http_request", request.toString()), cfg, dev).kind())
        .isEqualTo(Classification.Kind.MUTATION);
    ToolResult viaRequest = agent("http_request", cfg, request.toString());
    assertThat(viaRequest.structuredContent().path("json").path("data").path("orders").size()).isEqualTo(2);

    // A path the person didn't declare is no GraphQL path, even when one is.
    assertThatThrownBy(() -> agent("http_graphql", shop("[\"/graphql\"]"), args("/moved", "{ orders { id } }", null)))
        .hasMessageContaining("/moved isn't a GraphQL path of shop-api");
    assertThat(api.requests).hasSize(1);
  }

  @Test
  void whatTheServerSaysIsAnAnswerAndARedirectStaysOne() throws Exception {
    ConnectionConfig cfg = shop("[\"/graphql\",\"/moved\"]");

    ToolResult unknown = agent("http_graphql", cfg, args("/graphql", "{ invoices { id } }", null));
    assertThat(unknown.isError()).isFalse();
    assertThat(unknown.structuredContent().path("errors").get(0).path("message").asString())
        .isEqualTo("Cannot query this field on type \"Query\".");

    ToolResult moved = agent("http_graphql", cfg, args("/moved", "{ orders { id } }", null));
    assertThat(moved.structuredContent().path("status").asInt()).isEqualTo(307);
    assertThat(moved.content().getFirst().text()).contains("not followed: a GraphQL request goes only to its GraphQL "
        + "path.");

    ToolResult unsigned = connector.execute(call("http_graphql", args("/graphql", "{ orders { id } }", null)), cfg,
        Fixtures.Secrets.of(HttpSettings.TOKEN, "wrong"), Fixtures.Context.of(guard));
    assertThat(unsigned.isError()).isFalse();
    assertThat(unsigned.structuredContent().path("status").asInt()).isEqualTo(401);
    assertThat(unsigned.structuredContent().path("errors").get(0).path("message").asString())
        .isEqualTo("Not signed in.");
    assertThat(api.requests).hasSize(3);
    assertThat(api.mutations.get()).isZero();
  }
}
