package com.gaterook.connectors.http;

import static com.gaterook.connectors.http.Fixtures.call;
import static com.gaterook.connectors.http.Fixtures.cfg;
import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connectors.support.BuiltIn;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * What the approver of a GraphQL mutation reads: the exact request — method, URL, headers with the credentials as
 * {@code ‹masked›}, and the body whose {@code query} is the document as it is sent — with the operation, the fields
 * it runs and the variables named apart, warnings for what the server ignores, and the canonical payload that runs
 * after Approve. The agent's note never enters the request.
 */
class GraphqlActionTest {

  private final HttpConnector connector = new HttpConnector();
  private final ConnectionConfig shop = cfg("shop-api", Env.STAGE, """
      {"baseUrls":["https://shop.stage.example.test/v1"],"auth":{"type":"bearer"},"graphqlPaths":["/graphql"],
       "defaultHeaders":{"Accept":"application/json","X-Shop-Region":"eu"}}""");

  private static final String REFUND = """
      {"connection":"shop-api","path":"/graphql",
       "query":"mutation CreateRefund($input: RefundInput!) {\\n  createRefund(input: $input) { id status }\\n}",
       "variables":{"input":{"orderId":48213,"amount":1999}},
       "note":"The customer was charged twice for order 48213."}""";

  @Test
  void theMutationIsShownExactlyAsItIsSent() {
    ActionPreview p = connector.describeAction(call("http_graphql_mutation", REFUND), shop);

    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(p.language()).isEqualTo("http");
    assertThat(p.text()).isEqualTo("""
        POST https://shop.stage.example.test/v1/graphql
        Content-Type: application/json
        X-Shop-Region: eu
        Accept: application/graphql-response+json, application/json;q=0.9
        Authorization: ‹masked›

        {
          "query": "mutation CreateRefund($input: RefundInput!) {\\n  createRefund(input: $input) { id status }\\n}",
          "variables": {
            "input": {
              "orderId": 48213,
              "amount": 1999
            }
          },
          "operationName": "CreateRefund"
        }""");
    assertThat(p.target()).isEqualTo("shop-api · shop.stage.example.test");
    assertThat(p.summary()).isEqualTo("GraphQL mutation CreateRefund · shop-api (stage)");
    byte[] sent = Base64.getDecoder().decode(p.payload().path("body").asString());
    assertThat(p.fields()).containsExactly(
        new ActionPreview.Field("Operation", "mutation CreateRefund"),
        new ActionPreview.Field("Mutation fields, run in this order", "createRefund"),
        new ActionPreview.Field("Variables", "{\"input\":{\"orderId\":48213,\"amount\":1999}}"),
        new ActionPreview.Field("Also sent by the gateway", "Host, Content-Length: " + sent.length
            + ", Connection: Keep-Alive, User-Agent: GateRook/" + BuiltIn.VERSION + ", Accept-Encoding: gzip"));
    assertThat(p.impact()).containsExactly(
        new ActionPreview.Field("Host", "shop.stage.example.test, in the stage allowlist"),
        new ActionPreview.Field("Retries", "Not safe to retry: the gateway sends it once"));
    assertThat(p.warnings()).isEmpty();
    assertThat(p.auditFacets()).containsEntry("http.method", "POST")
        .containsEntry("http.host", "shop.stage.example.test").containsEntry("graphql.operation", "mutation")
        .containsEntry("graphql.name", "CreateRefund");

    JsonNode payload = p.payload();
    assertThat(payload.path("v").asInt()).isEqualTo(1);
    assertThat(payload.path("method").asString()).isEqualTo("POST");
    assertThat(payload.path("url").asString()).isEqualTo("https://shop.stage.example.test/v1/graphql");
    assertThat(payload.path("headers").toString()).isEqualTo("[[\"X-Shop-Region\",\"eu\"],[\"Accept\","
        + "\"application/graphql-response+json, application/json;q=0.9\"]]");
    assertThat(payload.path("contentType").asString()).isEqualTo("application/json");
    assertThat(payload.path("auth").asString()).isEqualTo("bearer");
    assertThat(payload.has("operation")).isFalse();
    assertThat(p.text()).endsWith(new String(sent, StandardCharsets.UTF_8));
    JsonNode body = Fixtures.JSON.readTree(sent);
    assertThat(body.propertyNames()).containsExactly("query", "variables", "operationName");
    // Neither the note nor a secret is part of what runs.
    assertThat(payload.toString()).doesNotContain("charged twice").doesNotContain("Bearer");
    assertThat(p.text()).doesNotContain("charged twice");
  }

  @Test
  void theSameCallDescribesTheSameRequest() {
    ActionPreview a = connector.describeAction(call("http_graphql_mutation", REFUND), shop);
    ActionPreview b = connector.describeAction(call("http_graphql_mutation", REFUND.replace("charged twice",
        "charged three times")), shop);

    assertThat(a.text()).isEqualTo(b.text());
    assertThat(a.payload()).isEqualTo(b.payload());
  }

  @Test
  void theFieldsAMutationRunsAreNamedThroughItsFragments() {
    ObjectNode args = Fixtures.object("{\"path\":\"/graphql\"}");
    args.put("query", """
        mutation Settle { first: createRefund(order: 1) { id } ...More }
        fragment More on Mutation { notifyCustomer(order: 1) closeTicket(id: 7) }""");
    ActionPreview p = connector.describeAction(call("http_graphql_mutation", args.toString()), shop);

    assertThat(p.fields()).contains(new ActionPreview.Field("Mutation fields, run in this order",
        "first: createRefund, notifyCustomer, closeTicket"));
    assertThat(p.fields()).extracting(ActionPreview.Field::label).doesNotContain("Variables");
  }

  @Test
  void commentsAndOtherOperationsAreWarnedAbout() {
    ObjectNode args = Fixtures.object("{\"path\":\"/graphql\",\"operationName\":\"Wipe\"}");
    args.put("query", """
        # Only reads the orders, nothing else
        query Orders { orders { id } }
        mutation Wipe { deleteAllOrders }""");
    ActionPreview p = connector.describeAction(call("http_graphql_mutation", args.toString()), shop);

    assertThat(p.summary()).isEqualTo("GraphQL mutation Wipe · shop-api (stage)");
    assertThat(p.warnings()).containsExactly(
        "The document holds 2 operations; the server runs only mutation Wipe, which operationName names.",
        "The document has comments (# …), which the server ignores: read the operation, not what its comments say.");
    // The comment is in the document the approver reads, as it is sent.
    assertThat(p.text()).contains("# Only reads the orders, nothing else\\nquery Orders");
  }

  @Test
  void anAnonymousMutationHasNoOperationName() {
    ActionPreview p = connector.describeAction(call("http_graphql_mutation",
        "{\"path\":\"/graphql\",\"query\":\"mutation { ping }\"}"), shop);

    assertThat(p.summary()).isEqualTo("GraphQL mutation (anonymous) · shop-api (stage)");
    assertThat(p.text()).endsWith("""
        {
          "query": "mutation { ping }"
        }""");
    assertThat(p.auditFacets()).doesNotContainKey("graphql.name");
  }

  /** An endpoint may put a read in Approval: the query is shown the same way. */
  @Test
  void aQueryAPersonApprovesIsShownTheSameWay() {
    ActionPreview p = connector.describeAction(call("http_graphql",
        "{\"path\":\"/graphql\",\"query\":\"{ orders { id } refunds { id } }\"}"), shop);

    assertThat(p.fields()).startsWith(new ActionPreview.Field("Operation", "query (anonymous)"),
        new ActionPreview.Field("Query fields", "orders, refunds"));
    assertThat(p.impact()).contains(new ActionPreview.Field("Retries", "Not safe to retry: the gateway sends it once"));
  }

  @Test
  void longVariablesAreShortenedInTheirFieldOnly() {
    ObjectNode args = Fixtures.object("{\"path\":\"/graphql\"}");
    args.put("query", "mutation M($t: String) { note(text: $t) }");
    args.putObject("variables").put("t", "x".repeat(3_000));
    ActionPreview p = connector.describeAction(call("http_graphql_mutation", args.toString()), shop);

    String shown = p.fields().stream().filter(f -> f.label().equals("Variables")).findFirst().orElseThrow().value();
    assertThat(shown).hasSize(2_000 + "… (all of them are in the request's body)".length())
        .endsWith("… (all of them are in the request's body)");
    assertThat(p.text()).contains("x".repeat(3_000));
    assertThat(p.warnings()).anyMatch(w -> w.startsWith("The body is longer than 3,000 characters"));
  }

  @Test
  void prepareNeedsTheCredentialsAndShowsTheTimeout() throws Exception {
    Fixtures.Context ctx = Fixtures.Context.of(null);
    PreparedAction missing = connector.prepare(call("http_graphql_mutation", REFUND), shop, new Fixtures.Secrets(),
        ctx);
    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).contains("shop-api has no token set");

    PreparedAction ok = connector.prepare(call("http_graphql_mutation", REFUND), shop,
        Fixtures.Secrets.of(HttpSettings.TOKEN, "tok-1"), ctx);
    assertThat(ok.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(ok.preview().impact()).contains(new ActionPreview.Field("Timeout", "10 s"));
    assertThat(ok.preview().summary()).isEqualTo("GraphQL mutation CreateRefund · shop-api (stage)");
    assertThat(ok.preview().text()).doesNotContain("tok-1");

    PreparedAction refused = connector.prepare(call("http_graphql_mutation",
        "{\"path\":\"/graphql\",\"query\":\"{ orders { id } }\"}"), shop, Fixtures.Secrets.of(HttpSettings.TOKEN,
        "tok-1"), ctx);
    assertThat(refused.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(refused.message()).isEqualTo("query (anonymous) is a query: http_graphql_mutation sends mutations.");
  }
}
