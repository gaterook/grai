package com.gaterook.connectors.http;

import static com.gaterook.connectors.http.Fixtures.call;
import static com.gaterook.connectors.http.Fixtures.cfg;
import static com.gaterook.connectors.http.Fixtures.policy;
import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code classify} of the GraphQL tools, no I/O and no secret: a query on a declared GraphQL path is a read, a
 * mutation of {@code http_graphql_mutation} a change, and everything else a DENY with its rule — a path no person
 * declared, a document that doesn't parse, an operation of the other kind, a subscription, a batch.
 */
class GraphqlClassifyTest {

  private final HttpConnector connector = new HttpConnector();
  // An address no resolver knows: classify never looks it up.
  private final ConnectionConfig shop = cfg("shop-api", Env.STAGE, """
      {"baseUrls":["https://shop.stage.example.invalid/v1"],"auth":{"type":"bearer"},
       "graphqlPaths":["/graphql","/admin/*/graphql"]}""");
  private final PolicyView stage = policy(Env.STAGE, "https://shop.stage.example.invalid");

  private Classification classify(String tool, String args) {
    return connector.classify(call(tool, args), shop, stage);
  }

  private static String args(String path, String query) {
    ObjectNode a = Fixtures.object("{}");
    a.put("connection", "shop-api").put("path", path).put("query", query);
    return a.toString();
  }

  @Test
  void theGraphqlToolsArePublishedOnlyWhereAPersonDeclaredAPath() {
    ConnectionConfig rest = cfg("billing", Env.STAGE, """
        {"baseUrls":["https://billing.stage.example.invalid/v1"],"auth":{"type":"bearer"}}""");
    ConnectionConfig emptied = cfg("billing", Env.STAGE, """
        {"baseUrls":["https://billing.stage.example.invalid/v1"],"auth":{"type":"bearer"},"graphqlPaths":[]}""");

    for (String tool : List.of("http_graphql", "http_graphql_mutation", "http_graphql_schema")) {
      assertThat(connector.supportsTool(tool, shop)).as(tool).isTrue();
      assertThat(connector.supportsTool(tool, rest)).as(tool).isFalse();
      assertThat(connector.supportsTool(tool, emptied)).as(tool).isFalse();
    }
    assertThat(connector.supportsTool("http_get", rest)).isTrue();
    assertThat(connector.supportsTool("http_request", rest)).isTrue();
    assertThat(connector.previewTools(rest)).extracting(t -> t.name()).containsExactly("http_get", "http_request");
    // A call that reaches it anyway is still refused by classification, with where a person declares the path.
    assertThat(connector.classify(call("http_graphql", "{\"connection\":\"billing\",\"path\":\"/graphql\","
        + "\"query\":\"{ a }\"}"), rest, policy(Env.STAGE, "https://billing.stage.example.invalid")).kind())
        .isEqualTo(Classification.Kind.DENY);
  }

  @Test
  void aQueryOnADeclaredPathIsARead() {
    Classification c = classify("http_graphql", args("/graphql", "query Orders { orders(first: 10) { id } }"));

    assertThat(c.kind()).isEqualTo(Classification.Kind.READ);
    assertThat(c.facts().toString()).isEqualTo("{\"method\":\"POST\",\"host\":\"shop.stage.example.invalid\","
        + "\"path\":\"/graphql\",\"operation\":\"query\",\"operationName\":\"Orders\"}");
    assertThat(classify("http_graphql", args("/graphql", "{ orders { id } }")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_graphql", args("https://shop.stage.example.invalid/v1/graphql", "{ a }")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_graphql", args("/admin/eu/graphql", "{ a }")).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void introspectionIsAQuery() {
    assertThat(classify("http_graphql", args("/graphql", "{ __schema { types { name kind } } }")).kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_graphql", args("/graphql", "query { __type(name: \"Order\") { fields { name } } }"))
        .kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_graphql_schema", "{\"path\":\"/graphql\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_graphql_schema", "{\"path\":\"/graphql\",\"type\":\"Order\"}").kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void aMutationIsRefusedByTheReadToolsAndAskedForByTheMutationTool() {
    String mutation = "mutation CreateRefund($order: ID!) { createRefund(order: $order) { id } }";
    Classification read = classify("http_graphql", args("/graphql", mutation));
    assertThat(read.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(read.ruleId()).isEqualTo("stage.http.graphql-mutation");
    assertThat(read.reason()).isEqualTo("mutation CreateRefund changes data: http_graphql runs queries only.");
    assertThat(read.hint()).isEqualTo("Use http_graphql_mutation; it asks first.");

    Classification change = classify("http_graphql_mutation", args("/graphql", mutation));
    assertThat(change.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(change.reason()).isEqualTo("GraphQL mutation CreateRefund changes data on shop-api");
    assertThat(change.facts().path("operation").asString()).isEqualTo("mutation");
    assertThat(change.facts().path("operationName").asString()).isEqualTo("CreateRefund");
  }

  @Test
  void aQueryIsRefusedByTheMutationTool() {
    Classification c = classify("http_graphql_mutation", args("/graphql", "query Orders { orders { id } }"));
    assertThat(c.ruleId()).isEqualTo("stage.http.graphql-query");
    assertThat(c.reason()).isEqualTo("query Orders is a query: http_graphql_mutation sends mutations.");
    assertThat(c.hint()).isEqualTo("Use http_graphql; it reads without approval.");
  }

  @Test
  void subscriptionsAreRefusedByEveryTool() {
    for (String tool : new String[] {"http_graphql", "http_graphql_mutation"}) {
      Classification c = classify(tool, args("/graphql", "subscription OnRefund { refunded { id } }"));
      assertThat(c.ruleId()).as(tool).isEqualTo("stage.http.graphql-subscription");
      assertThat(c.reason()).as(tool).isEqualTo("subscription OnRefund is a subscription: subscriptions aren't "
          + "supported, GateRook sends one request and reads one answer.");
    }
  }

  /** A read sends only documents of queries: no operationName, honoured or not, can reach a mutation in it. */
  @Test
  void aReadToolNeverSendsADocumentThatAlsoHoldsAMutation() {
    String both = "query Orders { orders { id } } mutation Wipe { deleteAllOrders }";
    ObjectNode a = Fixtures.object(args("/graphql", both));
    a.put("operationName", "Orders");
    Classification c = classify("http_graphql", a.toString());
    assertThat(c.ruleId()).isEqualTo("stage.http.graphql-mutation");
    assertThat(c.reason()).isEqualTo("The document also holds mutation Wipe: http_graphql sends documents of queries "
        + "only.");
    assertThat(c.hint()).isEqualTo("Leave it out, or run it with http_graphql_mutation.");

    // The mutation tool may carry queries beside its mutation: a person approves the whole document.
    a.put("operationName", "Wipe");
    assertThat(connector.classify(call("http_graphql_mutation", a.toString()), shop, stage).kind())
        .isEqualTo(Classification.Kind.MUTATION);
  }

  @Test
  void theOperationNameChoosesOneOperationAndAnAmbiguousOrUnknownOneIsRefused() {
    String two = "query Orders { orders { id } } query Refunds { refunds { id } }";
    Classification ambiguous = classify("http_graphql", args("/graphql", two));
    assertThat(ambiguous.ruleId()).isEqualTo("stage.http.invalid-request");
    assertThat(ambiguous.reason()).isEqualTo("The document has 2 operations (query Orders, query Refunds): name the "
        + "one to run in operationName.");

    ObjectNode named = Fixtures.object(args("/graphql", two));
    named.put("operationName", "Refunds");
    Classification chosen = connector.classify(call("http_graphql", named.toString()), shop, stage);
    assertThat(chosen.kind()).isEqualTo(Classification.Kind.READ);
    assertThat(chosen.facts().path("operationName").asString()).isEqualTo("Refunds");

    named.put("operationName", "Invoices");
    assertThat(connector.classify(call("http_graphql", named.toString()), shop, stage).reason())
        .isEqualTo("The document has no operation named Invoices; it has query Orders, query Refunds.");
    named.put("operationName", "1bad");
    assertThat(connector.classify(call("http_graphql", named.toString()), shop, stage).reason())
        .isEqualTo("operationName is a GraphQL name: letters, digits and _, not starting with a digit.");
  }

  @Test
  void withoutADeclaredPathEveryGraphqlToolRefusesAndSaysWhereAPersonAddsOne() {
    ConnectionConfig plain = cfg("shop-api", Env.STAGE, """
        {"baseUrls":["https://shop.stage.example.invalid/v1"],"auth":{"type":"bearer"}}""");
    for (String tool : new String[] {"http_graphql", "http_graphql_mutation", "http_graphql_schema"}) {
      Classification c = connector.classify(call(tool, args("/graphql", "mutation M { a }")), plain, stage);
      assertThat(c.kind()).as(tool).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(tool).isEqualTo("stage.http.graphql-path-not-declared");
      assertThat(c.reason()).as(tool).isEqualTo("shop-api declares no GraphQL path, so " + tool + " can't send "
          + "anything.");
      assertThat(c.hint()).as(tool).isEqualTo("A person adds the GraphQL endpoint's path, such as /graphql, under "
          + "Connections › shop-api › GraphQL paths. Until then, http_request sends GraphQL with approval.");
    }
  }

  /**
   * Being on a declared path lets a POST be a read, so the path must match as written and as a server routes it, in
   * the case it was declared in; an agent can't reach it by another spelling.
   */
  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"/GraphQL", "/graphql;jsessionid=1", "/graphql/x", "/v2/graphql", "/admin//graphql",
      "/admin/;x/graphql", "/graphq", "/graphql%2F", "/"})
  void onlyADeclaredPathAsWrittenAndAsRoutedIsGraphql(String path) {
    Classification c = classify("http_graphql", args(path, "{ a }"));
    assertThat(c.kind()).as(path).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).as(path).isIn("stage.http.graphql-path-not-declared", "stage.http.url-not-allowed");
  }

  /**
   * Some servers (express-graphql among them) read {@code query} and {@code operationName} from the URL before the
   * body, even on a POST: a harmless document in the body could carry a mutation in the URL. The URL has no query.
   */
  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"/graphql?query=mutation%7Bwipe%7D", "/graphql?operationName=Wipe", "/graphql?x=1",
      "/graphql?", "https://shop.stage.example.invalid/v1/graphql?Query=mutation%7Bwipe%7D"})
  void theUrlOfAGraphqlRequestHasNoQuery(String path) {
    for (String tool : new String[] {"http_graphql", "http_graphql_mutation", "http_graphql_schema"}) {
      Classification c = classify(tool, args(path, "{ a }"));
      assertThat(c.ruleId()).as(tool + " " + path).isEqualTo("stage.http.invalid-request");
      assertThat(c.reason()).as(tool + " " + path).isEqualTo("A GraphQL request carries its document, variables "
          + "and operation name in its body only: leave the ?… out of the path.");
    }
  }

  @Test
  void aDeclaredPathIsStillHeldToTheAllowedPathsAndTheEnvironmentsAllowlist() {
    ConnectionConfig narrow = cfg("shop-api", Env.STAGE, """
        {"baseUrls":["https://shop.stage.example.invalid/v1"],"auth":{"type":"bearer"},
         "allowedPaths":["/invoices/**"],"graphqlPaths":["/graphql"]}""");
    Classification outside = connector.classify(call("http_graphql", args("/graphql", "{ a }")), narrow, stage);
    assertThat(outside.ruleId()).isEqualTo("stage.http.url-not-allowed");
    assertThat(outside.reason()).contains("/graphql is outside the allowed paths of shop-api");

    Classification allowlist = connector.classify(call("http_graphql", args("/graphql", "{ a }")), shop,
        policy(Env.STAGE));
    assertThat(allowlist.ruleId()).isEqualTo("stage.http.url-not-allowed");
    assertThat(allowlist.hint()).contains("Policies › stage › HTTP egress");
    assertThat(connector.classify(call("http_graphql", args("/graphql", "{ a }")), shop,
        policy(Env.STAGE, "https://shop.stage.example.invalid/v1/graphql")).kind()).isEqualTo(Classification.Kind.READ);

    ConnectionConfig plain = cfg("internal", Env.DEV, """
        {"baseUrls":["http://shop.internal.test"],"auth":{"type":"none"},"graphqlPaths":["/graphql"]}""");
    assertThat(connector.classify(call("http_graphql", args("/graphql", "{ a }")), plain,
        policy(Env.DEV, "http://shop.internal.test")).ruleId()).isEqualTo("dev.http.plain-http");
  }

  @Test
  void aMalformedDocumentIsDeniedWithTheParsersPlace() {
    Classification c = classify("http_graphql", args("/graphql", "query Orders {\n  orders(first: ) { id }\n}"));
    assertThat(c.ruleId()).isEqualTo("stage.http.invalid-request");
    assertThat(c.reason()).isEqualTo("GraphQL syntax error at line 2, column 17: Expected a value, found \")\".");
    assertThat(classify("http_graphql", args("/graphql", "type Query { a: Int }")).reason())
        .isEqualTo("GraphQL syntax error at line 1, column 1: The document defines a schema (type): a request holds "
            + "only operations and fragments.");
    assertThat(classify("http_graphql", args("/graphql", "{a".repeat(65) + "}".repeat(65))).reason())
        .isEqualTo("GraphQL syntax error at line 1, column 129: The document nests deeper than 64 levels.");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
      "{\"path\":\"/graphql\",\"query\":[\"{ a }\",\"{ b }\"]}"
          + " | Batched documents aren't supported: send one document per call.",
      "{\"path\":\"/graphql\",\"extensions\":{\"persistedQuery\":{\"version\":1,\"sha256Hash\":\"ab\"}}}"
          + " | Give the GraphQL document in query. Persisted queries (a hash without the document) aren't supported.",
      "{\"path\":\"/graphql\",\"query\":\"{ a }\",\"variables\":[{\"a\":1}]}"
          + " | Batched requests aren't supported: variables is one object of the operation's variables, by name.",
      "{\"path\":\"/graphql\",\"query\":\"{ a }\",\"variables\":\"{}\"}"
          + " | variables is an object of the operation's variables, by name.",
      "{\"path\":\"/graphql\",\"query\":42} | query is the GraphQL document, as text.",
      "{\"path\":\"/graphql\",\"query\":\"  \"} | query is the GraphQL document, as text.",
      "{\"query\":\"{ a }\"} | Give the path under the base URL, e.g. /v1/invoices."})
  void batchesPersistedQueriesAndOtherShapesAreRefused(String arguments, String reason) {
    Classification c = classify("http_graphql", arguments);
    assertThat(c.ruleId()).isEqualTo("stage.http.invalid-request");
    assertThat(c.reason()).isEqualTo(reason);
  }

  @Test
  void theDocumentMayHaveTheCallsRequestSizeAndNeverMoreThan256Kb() {
    String big = "{ a(s: \"" + "x".repeat(70 * 1024) + "\") }";
    PolicyView prod = new PolicyView(Env.STAGE, "stage.http", stage.section(),
        Fixtures.limits(256 * 1024, 64 * 1024, Duration.ofSeconds(5)));
    Classification small = connector.classify(call("http_graphql", args("/graphql", big)), shop, prod);
    assertThat(small.ruleId()).isEqualTo("stage.http.body-too-large");
    assertThat(small.reason()).isEqualTo("The GraphQL document has 71,692 bytes; this call reads at most 65,536 "
        + "(64 KB), its request size and never more than 256 KB.");

    PolicyView large = new PolicyView(Env.STAGE, "stage.http", stage.section(),
        Fixtures.limits(1024 * 1024, 1024 * 1024, Duration.ofSeconds(5)));
    String huge = "{ a(s: \"" + "x".repeat(300 * 1024) + "\") }";
    assertThat(connector.classify(call("http_graphql", args("/graphql", huge)), shop, large).reason())
        .contains("this call reads at most 262,144 (256 KB)");
    // Within the document limit, the body as a whole is held to the request size too.
    String escaped = "{ a(s: \"" + "\\\"".repeat(20 * 1024) + "\") }";
    PolicyView tight = new PolicyView(Env.STAGE, "stage.http", stage.section(),
        Fixtures.limits(256 * 1024, 48 * 1024, Duration.ofSeconds(5)));
    assertThat(connector.classify(call("http_graphql", args("/graphql", escaped)), shop, tight).ruleId())
        .isEqualTo("stage.http.body-too-large");
  }

  /** GraphQL over GET to a declared path goes through the tools that judge its document. */
  @Test
  void httpGetRefusesGraphqlParametersOnADeclaredPath() {
    for (String path : new String[] {"/graphql?query={a}", "/graphql?operationName=Orders",
        "/graphql?extensions=%7B%7D", "/GraphQL?Query=x", "/graphql/?variables=%7B%7D", "/graphql;x?query=y"}) {
      Classification c = classify("http_get", "{\"path\":\"" + path + "\"}");
      assertThat(c.ruleId()).as(path).isEqualTo("stage.http.graphql-over-get");
      assertThat(c.hint()).as(path).isEqualTo("Use http_graphql for a query; a mutation goes through "
          + "http_graphql_mutation, which asks first.");
    }
    assertThat(classify("http_get", "{\"path\":\"/graphql\",\"query\":{\"query\":\"{ a }\"}}").ruleId())
        .isEqualTo("stage.http.graphql-over-get");
    // A GET without GraphQL parameters, or to another path, reads as before.
    assertThat(classify("http_get", "{\"path\":\"/graphql\"}").kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify("http_get", "{\"path\":\"/orders?query=open\"}").kind()).isEqualTo(Classification.Kind.READ);
    ConnectionConfig undeclared = cfg("shop-api", Env.STAGE, """
        {"baseUrls":["https://shop.stage.example.invalid/v1"],"auth":{"type":"bearer"}}""");
    assertThat(connector.classify(call("http_get", "{\"path\":\"/graphql?query={a}\"}"), undeclared, stage).kind())
        .isEqualTo(Classification.Kind.READ);
  }

  @Test
  void httpRequestStillAsksForEveryPostToAGraphqlPath() {
    Classification c = classify("http_request", "{\"method\":\"POST\",\"path\":\"/graphql\",\"json\":{\"query\":"
        + "\"{ orders { id } }\"}}");
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
  }
}
