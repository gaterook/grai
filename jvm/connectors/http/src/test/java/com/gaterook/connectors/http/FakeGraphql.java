package com.gaterook.connectors.http;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A small GraphQL API on this computer, over TLS with a private CA: {@code POST /v1/graphql} answers GraphQL over
 * HTTP with a shop's orders and refunds, keeps the refunds it creates, and answers introspection from a fixed schema.
 * It reads the operation by {@code operationName} and the document's first keyword, as a server picks the operation
 * to run; a request without the token, or not POST JSON, gets GraphQL errors. Every request is recorded.
 */
final class FakeGraphql implements AutoCloseable {

  static final String TOKEN = "tok-graphql-7c1e";
  static final HeldCertificate CA = new HeldCertificate.Builder().certificateAuthority(0)
      .commonName("GateRook test CA").build();
  private static final HeldCertificate LEAF = new HeldCertificate.Builder().commonName("shop.test")
      .addSubjectAlternativeName("shop.test").signedBy(CA).build();

  final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  /** Refunds created, in order. */
  final ArrayNode refunds = JsonNodeFactory.instance.arrayNode();
  final AtomicInteger mutations = new AtomicInteger();
  private final MockWebServer server = new MockWebServer();

  FakeGraphql() throws IOException {
    server.useHttps(new HandshakeCertificates.Builder().heldCertificate(LEAF, CA.certificate()).build()
        .sslSocketFactory());
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        return answer(request);
      }
    });
    server.start(Fixtures.ip("127.0.0.1"), 0);
  }

  int port() {
    return server.getPort();
  }

  /** The connection's base URL. */
  String base() {
    return "https://shop.test:" + port() + "/v1";
  }

  private MockResponse answer(RecordedRequest request) {
    String path = request.getUrl().encodedPath();
    if (path.equals("/v1/moved")) {
      return new MockResponse.Builder().code(307).addHeader("Location", "/v1/graphql").build();
    }
    if (!path.equals("/v1/graphql")) {
      return new MockResponse.Builder().code(404).addHeader("Content-Type", "text/plain").body("not found").build();
    }
    if (!("Bearer " + TOKEN).equals(request.getHeaders().get("Authorization"))) {
      return errors(401, "Not signed in.");
    }
    if (!"POST".equals(request.getMethod())) {
      return errors(405, "GraphQL takes POST here.");
    }
    JsonNode body;
    try {
      body = Fixtures.JSON.readTree(request.getBody().utf8());
    } catch (RuntimeException e) {
      return errors(400, "The body isn't JSON.");
    }
    String query = body.path("query").asString("");
    String operation = body.path("operationName").asString("");
    JsonNode variables = body.path("variables");
    ObjectNode data = JsonNodeFactory.instance.objectNode();
    if (query.contains("__schema")) {
      return ok(Fixtures.tree(SCHEMA));
    }
    if (query.contains("__type")) {
      return variables.path("name").asString("").equals("RefundInput") ? ok(Fixtures.tree(REFUND_INPUT))
          : ok(Fixtures.tree("{\"data\":{\"__type\":null}}"));
    }
    if (operation.equals("CreateRefund") || query.strip().startsWith("mutation")) {
      mutations.incrementAndGet();
      synchronized (refunds) {
        ObjectNode refund = refunds.addObject();
        refund.put("id", "re_" + refunds.size());
        refund.put("order", variables.path("input").path("order").asString(""));
        refund.put("amount", variables.path("input").path("amount").asInt(0));
        data.putObject("createRefund").put("id", refund.path("id").asString()).put("status", "pending");
      }
      return ok(JsonNodeFactory.instance.objectNode().set("data", data));
    }
    if (query.contains("orders")) {
      ArrayNode orders = data.putArray("orders");
      orders.addObject().put("id", "o_1").put("total", 1999);
      orders.addObject().put("id", "o_2").put("total", 4500);
      return ok(JsonNodeFactory.instance.objectNode().set("data", data));
    }
    if (query.contains("refunds")) {
      synchronized (refunds) {
        data.set("refunds", refunds.deepCopy());
      }
      return ok(JsonNodeFactory.instance.objectNode().set("data", data));
    }
    return errors(200, "Cannot query this field on type \"Query\".");
  }

  private static MockResponse ok(JsonNode body) {
    return new MockResponse.Builder().code(200).addHeader("Content-Type", "application/graphql-response+json")
        .body(body.toString()).build();
  }

  private static MockResponse errors(int code, String message) {
    ObjectNode body = JsonNodeFactory.instance.objectNode();
    body.putArray("errors").addObject().put("message", message);
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/graphql-response+json")
        .body(body.toString()).build();
  }

  @Override
  public void close() {
    server.close();
  }

  private static final String SCHEMA = """
      {"data":{"__schema":{
        "queryType":{"name":"Query","fields":[
          {"name":"orders","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"LIST","name":null,
            "ofType":{"kind":"OBJECT","name":"Order","ofType":null}}}},
          {"name":"refunds","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"Refund",
            "ofType":null}}}]},
        "mutationType":{"name":"Mutation","fields":[
          {"name":"createRefund","args":[{"name":"input","defaultValue":null,"type":{"kind":"NON_NULL","name":null,
            "ofType":{"kind":"INPUT_OBJECT","name":"RefundInput","ofType":null}}}],
           "type":{"kind":"OBJECT","name":"Refund","ofType":null}}]},
        "subscriptionType":null,
        "types":[{"name":"Query","kind":"OBJECT"},{"name":"Mutation","kind":"OBJECT"},{"name":"Order","kind":"OBJECT"},
          {"name":"Refund","kind":"OBJECT"},{"name":"RefundInput","kind":"INPUT_OBJECT"},
          {"name":"Boolean","kind":"SCALAR"},{"name":"__Type","kind":"OBJECT"}]}}}""";

  private static final String REFUND_INPUT = """
      {"data":{"__type":{"kind":"INPUT_OBJECT","name":"RefundInput","description":"What to refund.",
        "fields":null,"interfaces":null,"possibleTypes":null,"enumValues":null,
        "inputFields":[
          {"name":"order","description":"The order's id.","defaultValue":null,
           "type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}},
          {"name":"amount","description":null,"defaultValue":"0",
           "type":{"kind":"SCALAR","name":"Int","ofType":null}}]}}}""";
}
