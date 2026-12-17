package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.IOException;
import java.net.InetAddress;
import java.time.Clock;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * {@code logs_fields} and {@code logs_field_values} on OpenSearch and Elasticsearch against MockWebServer: the index
 * patterns of the connection in the path and nowhere else, field types from {@code _field_caps}, values from a
 * {@code terms} aggregation with the range and the scope query as filters, a text field counted by its keyword.
 */
class OpenSearchDiscoveryTest {

  private static final String CAPS = """
      {"fields":{"@timestamp":{"date":{"type":"date","aggregatable":true}},
        "message":{"text":{"type":"text","aggregatable":false}},
        "message.keyword":{"keyword":{"type":"keyword","aggregatable":true}},
        "log.level":{"keyword":{"type":"keyword","aggregatable":true}},
        "log":{"object":{"type":"object","aggregatable":false}},
        "_id":{"_id":{"type":"_id","aggregatable":true}}}}""";

  private final MockWebServer server = new MockWebServer();
  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());
  private final LogsConnector connector = new LogsConnector(cloud, Clock.systemUTC());
  private final TestSecrets secrets = new TestSecrets().with("/auth/secret", "os-pass-cnry");

  @BeforeEach
  void start() throws IOException {
    server.start(InetAddress.getByName("127.0.0.1"), 0);
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  private ConnectionConfig scoped() {
    return Configs.of("search-logs", Env.DEV, """
        {"backend":"opensearch","apiAccess":"logs","url":"http://127.0.0.1:%d","indices":["logs-app-*","logs-web-*"],
         "scopeQuery":"kubernetes.namespace:app","auth":{"mode":"basic","username":"gw_reader"}}"""
        .formatted(server.getPort()), "/auth/secret");
  }

  private ToolResult run(Connector on, ConnectionConfig cfg, String tool, String arguments)
      throws ConnectorException {
    Connector c = on == null ? connector : on;
    var call = Configs.call(tool, arguments);
    Classification decided = c.classify(call, cfg, Configs.policy(Env.DEV, TestCtx.dev()));
    assertThat(decided.kind()).as(decided.reason()).isEqualTo(Classification.Kind.READ);
    return c.execute(call, cfg, secrets, TestCtx.of());
  }

  private RecordedRequest take() throws InterruptedException {
    return server.takeRequest(1, TimeUnit.SECONDS);
  }

  @Test
  void fieldsAreTheMappingsOfTheConnectionsIndexPatterns() throws Exception {
    server.enqueue(json(200, CAPS));

    ToolResult r = OutputSchema.fields(run(null, scoped(), "logs_fields", "{}"));

    RecordedRequest sent = take();
    assertThat(sent.getMethod()).isEqualTo("GET");
    assertThat(sent.getUrl().encodedPath()).isEqualTo("/logs-app-*,logs-web-*/_field_caps");
    assertThat(sent.getUrl().queryParameter("fields")).isEqualTo("*");
    assertThat(sent.getUrl().queryParameter("filter_path")).isEqualTo("fields.*.*.type,fields.*.*.aggregatable");
    JsonNode s = r.structuredContent();
    assertThat(s.path("names").toString()).as("metadata fields and plain objects left out, by name")
        .isEqualTo("[{\"name\":\"@timestamp\",\"kind\":\"field\",\"type\":\"date\",\"aggregatable\":true},"
            + "{\"name\":\"log.level\",\"kind\":\"field\",\"type\":\"keyword\",\"aggregatable\":true},"
            + "{\"name\":\"message\",\"kind\":\"field\",\"type\":\"text\",\"aggregatable\":false},"
            + "{\"name\":\"message.keyword\",\"kind\":\"field\",\"type\":\"keyword\",\"aggregatable\":true}]");
    assertThat(r.content().getFirst().text()).contains("message · text, not aggregatable");
  }

  @Test
  void anIndexPatternOutsideTheConnectionIsDeniedBeforeAnyRequest() {
    var call = Configs.call("logs_fields", "{\"source\":\"secrets-*\"}");
    assertThat(connector.classify(call, scoped(), Configs.policy(Env.DEV, TestCtx.dev())).ruleId())
        .isEqualTo("dev.logs.source_not_allowed");
    assertThat(server.getRequestCount()).isZero();
  }

  @Test
  void valuesAreATermsAggregationInTheRangeWithinTheScopeQuery() throws Exception {
    server.enqueue(json(200, CAPS));
    server.enqueue(json(200, """
        {"timed_out":false,"_shards":{"failed":0},"aggregations":{"values":{"sum_other_doc_count":0,
         "buckets":[{"key":"error","doc_count":12},{"key":"warn","doc_count":3}]}}}"""));

    ToolResult r = OutputSchema.values(run(null, scoped(), "logs_field_values", "{\"field\":\"log.level\","
        + "\"source\":\"logs-web-*\",\"from\":\"2026-11-22T11:00:00Z\",\"to\":\"2026-11-22T12:00:00Z\",\"limit\":5}"));

    RecordedRequest caps = take();
    assertThat(caps.getUrl().encodedPath()).isEqualTo("/logs-web-*/_field_caps");
    assertThat(caps.getUrl().queryParameter("fields")).isEqualTo("log.level,log.level.keyword,@timestamp");
    RecordedRequest search = take();
    assertThat(search.getMethod()).isEqualTo("POST");
    assertThat(search.getUrl().encodedPath()).isEqualTo("/logs-web-*/_search");
    JsonNode body = TestCtx.JSON.readTree(search.getBody().utf8());
    assertThat(body.path("size").asInt()).isZero();
    assertThat(body.at("/aggs/values/terms").toString()).isEqualTo("{\"field\":\"log.level\",\"size\":5}");
    assertThat(body.at("/query/bool/filter/0/range/@timestamp").toString()).isEqualTo("{\"gte\":"
        + "\"2026-11-22T11:00:00Z\",\"lte\":\"2026-11-22T12:00:00Z\",\"format\":\"strict_date_optional_time_nanos\"}");
    assertThat(body.at("/query/bool/filter/1/query_string/query").asString()).isEqualTo("kubernetes.namespace:app");
    assertThat(body.path("timeout").asString()).endsWith("s");
    JsonNode s = r.structuredContent();
    assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"error\",\"count\":12},{\"value\":\"warn\","
        + "\"count\":3}]");
    assertThat(s.path("truncated").asBoolean()).isFalse();
    assertThat(s.path("from").asString()).isEqualTo("2026-11-22T11:00:00Z");
  }

  @Test
  void aTextFieldIsCountedByItsKeywordAndOtherValuesSayThereAreMore() throws Exception {
    server.enqueue(json(200, CAPS));
    server.enqueue(json(200, "{\"aggregations\":{\"values\":{\"sum_other_doc_count\":7,\"buckets\":[{\"key\":"
        + "\"timeout\",\"doc_count\":4}]}}}"));

    JsonNode s = OutputSchema.values(run(null, scoped(), "logs_field_values", "{\"field\":\"message\"}"))
        .structuredContent();

    take();
    JsonNode body = TestCtx.JSON.readTree(take().getBody().utf8());
    assertThat(body.at("/aggs/values/terms/field").asString()).isEqualTo("message.keyword");
    assertThat(s.path("notes").toString()).contains("message is text: its values are counted from message.keyword");
    assertThat(s.path("truncatedReason").asString()).isEqualTo("limit");
  }

  @Test
  void aFieldNoIndexMapsOrNoneCanCountAnswersWithoutASearch() throws Exception {
    server.enqueue(json(200, "{\"fields\":{}}"));
    JsonNode missing = OutputSchema.values(run(null, scoped(), "logs_field_values", "{\"field\":\"trace.id\"}"))
        .structuredContent();
    assertThat(missing.path("values").isEmpty()).isTrue();
    assertThat(missing.path("notes").toString()).contains("maps trace.id");

    server.enqueue(json(200, "{\"fields\":{\"body\":{\"text\":{\"type\":\"text\",\"aggregatable\":false}}}}"));
    JsonNode text = OutputSchema.values(run(null, scoped(), "logs_field_values", "{\"field\":\"body\"}"))
        .structuredContent();
    assertThat(text.path("notes").toString()).contains("can't count values of");
    assertThat(server.getRequestCount()).as("two field lookups, no search").isEqualTo(2);
  }

  @Test
  void anElasticsearchConnectionReadsAnyIndexItsServerUserMayAndNoRangeWithoutATimestamp() throws Exception {
    try (var elastic = new BackendConnector("elasticsearch", cloud)) {
      ConnectionConfig cfg = new ConnectionConfig("c-es", "es", "elasticsearch", Env.DEV, 1, TestCtx.JSON.readTree("""
          {"backend":"elasticsearch","url":"http://127.0.0.1:%d","auth":{"mode":"none"}}""".formatted(
          server.getPort())), Set.of(), null);
      server.enqueue(json(200, "{\"fields\":{\"category\":{\"keyword\":{\"type\":\"keyword\",\"aggregatable\":"
          + "true}}}}"));
      server.enqueue(json(200, "{\"aggregations\":{\"values\":{\"sum_other_doc_count\":0,\"buckets\":[{\"key\":"
          + "\"books\",\"doc_count\":2}]}}}"));

      ToolResult r = OutputSchema.of(elastic.manifest(), "elasticsearch_field_values", run(elastic, cfg,
          "elasticsearch_field_values", "{\"field\":\"category\",\"source\":\"products\"}"));

      assertThat(take().getUrl().encodedPath()).isEqualTo("/products/_field_caps");
      JsonNode body = TestCtx.JSON.readTree(take().getBody().utf8());
      assertThat(body.at("/query/bool/filter").isEmpty()).as("no @timestamp: no range filter").isTrue();
      JsonNode s = r.structuredContent();
      assertThat(s.path("backend").asString()).isEqualTo("elasticsearch");
      assertThat(s.has("from")).isFalse();
      assertThat(s.path("notes").toString()).contains("has no date field @timestamp");
      assertThat(s.path("values").toString()).isEqualTo("[{\"value\":\"books\",\"count\":2}]");
      assertThat(r.content().getFirst().text()).contains("elasticsearch_query").doesNotContain("opensearch");
    }
  }

  @Test
  void theOpenSearchTypeListsAnyIndexPatternItsServerUserMayReadUnderItsOwnNames() throws Exception {
    try (var opensearch = new BackendConnector("opensearch", cloud)) {
      ConnectionConfig cfg = new ConnectionConfig("c-os", "os", "opensearch", Env.DEV, 1, TestCtx.JSON.readTree("""
          {"backend":"opensearch","url":"http://127.0.0.1:%d","auth":{"mode":"none"}}""".formatted(
          server.getPort())), Set.of(), null);
      server.enqueue(json(200, CAPS));

      ToolResult r = OutputSchema.of(opensearch.manifest(), "opensearch_fields", run(opensearch, cfg,
          "opensearch_fields", "{\"source\":\"products,orders-*\",\"match\":\"MESSAGE\"}"));

      assertThat(take().getUrl().encodedPath()).isEqualTo("/products,orders-*/_field_caps");
      assertThat(r.structuredContent().path("names").findValuesAsString("name"))
          .containsExactly("message", "message.keyword");
      assertThat(r.structuredContent().path("notes").toString()).contains("opensearch_field_values counts");
      assertThat(r.content().getFirst().text()).contains("List the values of one with opensearch_field_values; use "
          + "them in the queries of opensearch_query.");
      assertThat(opensearch.supportsTool("elasticsearch_fields", cfg)).isFalse();
    }
  }

  private static MockResponse json(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").body(body).build();
  }
}
