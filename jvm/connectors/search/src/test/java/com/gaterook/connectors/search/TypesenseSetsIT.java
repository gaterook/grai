package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Public tool entry points and restricted credentials against a disposable Typesense v30 server. */
@Tag("search-it")
class TypesenseSetsIT {

  @Test
  void aWorkingDerivedSearchCredentialCannotInspectAServiceWideSet() throws Exception {
    assumeTrue(TestServices.enabled(), "Start the search test services to run the Typesense set test");
    String host = "http://127.0.0.1:" + TestServices.port("GW_TYPESENSE_PORT");
    String admin = TestServices.value("GW_TYPESENSE_API_KEY");
    String index = "gr_scoped_" + UUID.randomUUID().toString().substring(0, 8);
    long id = -1;
    try {
      json(host, admin, "POST", "/collections", "{\"name\":\"" + index + "\",\"fields\":[{\"name\":\"text\",\"type\":\"string\"}]}");
      var parent = json(host, admin, "POST", "/keys", "{\"description\":\"GateRook scoped search test\","
          + "\"actions\":[\"documents:search\"],\"collections\":[\"" + index + "\"]}");
      id = parent.get("id").asLong();
      String key = parent.get("value").asString();
      String parameters = "{\"include_fields\":\"id\"}";
      var mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), mac.getAlgorithm()));
      var base64 = Base64.getEncoder();
      String digest = base64.encodeToString(mac.doFinal(parameters.getBytes(StandardCharsets.UTF_8)));
      String scoped = base64.encodeToString((digest + key.substring(0, 4) + parameters).getBytes(StandardCharsets.UTF_8));
      var found = json(host, scoped, "GET", "/collections/" + index + "/documents/search?q=*&query_by=text", null);
      assertThat(found.path("found").asInt(-1)).isZero();
      var cfg = TestCtx.config("typesense", "{\"url\":\"" + host + "\"}");
      var credentials = new TestSecrets().with(TypesenseBackend.API_KEY, scoped);
      var get = TestCtx.call(SearchTools.GET_SHARED, args("synonyms", index).toString());
      assertThatThrownBy(() -> Connectors.typesense().execute(get, cfg, credentials, TestCtx.of()))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("complete collection inventory");
    } finally {
      if (id >= 0) cleanup(host, admin, "/keys/" + id);
      cleanup(host, admin, "/collections/" + index);
    }
  }

  @Test
  void createReplaceAndDeleteUseAllCurrentBindingsAndRefuseAFilteredProviderKey() throws Exception {
    assumeTrue(TestServices.enabled(), "Start the search test services to run the Typesense set test");
    String host = "http://127.0.0.1:" + TestServices.port("GW_TYPESENSE_PORT");
    String admin = TestServices.value("GW_TYPESENSE_API_KEY");
    String suffix = UUID.randomUUID().toString().substring(0, 8);
    String first = "gr_shared_visible_" + suffix;
    String second = "gr_shared_archive_" + suffix;
    String name = "gr_terms_" + suffix;
    var cfg = TestCtx.config("typesense", "{\"url\":\"" + host + "\"}");
    var onlyFirst = TestCtx.config("typesense", "{\"url\":\"" + host + "\",\"indexes\":[\"" + first + "\"]}");
    var secrets = new TestSecrets().with(TypesenseBackend.API_KEY, admin);
    Connector connector = Connectors.typesense();
    long keyId = -1;
    long writerId = -1;
    long metadataId = -1;
    try {
      for (String index : List.of(first, second)) {
        json(host, admin, "POST", "/collections", "{\"name\":\"" + index + "\",\"fields\":[{\"name\":\"text\",\"type\":\"string\"}]}");
      }
      var partial = json(host, admin, "POST", "/keys", "{\"description\":\"GateRook integration test\",\"actions\":["
          + "\"collections:list\",\"keys:list\",\"documents:search\",\"synonym_sets:*\",\"curation_sets:*\"],\"collections\":[\"" + first + "\"]}");
      keyId = partial.path("id").asLong();
      String restricted = partial.get("value").asString();
      var visible = json(host, restricted, "GET", "/collections", null);
      assertThat(visible.size()).isEqualTo(1);
      assertThat(visible.get(0).get("name").asString()).isEqualTo(first);
      var limited = new TestSecrets().with(TypesenseBackend.API_KEY, restricted);
      var writerKey = json(host, admin, "POST", "/keys", "{\"description\":\"GateRook shared set test\",\"actions\":["
          + "\"collections:list\",\"keys:list\",\"documents:search\",\"synonym_sets:*\",\"curation_sets:*\"],\"collections\":[\"*\"]}");
      writerId = writerKey.get("id").asLong();
      var writer = new TestSecrets().with(TypesenseBackend.API_KEY, writerKey.get("value").asString());
      var metadata = json(host, admin, "POST", "/keys", "{\"description\":\"GateRook metadata-only set test\",\"actions\":["
          + "\"collections:list\",\"keys:list\",\"synonym_sets:*\",\"curation_sets:*\"],\"collections\":[\"*\"]}");
      metadataId = metadata.get("id").asLong();
      String metadataKey = metadata.get("value").asString();
      assertThat(json(host, metadataKey, "GET", "/keys", null).path("keys").isArray()).isTrue();
      assertThat(json(host, metadataKey, "GET", "/collections", null).size()).isGreaterThanOrEqualTo(2);
      var metadataOnly = new TestSecrets().with(TypesenseBackend.API_KEY, metadataKey);
      for (String family : List.of("synonyms", "curation")) {
        String nativeField = family.equals("synonyms") ? "synonym_sets" : "curation_sets";
        JsonNode initial = value(family, "first");
        var create = change(family, name, initial);
        var initialReview = review(connector, cfg, secrets, create);
        assertThat(connector.prepare(create, cfg, limited, TestCtx.of()).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
        assertThatThrownBy(() -> connector.execute(create, cfg, secrets, TestCtx.of().bypass(initialReview.preview().payload())))
            .isInstanceOf(ConnectorException.class);
        var writerReview = review(connector, cfg, writer, create);
        run(connector, cfg, writer, create, writerReview);
        String link = "{\"" + nativeField + "\":[\"" + name + "\"]}";
        json(host, admin, "PATCH", "/collections/" + first, link);
        var get = TestCtx.call(SearchTools.GET_SHARED, args(family, name).toString());
        assertThatThrownBy(() -> connector.execute(get, cfg, metadataOnly, TestCtx.of()))
            .isInstanceOf(ConnectorException.class).hasMessageContaining("documents:search");
        assertThat(connector.prepare(change(family, name, value(family, "refused")), cfg, metadataOnly,
            TestCtx.of()).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
        var found = connector.execute(get, cfg, secrets, TestCtx.of()).structuredContent();
        assertThat(found.toString()).contains(first).contains("first");
        assertThat(connector.execute(get, onlyFirst, writer, TestCtx.of()).structuredContent()).isEqualTo(found);
        var modify = change(family, name, value(family, "updated"));
        var review = review(connector, cfg, secrets, modify);
        json(host, admin, "PATCH", "/collections/" + second, link);
        assertThatThrownBy(() -> connector.execute(get, onlyFirst, writer, TestCtx.of()))
            .isInstanceOf(ConnectorException.class).hasMessageNotContaining(second);
        assertThatThrownBy(() -> run(connector, cfg, secrets, modify, review)).isInstanceOf(ConnectorException.class);
        assertThat(json(host, admin, "GET", "/" + nativeField + "/" + name, null).toString()).contains("first");
        run(connector, cfg, secrets, modify, review(connector, cfg, secrets, modify));
        assertThat(json(host, admin, "GET", "/" + nativeField + "/" + name, null).toString()).contains("updated");
        var delete = change(family, name, null);
        run(connector, cfg, secrets, delete, review(connector, cfg, secrets, delete));
        var dangling = new TypesenseBackend().inspectShared(new Call(cfg, secrets, TestCtx.of()), family, name, false);
        assertThat(dangling.value().isNull()).isTrue();
        assertThat(dangling.indexes()).containsExactlyInAnyOrder(first, second);
      }
    } finally {
      for (String index : List.of(first, second)) cleanup(host, admin, "/collections/" + index);
      for (String resource : List.of("curation_sets", "synonym_sets")) cleanup(host, admin, "/" + resource + "/" + name);
      if (keyId >= 0) cleanup(host, admin, "/keys/" + keyId);
      if (writerId >= 0) cleanup(host, admin, "/keys/" + writerId);
      if (metadataId >= 0) cleanup(host, admin, "/keys/" + metadataId);
    }
  }

  private static PreparedAction review(Connector c, ConnectionConfig cfg, TestSecrets secrets, ToolCall call) throws Exception {
    assertThat(c.classify(call, cfg, TestCtx.policy("typesense")).kind()).isEqualTo(Classification.Kind.MUTATION);
    var review = c.prepare(call, cfg, secrets, TestCtx.of());
    assertThat(review.outcome()).as(review.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    return review;
  }

  private static void run(Connector c, ConnectionConfig cfg, TestSecrets secrets, ToolCall call, PreparedAction approval)
      throws Exception {
    var result = c.execute(call, cfg, secrets, TestCtx.of().approved(approval.preview().payload()));
    assertThat(result.isError()).as(result.content().toString()).isFalse();
  }

  private static ObjectNode args(String family, String name) {
    return TestCtx.JSON.createObjectNode().put("family", family).put("name", name);
  }

  private static ToolCall change(String family, String name, JsonNode value) {
    ObjectNode args = args(family, name).put("action", value == null ? "delete" : "set");
    if (value != null) args.set("value", value);
    return TestCtx.call(SearchTools.CHANGE_SHARED, args.toString());
  }

  private static JsonNode value(String family, String word) {
    ObjectNode value = TestCtx.JSON.createObjectNode();
    var item = value.putArray("items").addObject().put("id", "item");
    if (family.equals("synonyms")) {
      item.putArray("synonyms").add("shoe").add(word);
    } else {
      item.putObject("rule").put("query", word).put("match", "exact");
      item.putArray("includes").addObject().put("id", "featured").put("position", 1);
    }
    return value;
  }

  private static final HttpClient HTTP = HttpClient.newHttpClient();

  private static HttpResponse<String> send(String host, String key, String method, String path, String body) throws Exception {
    var request = HttpRequest.newBuilder(URI.create(host + path)).header("X-TYPESENSE-API-KEY", key)
        .header("Content-Type", "application/json").method(method, body == null ? HttpRequest.BodyPublishers.noBody()
            : HttpRequest.BodyPublishers.ofString(body)).build();
    return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private static JsonNode json(String host, String key, String method, String path, String body) throws Exception {
    var response = send(host, key, method, path, body);
    assertThat(response.statusCode()).as(method + " " + path).isBetween(200, 299);
    return TestCtx.JSON.readTree(response.body());
  }

  private static void cleanup(String host, String key, String path) throws Exception {
    assertThat(send(host, key, "DELETE", path, null).statusCode()).isIn(200, 404);
  }
}
