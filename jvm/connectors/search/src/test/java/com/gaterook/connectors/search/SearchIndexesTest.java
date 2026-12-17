package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import mockwebserver3.MockResponse;
import mockwebserver3.RecordedRequest;
import mockwebserver3.SocketEffect;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * search_create_index, search_delete_index and search_update_settings on fakes of the four engines: what classify
 * refuses without I/O (the field vocabulary, each engine's allowlist, keys and credentials in settings), what prepare
 * looks up (a name that is taken, an index that must exist and what it holds, the settings before the change), the
 * exact request an approver sees, and the approved payload as the only thing that runs.
 */
class SearchIndexesTest {

  private record Approved(ActionPreview preview, JsonNode answer, String text) {}

  private static Classification classify(Connector c, ConnectionConfig cfg, String tool, String args) {
    return c.classify(TestCtx.call(tool, args), cfg, TestCtx.policy(cfg.type()));
  }

  private static Approved approve(Connector c, ConnectionConfig cfg, TestSecrets s, String tool, String args)
      throws Exception {
    ToolCall call = TestCtx.call(tool, args);
    Classification cl = c.classify(call, cfg, TestCtx.policy(cfg.type()));
    assertThat(cl.kind()).as(cl.reason()).isEqualTo(Classification.Kind.MUTATION);
    PreparedAction p = c.prepare(call, cfg, s, TestCtx.of());
    assertThat(p.outcome()).as(String.valueOf(p.message())).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().payload()).isNotNull();
    assertThat(p.preview().text()).doesNotContain("key-0001").doesNotContain("note for");
    assertThatThrownBy(() -> c.execute(call, cfg, s, TestCtx.of())).hasMessageContaining("Not approved");
    var result = c.execute(call, cfg, s, TestCtx.of().approved(p.preview().payload()));
    return new Approved(p.preview(), result.structuredContent(), result.content().getFirst().text());
  }

  private static PreparedAction prepare(Connector c, ConnectionConfig cfg, TestSecrets s, String tool, String args)
      throws ConnectorException {
    return c.prepare(TestCtx.call(tool, args), cfg, s, TestCtx.of());
  }

  private static String body(ActionPreview p) {
    return p.text().substring(p.text().indexOf("\n\n") + 2);
  }

  private static Map<String, String> fields(List<ActionPreview.Field> list) {
    Map<String, String> out = new LinkedHashMap<>();
    list.forEach(f -> out.put(f.label(), f.value()));
    return out;
  }

  private static MockResponse task(int code, String body) {
    return FakeServer.json(code, body);
  }

  // ── The tools ───────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void taskStatusVerifiesTheIndexAndReturnsOnlyTheStatus() throws Exception {
    try (FakeServer m = new FakeServer()) {
      m.on("GET /tasks", 200, "{\"results\":[{\"uid\":42,\"indexUid\":\"private\",\"status\":\"failed\"}]}");
      Connector c = Connectors.meilisearch();
      var call = TestCtx.call(SearchTools.TASK, "{\"index\":\"series\",\"task\":42}");
      var cfg = meilisearch(m);
      assertThatThrownBy(() -> c.execute(call, cfg, MEILI_KEY, TestCtx.of())).hasMessageContaining("unavailable");
      assertThat(m.to("GET /tasks").getFirst().getUrl().queryParameter("indexUids")).isEqualTo("series");
      m.on("GET /tasks", 200, "{\"results\":[{\"uid\":42,\"indexUid\":\"series\",\"status\":\"succeeded\","
          + "\"details\":{\"setting\":\"private detail\"}}]}");
      assertThat(c.execute(call, cfg, MEILI_KEY, TestCtx.of()).structuredContent().toString())
          .contains("succeeded").doesNotContain("details");
    }
  }

  @Test
  void algoliaRelevanceBindsOneObjectAndRejectsDriftOrCrossIndexRules() throws Exception {
    try (FakeServer a = new FakeServer()) {
      String route = "/1/indexes/products/synonyms/phones";
      var c = new SearchConnector(new AlgoliaBackend(URI.create(a.url())));
      var cfg = TestCtx.config("algolia", "{\"applicationId\":\"ABCD1234EF\",\"indexes\":[\"products\"]}");
      var key = new TestSecrets().with(AlgoliaBackend.API_KEY, "algolia-key-0001");
      String target = "\"index\":\"products\",\"family\":\"synonyms\",\"objectID\":\"phones\"";
      String args = "{" + target + ",\"action\":\"set\",\"value\":{\"type\":\"synonym\",\"synonyms\":[\"phone\",\"mobile\"]}}";
      a.on("GET /1/indexes/products/settings", 200, "{}")
          .on("GET " + route, 404, "{}").on("PUT " + route, 200, "{\"taskID\":7}")
          .on("GET /1/indexes/products/task/7", 200, "{\"status\":\"published\"}");
      var changed = approve(c, cfg, key, SearchTools.UPDATE_RELEVANCE, args);
      assertThat(changed.answer().get("applied").asBoolean()).isTrue();
      assertThat(a.to("PUT " + route).getFirst().getUrl().queryParameter("forwardToReplicas")).isEqualTo("false");
      assertThat(c.execute(TestCtx.call(SearchTools.TASK, "{\"index\":\"products\",\"task\":7}"), cfg, key,
          TestCtx.of()).structuredContent().path("status").asString()).isEqualTo("published");
      String value = "{\"objectID\":\"phones\",\"type\":\"synonym\",\"synonyms\":[\"phone\",\"mobile\"]}";
      a.on("GET " + route, 200, value);
      assertThat(c.execute(TestCtx.call(SearchTools.GET_RELEVANCE, "{" + target + "}"), cfg, key,
          TestCtx.of()).structuredContent().get("value")).isEqualTo(TestCtx.JSON.readTree(value));
      ToolCall deletion = TestCtx.call(SearchTools.UPDATE_RELEVANCE, "{" + target + ",\"action\":\"delete\"}");
      var prepared = c.prepare(deletion, cfg, key, TestCtx.of());
      assertThat(prepared.preview().fields()).anyMatch(f -> f.value().contains("mobile"));
      int before = a.requests.size();
      assertThatThrownBy(() -> c.execute(deletion, cfg, key, TestCtx.of().bypass(prepared.preview().payload())))
          .hasMessageContaining("person must approve");
      assertThat(a.requests).hasSize(before);
      a.on("GET " + route, 200, value.replace("mobile", "portable"));
      assertThatThrownBy(() -> c.execute(deletion, cfg, key, TestCtx.of().approved(prepared.preview().payload())))
          .hasMessageContaining("changed after approval");
      assertThat(a.to("DELETE " + route)).isEmpty();
      assertThat(classify(c, cfg, SearchTools.UPDATE_RELEVANCE, args.replace("products", "private")).kind())
          .isEqualTo(Classification.Kind.DENY);
      String rule = "{\"index\":\"products\",\"family\":\"rules\",\"objectID\":\"hero\",\"action\":\"set\","
          + "\"value\":{\"conditions\":[{\"anchoring\":\"is\",\"pattern\":\"phone\"}],"
          + "\"consequence\":{\"promote\":[{\"objectID\":\"p1\",\"position\":0}]}}}";
      assertThat(classify(c, cfg, SearchTools.UPDATE_RELEVANCE, rule).kind()).isEqualTo(Classification.Kind.MUTATION);
      assertThat(classify(c, cfg, SearchTools.UPDATE_RELEVANCE, rule.replace("\"promote\"", "\"params\"")).kind())
          .isEqualTo(Classification.Kind.DENY);
    }
  }

  @Test
  void everyEnginePublishesTheSameChangeToolsWithANoteAndApprovalByDefault() throws Exception {
    List<ToolDefinition> first = null;
    for (Connector c : Connectors.searchEngines()) {
      try (c) {
        var optional = switch (c.manifest().id()) {
          case "algolia" -> List.of(SearchTools.TASK, SearchTools.GET_RELEVANCE, SearchTools.UPDATE_RELEVANCE);
          case "meilisearch" -> List.of(SearchTools.TASK);
          case "typesense", "azure-ai-search" -> List.of(SearchTools.GET_SHARED, SearchTools.CHANGE_SHARED);
          default -> List.<String>of();
        };
        var all = c.manifest().tools();
        assertThat(all.subList(9, all.size())).extracting(ToolDefinition::name).containsExactlyElementsOf(optional);
        List<ToolDefinition> tools = all.subList(0, 9);
        assertThat(tools).extracting(ToolDefinition::name).containsExactly(SearchTools.LIST, SearchTools.DESCRIBE,
            SearchTools.QUERY, SearchTools.GET, SearchTools.INDEX, SearchTools.DELETE, SearchTools.CREATE,
            SearchTools.DROP, SearchTools.SETTINGS);
        if (first == null) {
          first = tools;
        }
        assertThat(tools).as(c.manifest().id()).isEqualTo(first);
        assertThat(c.manifest().description()).as(c.manifest().id()).contains("wait for approval").endsWith(".");
      }
    }
    Map<String, Boolean> destructive = new LinkedHashMap<>();
    for (ToolDefinition t : first) {
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("search_");
      assertThat(t.inputSchema().has("oneOf")).as(t.name()).isFalse();
      if (t.nature() == ToolDefinition.Nature.MUTATION) {
        assertThat(t.defaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
        assertThat(t.prodDefaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
        assertThat(t.outputSchema()).isNull();
        assertThat(t.inputSchema().at("/properties/note").toString()).as(t.name()).isEqualTo("{\"type\":\"string\","
            + "\"maxLength\":500,\"description\":\"Why you need this change. Shown to the approver as unverified.\"}");
        destructive.put(t.name(), t.annotations().destructiveHint());
      }
    }
    assertThat(destructive).containsExactly(Map.entry(SearchTools.INDEX, false), Map.entry(SearchTools.DELETE, true),
        Map.entry(SearchTools.CREATE, false), Map.entry(SearchTools.DROP, true), Map.entry(SearchTools.SETTINGS,
            false));
  }

  @Test
  void classifyReadsTheFieldsAndTheSettingsWithoutIo() {
    ConnectionConfig ts = TestCtx.config("typesense", "{\"url\": \"https://t.example.com\", \"indexes\": [\"lib_*\"]}");
    Connector typesense = Connectors.typesense();
    Classification created = classify(typesense, ts, SearchTools.CREATE, "{\"index\": \"lib_books\", \"fields\": "
        + "[{\"name\": \"title\", \"type\": \"string\"}, {\"name\": \"year\", \"type\": \"integer\", \"sort\": true}], "
        + "\"note\": \"a test\"}");
    assertThat(created.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(created.reason()).isEqualTo("Creates collection lib_books with 2 fields");
    assertThat(classify(typesense, ts, SearchTools.DROP, "{\"index\": \"lib_books\"}").reason())
        .isEqualTo("Deletes collection lib_books with every document");
    assertThat(classify(typesense, ts, SearchTools.SETTINGS, "{\"index\": \"lib_books\", \"settings\": {\"fields\": "
        + "[{\"name\": \"year\", \"drop\": true}]}}").reason()).isEqualTo("Changes fields of lib_books");

    String text = "{\"name\": \"title\", \"type\": \"string\"}";
    for (String[] bad : new String[][] {
        {SearchTools.CREATE, "{\"index\": \"payroll\", \"fields\": [" + text + "]}", "dev.typesense.not-listed"},
        {SearchTools.DROP, "{\"index\": \"payroll\"}", "dev.typesense.not-listed"},
        {SearchTools.SETTINGS, "{\"index\": \"payroll\", \"settings\": {\"fields\": [" + text + "]}}",
            "dev.typesense.not-listed"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\"}", "dev.typesense.unsupported"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"primaryKey\": \"sku\", \"fields\": [" + text + "]}",
            "dev.typesense.unsupported"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [{\"name\": \"at\", \"type\": \"date\"}]}",
            "dev.typesense.unsupported"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [{\"name\": \"n\", \"type\": \"integer\", "
            + "\"search\": true}]}", "dev.typesense.bad-argument"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [{\"name\": \"t\", \"type\": \"string[]\", "
            + "\"sort\": true}]}", "dev.typesense.bad-argument"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [" + text + ", " + text + "]}",
            "dev.typesense.bad-argument"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [{\"name\": \"g\", \"type\": \"geopoint\"}]}",
            "dev.typesense.bad-argument"},
        {SearchTools.CREATE, "{\"index\": \"lib_x\", \"fields\": [{\"name\": \"g\", \"type\": \"string\", "
            + "\"infix\": true}]}", "dev.typesense.bad-argument"},
        {SearchTools.SETTINGS, "{\"index\": \"lib_x\", \"settings\": {}}", "dev.typesense.bad-argument"},
        {SearchTools.SETTINGS, "{\"index\": \"lib_x\", \"settings\": {\"default_sorting_field\": \"year\"}}",
            "dev.typesense.bad-setting"},
        {SearchTools.SETTINGS, "{\"index\": \"lib_x\", \"settings\": {\"fields\": [{\"name\": \"year\", \"drop\": "
            + "false}]}}", "dev.typesense.bad-setting"},
        {SearchTools.SETTINGS, "{\"index\": \"lib_x\", \"settings\": {\"fields\": [{\"name\": \"at\", \"type\": "
            + "\"date\"}]}}", "dev.typesense.bad-setting"}}) {
      Classification cl = classify(typesense, ts, bad[0], bad[1]);
      assertThat(cl.kind()).as(bad[1]).isEqualTo(Classification.Kind.DENY);
      assertThat(cl.ruleId()).as(bad[1]).isEqualTo(bad[2]);
    }
    assertThat(classify(typesense, ts, SearchTools.CREATE, "{\"index\": \"lib_x\"}").reason())
        .contains("needs the collection's fields");
    String big = "{\"index\": \"lib_x\", \"settings\": {\"fields\": [{\"name\": \"" + "x".repeat(70_000) + "\", "
        + "\"drop\": true}]}}";
    assertThat(classify(typesense, ts, SearchTools.SETTINGS, big).ruleId()).isEqualTo("dev.typesense.too-large");

    ConnectionConfig meili = TestCtx.config("meilisearch", "{\"url\": \"https://m.example.com\", \"auth\": "
        + "{\"method\": \"apiKey\"}}");
    Connector meilisearch = Connectors.meilisearch();
    assertThat(classify(meilisearch, meili, SearchTools.CREATE, "{\"index\": \"movies\", \"fields\": [" + text
        + "]}").reason()).contains("no schema").contains(SearchTools.SETTINGS);
    assertThat(classify(meilisearch, meili, SearchTools.CREATE, "{\"index\": \"movies\", \"primaryKey\": \"sku\"}")
        .reason()).isEqualTo("Creates index movies");
    for (String settings : List.of("{\"foreignKeys\": []}", "{\"chat\": {}}", "{\"embedders\": {\"oa\": {\"source\": "
        + "\"openAi\", \"apiKey\": \"sk-x\"}}}", "{\"embedders\": {\"r\": {\"source\": \"rest\", \"url\": "
        + "\"https://embed.example.com\"}}}", "{\"embedders\": {\"c\": {\"source\": \"composite\", "
        + "\"searchEmbedder\": {\"source\": \"rest\", \"headers\": {\"Authorization\": \"x\"}}}}}")) {
      Classification cl = classify(meilisearch, meili, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + settings + "}");
      assertThat(cl.ruleId()).as(settings).isEqualTo("dev.meilisearch.bad-setting");
    }
    assertThat(classify(meilisearch, meili, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
        + "{\"embedders\": {\"oa\": {\"source\": \"openAi\", \"apiKey\": \"sk-x\"}}}}").reason())
        .contains("has an apiKey").contains("in Meilisearch itself").doesNotContain("sk-x");
    assertThat(classify(meilisearch, meili, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
        + "{\"embedders\": {\"own\": {\"source\": \"userProvided\", \"dimensions\": 3}, \"old\": null}}}").kind())
        .isEqualTo(Classification.Kind.MUTATION);

    ConnectionConfig algolia = TestCtx.config("algolia", "{\"applicationId\": \"ABCD1234EF\"}");
    Connector alg = Connectors.algolia();
    Classification replicas = classify(alg, algolia, SearchTools.SETTINGS, "{\"index\": \"products\", \"settings\": "
        + "{\"replicas\": [\"products_asc\"]}}");
    assertThat(replicas.ruleId()).isEqualTo("dev.algolia.bad-setting");
    assertThat(replicas.reason()).contains("create and link indices");
    assertThat(classify(alg, algolia, SearchTools.SETTINGS, "{\"index\": \"products\", \"settings\": {\"mode\": "
        + "\"neuralSearch\"}}").ruleId()).isEqualTo("dev.algolia.bad-setting");
    assertThat(classify(alg, algolia, SearchTools.CREATE, "{\"index\": \"products\", \"fields\": [{\"name\": "
        + "\"price\", \"type\": \"number\", \"sort\": true}]}").reason()).contains("replica indices");
    assertThat(classify(alg, algolia, SearchTools.CREATE, "{\"index\": \"products\", \"primaryKey\": \"id\"}")
        .reason()).contains("objectID");

    ConnectionConfig azure = TestCtx.config("azure-ai-search", "{\"endpoint\": \"https://contoso.search.windows"
        + ".net\"}");
    Connector az = Connectors.azureAiSearch();
    assertThat(classify(az, azure, SearchTools.CREATE, "{\"index\": \"hotels\", \"primaryKey\": \"hotelId\", "
        + "\"fields\": [{\"name\": \"hotelId\", \"type\": \"integer\"}]}").reason()).contains("is a string");
    Classification nested = classify(az, azure, SearchTools.CREATE, "{\"index\": \"hotels\", \"fields\": "
        + "[{\"name\": \"address/city\", \"type\": \"string\"}]}");
    assertThat(nested.ruleId()).isEqualTo("dev.azure-ai-search.bad-argument");
    assertThat(nested.reason()).contains("a name of its own").doesNotContain("complex fields");
    Classification scoring = classify(az, azure, SearchTools.SETTINGS, "{\"index\": \"hotels\", \"settings\": "
        + "{\"scoringProfiles\": []}}");
    assertThat(scoring.ruleId()).isEqualTo("dev.azure-ai-search.bad-setting");
    assertThat(scoring.reason()).contains("only adds fields");
  }

  // ── Meilisearch ─────────────────────────────────────────────────────────────────────────────────────────────

  private static ConnectionConfig meilisearch(FakeServer m) {
    return TestCtx.config("meilisearch", "{\"url\": \"" + m.url() + "\", \"auth\": {\"method\": \"apiKey\"}, "
        + "\"indexes\": [\"movies\", \"series\"]}");
  }

  private static final TestSecrets MEILI_KEY = new TestSecrets().with(MeilisearchBackend.API_KEY,
      "meili-key-0001");

  @Test
  void meilisearchCreatesAndDeletesIndexesThroughTasks() throws Exception {
    try (FakeServer m = new FakeServer()) {
      m.on("GET /indexes/movies", 200, "{\"uid\": \"movies\", \"primaryKey\": \"id\"}")
          .on("GET /indexes/movies/stats", 200, "{\"numberOfDocuments\": 3, \"isIndexing\": false}")
          .on("POST /indexes", 202, "{\"taskUid\": 5, \"status\": \"enqueued\", \"type\": \"indexCreation\"}")
          .on("DELETE /indexes/movies", 202, "{\"taskUid\": 6, \"status\": \"enqueued\", \"type\": "
              + "\"indexDeletion\"}")
          .on("GET /tasks/5", 200, "{\"uid\": 5, \"status\": \"succeeded\", \"details\": {\"primaryKey\": \"sid\"}}")
          .on("GET /tasks/6", 200, "{\"uid\": 6, \"status\": \"succeeded\", \"details\": {\"deletedDocuments\": 3}}");
      Connector c = Connectors.meilisearch();
      ConnectionConfig cfg = meilisearch(m);

      Approved created = approve(c, cfg, MEILI_KEY, SearchTools.CREATE, "{\"index\": \"series\", \"primaryKey\": "
          + "\"sid\", \"note\": \"note for the test\"}");
      assertThat(created.preview().text()).isEqualTo("POST " + m.url() + "/indexes\nAuthorization: Bearer ‹secret›\n\n"
          + "{\"uid\":\"series\",\"primaryKey\":\"sid\"}");
      assertThat(fields(created.preview().fields())).containsEntry("Index", "series").containsEntry("Id field", "sid");
      assertThat(created.answer().path("applied").asBoolean()).isTrue();
      assertThat(created.answer().path("task").asLong()).isEqualTo(5);
      assertThat(created.text()).isEqualTo("Created index series.");
      assertThat(m.to("GET /indexes/series")).hasSize(1);

      PreparedAction taken = prepare(c, cfg, MEILI_KEY, SearchTools.CREATE, "{\"index\": \"movies\"}");
      assertThat(taken.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(taken.message()).contains("movies already exists").contains(SearchTools.DROP);

      Approved dropped = approve(c, cfg, MEILI_KEY, SearchTools.DROP, "{\"index\": \"movies\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + m.url() + "/indexes/movies\nAuthorization: Bearer "
          + "‹secret›\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Documents", "3");
      assertThat(dropped.preview().warnings()).anySatisfy(w -> assertThat(w).contains("(3)")
          .contains("can't be undone"));
      assertThat(dropped.answer().path("details").path("deletedDocuments").asInt()).isEqualTo(3);
      assertThat(dropped.text()).isEqualTo("Deleted index movies with its documents.");

      PreparedAction missing = prepare(c, cfg, MEILI_KEY, SearchTools.DROP, "{\"index\": \"series\"}");
      assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(missing.message()).contains("series doesn't exist");
    }
  }

  @Test
  void meilisearchShowsEachSettingBeforeAndAfterAndAsksNothingForNoChange() throws Exception {
    try (FakeServer m = new FakeServer()) {
      m.on("GET /indexes/movies/settings", 200, "{\"filterableAttributes\": [], \"sortableAttributes\": [], "
              + "\"rankingRules\": [\"words\", \"typo\"], \"typoTolerance\": {\"enabled\": true, "
              + "\"minWordSizeForTypos\": {\"oneTypo\": 5, \"twoTypos\": 9}}, \"embedders\": {}}")
          .on("PATCH /indexes/movies/settings", 202, "{\"taskUid\": 7, \"status\": \"enqueued\"}")
          .on("GET /tasks/7", 200, "{\"uid\": 7, \"status\": \"succeeded\"}");
      Connector c = Connectors.meilisearch();
      ConnectionConfig cfg = meilisearch(m);
      Approved changed = approve(c, cfg, MEILI_KEY, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + "{\"filterableAttributes\": [\"genre\", \"year\"], \"typoTolerance\": {\"minWordSizeForTypos\": "
          + "{\"oneTypo\": 4}}, \"rankingRules\": [\"words\", \"typo\"]}}");
      assertThat(changed.preview().text()).isEqualTo("PATCH " + m.url() + "/indexes/movies/settings\nAuthorization: "
          + "Bearer ‹secret›\n\n{\"filterableAttributes\":[\"genre\",\"year\"],\"typoTolerance\":"
          + "{\"minWordSizeForTypos\":{\"oneTypo\":4}},\"rankingRules\":[\"words\",\"typo\"]}");
      assertThat(fields(changed.preview().fields()).get("Changes")).isEqualTo("filterableAttributes: [] → "
          + "[\"genre\",\"year\"]\ntypoTolerance: {\"enabled\":true,\"minWordSizeForTypos\":{\"oneTypo\":5,"
          + "\"twoTypos\":9}} → {\"minWordSizeForTypos\":{\"oneTypo\":4}} (keys left out keep their values)");
      assertThat(fields(changed.preview().impact()).get("Changes")).startsWith("2 settings of movies on ");
      assertThat(changed.answer().path("updated").toString()).isEqualTo("[\"filterableAttributes\","
          + "\"typoTolerance\",\"rankingRules\"]");
      assertThat(changed.answer().path("applied").asBoolean()).isTrue();
      assertThat(FakeServer.body(m.to("PATCH /indexes/movies/settings").getLast())).isEqualTo(body(changed.preview()));

      // What the settings hold already needs no approval; a nested value already in place neither.
      for (String same : List.of("{\"rankingRules\": [\"words\", \"typo\"]}", "{\"typoTolerance\": "
          + "{\"minWordSizeForTypos\": {\"twoTypos\": 9}}}")) {
        PreparedAction none = prepare(c, cfg, MEILI_KEY, SearchTools.SETTINGS, "{\"index\": \"movies\", "
            + "\"settings\": " + same + "}");
        assertThat(none.outcome()).as(same).isEqualTo(PreparedAction.Outcome.NO_CHANGE);
      }
      assertThat(m.to("PATCH /indexes/movies/settings")).hasSize(1);

      // A missing index isn't made from its settings.
      PreparedAction missing = prepare(c, cfg, MEILI_KEY, SearchTools.SETTINGS, "{\"index\": \"series\", "
          + "\"settings\": {\"sortableAttributes\": [\"year\"]}}");
      assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(missing.message()).contains("series doesn't exist").contains(SearchTools.CREATE);
    }
  }

  @Test
  void aMeilisearchTaskThatFailsChangedNothing() throws Exception {
    try (FakeServer m = new FakeServer()) {
      m.on("GET /indexes/movies/settings", 200, "{\"searchableAttributes\": [\"*\"]}")
          .on("PATCH /indexes/movies/settings", 202, "{\"taskUid\": 8, \"status\": \"enqueued\"}")
          .on("GET /tasks/8", 200, "{\"uid\": 8, \"status\": \"failed\", \"error\": {\"message\": \"Invalid value "
              + "at `.searchableAttributes`\"}}");
      Connector c = Connectors.meilisearch();
      ConnectionConfig cfg = meilisearch(m);
      ToolCall call = TestCtx.call(SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + "{\"searchableAttributes\": [\"title\"]}}");
      JsonNode payload = c.prepare(call, cfg, MEILI_KEY, TestCtx.of()).preview().payload();
      assertThatThrownBy(() -> c.execute(call, cfg, MEILI_KEY, TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.BAD_INPUT))
          .hasMessageContaining("task 8 failed, so nothing changed").hasMessageContaining("Invalid value");
    }
  }

  // ── Typesense ───────────────────────────────────────────────────────────────────────────────────────────────

  private static ConnectionConfig typesense(FakeServer t) {
    return TestCtx.config("typesense", "{\"url\": \"" + t.url() + "\", \"indexes\": [\"movies\", \"books\"]}");
  }

  private static final TestSecrets TS_KEY = new TestSecrets().with(TypesenseBackend.API_KEY, "ts-key-0001");

  @Test
  void typesenseCreatesACollectionFromTheFieldsAndDeletesOne() throws Exception {
    try (FakeServer t = new FakeServer()) {
      t.on("POST /collections", 201, "{\"name\": \"books\", \"num_documents\": 0, \"fields\": [{}, {}, {}, {}]}")
          .on("GET /collections/movies", 200, "{\"name\": \"movies\", \"num_documents\": 4, \"fields\": []}")
          .on("DELETE /collections/movies", 200, "{\"name\": \"movies\", \"num_documents\": 4}");
      Connector c = Connectors.typesense();
      ConnectionConfig cfg = typesense(t);
      Approved created = approve(c, cfg, TS_KEY, SearchTools.CREATE, "{\"index\": \"books\", \"fields\": [{\"name\": "
          + "\"title\", \"type\": \"string\"}, {\"name\": \"genre\", \"type\": \"string\", \"facet\": true}, "
          + "{\"name\": \"year\", \"type\": \"integer\", \"sort\": true, \"filter\": true}, {\"name\": \"tags\", "
          + "\"type\": \"string[]\", \"optional\": true}]}");
      assertThat(created.preview().text()).isEqualTo("POST " + t.url() + "/collections\nX-TYPESENSE-API-KEY: "
          + "‹secret›\n\n{\"name\":\"books\",\"fields\":[{\"name\":\"title\",\"type\":\"string\"},{\"name\":"
          + "\"genre\",\"type\":\"string\",\"facet\":true},{\"name\":\"year\",\"type\":\"int64\",\"sort\":true},"
          + "{\"name\":\"tags\",\"type\":\"string[]\",\"optional\":true}]}");
      assertThat(fields(created.preview().fields())).containsEntry("Collection", "books").containsEntry("Id field",
          "id").containsEntry("4 fields", "title: string, searched\ngenre: string, searched, faceted\nyear: integer, "
          + "filtered, sorted\ntags: string[], searched, optional");
      assertThat(created.answer().path("created").asBoolean()).isTrue();
      assertThat(created.text()).isEqualTo("Created collection books.");

      Approved dropped = approve(c, cfg, TS_KEY, SearchTools.DROP, "{\"index\": \"movies\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + t.url() + "/collections/movies\nX-TYPESENSE-API-KEY: "
          + "‹secret›\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Documents", "4");
      assertThat(dropped.answer().path("documents").asInt()).isEqualTo(4);
    }
  }

  @Test
  void typesenseAddsAndDropsFieldsThatAreNewOrThere() throws Exception {
    try (FakeServer t = new FakeServer()) {
      t.on("GET /collections/movies", 200, "{\"name\": \"movies\", \"num_documents\": 4, \"fields\": [{\"name\": "
              + "\"title\", \"type\": \"string\"}, {\"name\": \"rating\", \"type\": \"int32\", \"sort\": true}]}")
          .on("PATCH /collections/movies", 200, "{\"fields\": []}");
      Connector c = Connectors.typesense();
      ConnectionConfig cfg = typesense(t);
      Approved changed = approve(c, cfg, TS_KEY, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + "{\"fields\": [{\"name\": \"lang\", \"type\": \"string\", \"facet\": true, \"optional\": true}, {\"name\": "
          + "\"rating\", \"type\": \"number\", \"sort\": true, \"optional\": true}, {\"name\": \"rating\", \"drop\": "
          + "true}]}}");
      // Drops go first: Typesense changes a field by dropping it and adding it again.
      assertThat(changed.preview().text()).isEqualTo("PATCH " + t.url() + "/collections/movies\nX-TYPESENSE-API-KEY: "
          + "‹secret›\n\n{\"fields\":[{\"name\":\"rating\",\"drop\":true},{\"name\":\"lang\",\"type\":\"string\","
          + "\"facet\":true,\"optional\":true},{\"name\":\"rating\",\"type\":\"float\",\"sort\":true,\"optional\":"
          + "true}]}");
      assertThat(fields(changed.preview().fields()).get("Changes")).isEqualTo("+ lang: string, faceted, optional\n"
          + "~ rating: int32, sorted → rating: float, sorted, optional");
      assertThat(fields(changed.preview().impact()).get("Changes")).startsWith("2 fields of movies on ");
      assertThat(changed.answer().path("added").toString()).isEqualTo("[\"lang\",\"rating\"]");
      assertThat(changed.answer().path("dropped").toString()).isEqualTo("[\"rating\"]");

      PreparedAction existing = prepare(c, cfg, TS_KEY, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + "{\"fields\": [{\"name\": \"title\", \"type\": \"string\"}]}}");
      assertThat(existing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(existing.message()).contains("already has a field title");
      PreparedAction absent = prepare(c, cfg, TS_KEY, SearchTools.SETTINGS, "{\"index\": \"movies\", \"settings\": "
          + "{\"fields\": [{\"name\": \"nope\", \"drop\": true}]}}");
      assertThat(absent.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(absent.message()).contains("has no field nope");
      assertThat(t.to("PATCH /collections/movies")).hasSize(1);
    }
  }

  @Test
  void theApprovedIndexChangeIsTheOnlyThingThatRuns() throws Exception {
    try (FakeServer t = new FakeServer()) {
      t.on("POST /collections", r -> new MockResponse.Builder()
          .onResponseStart(SocketEffect.ShutdownConnection.INSTANCE).build());
      Connector c = Connectors.typesense();
      ConnectionConfig cfg = typesense(t);
      ToolCall create = TestCtx.call(SearchTools.CREATE, "{\"index\": \"books\", \"fields\": [{\"name\": \"title\", "
          + "\"type\": \"string\"}]}");
      ObjectNode payload = (ObjectNode) c.prepare(create, cfg, TS_KEY, TestCtx.of()).preview().payload();
      assertThat(payload.at("/spec/fields/0").toString()).isEqualTo("{\"name\":\"title\",\"type\":\"string\","
          + "\"search\":true,\"filter\":false,\"facet\":false,\"sort\":false,\"optional\":false}");

      ToolCall drop = TestCtx.call(SearchTools.DROP, "{\"index\": \"books\"}");
      assertThatThrownBy(() -> c.execute(drop, cfg, TS_KEY, TestCtx.of().approved(payload)))
          .hasMessageContaining("another change");
      ObjectNode unlisted = payload.deepCopy().put("target", "payroll");
      assertThatThrownBy(() -> c.execute(create, cfg, TS_KEY, TestCtx.of().approved(unlisted)))
          .hasMessageContaining("isn't one of the indexes");
      ObjectNode dated = payload.deepCopy();
      ((ObjectNode) dated.at("/spec/fields/0")).put("type", "date");
      assertThatThrownBy(() -> c.execute(create, cfg, TS_KEY, TestCtx.of().approved(dated)))
          .hasMessageContaining("can't run here");
      assertThat(t.to("POST /collections")).isEmpty();

      assertThatThrownBy(() -> c.execute(create, cfg, TS_KEY, TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
      assertThat(t.to("POST /collections")).hasSize(1);
    }
  }

  // ── Algolia ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void algoliaCreatesAnIndexByItsSettingsAndRefusesToDeleteAReplica() throws Exception {
    try (FakeServer a = new FakeServer()) {
      a.on("GET /1/indexes/products_v2/settings", 404, "{\"message\": \"Index does not exist\", \"status\": 404}")
          .on("PUT /1/indexes/products_v2/settings", 200, "{\"taskID\": 11, \"updatedAt\": \"2026-11-21T00:00:00Z\"}")
          .on("GET /1/indexes/products_v2/task/11", 200, "{\"status\": \"published\"}")
          .on("GET /1/indexes/products/settings", 200, "{\"replicas\": [\"products_price_asc\"], "
              + "\"attributesForFaceting\": [\"brand\"], \"customRanking\": []}")
          .on("POST /1/indexes/products/query", 200, "{\"hits\": [], \"nbHits\": 41}")
          .on("DELETE /1/indexes/products", 200, "{\"taskID\": 12, \"deletedAt\": \"2026-11-21T00:00:00Z\"}")
          .on("GET /1/indexes/products_price_asc/settings", 200, "{\"primary\": \"products\"}")
          .on("PUT /1/indexes/products/settings", 200, "{\"taskID\": 13, \"updatedAt\": \"2026-11-21T00:00:00Z\"}")
          .on("GET /1/indexes/products/task/13", 200, "{\"status\": \"published\"}");
      Connector c = new SearchConnector(new AlgoliaBackend(URI.create(a.url())));
      ConnectionConfig cfg = TestCtx.config("algolia", "{\"applicationId\": \"ABCD1234EF\", \"indexes\": "
          + "[\"products*\"]}");
      TestSecrets key = new TestSecrets().with(AlgoliaBackend.API_KEY, "algolia-key-0001");

      Approved created = approve(c, cfg, key, SearchTools.CREATE, "{\"index\": \"products_v2\", \"fields\": "
          + "[{\"name\": \"name\", \"type\": \"string\"}, {\"name\": \"brand\", \"type\": \"string\", \"facet\": true, "
          + "\"search\": false}, {\"name\": \"price\", \"type\": \"number\", \"filter\": true}, {\"name\": "
          + "\"inStock\", \"type\": \"boolean\", \"filter\": true}, {\"name\": \"tags\", \"type\": \"string[]\"}]}");
      String auth = "X-Algolia-Application-Id: ABCD1234EF\nX-Algolia-API-Key: ‹secret›\n";
      assertThat(created.preview().text()).isEqualTo("PUT " + a.url() + "/1/indexes/products_v2/settings\n" + auth
          + "\n{\"searchableAttributes\":[\"name\",\"tags\"],\"attributesForFaceting\":[\"brand\","
          + "\"filterOnly(inStock)\"]}");
      assertThat(fields(created.preview().fields())).containsEntry("Id field", "objectID")
          .hasEntrySatisfying("How", how -> assertThat(how).contains("no call that makes an empty index"));
      assertThat(created.answer().path("applied").asBoolean()).isTrue();

      Approved dropped = approve(c, cfg, key, SearchTools.DROP, "{\"index\": \"products\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + a.url() + "/1/indexes/products\n" + auth);
      assertThat(fields(dropped.preview().fields())).containsEntry("Documents", "41");
      assertThat(dropped.preview().warnings()).anySatisfy(w -> assertThat(w).contains("products_price_asc")
          .contains("indices of their own"));
      // The deleted index's task isn't readable any more: the answer says so rather than guess.
      assertThat(dropped.answer().path("note").asString()).contains("task 12");

      PreparedAction replica = prepare(c, cfg, key, SearchTools.DROP, "{\"index\": \"products_price_asc\"}");
      assertThat(replica.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(replica.message()).contains("is a replica of products");

      Approved changed = approve(c, cfg, key, SearchTools.SETTINGS, "{\"index\": \"products\", \"settings\": "
          + "{\"attributesForFaceting\": [\"brand\", \"color\"], \"customRanking\": [\"desc(popularity)\"]}}");
      assertThat(changed.preview().text()).isEqualTo("PUT " + a.url() + "/1/indexes/products/settings\n" + auth
          + "\n{\"attributesForFaceting\":[\"brand\",\"color\"],\"customRanking\":[\"desc(popularity)\"]}");
      assertThat(fields(changed.preview().fields()).get("Changes")).isEqualTo("attributesForFaceting: [\"brand\"] → "
          + "[\"brand\",\"color\"]\ncustomRanking: [] → [\"desc(popularity)\"]");
      assertThat(changed.answer().path("applied").asBoolean()).isTrue();
      assertThat(a.to("PUT /1/indexes/products/settings").getLast().getHeaders().get("X-Algolia-API-Key"))
          .isEqualTo("algolia-key-0001");

      // Replicas can't be smuggled into an approved payload either.
      ToolCall settings = TestCtx.call(SearchTools.SETTINGS, "{\"index\": \"products\", \"settings\": "
          + "{\"customRanking\": []}}");
      ObjectNode payload = (ObjectNode) changed.preview().payload().deepCopy();
      ((ObjectNode) payload.at("/spec/settings")).putArray("replicas").add("products_new");
      assertThatThrownBy(() -> c.execute(settings, cfg, key, TestCtx.of().approved(payload)))
          .hasMessageContaining("can't run here");
      assertThat(a.to("PUT /1/indexes/products/settings")).hasSize(1);
    }
  }

  // ── Azure AI Search ─────────────────────────────────────────────────────────────────────────────────────────

  private static final String DEFINITION = "{\"@odata.context\": \"https://contoso.search.windows.net/$metadata#"
      + "indexes/$entity\", \"@odata.etag\": \"\\\"0x8D1\\\"\", \"name\": \"hotels\", \"fields\": [{\"name\": "
      + "\"hotelId\", \"type\": \"Edm.String\", \"key\": true}, {\"name\": \"name\", \"type\": \"Edm.String\", "
      + "\"searchable\": true}], \"scoringProfiles\": [], \"vectorSearch\": null}";

  private static ConnectionConfig azure() {
    return TestCtx.config("azure-ai-search", "{\"endpoint\": \"https://contoso.search.windows.net\", \"indexes\": "
        + "[\"hotels\", \"suites\", \"vectors\"]}");
  }

  private static final TestSecrets ADMIN = new TestSecrets().with(AzureSearchBackend.API_KEY, "admin-key-0001");

  @Test
  void azureCreatesAnIndexWithItsKeyAndDeletesOneUnderItsEtag() throws Exception {
    try (FakeServer z = new FakeServer()) {
      z.on("POST /indexes", 201, "{\"name\": \"suites\", \"fields\": []}")
          .on("GET /indexes/hotels", 200, DEFINITION)
          .on("GET /indexes/hotels/stats", 200, "{\"documentCount\": 3, \"storageSize\": 900}")
          .on("DELETE /indexes/hotels", r -> new MockResponse.Builder().code(204).build());
      Connector c = new SearchConnector(new AzureSearchBackend(URI.create(z.url())));
      ConnectionConfig cfg = azure();
      Approved created = approve(c, cfg, ADMIN, SearchTools.CREATE, "{\"index\": \"suites\", \"fields\": [{\"name\": "
          + "\"name\", \"type\": \"string\"}, {\"name\": \"rating\", \"type\": \"number\", \"filter\": true, \"sort\": "
          + "true}, {\"name\": \"tags\", \"type\": \"string[]\", \"filter\": true, \"facet\": true}, {\"name\": "
          + "\"opened\", \"type\": \"date\", \"sort\": true}]}");
      String attributes = ",\"retrievable\":true}";
      assertThat(created.preview().text()).isEqualTo("POST " + z.url() + "/indexes?api-version="
          + AzureSearchBackend.API_VERSION + "\napi-key: ‹secret›\n\n{\"name\":\"suites\",\"fields\":[{\"name\":\"id\","
          + "\"type\":\"Edm.String\",\"key\":true,\"searchable\":false,\"filterable\":true,\"sortable\":false,"
          + "\"facetable\":false" + attributes + ",{\"name\":\"name\",\"type\":\"Edm.String\",\"searchable\":true,"
          + "\"filterable\":false,\"sortable\":false,\"facetable\":false" + attributes + ",{\"name\":\"rating\","
          + "\"type\":\"Edm.Double\",\"searchable\":false,\"filterable\":true,\"sortable\":true,\"facetable\":false"
          + attributes + ",{\"name\":\"tags\",\"type\":\"Collection(Edm.String)\",\"searchable\":true,\"filterable\":"
          + "true,\"sortable\":false,\"facetable\":true" + attributes + ",{\"name\":\"opened\",\"type\":"
          + "\"Edm.DateTimeOffset\",\"searchable\":false,\"filterable\":false,\"sortable\":true,\"facetable\":false"
          + attributes + "]}");
      assertThat(created.answer().path("key").asString()).isEqualTo("id");

      Approved dropped = approve(c, cfg, ADMIN, SearchTools.DROP, "{\"index\": \"hotels\"}");
      assertThat(dropped.preview().text()).isEqualTo("DELETE " + z.url() + "/indexes/hotels?api-version="
          + AzureSearchBackend.API_VERSION + "\nIf-Match: \"0x8D1\"\napi-key: ‹secret›\n");
      assertThat(fields(dropped.preview().fields())).containsEntry("Documents", "3");
      RecordedRequest sent = z.to("DELETE /indexes/hotels").getLast();
      assertThat(sent.getHeaders().get("If-Match")).isEqualTo("\"0x8D1\"");
      assertThat(sent.getHeaders().get("api-key")).isEqualTo("admin-key-0001");
      assertThat(dropped.answer().path("deleted").asBoolean()).isTrue();
    }
  }

  @Test
  void azureAddsFieldsToTheDefinitionItReadUnderItsEtagAndNothingElse() throws Exception {
    String withVectorizer = "{\"name\": \"vectors\", \"fields\": [{\"name\": \"id\", \"type\": \"Edm.String\", "
        + "\"key\": true}], \"vectorSearch\": {\"vectorizers\": [{\"name\": \"v\", \"kind\": \"azureOpenAI\", "
        + "\"azureOpenAIParameters\": {\"apiKey\": null}}]}}";
    try (FakeServer z = new FakeServer()) {
      z.on("GET /indexes/hotels", 200, DEFINITION)
          .on("GET /indexes/vectors", 200, withVectorizer)
          .on("PUT /indexes/hotels", 200, DEFINITION);
      Connector c = new SearchConnector(new AzureSearchBackend(URI.create(z.url())));
      ConnectionConfig cfg = azure();
      Approved added = approve(c, cfg, ADMIN, SearchTools.SETTINGS, "{\"index\": \"hotels\", \"settings\": "
          + "{\"fields\": [{\"name\": \"city\", \"type\": \"string\", \"filter\": true}]}}");
      assertThat(added.preview().text()).startsWith("PUT " + z.url() + "/indexes/hotels?api-version="
          + AzureSearchBackend.API_VERSION + "\nIf-Match: \"0x8D1\"\nPrefer: return=representation\napi-key: "
          + "‹secret›\n\n");
      assertThat(fields(added.preview().fields()).get("Changes")).isEqualTo("+ city: Edm.String (searchable, "
          + "filterable)");
      assertThat(fields(added.preview().impact())).containsEntry("Undo", "None: a field stays until the index is "
          + "deleted");
      RecordedRequest sent = z.to("PUT /indexes/hotels").getLast();
      JsonNode body = FakeServer.jsonBody(sent);
      assertThat(body.has("@odata.etag")).isFalse();
      assertThat(body.has("@odata.context")).isFalse();
      assertThat(body.path("name").asString()).isEqualTo("hotels");
      assertThat(body.path("fields")).hasSize(3);
      assertThat(body.path("fields").get(2).toString()).isEqualTo("{\"name\":\"city\",\"type\":\"Edm.String\","
          + "\"searchable\":true,\"filterable\":true,\"sortable\":false,\"facetable\":false,\"retrievable\":true}");
      assertThat(body.path("scoringProfiles").isArray()).isTrue();
      assertThat(sent.getHeaders().get("If-Match")).isEqualTo("\"0x8D1\"");
      assertThat(FakeServer.body(sent)).isEqualTo(body(added.preview()));
      assertThat(added.answer().path("added").toString()).isEqualTo("[\"city\"]");

      PreparedAction existing = prepare(c, cfg, ADMIN, SearchTools.SETTINGS, "{\"index\": \"hotels\", \"settings\": "
          + "{\"fields\": [{\"name\": \"name\", \"type\": \"string\"}]}}");
      assertThat(existing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(existing.message()).contains("already has a field name");
      PreparedAction vectorizers = prepare(c, cfg, ADMIN, SearchTools.SETTINGS, "{\"index\": \"vectors\", "
          + "\"settings\": {\"fields\": [{\"name\": \"city\", \"type\": \"string\"}]}}");
      assertThat(vectorizers.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(vectorizers.message()).contains("vectorizers").contains("add them in Azure");
      assertThat(z.to("PUT /indexes")).hasSize(1);

      // Without the definition read first, nothing runnable is described.
      Connector fresh = new SearchConnector(new AzureSearchBackend(URI.create(z.url())));
      ActionPreview described = fresh.describeAction(TestCtx.call(SearchTools.SETTINGS, "{\"index\": \"hotels\", "
          + "\"settings\": {\"fields\": [{\"name\": \"city\", \"type\": \"string\"}]}}"), cfg);
      assertThat(described.kind()).isEqualTo(ActionPreview.Kind.TEXT);
      assertThat(described.payload().has("op")).isFalse();
    }
  }

  @Test
  void azureRefusesADeletionOfAnIndexThatChangedAndAQueryKeyCantPrepareOne() throws Exception {
    try (FakeServer z = new FakeServer()) {
      z.on("GET /indexes/hotels", r -> "admin-key-0001".equals(r.getHeaders().get("api-key"))
              ? FakeServer.json(200, DEFINITION) : FakeServer.json(403, "{\"error\": {\"message\": \"Forbidden\"}}"))
          .on("GET /indexes/hotels/stats", 200, "{\"documentCount\": 3}")
          .on("DELETE /indexes/hotels", 412, "{\"error\": {\"message\": \"The precondition given in one of the "
              + "request headers evaluated to false.\"}}");
      Connector c = new SearchConnector(new AzureSearchBackend(URI.create(z.url())));
      ConnectionConfig cfg = azure();
      ToolCall drop = TestCtx.call(SearchTools.DROP, "{\"index\": \"hotels\"}");
      JsonNode payload = c.prepare(drop, cfg, ADMIN, TestCtx.of()).preview().payload();
      assertThatThrownBy(() -> c.execute(drop, cfg, ADMIN, TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
              .isEqualTo(ConnectorException.Kind.BAD_INPUT)).hasMessageContaining("changed after the approval");
      TestSecrets query = new TestSecrets().with(AzureSearchBackend.API_KEY, "query-key-0001");
      PreparedAction refused = c.prepare(drop, cfg, query, TestCtx.of());
      assertThat(refused.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      assertThat(refused.message()).contains("403");
    }
  }
}
