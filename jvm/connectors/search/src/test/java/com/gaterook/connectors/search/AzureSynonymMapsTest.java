package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PreparedAction;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

class AzureSynonymMapsTest {
  private static final String FAMILY = "synonyms";
  private static final String NAME = "regions";
  private static final String PATH = "/synonymmaps('regions')";
  private static final TestSecrets ADMIN = new TestSecrets().with(AzureSearchBackend.API_KEY, "fake-admin-key");
  private FakeServer azure;
  private AzureSearchBackend backend;

  @BeforeEach
  void setUp() throws Exception {
    azure = new FakeServer();
    backend = new AzureSearchBackend(URI.create(azure.url()));
    azure.on("GET " + PATH, 200, map("0xABC", "Seattle, SEA").toString());
  }

  @AfterEach
  void stop() {
    backend.close();
    azure.close();
  }

  private static ObjectNode value(String rules) {
    return StoreBackend.F.objectNode().put("format", "solr").put("synonyms", rules);
  }

  private static ObjectNode map(String version, String rules) {
    return value(rules).put("name", NAME).put("@odata.etag", version);
  }

  private static ObjectNode index(String name, String version, boolean assigned) {
    ObjectNode index = StoreBackend.F.objectNode().put("name", name).put("@odata.etag", version);
    var fields = index.putArray("fields");
    fields.addObject().put("name", "id").put("type", "Edm.String").put("key", true);
    var maps = fields.addObject().put("name", "offices").put("type", "Collection(Edm.ComplexType)")
        .putArray("fields").addObject().put("name", "region").put("type", "Edm.String").putArray("synonymMaps");
    if (assigned) maps.add(NAME);
    return index;
  }

  private void inventory(int count, ObjectNode... definitions) {
    azure.on("GET /servicestats", 200, "{\"counters\":{\"indexesCount\":{\"usage\":" + count + "}}}");
    var list = StoreBackend.F.objectNode();
    for (ObjectNode definition : definitions) list.withArray("value").add(definition);
    if (!list.has("value")) list.putArray("value");
    azure.on("GET /indexes", 200, list.toString());
  }

  private static Call call(String indexes, TestCtx ctx) {
    return new Call(TestCtx.config(AzureSearchBackend.TYPE,
        "{\"endpoint\":\"https://example.search.windows.net\",\"indexes\":" + indexes + "}"), ADMIN, ctx);
  }

  @Test
  void readsOnlyWhenAllNestedAssignmentsAreVisibleAndReturnsNoCredentialFields() throws Exception {
    var allowed = call("[\"product*\"]", TestCtx.of());
    var map = map("\"0xABC\"", "Seattle, SEA");
    map.putObject("encryptionKey").putObject("accessCredentials").put("applicationSecret", "hidden-test-value");
    azure.on("GET " + PATH, 200, map.toString());
    inventory(2, index("products", "0x1", true), index("other", "0x2", false));
    var state = backend.inspectShared(allowed, FAMILY, NAME, false);
    assertThat(state.indexes()).containsExactly("products");
    assertThat(state.value()).isEqualTo(value("Seattle, SEA"));
    assertThat(state.toString()).doesNotContain("hidden-test-value", "other");
    inventory(2, index("products", "0x1", true), index("other", "0x3", true));
    assertThatThrownBy(() -> backend.inspectShared(allowed, FAMILY, NAME, false))
        .isInstanceOf(ConnectorException.class).hasMessageNotContaining("other");
    inventory(1, index("products", "0x1", false));
    assertThatThrownBy(() -> backend.inspectShared(allowed, FAMILY, NAME, false)).isInstanceOf(ConnectorException.class);
    assertThat(azure.to("GET " + PATH)).hasSize(1);
  }

  @Test
  void neitherFilteredCredentialsNorIncompleteDefinitionsAuthorizeAnInspection() throws Exception {
    Call call = call("[]", TestCtx.of());
    azure.on("GET /servicestats", 403, "{}");
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    inventory(2, index("products", "0x1", true));
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    inventory(2, index("products", "0x1", true), index("products", "0x2", false));
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    ObjectNode incomplete = index("products", "0x1", true);
    ((ObjectNode) incomplete.at("/fields/1")).remove("fields");
    inventory(1, incomplete);
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    inventory(1, index("products", "*", true));
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    azure.on("GET /indexes", 200, "{\"@odata.nextLink\":\"https://elsewhere.invalid/\",\"value\":[]}");
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, true)).isInstanceOf(ConnectorException.class);
    assertThat(azure.to("GET " + PATH)).isEmpty();
  }

  @Test
  void changingAnAssignmentDuringAScopedReadReleasesNoMap() throws Exception {
    var call = call("[\"products\"]", TestCtx.of());
    inventory(2, index("products", "0x1", true), index("finance", "0x2", false));
    azure.on("GET " + PATH, ignored -> {
      inventory(2, index("products", "0x1", true), index("finance", "0x3", true));
      return FakeServer.json(200, map("0xABC", "internal, internal-only").toString());
    });
    assertThatThrownBy(() -> backend.inspectShared(call, FAMILY, NAME, false))
        .hasMessageContaining("changed").hasMessageNotContaining("internal-only").hasMessageNotContaining("finance");
    assertThatThrownBy(() -> backend.inspectShared(call("32", TestCtx.of()), FAMILY, NAME, false))
        .hasMessageContaining("valid index list");
  }

  @Test
  void reviewedChangesRefreshTheWholeInventoryAndAlwaysRequireAHumanReview() throws Exception {
    var connector = new SearchConnector(backend);
    var cfg = call("[]", TestCtx.of()).cfg();
    var change = TestCtx.call(SearchTools.CHANGE_SHARED, """
        {"family":"synonyms","name":"regions","action":"set","value":{"format":"solr","synonyms":"Canada, CA"}}
        """);
    inventory(2, index("products", "0x1", true), index("other", "0x2", false));
    azure.on("PUT " + PATH, 200, "{}");
    var prepared = connector.prepare(change, cfg, ADMIN, TestCtx.of());
    assertThat(prepared.outcome()).as(prepared.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    var reviewed = prepared.preview().payload();
    assertThat(prepared.preview().text()).contains("products").doesNotContain("fake-admin-key");
    assertThatThrownBy(() -> connector.execute(change, cfg, ADMIN, TestCtx.of().bypass(reviewed)))
        .isInstanceOf(ConnectorException.class);
    inventory(2, index("products", "0x1", true), index("other", "0x3", true));
    assertThatThrownBy(() -> connector.execute(change, cfg, ADMIN, TestCtx.of().approved(reviewed)))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("changed");
    assertThat(azure.to("PUT " + PATH)).isEmpty();
    var updated = connector.prepare(change, cfg, ADMIN, TestCtx.of());
    connector.execute(change, cfg, ADMIN, TestCtx.of().approved(updated.preview().payload()));
    assertThat(azure.to("PUT " + PATH)).hasSize(1);
  }

  @Test
  void revisionBindsServiceMapIndexVersionsAndNestedAssignments() throws Exception {
    var call = call("[\"*\"]", TestCtx.of());
    var first = index("products", "0x1", true);
    var second = index("other", "0x2", false);
    inventory(2, first, second);
    var reviewed = backend.inspectShared(call, FAMILY, NAME, true);
    inventory(2, second, first);
    assertThat(backend.inspectShared(call, FAMILY, NAME, true)).isEqualTo(reviewed);
    ((ObjectNode) first.at("/fields/1/fields/0")).put("name", "area");
    inventory(2, second, first);
    assertThat(backend.inspectShared(call, FAMILY, NAME, true).revision()).isNotEqualTo(reviewed.revision());
    inventory(2, first, index("other", "0x3", false));
    assertThat(backend.inspectShared(call, FAMILY, NAME, true).revision()).isNotEqualTo(reviewed.revision());
    assertThatThrownBy(() -> backend.inspectShared(call("[\"products\"]", TestCtx.of()), FAMILY, NAME, true))
        .hasMessageContaining("every index");
  }

  @Test
  void exactConditionalWritesHandleCreateReplacementDeleteAndConcurrentChanges() throws Exception {
    var call = call("[]", TestCtx.of().approved(StoreBackend.F.objectNode()));
    inventory(1, index("products", "0x1", true));
    azure.on("PUT " + PATH, 201, "{}").on("DELETE " + PATH, 204, "");
    azure.on("GET " + PATH, 404, "{}");
    var absent = backend.inspectShared(call, FAMILY, NAME, true);
    var update = value("United States, USA\nWash., Washington => WA");
    backend.writeShared(call, FAMILY, NAME, update, absent);
    var create = azure.to("PUT " + PATH).getFirst();
    assertThat(create.getHeaders().get("If-None-Match")).isEqualTo("*");
    assertThat(create.getUrl().queryParameter("api-version")).isEqualTo("2025-09-01");
    assertThat(create.getHeaders().get("Prefer")).isEqualTo("return=representation");
    assertThat(ServiceHttp.JSON.readTree(create.getBody().utf8())).isEqualTo(update.deepCopy().put("name", NAME));
    azure.on("GET " + PATH, 200, map("\"0xADF\"", "a, b").toString());
    var present = backend.inspectShared(call, FAMILY, NAME, true);
    backend.writeShared(call, FAMILY, NAME, update, present);
    backend.writeShared(call, FAMILY, NAME, null, present);
    assertThat(azure.to("PUT " + PATH).getLast().getHeaders().get("If-Match")).isEqualTo("\"0xADF\"");
    assertThat(azure.to("DELETE " + PATH).getFirst().getHeaders().get("If-Match")).isEqualTo("\"0xADF\"");
    azure.on("PUT " + PATH, 412, "{}");
    assertThatThrownBy(() -> backend.writeShared(call, FAMILY, NAME, update, present)).hasMessageContaining("version condition");
    assertThatThrownBy(() -> backend.writeShared(call("[]", TestCtx.of().bypass(StoreBackend.F.objectNode())),
        FAMILY, NAME, update, present)).hasMessageContaining("person must approve");
    assertThatThrownBy(() -> backend.writeShared(call, FAMILY, "another", update, present)).isInstanceOf(ConnectorException.class);
    assertThat(azure.to("PUT " + PATH)).hasSize(3);
  }

  @Test
  void retainsEncryptedMapsAndRejectsUnstructuredOrAmbiguousRules() throws Exception {
    var call = call("[]", TestCtx.of().approved(StoreBackend.F.objectNode()));
    inventory(0);
    var map = map("0xABC", "a, b");
    map.putObject("encryptionKey").put("keyVaultKeyName", "sample");
    azure.on("GET " + PATH, 200, map.toString());
    var state = backend.inspectShared(call, FAMILY, NAME, true);
    assertThatThrownBy(() -> backend.beforeSharedChange(value("c, d"), state)).hasMessageContaining("encrypted");
    backend.beforeSharedChange(null, state);
    assertThatThrownBy(() -> backend.writeShared(call, FAMILY, NAME, value("c, d"), state)).hasMessageContaining("encrypted");
    for (String rules : List.of("a", "a,,b", "a => b => c", "a,b\n", "#comment", "a,b\\", "a,\u0007b")) {
      assertThatThrownBy(() -> backend.validateShared(FAMILY, NAME, value(rules))).isInstanceOf(Args.Refused.class);
    }
    assertThatThrownBy(() -> backend.validateShared("rules", NAME, null)).isInstanceOf(Args.Refused.class);
    assertThatThrownBy(() -> backend.validateShared(FAMILY, NAME, value("a, b").put("encryptionKey", "x"))).isInstanceOf(Args.Refused.class);
    backend.validateShared(FAMILY, NAME, value("ACME\\, Inc., Acme Incorporated"));
    assertThat(azure.to("PUT " + PATH)).isEmpty();
  }
}
