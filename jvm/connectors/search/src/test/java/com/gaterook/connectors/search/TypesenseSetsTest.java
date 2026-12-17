package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import mockwebserver3.MockResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class TypesenseSetsTest {
  private final TypesenseBackend backend = new TypesenseBackend();
  private FakeServer server;
  private final AtomicReference<String> stored = new AtomicReference<>();
  private final AtomicInteger writes = new AtomicInteger();

  private static JsonNode value(String word) {
    return TestCtx.JSON.readTree("{\"items\":[{\"id\":\"entry\",\"synonyms\":[\"" + word + "\"]}]}");
  }

  @BeforeEach
  void start() throws Exception {
    server = new FakeServer();
    keys("[{\"value_prefix\":\"test\",\"actions\":[\"documents:search\"],\"collections\":[\"*\"]}]");
    collections("[{\"name\":\"books\",\"synonym_sets\":[\"terms\"]}]");
    server.on("GET /synonym_sets/terms", r -> stored.get() == null ? new MockResponse.Builder().code(404).build()
        : FakeServer.json(200, stored.get()));
    server.on("PUT /synonym_sets/terms", r -> {
      writes.incrementAndGet();
      stored.set("{\"name\":\"terms\",\"items\":" + TestCtx.JSON.readTree(FakeServer.body(r)).get("items") + "}");
      return FakeServer.json(200, stored.get());
    });
  }

  @AfterEach
  void stop() throws Exception {
    server.close();
  }

  private void keys(String rows) {
    server.on("GET /keys", 200, "{\"keys\":" + rows + "}");
  }

  private void collections(String rows) {
    server.on("GET /collections", 200, rows);
  }

  private Call call(String indexes, TestCtx ctx) {
    String config = "{\"url\":\"" + server.url() + "\",\"indexes\":" + indexes + "}";
    return new Call(TestCtx.config("typesense", config), new TestSecrets().with(TypesenseBackend.API_KEY, "test-key"), ctx);
  }

  @Test
  void keyPermissionAndEveryBindingAreVerifiedWithoutExposingHiddenNames() throws Exception {
    var read = call("[\"books\"]", TestCtx.of());
    assertThat(backend.inspectShared(read, "synonyms", "terms", false).indexes()).containsExactly("books");
    keys("[{\"value_prefix\":\"test\",\"actions\":[\"documents:search\"],\"collections\":[\"*\"]},{\"value_prefix\":\"test\",\"actions\":[\"documents:search\"],\"collections\":[\"books\"]}]");
    assertThatThrownBy(() -> backend.inspectShared(read, "synonyms", "terms", false)).isInstanceOf(ConnectorException.class);
    keys("[{\"value_prefix\":\"test\",\"actions\":[\"documents:search\"],\"collections\":[\"*\"]}]");
    collections("[{\"name\":\"books\",\"synonym_sets\":[\"terms\"]},{\"name\":\"secret-index\",\"synonym_sets\":[\"terms\"]}]");
    assertThatThrownBy(() -> backend.inspectShared(read, "synonyms", "terms", false))
        .isInstanceOf(ConnectorException.class).hasMessageNotContaining("secret-index");
    collections("[{\"name\":\"books\"}]");
    assertThatThrownBy(() -> backend.inspectShared(call("[]", TestCtx.of()), "synonyms", "terms", false))
        .isInstanceOf(ConnectorException.class);
    collections("[]");
    assertThatThrownBy(() -> backend.inspectShared(read, "synonyms", "terms", false)).isInstanceOf(ConnectorException.class);
  }

  @Test
  void aWildcardCollectionCredentialAlsoNeedsDocumentSearchAccess() throws Exception {
    var read = call("[]", TestCtx.of());
    for (String denied : List.of("collections:list", "documents:get", "documents:searcher")) {
      keys("[{\"value_prefix\":\"test\",\"collections\":[\"*\"],\"actions\":[\"" + denied + "\"]}]");
      assertThatThrownBy(() -> backend.inspectShared(read, "synonyms", "terms", false))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("documents:search");
    }
    for (String allowed : List.of("*", "documents:*", "documents:search")) {
      keys("[{\"value_prefix\":\"test\",\"collections\":[\"*\"],\"actions\":[\"" + allowed + "\"]}]");
      assertThat(backend.inspectShared(read, "synonyms", "terms", false).indexes()).containsExactly("books");
    }
  }

  @Test
  void restrictedResourceReadsRecheckBindingsBeforeReleasingTheContents() throws Exception {
    var read = call("[\"books\"]", TestCtx.of());
    server.on("GET /synonym_sets/terms", r -> {
      collections("[{\"name\":\"books\",\"synonym_sets\":[\"terms\"]},{\"name\":\"private-books\",\"synonym_sets\":[\"terms\"]}]");
      return FakeServer.json(200, "{\"name\":\"terms\",\"items\":[{\"id\":\"private-content\",\"synonyms\":[\"one\",\"two\"]}]}");
    });
    assertThatThrownBy(() -> backend.inspectShared(read, "synonyms", "terms", false)).isInstanceOf(ConnectorException.class)
        .hasMessageNotContaining("private-books").hasMessageNotContaining("private-content");
    assertThatThrownBy(() -> backend.inspectShared(call("42", TestCtx.of()), "synonyms", "terms", false))
        .isInstanceOf(ConnectorException.class);
  }

  @Test
  void staleReviewNarrowScopeAndBypassCannotSendAWrite() throws Exception {
    var reviewed = call("[]", TestCtx.of().approved(value("old")));
    var state = backend.inspectShared(reviewed, "synonyms", "terms", true);
    assertThat(state.value().isNull()).isTrue();
    var scoped = call("[\"books\"]", TestCtx.of().approved(value("old")));
    assertThatThrownBy(() -> backend.writeShared(scoped, "synonyms", "terms", value("first"), state))
        .isInstanceOf(ConnectorException.class);
    var bypass = call("[]", TestCtx.of().bypass(value("old")));
    assertThatThrownBy(() -> backend.writeShared(bypass, "synonyms", "terms", value("first"), state))
        .isInstanceOf(ConnectorException.class);
    collections("[{\"name\":\"books\",\"synonym_sets\":[]}]");
    assertThatThrownBy(() -> backend.writeShared(reviewed, "synonyms", "terms", value("first"), state))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("changed");
    assertThat(writes).hasValue(0);
  }

  @Test
  void twoReviewedCallsForOneMissingSetSendOnlyOneCreate() throws Exception {
    var review = call("[]", TestCtx.of().approved(value("old")));
    var state = backend.inspectShared(review, "synonyms", "terms", true);
    try (var pool = Executors.newFixedThreadPool(2)) {
      var results = pool.invokeAll(List.of(() -> write(review, state, "one"), () -> write(review, state, "two")));
      assertThat(List.of(results.get(0).get(), results.get(1).get())).containsExactlyInAnyOrder(true, false);
      assertThat(writes).hasValue(1);
    }
  }

  private boolean write(Call call, SharedRelevance.State state, String word) throws Exception {
    try {
      backend.writeShared(call, "synonyms", "terms", value(word), state);
      return true;
    } catch (ConnectorException e) {
      assertThat(e.getMessage()).contains("changed");
      return false;
    }
  }

  @Test
  void replacementCannotDiscardExistingUnmodeledOptionsAndAmbiguousWritesAreNotRetried() throws Exception {
    var call = call("[]", TestCtx.of().approved(value("old")));
    stored.set("{\"name\":\"terms\",\"items\":[{\"id\":\"it\",\"synonyms\":[\"one\",\"two\"],\"locale\":\"en\"}]}");
    var managed = backend.inspectShared(call, "synonyms", "terms", true);
    assertThatThrownBy(() -> backend.writeShared(call, "synonyms", "terms", value("new"), managed))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("preserve");
    assertThat(writes).hasValue(0);
    stored.set(null);
    var state = backend.inspectShared(call, "synonyms", "terms", true);
    server.on("PUT /synonym_sets/terms", r -> {
      writes.incrementAndGet();
      return FakeServer.json(200, "{\"name\":\"terms\",\"items\":[]}");
    });
    assertThatThrownBy(() -> backend.writeShared(call, "synonyms", "terms", value("new"), state))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("did not confirm");
    assertThat(writes).hasValue(1);
  }

  @Test
  void aProposedSetMustRemainReviewableWithProviderDefaultsAndAllCurrentBindings() throws Exception {
    var proposed = TestCtx.JSON.createObjectNode();
    var items = proposed.putArray("items");
    for (int i = 0; i < 100; i++) {
      var item = items.addObject().put("id", "item-" + i);
      item.putObject("rule").put("query", "q".repeat(245)).put("match", "exact");
      item.putArray("includes").addObject().put("id", "x".repeat(245)).put("position", 1);
    }
    backend.validateShared("curation", "terms", proposed);
    var empty = new SharedRelevance.State(TestCtx.JSON.nullNode(), List.of("books"), "0".repeat(64));
    assertThatThrownBy(() -> backend.beforeSharedChange(proposed, empty))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("64 KiB");
  }

  @Test
  void onlyBoundedNativeRulesCanBeSubmitted() throws Exception {
    var normal = TestCtx.JSON.readTree("""
        {"items":[{"id":"p","rule":{"query":"shoe","match":"exact"},"includes":[{"id":"3","position":1}]}]}""");
    backend.validateShared("curation", "store-en", normal);
    backend.validateShared("synonyms", "store-en", value("sneaker"));
    assertThatThrownBy(() -> backend.validateShared("curation", "../sets", normal)).isInstanceOf(Args.Refused.class);
    var rule = (tools.jackson.databind.node.ObjectNode) normal.at("/items/0/rule");
    rule.put("filter_by", "secret");
    assertThatThrownBy(() -> backend.validateShared("curation", "store-en", normal)).isInstanceOf(Args.Refused.class);
  }
}
