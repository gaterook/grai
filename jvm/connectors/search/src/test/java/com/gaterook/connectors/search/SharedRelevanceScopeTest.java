package com.gaterook.connectors.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

class SharedRelevanceScopeTest {

  @Test
  void onlyValidUnrestrictedIndexListsCoverConcurrentAttachments() {
    for (String config : List.of("{}", "{\"indexes\":[]}", "{\"indexes\":[\"products\",\"**\"]}")) {
      assertThat(SharedRelevance.allIndexes(TestCtx.config("typesense", config))).as(config).isTrue();
    }
    for (String config : List.of("{\"indexes\":[\"product*\"]}", "{\"indexes\":null}", "{\"indexes\":3}",
        "{\"indexes\":{}}", "{\"indexes\":[\"*\",false]}", "{\"indexes\":[\"\"]}")) {
      assertThat(SharedRelevance.allIndexes(TestCtx.config("typesense", config))).as(config).isFalse();
    }
  }

  @Test
  void aForeignOrStaleApprovalCannotTriggerIndexOrCredentialLookups() throws Exception {
    try (FakeServer server = new FakeServer();
         var connector = new SearchConnector(new AzureSearchBackend(URI.create(server.url())))) {
      var cfg = TestCtx.config(AzureSearchBackend.TYPE, "{\"endpoint\":\"https://example.search.windows.net\"}");
      var call = TestCtx.call(SearchTools.CHANGE_SHARED, "{\"family\":\"synonyms\",\"name\":\"regions\",\"action\":\"delete\"}");
      var envelope = TestCtx.JSON.createObjectNode().put("tool", SearchTools.CHANGE_SHARED)
          .put("connectionId", cfg.id()).put("connectionVersion", cfg.version()).put("engine", cfg.type());
      envelope.set("request", call.arguments());
      for (var invalid : List.of(envelope.deepCopy().put("connectionVersion", cfg.version() + 1),
          envelope.deepCopy().put("engine", "typesense"), envelope.deepCopy().put("connectionId", "another"),
          envelope.deepCopy().put("tool", SearchTools.GET_SHARED))) {
        assertThatThrownBy(() -> connector.execute(call, cfg, new TestSecrets(), TestCtx.of().approved(invalid)))
            .isInstanceOf(ConnectorException.class).hasMessageContaining("review");
      }
      assertThat(server.requests).isEmpty();
    }
  }
}
