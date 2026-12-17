package com.gaterook.connectors.support;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;

class SealedCursorsTest {

  /** The core's sealed handles, reduced to what a cursor relies on: a handle opens only for its purpose. */
  private static ExecContext context() {
    Map<String, Map.Entry<String, JsonNode>> sealed = new HashMap<>();
    ExecContext.HandleCodec handles = new ExecContext.HandleCodec() {
      @Override
      public String seal(String purpose, JsonNode payload, Duration ttl) {
        String handle = "h" + sealed.size();
        sealed.put(handle, Map.entry(purpose, payload));
        return handle;
      }

      @Override
      public Optional<JsonNode> open(String purpose, String handle) {
        var entry = sealed.get(handle);
        return entry == null || !entry.getKey().equals(purpose) ? Optional.empty() : Optional.of(entry.getValue());
      }
    };
    return (ExecContext) Proxy.newProxyInstance(ExecContext.class.getClassLoader(),
        new Class<?>[] {ExecContext.class}, (proxy, method, args) -> {
          if (method.getName().equals("handles")) {
            return handles;
          }
          throw new UnsupportedOperationException(method.getName());
        });
  }

  @Test
  void aCursorOpensOnlyForItsConnectionRequestAndKind() throws ConnectorException {
    ExecContext ctx = context();
    SealedCursors cursors = new SealedCursors("ex1.", "example", Duration.ofHours(24));
    String hash = SealedCursors.hash(JsonNodeFactory.instance.objectNode().put("sql", "SELECT 1"));
    String cursor = cursors.seal(ctx, "example_query", "conn-1", hash, JsonNodeFactory.instance.stringNode("p2"));

    assertThat(cursor).startsWith("ex1.");
    assertThat(cursors.purpose("example_query")).isEqualTo("example.example-query");
    assertThat(cursors.open(ctx, "example_query", cursor, "conn-1", hash).asString()).isEqualTo("p2");
    assertThatThrownBy(() -> cursors.open(ctx, "example_query", cursor, "conn-2", hash))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("another connection or request");
    assertThatThrownBy(() -> cursors.open(ctx, "example_query", cursor, "conn-1", "other"))
        .hasMessageContaining("another connection or request");
    assertThatThrownBy(() -> cursors.open(ctx, "example_list", cursor, "conn-1", hash))
        .hasMessage("The cursor is invalid or older than 24 hours. Start again without cursor.");
    assertThatThrownBy(() -> cursors.open(ctx, "example_query", "bq1." + cursor.substring(4), "conn-1", hash))
        .hasMessage("This cursor doesn't come from example_query. Pass nextCursor of the previous answer, or leave "
            + "cursor out.");
  }

  @Test
  void aKindOfItsOwnKeepsItsPurposeAndTheErrorNamesTheTool() throws ConnectorException {
    ExecContext ctx = context();
    SealedCursors cursors = new SealedCursors("at1.", "athena", Duration.ofHours(1));
    String cursor = cursors.seal(ctx, "list-tables", "conn-1", "h", JsonNodeFactory.instance.nullNode());

    assertThat(cursors.purpose("list-tables")).isEqualTo("athena.list-tables");
    assertThat(cursors.open(ctx, "list-tables", "athena_list_tables", cursor, "conn-1", "h").isNull()).isTrue();
    assertThatThrownBy(() -> cursors.open(ctx, "list-tables", "athena_list_tables", "x", "conn-1", "h"))
        .hasMessageContaining("doesn't come from athena_list_tables.");
    assertThatThrownBy(() -> cursors.open(ctx, "list-tables", "athena_list_tables", "at1.forged", "conn-1", "h"))
        .hasMessage("The cursor is invalid or older than an hour. Start again without cursor.");
  }
}
