package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import redis.clients.jedis.Jedis;
import tools.jackson.databind.JsonNode;

/** Redis 8 with Search and JSON on a disposable loopback server. All fixture resources have a unique name. */
@EnabledIfEnvironmentVariable(named = "GW_TEST_REDIS_SEARCH_PORT", matches = "[0-9]{1,5}")
class RedisSearchIT {
  @Test
  void readsJsonPathsAndScopesIndexStatisticsAndSearchHits() throws Exception {
    int port = Integer.parseInt(System.getenv("GW_TEST_REDIS_SEARCH_PORT"));
    String base = "test:" + UUID.randomUUID() + ":";
    String own = base + "own:";
    String other = base + "other:";
    String broad = base + "all";
    String narrow = base + "index";
    try (Jedis redis = new Jedis("127.0.0.1", port); RedisConnector connector = new RedisConnector()) {
      try {
        redis.sendCommand(() -> bytes("FT.CREATE"), broad, "ON", "JSON", "PREFIX", "1", base, "SCHEMA",
            "$.name", "AS", "name", "TEXT");
        redis.sendCommand(() -> bytes("FT.CREATE"), narrow, "ON", "JSON", "PREFIX", "1", own, "SCHEMA",
            "$.name", "AS", "name", "TEXT");
        redis.sendCommand(() -> bytes("JSON.SET"), own + "1", "$", "{\"name\":\"tomato\"}");
        redis.sendCommand(() -> bytes("JSON.SET"), other + "1", "$", "{\"name\":\"tomato\"}");
        var unrestricted = Configs.redis("127.0.0.1", port).build();
        var scoped = Configs.redis("127.0.0.1", port).advanced("keyAllowlist", new String[] {own + "*"}).build();
        var json = read(connector, scoped, "redis_json_get", "{\"key\":\"" + own + "1\",\"path\":\"$.name\"}");
        assertThat(json.at("/value/0").asString()).isEqualTo("tomato");
        assertThatThrownBy(() -> read(connector, scoped, "redis_json_get", "{\"key\":\"" + other + "1\"}"))
            .isInstanceOf(ConnectorException.class);
        var global = read(connector, unrestricted, "redis_search", "{\"index\":\"" + broad + "\",\"query\":\"tomato\"}");
        assertThat(global.path("keys").size()).isEqualTo(2);
        var hits = read(connector, scoped, "redis_search", "{\"index\":\"" + broad + "\",\"query\":\"tomato\",\"keys\":[\""
            + own + "1\"]}");
        assertThat(hits.at("/keys/0").asString()).isEqualTo(own + "1");
        assertThat(hits.has("matches")).isFalse();
        assertThatThrownBy(() -> read(connector, scoped, "redis_search", "{\"index\":\"" + broad + "\",\"query\":\"*\"}"))
            .isInstanceOf(ConnectorException.class);
        assertThatThrownBy(() -> read(connector, scoped, "redis_search_info", "{\"index\":\"" + broad + "\"}"))
            .isInstanceOf(ConnectorException.class);
        var fields = read(connector, scoped, "redis_search_info", "{\"index\":\"" + narrow + "\"}");
        assertThat(fields.at("/fields/0/name").asString()).isEqualTo("name");
        assertThat(fields.path("documents").asInt()).isOne();
        assertThat(fields.toString()).doesNotContain("Index Errors", "last indexing error", own + "1");
      } finally {
        for (String idx : new String[] {broad, narrow}) {
          try {
            redis.sendCommand(() -> bytes("FT.DROPINDEX"), idx);
          } catch (redis.clients.jedis.exceptions.JedisDataException ignored) {
            // This index may not have been created.
          }
        }
        redis.del(own + "1", other + "1");
      }
    }
  }

  private static byte[] bytes(String text) { return text.getBytes(StandardCharsets.UTF_8); }

  private static JsonNode read(RedisConnector connector, ConnectionConfig cfg, String tool, String args)
      throws ConnectorException {
    return connector.execute(Configs.call(tool, args), cfg, new TestSecrets(), TestCtx.of()).structuredContent();
  }
}
