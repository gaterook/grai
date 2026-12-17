package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.EndpointView;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.node.ObjectNode;

/**
 * The connector without a server: manifest, classification, exact action previews, and refusals that happen before any socket is opened.
 */
class RedisConnectorTest {

  private final RedisConnector connector = new RedisConnector();

  @AfterEach
  void close() {
    connector.close();
  }

  private static ConnectionConfig cfg() {
    return Configs.redis("cache.dev.internal", 6379)
        .advanced("keyDenylist", new String[] {"session:*", "*token*"}).id("c-cache").build();
  }

  @Test
  void manifestIsTheCatalogCard() {
    ConnectorManifest m = connector.manifest();

    assertThat(m.id()).isEqualTo("redis");
    assertThat(m.kind()).isEqualTo(ConnectorManifest.Kind.BUILT_IN);
    assertThat(m.name()).isEqualTo("Redis");
    assertThat(m.group()).isEqualTo("Databases");
    assertThat(m.icon()).isEqualTo("layers");
    assertThat(m.description()).isEqualTo("Read, write and delete values, scan keys by pattern, publish messages and "
        + "read server info. Changes require approval by default.");
    assertThat(m.configSchema().path("type").asString()).isEqualTo("object");
    assertThat(m.policySchema()).isNull();
  }

  @Test
  void publishesTheToolsOfTheKit() {
    List<ToolDefinition> tools = connector.manifest().tools();

    assertThat(tools).extracting(ToolDefinition::name).containsExactly("redis_get", "redis_scan", "redis_info",
        "redis_json_get", "redis_search_info", "redis_search", "redis_stream_groups", "redis_stream_pending", "redis_rename",
        "redis_set", "redis_hset", "redis_lpush", "redis_rpush", "redis_sadd", "redis_zadd", "redis_del",
        "redis_expire", "redis_hdel", "redis_srem", "redis_zrem", "redis_lpop", "redis_rpop", "redis_incrby",
        "redis_publish", "redis_xadd");
    for (ToolDefinition t : tools.subList(0, 8)) {
      assertThat(t.nature()).as(t.name()).isEqualTo(Nature.READ);
      assertThat(t.defaultMode()).isEqualTo(Mode.READ_ONLY);
      assertThat(t.prodDefaultMode()).isEqualTo(Mode.READ_ONLY);
      assertThat(t.outputSchema()).isNotNull();
      assertThat(t.annotations().readOnlyHint()).isTrue();
      assertThat(t.annotations().destructiveHint()).isFalse();
      assertThat(t.inputSchema().at("/properties/connection").toString()).isEqualTo("{\"type\":\"string\"}");
      assertThat(t.inputSchema().at("/required").toString()).contains("\"connection\"");
      assertThat(t.inputSchema().path("additionalProperties").asBoolean(true)).isFalse();
      assertThat(t.readOnlyModeAllowed()).isTrue();
      assertThat(t.title()).isNotEqualTo(t.name());
    }
    for (ToolDefinition t : tools) {
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("redis_");
      assertThat(t.defaultMode()).as(t.name()).isNotIn(Mode.OFF, Mode.BYPASS);
      assertThat(t.prodDefaultMode()).as(t.name()).isNotIn(Mode.OFF, Mode.BYPASS);
    }
  }

  @Test
  void anEndpointSeesItsRowLimitInTheDescriptions() {
    ConnectionConfig c = cfg();
    EndpointView prod = new EndpointView("incident-prod", Env.PROD, List.of(c), Map.of(c.id(), TestCtx.prod()),
        List.of());
    List<ToolDefinition> tools = connector.tools(prod);
    assertThat(tools.get(0).description()).endsWith("Max 100 elements per call.");
    assertThat(tools.get(1).description()).endsWith("Max 100 keys per call.");
    assertThat(tools.get(0).inputSchema()).isEqualTo(connector.manifest().tools().get(0).inputSchema());
    Map<String, String> byName = new java.util.HashMap<>();
    tools.forEach(t -> byName.put(t.name(), t.description()));
    assertThat(byName.get("redis_del")).endsWith("Requires approval by default. Max 100 keys per call.");
    assertThat(byName.get("redis_hdel")).endsWith("Max 100 fields per call.");
    assertThat(byName.get("redis_srem")).endsWith("Max 100 members per call.");
    assertThat(byName.get("redis_zrem")).endsWith("Max 100 members per call.");
    assertThat(byName.get("redis_lpop")).endsWith("Max 100 values per call.");
    assertThat(byName.get("redis_info")).isEqualTo(RedisTools.INFO_DESCRIPTION);
    assertThat(byName.get("redis_set")).endsWith("Requires approval by default.");
    // A pop takes at most 100 whatever the row limit; a smaller row limit is named.
    com.gaterook.connector.api.Limits ten = new com.gaterook.connector.api.Limits(10, 200, 256 * 1024, 64 * 1024,
        256 * 1024, 64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(3), java.time.Duration.ofSeconds(30),
        java.time.Duration.ofSeconds(5), null);
    EndpointView dev = new EndpointView("dev", Env.DEV, List.of(c), Map.of(c.id(), TestCtx.dev()), List.of());
    assertThat(connector.tools(dev).stream().filter(t -> t.name().equals("redis_rpop")).findFirst().orElseThrow()
        .description()).endsWith("Max 100 values per call.");
    EndpointView strict = new EndpointView("strict", Env.PROD, List.of(c), Map.of(c.id(), ten), List.of());
    assertThat(connector.tools(strict).stream().filter(t -> t.name().equals("redis_rpop")).findFirst().orElseThrow()
        .description()).endsWith("Max 10 values per call.");
    for (ToolDefinition t : connector.tools(strict)) {
      ToolDefinition published = connector.manifest().tools().stream().filter(m -> m.name().equals(t.name()))
          .findFirst().orElseThrow();
      assertThat(t.nature()).isEqualTo(published.nature());
      assertThat(t.defaultMode()).isEqualTo(published.defaultMode());
      assertThat(t.annotations()).isEqualTo(published.annotations());
      assertThat(t.outputSchema()).isEqualTo(published.outputSchema());
    }
  }

  @ParameterizedTest(name = "{0} {1} → {2}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_get  | {"key":"cache:users:7"}                         | READ |
      redis_get  | {"key":"cache:users:7","limit":1000}            | READ |
      redis_get  | {"key":"session:48213"}                         | DENY | dev.redis.key-not-allowed
      redis_get  | {"key":"api:token:1"}                           | DENY | dev.redis.key-not-allowed
      redis_get  | {"key":"c2Vzc2lvbjoxMjM=","encoding":"base64"}  | DENY | dev.redis.key-not-allowed
      redis_get  | {"key":"not base64!","encoding":"base64"}       | DENY | dev.redis.bad-argument
      redis_get  | {"key":"cache:1","cursor":"rsc.eyJ4"}           | DENY | dev.redis.bad-cursor
      redis_get  | {"key":"cache:1","cursor":"garbage"}            | DENY | dev.redis.bad-cursor
      redis_scan | {}                                              | READ |
      redis_scan | {"pattern":"cache:*","type":"hash","count":5}   | READ |
      redis_scan | {"pattern":"session:*"}                         | READ |
      redis_scan | {"pattern":"a\\u0000b"}                         | DENY | dev.redis.bad-pattern
      redis_scan | {"pattern":"line\\nbreak"}                      | DENY | dev.redis.bad-pattern
      redis_scan | {"cursor":"rgc.eyJ4"}                           | DENY | dev.redis.bad-cursor
      redis_set  | {"key":"x","value":"y"}                         | MUTATION |
      redis_eval | {"key":"x","value":"y"}                         | DENY | dev.redis.unknown-tool
      redis_info | {}                                              | READ |
      redis_info | {"sections":["memory","stats"]}                 | READ |
      redis_info | {"sections":["clients","clients"]}              | DENY | dev.redis.bad-argument
      redis_info | {"sections":["commandstats"]}                   | DENY | dev.redis.bad-argument
      redis_info | {"sections":[]}                                 | DENY | dev.redis.bad-argument
      redis_info | {"sections":"server"}                           | DENY | dev.redis.bad-argument
      redis_info | {"database":1}                                  | DENY | dev.redis.database-not-allowed
      redis_del  | {"keys":["cache:1","x"]}                        | MUTATION |
      redis_del  | {"keys":["cache:1","session:1"]}                | DENY | dev.redis.key-not-allowed
      redis_expire | {"key":"x","persist":true}                    | MUTATION |
      redis_hdel | {"key":"x","fields":["a"]}                      | MUTATION |
      redis_srem | {"key":"x","values":["a"]}                      | MUTATION |
      redis_zrem | {"key":"x","values":["a"]}                      | MUTATION |
      redis_lpop | {"key":"x"}                                     | MUTATION |
      redis_rpop | {"key":"api:token:1"}                           | DENY | dev.redis.key-not-allowed
      redis_incrby | {"key":"x","by":1}                            | MUTATION |
      redis_publish | {"channel":"x","message":"m"}                | MUTATION |
      redis_publish | {"channel":"session:x","message":"m"}        | DENY | dev.redis.key-not-allowed
      redis_xadd | {"key":"x","fields":{"a":"b"}}                  | MUTATION |
      redis_unlink | {"keys":["x"]}                                | DENY | dev.redis.unknown-tool
      redis_flushdb | {}                                           | DENY | dev.redis.unknown-tool
      """)
  void classifiesWithoutIo(String tool, String arguments, Classification.Kind kind, String rule) {
    Classification c = connector.classify(Configs.call(tool, arguments), cfg(), Configs.policy(Env.DEV));
    assertThat(c.kind()).as(c.reason()).isEqualTo(kind);
    if (rule != null) {
      assertThat(c.ruleId()).isEqualTo(rule);
      assertThat(c.reason()).isNotBlank();
    }
  }

  @Test
  void classifyTakesASealedCursorOfItsToolAndExecuteChecksWhatItBelongsTo() {
    byte[] key = "cache:a".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    String cursor = Cursors.sealGet(TestCtx.of(), "c-cache/database/0", key, new Cursors.GetState("hash", "17"));
    assertThat(connector.classify(Configs.call("redis_get", "{\"key\":\"cache:a\",\"cursor\":\"" + cursor + "\"}"),
        cfg(), Configs.policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(connector.classify(Configs.call("redis_scan", "{\"cursor\":\"" + cursor + "\"}"), cfg(),
        Configs.policy(Env.DEV)).ruleId()).isEqualTo("dev.redis.bad-cursor");
    // What a cursor belongs to is sealed: classify can't read it, execute opens it and refuses another key.
    assertThat(connector.classify(Configs.call("redis_get", "{\"key\":\"cache:b\",\"cursor\":\"" + cursor + "\"}"),
        cfg(), Configs.policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.READ);
    assertThatThrownBy(() -> Cursors.openGet(TestCtx.of(), cursor, "c-cache/database/0",
        "cache:b".getBytes(java.nio.charset.StandardCharsets.UTF_8))).hasMessage(Cursors.OTHER_KEY);
    assertThatThrownBy(() -> Cursors.openGet(TestCtx.of(), cursor, "c-other/database/0", key))
        .hasMessage(Cursors.OTHER_KEY);
  }

  @Test
  void aDeniedKeySaysWhichListAndQuotesTheBytes() {
    Classification c = connector.classify(Configs.call("redis_get", "{\"key\":\"session:\\u202e48213\"}"), cfg(),
        Configs.policy(Env.DEV));
    assertThat(c.reason()).isEqualTo("cache-redis doesn't let agents read \"session:\\xe2\\x80\\xae48213\": it "
        + "matches a pattern of \"Keys the agent never accesses\".");
  }

  @Test
  void anAllowlistLimitsWhatCanBeRead() {
    ConnectionConfig c = Configs.redis("cache.dev.internal", 6379).advanced("keyAllowlist", new String[] {"cache:*"})
        .build();
    assertThat(connector.classify(Configs.call("redis_get", "{\"key\":\"cache:1\"}"), c, Configs.policy(Env.DEV))
        .kind()).isEqualTo(Classification.Kind.READ);
    Classification other = connector.classify(Configs.call("redis_get", "{\"key\":\"orders:1\"}"), c,
        Configs.policy(Env.DEV));
    assertThat(other.ruleId()).isEqualTo("dev.redis.key-not-allowed");
    assertThat(other.reason()).contains("matches none of \"Keys the agent may access\"");
  }

  @Test
  void settingsThatCantBeUsedDenyEveryCall() {
    for (String host : List.of("169.254.169.254", "metadata.google.internal", "0177.0.0.1", "cache dev")) {
      ConnectionConfig c = Configs.redis(host, 6379).build();
      Classification k = connector.classify(Configs.call("redis_scan", "{}"), c, Configs.policy(Env.DEV));
      assertThat(k.kind()).as(host).isEqualTo(Classification.Kind.DENY);
      assertThat(k.ruleId()).isEqualTo("dev.redis.config-invalid");
    }
  }

  @Test
  void readToolArgumentsNeverMakeAMutation() {
    Random random = new Random(7);
    String[] words = {"key", "pattern", "cursor", "limit", "count", "type", "encoding", "details", "command", "value",
        "sections", "keys", "channel", "message", "by"};
    String[] reads = {"redis_get", "redis_scan", "redis_info"};
    for (int i = 0; i < 2_000; i++) {
      ObjectNode a = TestCtx.JSON.createObjectNode();
      for (int j = 0; j < random.nextInt(5); j++) {
        String w = words[random.nextInt(words.length)];
        switch (random.nextInt(4)) {
          case 0 -> a.put(w, random.nextInt(2_000) - 500);
          case 1 -> a.put(w, random.nextBoolean());
          case 2 -> a.put(w, "SET k v");
          default -> a.put(w, "rgc." + Long.toHexString(random.nextLong()));
        }
      }
      String tool = reads[random.nextInt(reads.length)];
      Classification c = connector.classify(new ToolCall("tc", tool, "cache-redis", a, null), cfg(),
          Configs.policy(random.nextBoolean() ? Env.DEV : Env.PROD));
      assertThat(c.kind()).as(a.toString()).isNotEqualTo(Classification.Kind.MUTATION);
    }
  }

  @Test
  void theExactActionListsTheCommandsAsTheyGoToTheServer() {
    ActionPreview p = connector.describeAction(Configs.call("redis_get", "{\"key\":\"cache:hash\",\"limit\":100}"),
        cfg());
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.COMMAND);
    assertThat(p.text()).isEqualTo("""
        TYPE "cache:hash"
        PTTL "cache:hash"
        MEMORY USAGE "cache:hash"
        then one read for its type:
          string  STRLEN "cache:hash"; GET "cache:hash" (GETRANGE "cache:hash" 0 65535 when it is longer)
          hash    HLEN "cache:hash"; HSCAN "cache:hash" 0 COUNT 100
          list    LLEN "cache:hash"; LRANGE "cache:hash" 0 99
          set     SCARD "cache:hash"; SSCAN "cache:hash" 0 COUNT 100
          zset    ZCARD "cache:hash"; ZRANGE "cache:hash" 0 99 WITHSCORES
          stream  XLEN "cache:hash"; XREVRANGE "cache:hash" + - COUNT 100""");
    assertThat(p.target()).isEqualTo("cache-redis · cache.dev.internal:6379/0");
    assertThat(p.summary()).isEqualTo("redis_get \"cache:hash\" · cache-redis (dev)");
    assertThat(p.payload().toString()).isEqualTo("{\"tool\":\"redis_get\",\"key\":\"cache:hash\",\"database\":0,\"limit\":100}");

    ActionPreview scan = connector.describeAction(Configs.call("redis_scan",
        "{\"pattern\":\"cache:*\",\"type\":\"string\",\"count\":400}"), cfg());
    assertThat(scan.text()).isEqualTo("""
        SCAN 0 MATCH "cache:*" COUNT 400 TYPE string
        again with the returned cursor until 400 keys, the end, 50 rounds or 2 s
        then TYPE and PTTL of each key returned""");
    assertThat(scan.payload().toString())
        .isEqualTo("{\"tool\":\"redis_scan\",\"pattern\":\"cache:*\",\"database\":0,\"type\":\"string\",\"count\":400,"
            + "\"details\":true}");
  }

  @Test
  void infoListsItsCommandsAndKeepsItsSectionsInThePayload() {
    ActionPreview p = connector.describeAction(Configs.call("redis_info", "{\"sections\":[\"stats\",\"server\"]}"),
        cfg());
    assertThat(p.text()).isEqualTo("INFO stats\nINFO server\nDBSIZE");
    assertThat(p.summary()).isEqualTo("redis_info stats, server · cache-redis (dev)");
    assertThat(p.payload().toString()).isEqualTo("{\"tool\":\"redis_info\",\"database\":0,\"sections\":[\"stats\","
        + "\"server\"]}");
    assertThat(connector.describeAction(Configs.call("redis_info", "{}"), cfg()).text())
        .isEqualTo("INFO server\nINFO clients\nINFO memory\nINFO keyspace\nDBSIZE");
  }

  @Test
  void hiddenCharactersInAKeyAreSpelledOutInTheAction() {
    ActionPreview p = connector.describeAction(Configs.call("redis_get", "{\"key\":\"cache:\\u200bx\\ny\"}"), cfg());
    assertThat(p.text()).startsWith("TYPE \"cache:\\xe2\\x80\\x8bx\\ny\"\n");
  }

  @Test
  void aKeyTheConnectionDeniesIsRefusedBeforeAnySocket() {
    // Port 1 on loopback: a connection attempt would fail differently; the refusal comes first.
    ConnectionConfig c = Configs.redis("127.0.0.1", 1).advanced("keyDenylist", new String[] {"session:*"}).build();
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_get", "{\"key\":\"session:1\"}"), c,
        TestSecrets.password("x"), TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("doesn't let agents read");
        });
    assertThat(connector.clients().pools()).isEmpty();
  }

  @Test
  void anApprovedCallRunsThePayloadNotTheArguments() {
    ConnectionConfig c = Configs.redis("127.0.0.1", 1).advanced("keyDenylist", new String[] {"session:*"}).build();
    ObjectNode payload = TestCtx.JSON.createObjectNode().put("tool", "redis_get").put("key", "session:1");
    // The arguments ask for an allowed key; the stored payload names a denied one, and that is what is checked.
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_get", "{\"key\":\"cache:1\"}"), c,
        TestSecrets.password("x"), TestCtx.of().approved(payload)))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
  }

  @Test
  void anUnreachableServerIsAnUnavailableResource() {
    ConnectionConfig c = Configs.redis("127.0.0.1", 1).build();
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_scan", "{}"), c, TestSecrets.password("x"),
        TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE);
          assertThat(e.countsForCircuitBreaker()).isTrue();
          assertThat(e.getMessage()).isEqualTo("Connection refused on port 1 of 127.0.0.1. Is redis-server running "
              + "there?");
        });
    assertThat(connector.test(c, TestSecrets.password("x"), TestCtx.of()).error().code()).isEqualTo("redis.refused");
  }
}
