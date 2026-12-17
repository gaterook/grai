package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import redis.clients.jedis.Connection;
import redis.clients.jedis.DefaultJedisClientConfig;
import redis.clients.jedis.HostAndPort;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.Pipeline;
import redis.clients.jedis.Protocol;
import redis.clients.jedis.RedisProtocol;
import redis.clients.jedis.exceptions.JedisConnectionException;
import redis.clients.jedis.params.XAddParams;
import tools.jackson.databind.JsonNode;

/**
 * Real Redis changes, including server permissions, exact approved payloads and uncertain connection failures: every
 * change tool runs against the server at least once, and each new one is refused unapproved and outside the key
 * lists without reaching it.
 */
class RedisWriteIT {

  private static LocalRedis redis;
  private final RedisConnector connector = new RedisConnector();

  @BeforeAll
  static void start() {
    redis = LocalRedis.start("writes", LocalRedis.Options.defaults());
  }

  @AfterAll
  static void stop() {
    if (redis != null) {
      redis.close();
    }
  }

  @AfterEach
  void close() {
    connector.close();
  }

  private ConnectionConfig cfg() {
    return Configs.local(redis).user("rw").build();
  }

  private JsonNode write(ConnectionConfig cfg, String tool, String arguments) throws ConnectorException {
    var call = Configs.call(tool, arguments);
    var preview = connector.describeAction(call, cfg);
    var result = connector.execute(call, cfg, TestSecrets.password("rw-pass"), TestCtx.of().approved(preview.payload()));
    assertThat(result.isError()).isFalse();
    return result.structuredContent();
  }

  @Test
  void renameChecksBothKeysAndNeverOverwritesAnExistingDestination() throws Exception {
    try (Jedis server = redis.admin()) {
      server.set("write:source", "from");
      server.pexpire("write:source", 60_000);
      server.set("write:destination", "existing");
      String args = "{\"key\":\"write:source\",\"destination\":\"write:destination\"}";
      var cfg = Configs.local(redis).user("rw").advanced("keyAllowlist", new String[] {"write:*"}).build();
      assertThat(write(cfg, "redis_rename", args).path("renamed").asBoolean()).isFalse();
      assertThat(server.get("write:destination")).isEqualTo("existing");
      assertThat(server.get("write:source")).isEqualTo("from");
      var denied = Configs.local(redis).user("rw").advanced("keyDenylist", new String[] {"write:dest*"}).build();
      var payload = connector.describeAction(Configs.call("redis_rename", args), cfg).payload();
      assertThatThrownBy(() -> connector.execute(Configs.call("redis_rename", args), denied,
          TestSecrets.password("rw-pass"), TestCtx.of().approved(payload))).isInstanceOf(ConnectorException.class);
      server.del("write:destination");
      assertThatThrownBy(() -> connector.execute(Configs.call("redis_rename", args), cfg, TestSecrets.password("rw-pass"),
          TestCtx.of().bypassed(payload))).hasMessageContaining("human");
      assertThat(write(cfg, "redis_rename", args).path("renamed").asBoolean()).isTrue();
      assertThat(server.pttl("write:destination")).isPositive();
      assertThat(server.exists("write:source")).isFalse();
    }
  }

  @Test
  void streamInspectionReportsConsumerLagAndPendingEntriesWithoutMessages() throws Exception {
    try (Jedis server = redis.admin()) {
      server.del("write:inspection-stream");
      server.sendCommand(Protocol.Command.XGROUP, "CREATE", "write:inspection-stream", "workers", "0", "MKSTREAM");
      server.sendCommand(Protocol.Command.XADD, "write:inspection-stream", "*", "private-message", "value");
      server.sendCommand(Protocol.Command.XREADGROUP, "GROUP", "workers", "consumer", "COUNT", "1",
          "STREAMS", "write:inspection-stream", ">");
      var groups = connector.execute(Configs.call("redis_stream_groups", "{\"key\":\"write:inspection-stream\"}"),
          cfg(), TestSecrets.password("rw-pass"), TestCtx.of()).structuredContent();
      assertThat(groups.at("/groups/0/name").asString()).isEqualTo("workers");
      assertThat(groups.at("/groups/0/pending").asInt()).isOne();
      var pending = connector.execute(Configs.call("redis_stream_pending",
          "{\"key\":\"write:inspection-stream\",\"group\":\"workers\"}"), cfg(), TestSecrets.password("rw-pass"), TestCtx.of())
          .structuredContent();
      assertThat(pending.at("/entries/0/consumer").asString()).isEqualTo("consumer");
      assertThat(pending.has("entries")).isTrue();
      assertThat(pending.toString()).doesNotContain("private-message");
    }
  }

  @Test
  void setOverwritesWithAtomicConditionsAndExpirationOptions() throws Exception {
    var c = cfg();
    String key = "write:string";
    try (Jedis j = redis.admin()) {
      j.del(key);
      assertThat(write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"first\",\"condition\":\"XX\"}")
          .path("applied").asBoolean()).isFalse();
      assertThat(j.exists(key)).isFalse();
      assertThat(write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"first\",\"condition\":\"NX\",\"ttlMs\":60000}")
          .path("applied").asBoolean()).isTrue();
      assertThat(j.pttl(key)).isBetween(1L, 60_000L);
      assertThat(write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"ignored\",\"condition\":\"NX\"}")
          .path("applied").asBoolean()).isFalse();
      assertThat(j.get(key)).isEqualTo("first");
      write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"second\",\"condition\":\"XX\",\"keepTtl\":true}");
      assertThat(j.get(key)).isEqualTo("second");
      assertThat(j.pttl(key)).isPositive();
      write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"\"}");
      assertThat(j.get(key)).isEmpty();
      assertThat(j.pttl(key)).isEqualTo(-1);
      j.del(key);
      j.rpush(key, "list item");
      write(c, "redis_set", "{\"key\":\"write:string\",\"value\":\"now a string\"}");
      assertThat(j.type(key)).isEqualTo("string");
    }
  }

  @Test
  void collectionWritesPreserveRedisSemantics() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("write:hash", "write:list", "write:set", "write:zset");
      assertThat(write(c, "redis_hset", "{\"key\":\"write:hash\",\"fields\":{\"a\":\"1\",\"b\":\"2\"}}")
          .path("added").asLong()).isEqualTo(2);
      j.pexpire("write:hash", 60_000);
      assertThat(write(c, "redis_hset", "{\"key\":\"write:hash\",\"fields\":{\"a\":\"3\"}}")
          .path("added").asLong()).isZero();
      assertThat(j.hgetAll("write:hash")).isEqualTo(Map.of("a", "3", "b", "2"));
      assertThat(j.pttl("write:hash")).isPositive();
      assertThat(write(c, "redis_lpush", "{\"key\":\"write:list\",\"values\":[\"a\",\"b\"]}")
          .path("length").asLong()).isEqualTo(2);
      assertThat(write(c, "redis_rpush", "{\"key\":\"write:list\",\"values\":[\"c\",\"d\"]}")
          .path("length").asLong()).isEqualTo(4);
      assertThat(j.lrange("write:list", 0, -1)).containsExactly("b", "a", "c", "d");
      assertThat(write(c, "redis_sadd", "{\"key\":\"write:set\",\"values\":[\"a\",\"a\",\"b\"]}")
          .path("added").asLong()).isEqualTo(2);
      assertThat(j.smembers("write:set")).containsExactlyInAnyOrder("a", "b");
      assertThat(write(c, "redis_zadd", "{\"key\":\"write:zset\",\"members\":[{\"score\":1.5,\"value\":\"a\"},"
          + "{\"score\":-2,\"value\":\"b\"}]}").path("added").asLong()).isEqualTo(2);
      assertThat(write(c, "redis_zadd", "{\"key\":\"write:zset\",\"members\":[{\"score\":3,\"value\":\"a\"}]}")
          .path("added").asLong()).isZero();
      assertThat(j.zscore("write:zset", "a")).isEqualTo(3);
      assertThat(j.zrange("write:zset", 0, -1)).containsExactly("b", "a");
      assertThatThrownBy(() -> write(c, "redis_hset", "{\"key\":\"write:list\",\"fields\":{\"a\":\"b\"}}"))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("WRONGTYPE");
      assertThat(j.lrange("write:list", 0, -1)).containsExactly("b", "a", "c", "d");
    }
  }

  @Test
  void approvedBytesAndDatabaseAreUsedInsteadOfReplacementArguments() throws Exception {
    var c = Configs.local(redis).user("rw").databases(0, 2).build();
    byte[] key = {'b', 'i', 'n', ':', (byte) 0xff};
    String encoded = Base64.getEncoder().encodeToString(key);
    var call = Configs.call("redis_set", "{\"key\":\"" + encoded + "\",\"encoding\":\"base64\",\"database\":2,"
        + "\"value\":\"AP8=\",\"valueEncoding\":\"base64\"}");
    var payload = connector.describeAction(call, c).payload();
    connector.execute(Configs.call("redis_rpush", "{\"key\":\"write:replacement\",\"values\":[\"ignored\"],\"database\":0}"),
        c, TestSecrets.password("rw-pass"), TestCtx.of().approved(payload));
    try (Jedis j = redis.admin()) {
      assertThat(j.exists("write:replacement")).isFalse();
      assertThat(j.exists(key)).isFalse();
      j.select(2);
      assertThat(j.get(key)).containsExactly((byte) 0, (byte) 0xff);
    }
    var read = connector.execute(Configs.call("redis_get", "{\"key\":\"" + encoded
        + "\",\"encoding\":\"base64\",\"database\":2}"), c, TestSecrets.password("rw-pass"), TestCtx.of());
    OutputSchema.get(read);
    assertThat(read.structuredContent().at("/value/$base64").asString()).isEqualTo("AP8=");
  }

  @Test
  void readOnlyCredentialsAndCancellationCannotWrite() throws Exception {
    var c = Configs.local(redis).user("ro").build();
    var call = Configs.call("redis_set", "{\"key\":\"write:denied\",\"value\":\"v\"}");
    var payload = connector.describeAction(call, c).payload();
    // Unapproved, a change doesn't reach the server even with credentials that could write.
    assertThatThrownBy(() -> connector.execute(call, cfg(), TestSecrets.password("rw-pass"), TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThatThrownBy(() -> connector.execute(call, c, TestSecrets.password("ro-pass"),
        TestCtx.of().approved(payload)))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("NOPERM");
    var cancelled = TestCtx.of().approved(payload);
    cancelled.cancel();
    assertThatThrownBy(() -> connector.execute(call, cfg(), TestSecrets.password("rw-pass"), cancelled))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT));
    assertThatThrownBy(() -> connector.execute(call, cfg(), TestSecrets.password("rw-pass"),
        TestCtx.of().approved(payload).timeout(Duration.ofMillis(-1))))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT));
    try (Jedis j = redis.admin()) {
      assertThat(j.exists("write:denied")).isFalse();
    }
  }

  @Test
  void losingAWriteReplyNeverReborrowsOrRetriesAndLeavesTheOutcomeUnknown() throws Exception {
    var c = Configs.local(redis).advanced("noTouch", false).build();
    var settings = RedisSettings.parse(c);
    Instant deadline = Instant.now().plusSeconds(10);
    try (Jedis j = redis.admin()) {
      j.del("write:once");
    }
    // Warm the pool, then replace one borrowed connection with a spy that loses the response after sending.
    try (var warm = connector.clients().open(c, settings,
        Credentials.resolve(settings, TestSecrets.password(LocalRedis.DEFAULT_PASSWORD)), deadline)) {
      warm.call(Cmd.PING);
    }
    var pool = spy(connector.clients().current(c.id()));
    var borrowed = pool.borrow(deadline);
    var connection = spy(borrowed.connection());
    var request = (RedisWrite) RedisRequest.of("redis_rpush",
        TestCtx.JSON.readTree("{\"key\":\"write:once\",\"values\":[\"a\"]}"), c, settings);
    // The PING that checks the pooled connection is answered; the write reaches Redis, and its reply is lost.
    doCallRealMethod().doAnswer(invocation -> {
      invocation.callRealMethod();
      throw new JedisConnectionException("reply lost");
    }).when(connection).getOne();
    try (var session = new RedisSession(pool, new RedisClients.Borrowed(connection, true), Clock.systemUTC(), deadline)) {
      assertThatThrownBy(() -> session.write(request)).isInstanceOfSatisfying(ConnectorException.class, e -> {
        assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
        assertThat(e.getMessage()).startsWith("Outcome unknown: Redis did not confirm the write")
            .contains("may have been applied");
      });
      session.abort();
    }
    verify(pool, times(1)).borrow(any());
    // The PING and the write, once each: the write is never sent again.
    verify(connection, times(2)).executeCommand(org.mockito.ArgumentMatchers.<redis.clients.jedis.CommandObject<Object>>any());
    try (Jedis j = redis.admin()) {
      assertThat(j.lrange("write:once", 0, -1)).as("the write did apply").containsExactly("a");
    }
  }

  @Test
  void deletionsRemoveKeysAndElementsAndSayHowManyExisted() throws Exception {
    var c = cfg();
    byte[] binary = {'r', 'm', ':', (byte) 0xff};
    try (Jedis j = redis.admin()) {
      j.del("rm:a", "rm:b", "rm:h", "rm:s", "rm:z", "rm:str");
      j.set("rm:a", "1");
      j.rpush("rm:b", "x");
      j.hset("rm:h", Map.of("a", "1", "b", "2", "c", "3"));
      j.sadd("rm:s", "a", "b");
      j.zadd("rm:z", Map.of("a", 1.0, "b", 2.0));
      j.set("rm:str", "text");
      j.set(binary, new byte[] {'v'});
      JsonNode del = write(c, "redis_del", "{\"keys\":[\"rm:a\",\"rm:b\",\"rm:none\"]}");
      assertThat(del.path("deleted").asLong()).isEqualTo(2);
      assertThat(del.path("requested").asInt()).isEqualTo(3);
      assertThat(j.exists("rm:a", "rm:b")).isZero();
      assertThat(write(c, "redis_del", "{\"keys\":[\"" + Base64.getEncoder().encodeToString(binary)
          + "\"],\"encoding\":\"base64\"}").path("deleted").asLong()).isEqualTo(1);
      assertThat(j.exists(binary)).isFalse();
      assertThat(write(c, "redis_hdel", "{\"key\":\"rm:h\",\"fields\":[\"a\",\"b\",\"zz\"]}").path("removed")
          .asLong()).isEqualTo(2);
      assertThat(j.hgetAll("rm:h")).isEqualTo(Map.of("c", "3"));
      assertThat(write(c, "redis_srem", "{\"key\":\"rm:s\",\"values\":[\"a\",\"zz\"]}").path("removed").asLong())
          .isEqualTo(1);
      assertThat(j.smembers("rm:s")).containsExactly("b");
      assertThat(write(c, "redis_zrem", "{\"key\":\"rm:z\",\"values\":[\"b\"]}").path("removed").asLong())
          .isEqualTo(1);
      assertThat(j.zrange("rm:z", 0, -1)).containsExactly("a");
      assertThatThrownBy(() -> write(c, "redis_hdel", "{\"key\":\"rm:str\",\"fields\":[\"a\"]}"))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("WRONGTYPE");
      assertThat(j.get("rm:str")).isEqualTo("text");
    }
  }

  @Test
  void expirationsAreSetAndRemovedAndAShortOneDeletesTheKey() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("exp:k", "exp:gone", "exp:none");
      j.set("exp:k", "v");
      assertThat(write(c, "redis_expire", "{\"key\":\"exp:k\",\"ttlMs\":60000}").path("applied").asBoolean())
          .isTrue();
      assertThat(j.pttl("exp:k")).isBetween(1L, 60_000L);
      assertThat(write(c, "redis_expire", "{\"key\":\"exp:k\",\"persist\":true}").path("applied").asBoolean())
          .isTrue();
      assertThat(j.pttl("exp:k")).isEqualTo(-1);
      assertThat(write(c, "redis_expire", "{\"key\":\"exp:k\",\"persist\":true}").path("applied").asBoolean())
          .as("no expiration to remove").isFalse();
      assertThat(write(c, "redis_expire", "{\"key\":\"exp:none\",\"ttlMs\":1000}").path("applied").asBoolean())
          .isFalse();
      assertThat(write(c, "redis_expire", "{\"key\":\"exp:none\",\"persist\":true}").path("applied").asBoolean())
          .isFalse();
      assertThat(j.exists("exp:none")).isFalse();
      j.set("exp:gone", "v");
      write(c, "redis_expire", "{\"key\":\"exp:gone\",\"ttlMs\":1}");
      Thread.sleep(50);
      assertThat(j.exists("exp:gone")).isFalse();
    }
  }

  @Test
  void popsReturnWhatTheyRemoveAndCutLongValuesSayingSo() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("pop:l", "pop:big", "pop:str");
      j.rpush("pop:l", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j");
      JsonNode left = write(c, "redis_lpop", "{\"key\":\"pop:l\",\"count\":3}");
      assertThat(left.path("values").toString()).isEqualTo("[\"a\",\"b\",\"c\"]");
      assertThat(left.path("popped").asInt()).isEqualTo(3);
      assertThat(left.path("truncated").asBoolean()).isFalse();
      assertThat(write(c, "redis_rpop", "{\"key\":\"pop:l\"}").path("values").toString()).isEqualTo("[\"j\"]");
      assertThat(j.lrange("pop:l", 0, -1)).containsExactly("d", "e", "f", "g", "h", "i");
      assertThat(write(c, "redis_rpop", "{\"key\":\"pop:l\",\"count\":100}").path("values").toString())
          .isEqualTo("[\"i\",\"h\",\"g\",\"f\",\"e\",\"d\"]");
      assertThat(j.exists("pop:l")).isFalse();
      JsonNode none = write(c, "redis_lpop", "{\"key\":\"pop:l\",\"count\":5}");
      assertThat(none.path("values")).isEmpty();
      assertThat(none.path("popped").asInt()).isZero();
      j.rpush("pop:big".getBytes(StandardCharsets.UTF_8), new byte[] {(byte) 0xff, (byte) 0xfe},
          "y".repeat(20_000).getBytes(StandardCharsets.UTF_8));
      JsonNode big = write(c, "redis_lpop", "{\"key\":\"pop:big\",\"count\":2}");
      assertThat(big.path("values").get(0).toString()).isEqualTo("{\"$base64\":\"//4=\"}");
      assertThat(big.path("values").get(1).asString()).startsWith("yyy").endsWith("‹truncated 11,808 bytes›")
          .hasSizeLessThan(9_000);
      assertThat(big.path("truncated").asBoolean()).isTrue();
      assertThat(big.path("notes").get(0).asString()).contains("the list no longer holds them");
      assertThat(j.exists("pop:big")).isFalse();
      j.set("pop:str", "text");
      assertThatThrownBy(() -> write(c, "redis_lpop", "{\"key\":\"pop:str\"}")).hasMessageContaining("WRONGTYPE");
      assertThat(j.get("pop:str")).isEqualTo("text");
    }
  }

  @Test
  void countersCountFromZeroAndValuesJavaScriptCantHoldComeAsText() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("cnt:n", "cnt:big", "cnt:text");
      assertThat(write(c, "redis_incrby", "{\"key\":\"cnt:n\",\"by\":5}").path("value").asLong()).isEqualTo(5);
      JsonNode down = write(c, "redis_incrby", "{\"key\":\"cnt:n\",\"by\":-7}");
      assertThat(down.path("value").isIntegralNumber()).isTrue();
      assertThat(down.path("value").asLong()).isEqualTo(-2);
      j.set("cnt:big", "9007199254740990");
      JsonNode big = write(c, "redis_incrby", "{\"key\":\"cnt:big\",\"by\":5}");
      assertThat(big.path("value").isString()).isTrue();
      assertThat(big.path("value").asString()).isEqualTo("9007199254740995");
      assertThat(j.get("cnt:big")).isEqualTo("9007199254740995");
      j.set("cnt:text", "not a number");
      assertThatThrownBy(() -> write(c, "redis_incrby", "{\"key\":\"cnt:text\",\"by\":1}"))
          .isInstanceOf(ConnectorException.class)
          .hasMessage("Redis answered: ERR value is not an integer or out of range");
      assertThatThrownBy(() -> write(c, "redis_incrby", "{\"key\":\"cnt:big\",\"by\":9223372036854775807}"))
          .hasMessageContaining("overflow");
      assertThat(j.get("cnt:big")).isEqualTo("9007199254740995");
    }
  }

  @Test
  void streamEntriesAreAppendedAndMaxLenTrimsTheOldest() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("xs:s", "xs:t");
      String id = write(c, "redis_xadd", "{\"key\":\"xs:s\",\"fields\":{\"order\":\"42\",\"state\":\"new\"}}")
          .path("id").asString();
      assertThat(id).matches("[0-9]+-[0-9]+");
      assertThat(j.xrange("xs:s", "-", "+").getFirst().getFields()).isEqualTo(Map.of("order", "42", "state", "new"));
      assertThat(write(c, "redis_xadd", "{\"key\":\"xs:t\",\"id\":\"5-1\",\"fields\":{\"a\":\"1\"}}").path("id")
          .asString()).isEqualTo("5-1");
      assertThatThrownBy(() -> write(c, "redis_xadd", "{\"key\":\"xs:t\",\"id\":\"5-0\",\"fields\":{\"a\":\"1\"}}"))
          .hasMessageContaining("equal or smaller");
      assertThat(j.xlen("xs:t")).isEqualTo(1);
      Pipeline p = j.pipelined();
      for (int i = 0; i < 500; i++) {
        p.xadd("xs:s", XAddParams.xAddParams(), Map.of("n", Integer.toString(i)));
      }
      p.sync();
      write(c, "redis_xadd", "{\"key\":\"xs:s\",\"maxLen\":10,\"fields\":{\"last\":\"1\"}}");
      // MAXLEN ~ trims whole nodes of the stream: about 10 are left, never fewer.
      assertThat(j.xlen("xs:s")).isBetween(10L, 500L);
    }
  }

  @Test
  void aMessageReachesTheChannelsSubscribersExactly() throws Exception {
    var c = cfg();
    // A subscriber on a plain connection: Jedis' own pub/sub client needs a library the build leaves out.
    try (Connection subscriber = new Connection(new HostAndPort("127.0.0.1", redis.port),
        DefaultJedisClientConfig.builder().password(LocalRedis.DEFAULT_PASSWORD).protocol(RedisProtocol.RESP2)
            .socketTimeoutMillis(10_000).build())) {
      subscriber.sendCommand(Protocol.Command.SUBSCRIBE, "pub:events");
      assertThat(push(subscriber).getFirst()).isEqualTo("subscribe".getBytes(StandardCharsets.UTF_8));
      assertThat(write(c, "redis_publish", "{\"channel\":\"pub:events\",\"message\":\"order 42 shipped\"}")
          .path("receivers").asLong()).isEqualTo(1);
      assertThat(write(c, "redis_publish", "{\"channel\":\"pub:events\",\"message\":\"AP8=\","
          + "\"messageEncoding\":\"base64\"}").path("receivers").asLong()).isEqualTo(1);
      List<Object> first = push(subscriber);
      assertThat(first.get(0)).isEqualTo("message".getBytes(StandardCharsets.UTF_8));
      assertThat(first.get(1)).isEqualTo("pub:events".getBytes(StandardCharsets.UTF_8));
      assertThat(first.get(2)).isEqualTo("order 42 shipped".getBytes(StandardCharsets.UTF_8));
      assertThat((byte[]) push(subscriber).get(2)).containsExactly((byte) 0, (byte) 0xff);
      assertThat(write(c, "redis_publish", "{\"channel\":\"pub:nobody\",\"message\":\"m\"}").path("receivers")
          .asLong()).isZero();
    }
  }

  /** The next reply a subscribed connection gets: {@code [kind, channel, payload]}. */
  @SuppressWarnings("unchecked")
  private static List<Object> push(Connection subscriber) {
    return (List<Object>) subscriber.getOne();
  }

  @Test
  void everyNewChangeIsRefusedUnapprovedOrOutsideTheKeyListsBeforeTheServer() throws Exception {
    var scoped = Configs.local(redis).user("rw").advanced("keyAllowlist", new String[] {"cache:*"}).build();
    var open = cfg();
    List<String> tools = List.of("redis_del", "redis_expire", "redis_hdel", "redis_srem", "redis_zrem", "redis_lpop",
        "redis_rpop", "redis_incrby", "redis_publish", "redis_xadd");
    try (Jedis j = redis.admin()) {
      j.configResetStat();
      for (String tool : tools) {
        String arguments = RedisWriteTest.VALID.get(tool);
        var call = Configs.call(tool, arguments);
        assertThatThrownBy(() -> connector.execute(call, scoped, TestSecrets.password("rw-pass"), TestCtx.of()))
            .as(tool).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
        var outside = Configs.call(tool, RedisWriteTest.named(tool, arguments, "other:k").toString());
        assertThat(connector.classify(outside, scoped, Configs.policy(Env.DEV)).ruleId()).as(tool)
            .isEqualTo("dev.redis.key-not-allowed");
        var payload = connector.describeAction(outside, open).payload();
        assertThatThrownBy(() -> connector.execute(call, scoped, TestSecrets.password("rw-pass"),
            TestCtx.of().approved(payload)))
            .as(tool).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
      }
      assertThat(RedisIT.commands(j.info("commandstats"))).doesNotContain("del", "pexpire", "persist", "hdel",
          "srem", "zrem", "lpop", "rpop", "incrby", "publish", "xadd");
    }
    assertThat(connector.clients().pools()).isEmpty();
  }

  @Test
  void aPopWhoseReplyIsLostIsAnUnknownOutcomeAndItsValuesAreGone() throws Exception {
    var c = Configs.local(redis).advanced("noTouch", false).build();
    var settings = RedisSettings.parse(c);
    Instant deadline = Instant.now().plusSeconds(10);
    try (Jedis j = redis.admin()) {
      j.del("write:popped");
      j.rpush("write:popped", "a", "b");
    }
    try (var warm = connector.clients().open(c, settings,
        Credentials.resolve(settings, TestSecrets.password(LocalRedis.DEFAULT_PASSWORD)), deadline)) {
      warm.call(Cmd.PING);
    }
    var pool = spy(connector.clients().current(c.id()));
    var borrowed = pool.borrow(deadline);
    var connection = spy(borrowed.connection());
    var request = (RedisWrite) RedisRequest.of("redis_lpop",
        TestCtx.JSON.readTree("{\"key\":\"write:popped\",\"count\":2}"), c, settings);
    doCallRealMethod().doAnswer(invocation -> {
      invocation.callRealMethod();
      throw new JedisConnectionException("reply lost");
    }).when(connection).getOne();
    try (var session = new RedisSession(pool, new RedisClients.Borrowed(connection, true), Clock.systemUTC(),
        deadline)) {
      assertThatThrownBy(() -> session.write(request, 8 * 1024)).isInstanceOfSatisfying(ConnectorException.class,
          e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
            assertThat(e.getMessage()).endsWith("it may have removed values, which are then lost. Read the list "
                + "before retrying.");
          });
      session.abort();
    }
    // The PING and the pop, once each.
    verify(connection, times(2))
        .executeCommand(org.mockito.ArgumentMatchers.<redis.clients.jedis.CommandObject<Object>>any());
    try (Jedis j = redis.admin()) {
      assertThat(j.exists("write:popped")).as("the pop did run").isFalse();
    }
  }

  @Test
  void aPooledConnectionTheServerClosedIsReplacedBeforeTheWriteIsSent() throws Exception {
    var c = cfg();
    try (Jedis j = redis.admin()) {
      j.del("write:stale");
      assertThat(write(c, "redis_rpush", "{\"key\":\"write:stale\",\"values\":[\"first\"]}").path("length").asLong())
          .isEqualTo(1);
      // The server drops the connection the pool keeps idle for the next call.
      j.sendCommand(Protocol.Command.CLIENT, "KILL", "USER", "rw");

      assertThat(write(c, "redis_rpush", "{\"key\":\"write:stale\",\"values\":[\"second\"]}").path("length").asLong())
          .isEqualTo(2);
      assertThat(j.lrange("write:stale", 0, -1)).containsExactly("first", "second");
    }
  }
}
