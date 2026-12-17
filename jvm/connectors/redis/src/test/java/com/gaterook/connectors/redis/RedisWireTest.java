package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;

/**
 * The change tools and {@code redis_info} against {@link FakeRedis}, without a real Redis: the exact command on the
 * wire, the answer made of each reply, the {@code PING} that checks a pooled connection before a change, an unknown
 * outcome when a reply is lost after the command was sent, and the errors of servers that are too old or clustered.
 */
class RedisWireTest {

  private static final String PASSWORD = "fake-pass";
  private final RedisConnector connector = new RedisConnector();
  private FakeRedis fake;

  @BeforeEach
  void start() throws IOException {
    fake = FakeRedis.plain(PASSWORD);
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    fake.close();
  }

  private ConnectionConfig cfg() {
    return Configs.redis("127.0.0.1", fake.port).build();
  }

  /** The call as a person approved it: the payload of its exact action. */
  private ToolResult approved(ConnectionConfig c, String tool, String arguments, TestCtx ctx)
      throws ConnectorException {
    var call = Configs.call(tool, arguments);
    return connector.execute(call, c, TestSecrets.password(PASSWORD),
        ctx.approved(connector.describeAction(call, c).payload()));
  }

  private ToolResult approved(ConnectionConfig c, String tool, String arguments) throws ConnectorException {
    return approved(c, tool, arguments, TestCtx.of());
  }

  /** RESP with {@code ~} for each CRLF, which a CSV row can't hold. */
  private static String resp(String text) {
    return text.replace("~", "\r\n");
  }

  @ParameterizedTest(name = "{0} {1}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_del     | {"keys":["a","b","c"]}                               | DEL a b c
      redis_expire  | {"key":"a","ttlMs":60000}                            | PEXPIRE a 60000
      redis_expire  | {"key":"a","persist":true}                           | PERSIST a
      redis_hdel    | {"key":"h","fields":["a","b"]}                       | HDEL h a b
      redis_srem    | {"key":"s","values":["a"]}                           | SREM s a
      redis_zrem    | {"key":"z","values":["a","b"]}                       | ZREM z a b
      redis_lpop    | {"key":"l","count":2}                                | LPOP l 2
      redis_rpop    | {"key":"l"}                                          | RPOP l 1
      redis_incrby  | {"key":"n","by":-3}                                  | INCRBY n -3
      redis_publish | {"channel":"events","message":"hello there"}         | PUBLISH events hello there
      redis_xadd    | {"key":"x","fields":{"a":"1","b":"2"}}               | XADD x * a 1 b 2
      redis_xadd    | {"key":"x","id":"5-1","maxLen":10,"fields":{"a":"1"}} | XADD x MAXLEN ~ 10 5-1 a 1
      """)
  void eachChangeSendsExactlyItsCommandOnce(String tool, String arguments, String wire) throws Exception {
    String command = wire.split(" ")[0];
    fake.reply(command, ":0\r\n");
    approved(cfg(), tool, arguments);
    assertThat(fake.received(command)).containsExactly(wire);
  }

  @ParameterizedTest(name = "{0} {2}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_del     | {"keys":["a","b","c"]}                 | :2~                  | "requested":3,"deleted":2
      redis_expire  | {"key":"a","ttlMs":60000}              | :1~                  | "applied":true
      redis_expire  | {"key":"a","persist":true}             | :0~                  | "applied":false
      redis_hdel    | {"key":"h","fields":["a","b"]}         | :1~                  | "removed":1
      redis_srem    | {"key":"s","values":["a"]}             | :1~                  | "removed":1
      redis_zrem    | {"key":"z","values":["a","b"]}         | :0~                  | "removed":0
      redis_lpop    | {"key":"l","count":2}          | *2~$1~a~$2~bc~ | "values":["a","bc"],"popped":2,"truncated":false
      redis_rpop    | {"key":"l"}                    | *-1~            | "values":[],"popped":0,"truncated":false
      redis_incrby  | {"key":"n","by":-3}                    | :-2~                 | "value":-2
      redis_incrby  | {"key":"n","by":1}                     | :9007199254740991~   | "value":9007199254740991
      redis_incrby  | {"key":"n","by":1}                     | :9007199254740992~   | "value":"9007199254740992"
      redis_incrby  | {"key":"n","by":-1}                    | :-9007199254740992~  | "value":"-9007199254740992"
      redis_publish | {"channel":"events","message":"hello"} | :3~                  | "receivers":3
      redis_xadd    | {"key":"x","fields":{"a":"1"}}         | $15~1700000000000-0~ | "id":"1700000000000-0"
      """)
  void eachChangeAnswersWithItsReply(String tool, String arguments, String reply, String fields) throws Exception {
    String command = ((RedisWrite) RedisRequest.of(tool, TestCtx.JSON.readTree(arguments), cfg(),
        RedisSettings.parse(cfg()))).command().wire();
    fake.reply(command, resp(reply));
    ToolResult r = approved(cfg(), tool, arguments);
    assertThat(r.isError()).isFalse();
    String target = tool.equals("redis_del") ? "" : tool.equals("redis_publish") ? "\"channel\":\"events\","
        : "\"key\":" + TestCtx.JSON.readTree(arguments).path("key") + ",";
    assertThat(r.structuredContent().toString()).isEqualTo("{\"tool\":\"" + tool + "\"," + target + "\"database\":0,"
        + fields + "}");
    assertThat(r.content().getFirst().text()).isNotBlank();
  }

  @Test
  void aPooledConnectionIsCheckedWithPingBeforeTheChangeAndNothingIsSentTwice() throws Exception {
    ConnectionConfig c = cfg();
    fake.reply("DEL", ":1\r\n");
    approved(c, "redis_del", "{\"keys\":[\"cache:a\"]}");
    fake.commands.clear();
    approved(c, "redis_del", "{\"keys\":[\"cache:b\"]}");
    assertThat(fake.commands).containsExactly("PING", "DEL cache:b");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_del     | {"keys":["a","b"]}                 | keys
      redis_expire  | {"key":"a","ttlMs":5}              | key
      redis_hdel    | {"key":"h","fields":["a"]}         | key
      redis_srem    | {"key":"s","values":["a"]}         | key
      redis_zrem    | {"key":"z","values":["a"]}         | key
      redis_lpop    | {"key":"l","count":3}              | list
      redis_rpop    | {"key":"l"}                        | list
      redis_incrby  | {"key":"n","by":5}                 | key
      redis_publish | {"channel":"c","message":"m"}      | channel
      redis_xadd    | {"key":"x","fields":{"a":"1"}}     | stream
      """)
  void aReplyLostAfterTheCommandIsAnUnknownOutcomeAndNeverRetried(String tool, String arguments, String what)
      throws Exception {
    String open = switch (what) {
      case "keys" -> "it may have deleted the keys. Read them before retrying.";
      case "list" -> "it may have removed values, which are then lost. Read the list before retrying.";
      case "channel" -> "it may have been delivered. Publishing it again may deliver it twice.";
      case "stream" -> "it may have added the entry. Read the stream before retrying.";
      default -> "it may have been applied. Read the key before retrying.";
    };
    String command = ((RedisWrite) RedisRequest.of(tool, TestCtx.JSON.readTree(arguments), cfg(),
        RedisSettings.parse(cfg()))).command().wire();
    fake.reply(command, FakeRedis.DROP);
    assertThatThrownBy(() -> approved(cfg(), tool, arguments)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
      assertThat(e.countsForCircuitBreaker()).isFalse();
      assertThat(e.getMessage()).isEqualTo("Outcome unknown: Redis did not confirm the write on 127.0.0.1:" + fake.port
          + "; " + open);
    });
    assertThat(fake.received(command)).hasSize(1);
  }

  @Test
  void aServerOlderThanSixTwoRefusesThePopCountBeforeItRuns() {
    fake.reply("RPOP", "-ERR wrong number of arguments for 'rpop' command\r\n");
    assertThatThrownBy(() -> approved(cfg(), "redis_rpop", "{\"key\":\"cache:l\",\"count\":2}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).isEqualTo("LPOP and RPOP with a count need Redis 6.2 or later, and 127.0.0.1:"
              + fake.port + " is older. Nothing was removed.");
        });
  }

  @Test
  void aClusterNodeRefusesKeysOfDifferentSlots() {
    fake.reply("DEL", "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    assertThatThrownBy(() -> approved(cfg(), "redis_del", "{\"keys\":[\"cache:a\",\"cache:b\"]}"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).startsWith("127.0.0.1:" + fake.port + " is a Redis Cluster node: it refuses keys "
              + "of different hash slots in one command, and nothing was changed.").endsWith(RedisErrors.CLUSTER);
        });
  }

  @Test
  void poppedValuesAreAllInTheAnswerEachCutToItsShare() throws Exception {
    StringBuilder reply = new StringBuilder("*100\r\n");
    for (int i = 0; i < 100; i++) {
      String v = (char) ('a' + i % 26) + "x".repeat(1_999);
      reply.append('$').append(v.length()).append("\r\n").append(v).append("\r\n");
    }
    fake.reply("LPOP", reply.toString());
    TestCtx prod = TestCtx.of().with(TestCtx.prod());
    ToolResult r = approved(cfg(), "redis_lpop", "{\"key\":\"cache:q\",\"count\":100}", prod);
    JsonNode s = r.structuredContent();
    assertThat(fake.received("LPOP")).containsExactly("LPOP cache:q 100");
    assertThat(s.path("popped").asInt()).isEqualTo(100);
    assertThat(s.path("values")).hasSize(100);
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(r.truncated()).isTrue();
    // Prod answers carry 256 KiB; each copy of the values gets a third, so 100 values get about 840 bytes each.
    long budget = TestCtx.prod().maxResponseBytes() / 3;
    assertThat((long) s.path("values").toString().getBytes(StandardCharsets.UTF_8).length)
        .isLessThanOrEqualTo(budget);
    String first = s.path("values").get(0).asString();
    assertThat(first).startsWith("axxx").endsWith(" bytes›").contains("…‹truncated ");
    assertThat(s.path("notes").get(0).asString()).contains("LPOP removed them whole: the list no longer holds them");
    assertThat(r.content().getFirst().text()).startsWith("Removed 100 values from the head of \"cache:q\"; GateRook "
        + "keeps no copy.");
  }

  @Test
  void infoReadsEachSectionAndTheKeyCountWithoutAddresses() throws Exception {
    fake.reply("INFO", words -> FakeRedis.bulk(switch (words.get(1)) {
      case "server" -> "# Server\r\nredis_version:7.2.4\r\nredis_git_sha1:00000000\r\nuptime_in_seconds:12\r\n"
          + "executable:/usr/local/bin/redis-server\r\n";
      case "memory" -> "# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\nmem_fragmentation_ratio:1.25\r\n";
      case "replication" -> "# Replication\r\nrole:master\r\nconnected_slaves:1\r\n"
          + "slave0:ip=10.1.2.3,port=6380,state=online,offset=42,lag=0\r\nmaster_repl_offset:42\r\n";
      case "keyspace" -> "# Keyspace\r\ndb0:keys=3,expires=1,avg_ttl=9\r\ndb2:keys=12,expires=0,avg_ttl=0\r\n";
      default -> "";
    }));
    ToolResult r = OutputSchema.info(connector.execute(Configs.call("redis_info", "{\"sections\":[\"server\","
        + "\"memory\",\"replication\",\"keyspace\"]}"), cfg(), TestSecrets.password(PASSWORD), TestCtx.of()));
    JsonNode s = r.structuredContent();
    assertThat(fake.received("INFO")).containsExactly("INFO server", "INFO memory", "INFO replication",
        "INFO keyspace");
    assertThat(fake.received("DBSIZE")).containsExactly("DBSIZE");
    assertThat(s.path("database").asInt()).isZero();
    assertThat(s.path("keys").asLong()).isEqualTo(3);
    assertThat(s.at("/sections/server").toString()).isEqualTo("{\"redis_version\":\"7.2.4\",\"redis_git_sha1\":"
        + "\"00000000\",\"uptime_in_seconds\":12,\"executable\":\"/usr/local/bin/redis-server\"}");
    assertThat(s.at("/sections/memory").toString()).isEqualTo("{\"used_memory\":1048576,\"used_memory_human\":"
        + "\"1.00M\",\"mem_fragmentation_ratio\":1.25}");
    assertThat(s.at("/sections/replication/slave0").toString()).isEqualTo("{\"port\":6380,\"state\":\"online\","
        + "\"offset\":42,\"lag\":0}");
    assertThat(s.at("/sections/keyspace").toString()).isEqualTo("{\"db0\":{\"keys\":3,\"expires\":1,\"avg_ttl\":9}}");
    assertThat(r.content().getFirst().text()).startsWith("INFO server, memory, replication, keyspace · 3 keys in "
        + "database 0 · ");
    // The sections and the key count of the database a call names, among those the connection selects.
    ConnectionConfig two = Configs.redis("127.0.0.1", fake.port).databases(0, 2).build();
    JsonNode selected = OutputSchema.info(connector.execute(Configs.call("redis_info", "{\"sections\":[\"keyspace\"],"
        + "\"database\":2}"), two, TestSecrets.password(PASSWORD), TestCtx.of())).structuredContent();
    assertThat(selected.path("database").asInt()).isEqualTo(2);
    assertThat(selected.at("/sections/keyspace").propertyNames()).containsExactly("db0", "db2");
    assertThat(fake.received("SELECT")).contains("SELECT 2");
  }

  @Test
  void anAclThatRefusesInfoSaysWhatToDoAndARefusedKeyCountIsLeftOut() throws Exception {
    fake.reply("INFO", "-NOPERM User ro has no permissions to run the 'info' command\r\n");
    ConnectionConfig ro = Configs.redis("127.0.0.1", fake.port).user("ro").build();
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_info", "{}"), ro, TestSecrets.password(PASSWORD),
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).isEqualTo("The user ro may not run INFO on 127.0.0.1:" + fake.port + ". Redis "
              + "counts INFO among the @dangerous commands, which read-only users usually leave out: the person can "
              + "allow +info for this user. describe_connection shows the server's version and key count meanwhile.");
        });
    assertThat(fake.received("INFO")).hasSize(1);

    fake.reply("INFO", FakeRedis.bulk("# Server\r\nredis_version:7.2.4\r\n"));
    fake.reply("DBSIZE", "-NOPERM User ro has no permissions to run the 'dbsize' command\r\n");
    JsonNode s = OutputSchema.info(connector.execute(Configs.call("redis_info", "{\"sections\":[\"server\"]}"), ro,
        TestSecrets.password(PASSWORD), TestCtx.of())).structuredContent();
    assertThat(s.path("keys").isNull()).isTrue();
    assertThat(s.at("/sections/server/redis_version").asString()).isEqualTo("7.2.4");
    assertThat(s.path("notes").toString()).contains("DBSIZE isn't allowed for ro");

    fake.reply("INFO", "-ERR unknown command 'INFO', with args beginning with: 'server' \r\n");
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_info", "{}"), ro, TestSecrets.password(PASSWORD),
        TestCtx.of())).hasMessage("127.0.0.1:" + fake.port + " doesn't run INFO: managed services may rename or "
            + "turn it off. describe_connection shows the server's version and key count.");
  }

  @Test
  void theDefaultSectionsAreASmallSet() throws Exception {
    fake.reply("INFO", words -> FakeRedis.bulk("# " + words.get(1) + "\r\nfield:1\r\n"));
    connector.execute(Configs.call("redis_info", "{}"), cfg(), TestSecrets.password(PASSWORD), TestCtx.of());
    assertThat(fake.received("INFO")).containsExactlyElementsOf(
        RedisInfo.DEFAULT.stream().map(section -> "INFO " + section).toList());
    assertThat(RedisInfo.DEFAULT).isEqualTo(List.of("server", "clients", "memory", "keyspace"));
  }
}
