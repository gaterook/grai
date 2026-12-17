package com.gaterook.connectors.redis;

import static java.util.Map.entry;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolDefinition;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.node.ObjectNode;

/**
 * The change tools without a server: their definitions, argument checks and refusals, the exact wire command each one
 * previews, the approved payload that runs instead of the arguments, limits, and that nothing runs unapproved.
 */
class RedisWriteTest {

  /** Valid arguments of every change tool, on keys {@link #cfg} allows. */
  static final Map<String, String> VALID = Map.ofEntries(
      entry("redis_set", "{\"key\":\"cache:k\",\"value\":\"\"}"),
      entry("redis_hset", "{\"key\":\"cache:k\",\"fields\":{\"a\":\"1\"}}"),
      entry("redis_lpush", "{\"key\":\"cache:k\",\"values\":[\"a\",\"b\"]}"),
      entry("redis_rpush", "{\"key\":\"cache:k\",\"values\":[\"a\",\"b\"]}"),
      entry("redis_sadd", "{\"key\":\"cache:k\",\"values\":[\"a\",\"a\"]}"),
      entry("redis_zadd", "{\"key\":\"cache:k\",\"members\":[{\"score\":-1.5,\"value\":\"a\"}]}"),
      entry("redis_del", "{\"keys\":[\"cache:k\",\"cache:l\"]}"),
      entry("redis_expire", "{\"key\":\"cache:k\",\"ttlMs\":60000}"),
      entry("redis_hdel", "{\"key\":\"cache:k\",\"fields\":[\"a\"]}"),
      entry("redis_srem", "{\"key\":\"cache:k\",\"values\":[\"a\"]}"),
      entry("redis_zrem", "{\"key\":\"cache:k\",\"values\":[\"a\"]}"),
      entry("redis_lpop", "{\"key\":\"cache:k\",\"count\":3}"),
      entry("redis_rpop", "{\"key\":\"cache:k\"}"),
      entry("redis_incrby", "{\"key\":\"cache:k\",\"by\":-1}"),
      entry("redis_publish", "{\"channel\":\"cache:events\",\"message\":\"m\"}"),
      entry("redis_rename", "{\"key\":\"cache:k\",\"destination\":\"cache:dest\"}"),
      entry("redis_xadd", "{\"key\":\"cache:k\",\"fields\":{\"a\":\"1\"},\"maxLen\":100}"));

  /** Whether a change can make data disappear (replace, delete, remove, expire). */
  static final Map<String, Boolean> DESTRUCTIVE = Map.ofEntries(
      entry("redis_set", true), entry("redis_hset", true), entry("redis_lpush", false), entry("redis_rpush", false),
      entry("redis_sadd", false), entry("redis_zadd", true), entry("redis_del", true), entry("redis_expire", true),
      entry("redis_hdel", true), entry("redis_srem", true), entry("redis_zrem", true), entry("redis_lpop", true),
      entry("redis_rpop", true), entry("redis_incrby", false), entry("redis_publish", false),
      entry("redis_rename", true), entry("redis_xadd", false));

  private final RedisConnector connector = new RedisConnector();
  private final ConnectionConfig cfg = Configs.redis("127.0.0.1", 1)
      .advanced("keyAllowlist", new String[] {"cache:*"})
      .advanced("keyDenylist", new String[] {"cache:secret*"}).build();

  @AfterEach
  void close() {
    connector.close();
  }

  static Stream<Arguments> valid() {
    return VALID.entrySet().stream().sorted(Map.Entry.comparingByKey())
        .map(e -> Arguments.of(e.getKey(), e.getValue()));
  }

  /** {@code arguments} with {@code name} as the key, among the keys or as the channel of {@code tool}. */
  static ObjectNode named(String tool, String arguments, String name) {
    ObjectNode a = (ObjectNode) TestCtx.JSON.readTree(arguments);
    switch (tool) {
      case "redis_del" -> a.putArray("keys").add("cache:ok").add(name);
      case "redis_publish" -> a.put("channel", name);
      default -> a.put("key", name);
    }
    return a;
  }

  @Test
  void writeDefinitionsRequireApprovalInEveryEnvironment() {
    var registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    List<ToolDefinition> changes = connector.manifest().tools().stream().filter(ToolDefinition::mutating).toList();
    assertThat(changes).extracting(ToolDefinition::name).containsExactlyInAnyOrderElementsOf(VALID.keySet());
    for (ToolDefinition tool : changes) {
      assertThat(tool.nature()).isEqualTo(ToolDefinition.Nature.MUTATION);
      assertThat(tool.defaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
      assertThat(tool.prodDefaultMode()).isEqualTo(ToolDefinition.Mode.APPROVAL);
      assertThat(tool.readOnlyModeAllowed()).isFalse();
      assertThat(tool.annotations().readOnlyHint()).isFalse();
      assertThat(tool.annotations().idempotentHint()).isFalse();
      assertThat(tool.annotations().destructiveHint()).as(tool.name()).isEqualTo(DESTRUCTIVE.get(tool.name()));
      assertThat(tool.outputSchema()).isNull();
      assertThat(tool.name()).matches("^redis_[a-z0-9_]{1,58}$");
      assertThat(tool.title()).isNotEqualTo(tool.name());
      assertThat(tool.description()).endsWith(" Requires approval by default.");
      assertThat(tool.inputSchema().path("type").asString()).isEqualTo("object");
      assertThat(tool.inputSchema().path("additionalProperties").asBoolean(true)).isFalse();
      assertThat(tool.inputSchema().at("/properties/connection").toString()).isEqualTo("{\"type\":\"string\"}");
      assertThat(tool.inputSchema().has("oneOf") || tool.inputSchema().has("anyOf") || tool.inputSchema().has("allOf"))
          .as("%s: no combinator at the top, which some clients refuse", tool.name()).isFalse();
      var schema = registry.getSchema(SchemaLocation.of("urn:test:" + tool.name()), tool.inputSchema());
      ObjectNode valid = ((ObjectNode) TestCtx.JSON.readTree(VALID.get(tool.name()))).put("connection", "cache-redis");
      assertThat(schema.validate(valid)).as(tool.name()).isEmpty();
      valid.put("command", "FLUSHALL");
      assertThat(schema.validate(valid)).as(tool.name()).isNotEmpty();
    }
  }

  @Test
  void theExpireSchemaTakesTtlOrPersistButNotBoth() {
    var schema = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12).getSchema(
        SchemaLocation.of("urn:test:redis_expire"), connector.manifest().tools().stream()
            .filter(t -> t.name().equals("redis_expire")).findFirst().orElseThrow().inputSchema());
    assertThat(schema.validate(TestCtx.JSON.readTree("{\"connection\":\"c\",\"key\":\"k\",\"persist\":true}")))
        .isEmpty();
    assertThat(schema.validate(TestCtx.JSON.readTree("{\"connection\":\"c\",\"key\":\"k\",\"persist\":false}")))
        .isNotEmpty();
    assertThat(schema.validate(TestCtx.JSON.readTree("{\"connection\":\"c\",\"key\":\"k\",\"persist\":true,"
        + "\"ttlMs\":5}"))).isNotEmpty();
    // Neither: the schema can't say it without a combinator at the top; classify refuses it.
    assertThat(connector.classify(Configs.call("redis_expire", "{\"key\":\"cache:k\"}"), cfg,
        Configs.policy(Env.DEV)).reason()).isEqualTo("Pass ttlMs to set the key's expiration, or persist: true to "
            + "remove it.");
  }

  @ParameterizedTest
  @MethodSource("valid")
  void mutationsRoundTripThroughTheExactApprovedPayload(String tool, String arguments) throws Exception {
    var call = Configs.call(tool, arguments);
    for (Env env : Env.values()) {
      Classification c = connector.classify(call, cfg, Configs.policy(env));
      assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
      assertThat(c.reason()).isNotBlank().endsWith(".");
    }
    var preview = connector.describeAction(call, cfg);
    var restored = RedisRequest.of(tool, preview.payload(), cfg, RedisSettings.parse(cfg));
    assertThat(restored.payload()).isEqualTo(preview.payload());
    assertThat(((RedisWrite) restored).preview()).isEqualTo(preview.text());
    assertThat(preview.target()).endsWith("/0");
    assertThat(preview.payload().path("tool").asString()).isEqualTo(tool);
    for (String key : List.of("other:k", "cache:secret1")) {
      var deniedCall = Configs.call(tool, named(tool, arguments, key).toString());
      assertThat(connector.classify(deniedCall, cfg, Configs.policy(Env.DEV)).ruleId())
          .isEqualTo("dev.redis.key-not-allowed");
      assertThatThrownBy(() -> connector.execute(deniedCall, cfg, TestSecrets.password("x"), TestCtx.of()))
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
      // The same denied key in an approved payload is refused again where it would run.
      var payload = connector.describeAction(deniedCall, Configs.redis("127.0.0.1", 1).build()).payload();
      assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"), TestCtx.of().approved(payload)))
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    assertThat(connector.clients().pools()).isEmpty();
  }

  @ParameterizedTest
  @MethodSource("valid")
  void aChangeRunsOnlyWithAnApprovedPayload(String tool, String arguments) {
    var call = Configs.call(tool, arguments);
    assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"), TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          String expected = tool.equals("redis_rename") ? "A human must approve renaming a Redis key."
              : tool + " changes Redis: it runs only with the request a person approved, or under an explicit Bypass. "
                  + "Nothing was sent to Redis.";
          assertThat(e.getMessage()).isEqualTo(expected);
        });
    assertThat(connector.clients().pools()).isEmpty();
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_set     | {"key":"cache:k"}
      redis_set     | {"key":"cache:k","value":null}
      redis_set     | {"key":"cache:k","value":42}
      redis_set     | {"key":"cache:k","value":"a","ttlMs":0}
      redis_set     | {"key":"cache:k","value":"a","ttlMs":1.5}
      redis_set     | {"key":"cache:k","value":"a","ttlMs":18446744073709551617}
      redis_set     | {"key":"cache:k","value":"a","ttlMs":100,"keepTtl":true}
      redis_set     | {"key":"cache:k","value":"a","keepTtl":"true"}
      redis_set     | {"key":"cache:k","value":"a","condition":"NX XX"}
      redis_set     | {"key":"cache:k","value":"!","valueEncoding":"base64"}
      redis_set     | {"key":"cache:k","value":"a","valueEncoding":"hex"}
      redis_set     | {"key":"cache:k","value":"a","encoding":false}
      redis_set     | {"key":"cache:k","value":"a","database":18446744073709551616}
      redis_set     | {"key":"cache:k","value":"a","command":"FLUSHALL"}
      redis_hset    | {"key":"cache:k","fields":{}}
      redis_hset    | {"key":"cache:k","fields":{"a":1}}
      redis_lpush   | {"key":"cache:k","values":[]}
      redis_rpush   | {"key":"cache:k","values":"a"}
      redis_sadd    | {"key":"cache:k","values":[null]}
      redis_zadd    | {"key":"cache:k","members":[{"score":"1","value":"a"}]}
      redis_zadd    | {"key":"cache:k","members":[{"score":1e999,"value":"a"}]}
      redis_zadd    | {"key":"cache:k","members":[{"score":1,"value":"a","nx":true}]}
      redis_del     | {"keys":[]}
      redis_del     | {"keys":"cache:k"}
      redis_del     | {"key":"cache:k"}
      redis_del     | {"keys":["cache:k",""]}
      redis_del     | {"keys":["cache:k",42]}
      redis_del     | {"keys":["!"],"encoding":"base64"}
      redis_del     | {"keys":["cache:k"],"pattern":"cache:*"}
      redis_expire  | {"key":"cache:k"}
      redis_expire  | {"key":"cache:k","ttlMs":0}
      redis_expire  | {"key":"cache:k","ttlMs":2147483647001}
      redis_expire  | {"key":"cache:k","ttlMs":100,"persist":true}
      redis_expire  | {"key":"cache:k","persist":false}
      redis_expire  | {"key":"cache:k","persist":"true"}
      redis_expire  | {"key":"cache:k","ttlMs":100,"condition":"NX"}
      redis_hdel    | {"key":"cache:k","fields":[]}
      redis_hdel    | {"key":"cache:k","fields":{"a":"1"}}
      redis_srem    | {"key":"cache:k","values":[1]}
      redis_zrem    | {"key":"cache:k","members":[{"score":1,"value":"a"}]}
      redis_lpop    | {"key":"cache:k","count":0}
      redis_lpop    | {"key":"cache:k","count":101}
      redis_rpop    | {"key":"cache:k","count":1.5}
      redis_rpop    | {"key":"cache:k","count":"2"}
      redis_incrby  | {"key":"cache:k"}
      redis_incrby  | {"key":"cache:k","by":1.5}
      redis_incrby  | {"key":"cache:k","by":9223372036854775808}
      redis_incrby  | {"key":"cache:k","by":"1"}
      redis_publish | {"channel":"cache:c"}
      redis_publish | {"channel":"","message":"m"}
      redis_publish | {"key":"cache:c","message":"m"}
      redis_publish | {"channel":"cache:c","message":"!","messageEncoding":"base64"}
      redis_publish | {"channel":"cache:c","message":"m","messageEncoding":"hex"}
      redis_xadd    | {"key":"cache:k","fields":{}}
      redis_xadd    | {"key":"cache:k","fields":{"a":1}}
      redis_xadd    | {"key":"cache:k","fields":["a","1"]}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"0-0"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"1"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"1-*"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"MAXLEN"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"1-2-3"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"id":"18446744073709551616-0"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"maxLen":0}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"maxLen":"10"}
      redis_xadd    | {"key":"cache:k","fields":{"a":"1"},"nomkstream":true}
      """)
  void invalidWritesAreRefusedBeforeOpeningASocket(String tool, String arguments) {
    var call = Configs.call(tool, arguments);
    assertThat(connector.classify(call, cfg, Configs.policy(Env.DEV)).ruleId()).isEqualTo("dev.redis.bad-argument");
    assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"), TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThat(connector.clients().pools()).isEmpty();
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
      redis_del     | {"keys":["a","b"]}                                       | DEL "a" "b"
      redis_del     | {"keys":["Y2FjaGU6/w==","Y2FjaGU6AQ=="],"encoding":"base64"} | DEL "cache:\\xff" "cache:\\x01"
      redis_expire  | {"key":"a","ttlMs":1500}                                 | PEXPIRE "a" "1500"
      redis_expire  | {"key":"a","persist":true}                               | PERSIST "a"
      redis_hdel    | {"key":"h","fields":["a","b\\n"]}                        | HDEL "h" "a" "b\\n"
      redis_srem    | {"key":"s","values":["x"]}                               | SREM "s" "x"
      redis_zrem    | {"key":"z","values":["x","y"]}                           | ZREM "z" "x" "y"
      redis_lpop    | {"key":"l"}                                              | LPOP "l" "1"
      redis_rpop    | {"key":"l","count":100}                                  | RPOP "l" "100"
      redis_incrby  | {"key":"n","by":-9223372036854775808}                    | INCRBY "n" "-9223372036854775808"
      redis_publish | {"channel":"c","message":"AP8=","messageEncoding":"base64"} | PUBLISH "c" "\\x00\\xff"
      redis_publish | {"channel":"Y2FjaGU6/w==","encoding":"base64","message":"é"} | PUBLISH "cache:\\xff" "\\xc3\\xa9"
      redis_xadd    | {"key":"x","fields":{"a":"1"}}                           | XADD "x" "*" "a" "1"
      redis_xadd    | {"key":"x","fields":{"a":""},"id":"7-7","maxLen":9}      | XADD "x" "MAXLEN" "~" "9" "7-7" "a" ""
      """)
  void theExactActionIsTheCommandAsSent(String tool, String arguments, String wire) throws Exception {
    ConnectionConfig cfg = Configs.redis("127.0.0.1", 1).build();
    var call = Configs.call(tool, arguments);
    ActionPreview p = connector.describeAction(call, cfg);
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.COMMAND);
    assertThat(p.text()).isEqualTo(wire);
    RedisWrite w = (RedisWrite) RedisRequest.of(tool, p.payload(), cfg, RedisSettings.parse(cfg));
    assertThat(RedisSession.args(w.command(), w.arguments().toArray()).size()).isEqualTo(1 + w.arguments().size());
    assertThat(p.summary()).startsWith(tool + " ").endsWith(" · cache-redis (dev)");
  }

  @Test
  void everyChangeTakesANoteForTheApproverThatIsNeverSent() {
    for (ToolDefinition t : connector.manifest().tools()) {
      assertThat(t.inputSchema().has("properties") && t.inputSchema().path("properties").has("note"))
          .as(t.name()).isEqualTo(t.mutating());
    }
    ActionPreview del = connector.describeAction(Configs.call("redis_del", "{\"keys\":[\"cache:a\"],\"note\":"
        + "\"Clean up the test keys\"}"), cfg);
    assertThat(del.text()).isEqualTo("DEL \"cache:a\"");
    assertThat(del.payload().has("note")).isFalse();
  }

  @Test
  void theApproverIsToldWhatCantBeUndone() {
    ActionPreview del = connector.describeAction(Configs.call("redis_del", "{\"keys\":[\"cache:a\",\"cache:b\","
        + "\"cache:c\"]}"), cfg);
    assertThat(del.summary()).isEqualTo("redis_del \"cache:a\" and 2 more · cache-redis (dev)");
    assertThat(del.fields()).containsExactly(new ActionPreview.Field("Keys", "3"));
    assertThat(del.warnings()).containsExactly("DEL deletes those of these 3 keys that exist, and their values. "
        + "GateRook keeps no copy to restore them from.");
    ActionPreview one = connector.describeAction(Configs.call("redis_del", "{\"keys\":[\"cache:a\"]}"), cfg);
    assertThat(one.warnings()).containsExactly("DEL deletes \"cache:a\" and its value, if it exists. GateRook keeps "
        + "no copy to restore it from.");
    assertThat(del.auditFacets()).containsEntry("redis.key", "cache:a");

    ActionPreview pop = connector.describeAction(Configs.call("redis_rpop", "{\"key\":\"cache:q\",\"count\":5}"), cfg);
    assertThat(pop.fields()).containsExactly(new ActionPreview.Field("Key", "\"cache:q\""),
        new ActionPreview.Field("Removes", "up to 5 values from the tail"));
    assertThat(pop.warnings()).containsExactly("RPOP removes up to 5 values from the tail of \"cache:q\". They come "
        + "back in the answer only, cut where they don't fit it, and are kept nowhere else: once removed, they are "
        + "gone.");

    ActionPreview trim = connector.describeAction(Configs.call("redis_xadd", "{\"key\":\"cache:x\",\"fields\":"
        + "{\"a\":\"1\"},\"maxLen\":1000}"), cfg);
    assertThat(trim.fields()).contains(new ActionPreview.Field("Trim", "MAXLEN ~ 1,000"));
    assertThat(trim.warnings()).containsExactly("MAXLEN ~ 1,000 may trim the oldest entries of \"cache:x\" down to "
        + "about 1,000. Trimmed entries are gone; GateRook keeps no copy.");
    assertThat(connector.describeAction(Configs.call("redis_xadd", "{\"key\":\"cache:x\",\"fields\":{\"a\":\"1\"}}"),
        cfg).warnings()).isEmpty();

    ActionPreview publish = connector.describeAction(Configs.call("redis_publish", "{\"channel\":\"cache:events\","
        + "\"message\":\"hello\"}"), cfg);
    assertThat(publish.fields()).containsExactly(new ActionPreview.Field("Channel", "\"cache:events\""),
        new ActionPreview.Field("Message", "5 bytes"));
    assertThat(publish.auditFacets()).containsExactly(entry("redis.channel", "cache:events"));
    assertThat(publish.warnings().getFirst()).contains("belongs to the whole server, not to a database");

    assertThat(connector.describeAction(Configs.call("redis_expire", "{\"key\":\"cache:k\",\"ttlMs\":60000}"), cfg)
        .fields()).containsExactly(new ActionPreview.Field("Key", "\"cache:k\""),
            new ActionPreview.Field("Expires in", "60,000 ms"));
    assertThat(connector.describeAction(Configs.call("redis_set", "{\"key\":\"cache:k\",\"value\":\"v\"}"), cfg)
        .warnings()).isEmpty();
  }

  @Test
  void oneRefusedKeyRefusesTheWholeDeletionAndAChannelIsHeldToTheKeyLists() {
    Classification del = connector.classify(Configs.call("redis_del", "{\"keys\":[\"cache:a\",\"cache:secret1\","
        + "\"other:x\"]}"), cfg, Configs.policy(Env.PROD));
    assertThat(del.ruleId()).isEqualTo("prod.redis.key-not-allowed");
    assertThat(del.reason()).isEqualTo("cache-redis doesn't let agents delete \"cache:secret1\": it matches a pattern "
        + "of \"Keys the agent never accesses\".");
    Classification binary = connector.classify(Configs.call("redis_del", "{\"keys\":[\"Y2FjaGU6/w==\","
        + "\"ZXZlbnRzOv4=\"],\"encoding\":\"base64\"}"), cfg, Configs.policy(Env.DEV));
    assertThat(binary.ruleId()).isEqualTo("dev.redis.key-not-allowed");
    assertThat(binary.reason()).contains("\"events:\\xfe\"");

    Classification channel = connector.classify(Configs.call("redis_publish", "{\"channel\":\"events\","
        + "\"message\":\"m\"}"), cfg, Configs.policy(Env.DEV));
    assertThat(channel.ruleId()).isEqualTo("dev.redis.key-not-allowed");
    assertThat(channel.reason()).isEqualTo("cache-redis doesn't let agents publish to \"events\": it matches none of "
        + "\"Keys the agent may access\".");
    assertThat(channel.hint()).isEqualTo("Use channels the connection's key lists allow; describe_connection shows "
        + "them.");
    assertThat(connector.classify(Configs.call("redis_lpop", "{\"key\":\"other:q\"}"), cfg, Configs.policy(Env.DEV))
        .reason()).startsWith("cache-redis doesn't let agents change \"other:q\"");
  }

  @Test
  void binaryKeyScopeAndSelectedDatabasesAreEnforced() {
    assertThat(connector.classify(Configs.call("redis_set",
        "{\"key\":\"b3RoZXI6aw==\",\"encoding\":\"base64\",\"value\":\"a\"}"), cfg,
        Configs.policy(Env.DEV)).ruleId()).isEqualTo("dev.redis.key-not-allowed");
    var selected = Configs.redis("127.0.0.1", 1).databases(1, 2).build();
    for (String db : List.of("", ",\"database\":0", ",\"database\":3")) {
      assertThat(connector.classify(Configs.call("redis_set", "{\"key\":\"k\",\"value\":\"v\"" + db + "}"),
          selected, Configs.policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.DENY);
      assertThat(connector.classify(Configs.call("redis_publish", "{\"channel\":\"c\",\"message\":\"m\"" + db + "}"),
          selected, Configs.policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.DENY);
      assertThat(connector.classify(Configs.call("redis_del", "{\"keys\":[\"k\"]" + db + "}"),
          selected, Configs.policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.DENY);
    }
    assertThat(connector.classify(Configs.call("redis_del", "{\"keys\":[\"k\"]}"), selected, Configs.policy(Env.DEV))
        .ruleId()).isEqualTo("dev.redis.database-required");
    assertThat(connector.describeAction(Configs.call("redis_set",
        "{\"key\":\"k\",\"value\":\"v\",\"database\":2}"), selected).payload().path("database").asInt())
        .isEqualTo(2);
    assertThat(connector.describeAction(Configs.call("redis_del", "{\"keys\":[\"k\"],\"database\":1}"), selected)
        .target()).endsWith("/1");
  }

  @Test
  void limitsRejectTheWholeWriteAndPreviewQuotesBytes() {
    var a = TestCtx.JSON.createObjectNode().put("key", "cache:k");
    var values = a.putArray("values");
    for (int i = 0; i < 101; i++) {
      values.add("a");
    }
    var call = Configs.call("redis_rpush", a.toString());
    assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"), TestCtx.of().with(TestCtx.prod())))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    var small = Configs.redis("127.0.0.1", 1).advanced("maxValueKb", 1).build();
    a.remove("values");
    a.put("value", "x".repeat(1025));
    assertThat(connector.classify(Configs.call("redis_set", a.toString()), small, Configs.policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.DENY);
    var preview = connector.describeAction(Configs.call("redis_set",
        "{\"key\":\"cache:k\",\"value\":\"AP8=\",\"valueEncoding\":\"base64\",\"condition\":\"NX\",\"ttlMs\":100}"), cfg);
    assertThat(preview.text()).isEqualTo("SET \"cache:k\" \"\\x00\\xff\" \"NX\" \"PX\" \"100\"");
    assertThat(connector.clients().pools()).isEmpty();
  }

  @Test
  void theNewChangesKeepTheSameTotalsAndValueSizes() {
    var small = Configs.redis("127.0.0.1", 1).advanced("maxValueKb", 1).build();
    String big = "x".repeat(1025);
    for (List<String> c : List.of(
        List.of("redis_publish", "{\"channel\":\"c\",\"message\":\"" + big + "\"}"),
        List.of("redis_hdel", "{\"key\":\"k\",\"fields\":[\"" + big + "\"]}"),
        List.of("redis_srem", "{\"key\":\"k\",\"values\":[\"" + big + "\"]}"),
        List.of("redis_xadd", "{\"key\":\"k\",\"fields\":{\"a\":\"" + big + "\"}}"))) {
      Classification k = connector.classify(Configs.call(c.get(0), c.get(1)), small, Configs.policy(Env.DEV));
      assertThat(k.kind()).as(c.get(0)).isEqualTo(Classification.Kind.DENY);
      assertThat(k.reason()).as(c.get(0)).contains("Max value size (1024 bytes)");
    }
    // 1,000 keys of 1,024 two-byte characters are more than 1 MiB of key names.
    var keys = TestCtx.JSON.createObjectNode().putArray("keys");
    for (int i = 0; i < 1_000; i++) {
      keys.add(String.format("cache:%04d", i) + "é".repeat(1_014));
    }
    Classification many = connector.classify(Configs.call("redis_del", "{\"keys\":" + keys + "}"), cfg,
        Configs.policy(Env.DEV));
    assertThat(many.reason()).isEqualTo("A deletion may name at most 1 MiB of keys.");
    var tooMany = TestCtx.JSON.createObjectNode().putArray("keys");
    for (int i = 0; i < 1_001; i++) {
      tooMany.add("cache:" + i);
    }
    assertThat(connector.classify(Configs.call("redis_del", "{\"keys\":" + tooMany + "}"), cfg,
        Configs.policy(Env.DEV)).reason()).isEqualTo("keys is an array of 1 to 1,000 key names.");
    // 101 keys pass the tool's own bounds and still exceed prod's row limit: refused before any socket.
    var prodKeys = TestCtx.JSON.createObjectNode().putArray("keys");
    for (int i = 0; i < 101; i++) {
      prodKeys.add("cache:" + i);
    }
    var call = Configs.call("redis_del", "{\"keys\":" + prodKeys + "}");
    var payload = connector.describeAction(call, cfg).payload();
    assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"),
        TestCtx.of().with(TestCtx.prod()).approved(payload)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).isEqualTo("This request exceeds the call's limit of 100 elements. Send a smaller "
              + "one; nothing was sent to Redis.");
        });
    assertThat(connector.clients().pools()).isEmpty();
  }

  @Test
  void prepareLowersAPopCountToTheRowLimitAndExecuteRefusesAStoredCountAboveIt() {
    Limits ten = new Limits(10, 1_000, 512 * 1024, 256 * 1024, 256 * 1024, 64 * 1024, 8 * 1024,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);
    var call = Configs.call("redis_lpop", "{\"key\":\"cache:q\",\"count\":100}");
    PreparedAction prepared = connector.prepare(call, cfg, TestSecrets.password("x"), TestCtx.of().with(ten));
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(prepared.preview().text()).isEqualTo("LPOP \"cache:q\" \"10\"");
    assertThat(prepared.preview().payload().path("count").asInt()).isEqualTo(10);
    assertThat(prepared.preview().warnings()).last().isEqualTo("count is lowered from 100 to 10, the call's row "
        + "limit.");
    // Within the limit, prepare is describeAction.
    assertThat(connector.prepare(call, cfg, TestSecrets.password("x"), TestCtx.of()).preview().text())
        .isEqualTo(connector.describeAction(call, cfg).text()).isEqualTo("LPOP \"cache:q\" \"100\"");
    assertThat(connector.prepare(Configs.call("redis_del", "{\"keys\":[\"cache:a\"]}"), cfg, TestSecrets.password("x"),
        TestCtx.of().with(ten)).preview().warnings()).hasSize(1);
    // A stored count the call's limit no longer allows is refused, not changed.
    var stored = connector.describeAction(call, cfg).payload();
    assertThatThrownBy(() -> connector.execute(call, cfg, TestSecrets.password("x"),
        TestCtx.of().with(ten).approved(stored)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("limit of 10 elements");
        });
    assertThat(connector.clients().pools()).isEmpty();
  }

  @Test
  void oversizedRequestsAndChangedApprovalScopeAreRejectedWithoutIo() {
    var large = TestCtx.JSON.createObjectNode().put("key", "cache:k");
    var values = large.putArray("values");
    for (int i = 0; i < 5; i++) {
      values.add("a".repeat(60_000));
    }
    assertThatThrownBy(() -> connector.execute(Configs.call("redis_rpush", large.toString()), cfg,
        TestSecrets.password("x"), TestCtx.of()))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("request size limit");
    for (int i = 5; i < 18; i++) {
      values.add("a".repeat(60_000));
    }
    assertThat(connector.classify(Configs.call("redis_rpush", large.toString()), cfg, Configs.policy(Env.DEV))
        .reason()).contains("1 MiB");
    values.removeAll();
    for (int i = 0; i < 1_001; i++) {
      values.add("a");
    }
    assertThat(connector.classify(Configs.call("redis_sadd", large.toString()), cfg, Configs.policy(Env.DEV))
        .kind()).isEqualTo(Classification.Kind.DENY);
    var unrestricted = Configs.redis("127.0.0.1", 1).build();
    var deniedCall = Configs.call("redis_set", "{\"key\":\"cache:secret1\",\"value\":\"v\"}");
    var approved = connector.describeAction(deniedCall, unrestricted).payload();
    var replacement = Configs.call("redis_set", "{\"key\":\"cache:k\",\"value\":\"replacement\"}");
    assertThatThrownBy(() -> connector.execute(replacement, cfg, TestSecrets.password("x"), TestCtx.of().approved(approved)))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(connector.clients().pools()).isEmpty();
  }
}
