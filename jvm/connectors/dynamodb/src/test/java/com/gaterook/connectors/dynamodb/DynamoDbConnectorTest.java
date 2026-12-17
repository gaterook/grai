package com.gaterook.connectors.dynamodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import mockwebserver3.SocketEffect;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The DynamoDB connector against a fake of DynamoDB's JSON API and STS: what is sent, signed and shown. */
class DynamoDbConnectorTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String ROLE = "arn:aws:iam::412398765012:role/gw-dynamodb";

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
  private final Map<String, Function<RecordedRequest, MockResponse>> handlers = new ConcurrentHashMap<>();
  private CloudCredentials cloud;
  private DynamoDbConnector dynamo;
  private final TestSecrets secrets = new TestSecrets().with("/credentials/secretAccessKey", "test-only-secret-key");

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        requests.add(request);
        String op = operation(request);
        Function<RecordedRequest, MockResponse> h = handlers.get(op);
        if (h != null) {
          return h.apply(request);
        }
        return switch (op) {
          case "AssumeRole" -> xml("<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">"
              + "<AssumeRoleResult><Credentials><AccessKeyId>ASIATESTSESSION00001</AccessKeyId><SecretAccessKey>"
              + "session-secret</SecretAccessKey><SessionToken>session-token</SessionToken><Expiration>"
              + Instant.now().plus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS) + "</Expiration>"
              + "</Credentials><AssumedRoleUser><AssumedRoleId>AROATEST:gaterook</AssumedRoleId><Arn>"
              + "arn:aws:sts::412398765012:assumed-role/gw-dynamodb/gaterook</Arn></AssumedRoleUser>"
              + "</AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>"
              + "</AssumeRoleResponse>");
          case "GetCallerIdentity" -> xml("<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/"
              + "2011-06-15/\"><GetCallerIdentityResult><Arn>" + (String.valueOf(request.getHeaders()
              .get("Authorization")).contains("Credential=ASIA")
              ? "arn:aws:sts::412398765012:assumed-role/gw-dynamodb/gaterook" : "arn:aws:iam::412398765012:user/reader")
              + "</Arn><UserId>"
              + "AIDATEST</UserId><Account>412398765012</Account></GetCallerIdentityResult><ResponseMetadata>"
              + "<RequestId>2</RequestId></ResponseMetadata></GetCallerIdentityResponse>");
          default -> new MockResponse.Builder().code(404).body("no fake for " + op).build();
        };
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    URI base = URI.create("http://127.0.0.1:" + server.getPort());
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, base, null, null,
        Map.of("aws.dynamodb", base, "aws.dynamodbstreams", base)), Clock.systemUTC());
    dynamo = new DynamoDbConnector(cloud);
  }

  @AfterEach
  void stop() throws IOException {
    dynamo.close();
    cloud.close();
    server.close();
  }

  private static String operation(RecordedRequest r) {
    String target = r.getHeaders().get("X-Amz-Target");
    if (target != null) {
      return target.substring(target.indexOf('.') + 1);
    }
    String body = r.getBody() == null ? "" : r.getBody().utf8();
    int at = body.indexOf("Action=");
    if (at < 0) {
      return r.getUrl().encodedPath();
    }
    int end = body.indexOf('&', at);
    return body.substring(at + 7, end < 0 ? body.length() : end);
  }

  private List<RecordedRequest> to(String operation) {
    return requests.stream().filter(r -> operation(r).equals(operation)).toList();
  }

  private static MockResponse xml(String body) {
    return new MockResponse.Builder().code(200).addHeader("Content-Type", "text/xml").body(body).build();
  }

  private static MockResponse json(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", DynamoApi.CONTENT_TYPE).body(body).build();
  }

  private static JsonNode body(RecordedRequest r) {
    return JSON.readTree(r.getBody().utf8());
  }

  private ConnectionConfig config(Env env, String... tables) {
    return config(env, false, tables);
  }

  private ConnectionConfig config(Env env, boolean role, String... tables) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "eu-central-1");
    ObjectNode credentials = c.putObject("credentials").put("source", "accessKey")
        .put("accessKeyId", "AKIAIOSFODNN7EXAMPLE");
    if (role) {
      credentials.put("roleArn", ROLE).put("externalId", "gw-ext-0123456789ab");
    }
    if (tables.length > 0) {
      var list = c.putArray("tables");
      for (String t : tables) {
        list.add(t);
      }
    }
    return new ConnectionConfig("conn-ddb-" + env.id(), env.id() + "-ddb", "dynamodb", env, 1, c,
        Set.of("/credentials/secretAccessKey"), null);
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".dynamodb", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_" + Long.toHexString(System.nanoTime()), tool, "dev-ddb", (ObjectNode) JSON.readTree(args),
        null);
  }

  private Classification classify(String tool, String args, String... tables) {
    return dynamo.classify(call(tool, args), config(Env.DEV, tables), policy(Env.DEV));
  }

  // ── Tools and routes ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void publishesItsToolsWithScanAskingAPersonOnProd() {
    assertThat(dynamo.manifest().id()).isEqualTo("dynamodb");
    assertThat(dynamo.manifest().group()).isEqualTo("Databases");
    assertThat(dynamo.manifest().description())
        .isEqualTo("Tables, Query, Scan, PartiQL and batch writes on Amazon DynamoDB. Changes wait for approval.");
    assertThat(dynamo.manifest().configSchema().at("/x-card/description").asString())
        .isEqualTo("Tables, Query, Scan, PartiQL and batch writes. Changes wait for approval.");
    assertThat(dynamo.manifest().tools()).extracting(ToolDefinition::name).containsExactly("dynamodb_list_tables",
        "dynamodb_describe_table", "dynamodb_query", "dynamodb_scan", "dynamodb_partiql", "dynamodb_execute",
        "dynamodb_batch_write", "dynamodb_create_table", "dynamodb_delete_table", "dynamodb_update_ttl", "dynamodb_stream_records");
    ToolDefinition scan = tool("dynamodb_scan");
    assertThat(scan.defaultMode()).isEqualTo(ToolDefinition.Mode.READ_ONLY);
    assertThat(scan.prodDefaultMode()).isEqualTo(ToolDefinition.Mode.READ_ONLY);
    for (String change : List.of("dynamodb_execute", "dynamodb_batch_write")) {
      ToolDefinition t = tool(change);
      assertThat(t.mutating()).as(change).isTrue();
      assertThat(t.readOnlyModeAllowed()).as(change).isFalse();
    }
  }

  @Test
  void tableLifecycleNeedsAnExplicitDevTableAndTheOriginallyApprovedPhysicalTable() throws Exception {
    ConnectionConfig dev = config(Env.DEV, true, "test-*");
    ToolCall create = call(DynamoTools.CREATE, "{\"table\":\"test-orders\",\"partitionKey\":\"id\"}");
    ToolCall delete = call(DynamoTools.DELETE, "{\"table\":\"test-orders\"}");
    assertThat(dynamo.classify(create, dev, policy(Env.DEV)).kind()).isEqualTo(Classification.Kind.DENY);
    ((ObjectNode) dev.config()).putObject("advanced").putArray("testTables").add("test-orders");
    ConnectionConfig prod = new ConnectionConfig(dev.id(), dev.name(), dev.type(), Env.PROD, dev.version(),
        dev.config(), dev.secretFields(), null);
    assertThat(dynamo.classify(create, prod, policy(Env.PROD)).kind()).isEqualTo(Classification.Kind.DENY);
    handlers.put("CreateTable", r -> json(200, "{}"));
    JsonNode approved = dynamo.prepare(create, dev, secrets, TestCtx.of()).preview().payload();
    assertThatThrownBy(() -> dynamo.execute(create, dev, secrets, TestCtx.of().bypassed(approved)))
        .isInstanceOf(ConnectorException.class);
    dynamo.execute(call(DynamoTools.CREATE, "{}"), dev, secrets, TestCtx.of().approved(approved));
    assertThat(body(to("CreateTable").getFirst()).path("BillingMode").asString()).isEqualTo("PAY_PER_REQUEST");
    assertThat(policyOf(to("AssumeRole").getLast())).contains("dynamodb:CreateTable", "/test-orders").doesNotContain("*:table/*");
    String table = "{\"Table\":{\"TableName\":\"test-orders\",\"TableStatus\":\"ACTIVE\",\"TableId\":\"%s\"}}";
    handlers.put("DescribeTable", r -> json(200, table.formatted("one")));
    handlers.put("DeleteTable", r -> json(200, "{}"));
    JsonNode confirmation = dynamo.prepare(delete, dev, secrets, TestCtx.of()).preview().payload();
    assertThatThrownBy(() -> dynamo.execute(delete, dev, secrets, TestCtx.of().bypassed(confirmation)))
        .isInstanceOf(ConnectorException.class);
    handlers.put("DescribeTable", r -> json(200, table.formatted("two")));
    assertThatThrownBy(() -> dynamo.execute(delete, dev, secrets, TestCtx.of().approved(confirmation)))
        .hasMessageContaining("changed after approval");
    assertThat(to("DeleteTable")).isEmpty();
    handlers.put("DescribeTable", r -> json(200, table.formatted("one")));
    dynamo.execute(delete, dev, secrets, TestCtx.of().approved(confirmation));
    assertThat(to("DeleteTable")).hasSize(1);
    ((ObjectNode) dev.config()).putObject("advanced").putArray("testTables");
    assertThatThrownBy(() -> dynamo.execute(delete, dev, secrets, TestCtx.of().approved(confirmation)))
        .hasMessageContaining("exact name");
    assertThat(to("DeleteTable")).hasSize(1);
  }

  @Test
  void ttlUsesTheApprovedAttributeAndChecksTheTableAgain() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, "orders");
    ToolCall ttl = call(DynamoTools.TTL, "{\"table\":\"orders\",\"attribute\":\"expiresAt\",\"enabled\":true}");
    handlers.put("DescribeTable", r -> json(200, "{\"Table\":{\"TableName\":\"orders\",\"TableStatus\":\"ACTIVE\",\"TableId\":\"id\"}}"));
    handlers.put("UpdateTimeToLive", r -> json(200, "{}"));
    JsonNode approved = dynamo.prepare(ttl, cfg, secrets, TestCtx.of()).preview().payload();
    assertThatThrownBy(() -> dynamo.execute(ttl, cfg, secrets, TestCtx.of().bypassed(approved)))
        .isInstanceOf(ConnectorException.class);
    dynamo.execute(call(DynamoTools.TTL, "{}"), cfg, secrets, TestCtx.of().approved(approved));
    JsonNode spec = body(to("UpdateTimeToLive").getFirst()).path("TimeToLiveSpecification");
    assertThat(spec.path("AttributeName").asString()).isEqualTo("expiresAt");
    assertThat(spec.path("Enabled").asBoolean()).isTrue();
    assertThat(to("DescribeTable")).hasSize(2);
  }

  @Test
  void describingATableBeforeAStreamReadOrAChangeSharesOneSessionPolicy() throws Exception {
    // A policy that names the table would cost one AssumeRole and one STS client per table name an agent invents.
    String arn = "arn:aws:dynamodb:eu-central-1:412398765012:table/orders/stream/2026-01-01T00:00:00.000";
    handlers.put("DescribeTable", r -> json(200, "{\"Table\":{\"TableName\":\"orders\",\"TableStatus\":\"ACTIVE\","
        + "\"TableId\":\"id\",\"LatestStreamArn\":\"" + arn + "\",\"StreamSpecification\":{\"StreamEnabled\":true}}}"));
    handlers.put("GetShardIterator", r -> json(200, "{\"ShardIterator\":\"iterator\"}"));
    handlers.put("GetRecords", r -> json(200, "{\"Records\":[]}"));
    handlers.put("UpdateTimeToLive", r -> json(200, "{}"));
    ConnectionConfig cfg = config(Env.DEV, true, "orders");
    dynamo.execute(call(DynamoTools.STREAMS, "{\"table\":\"orders\",\"shard\":\"shard-1\"}"), cfg, secrets,
        TestCtx.of());
    dynamo.prepare(call(DynamoTools.TTL, "{\"table\":\"orders\",\"attribute\":\"expiresAt\",\"enabled\":true}"), cfg,
        secrets, TestCtx.of());

    // One AssumeRole, under the read policy: the second describe reuses the first one's session.
    List<String> policies = to("AssumeRole").stream().map(DynamoDbConnectorTest::policyOf)
        .filter(p -> p.contains("dynamodb:DescribeTable")).toList();
    assertThat(policies).hasSize(1);
    assertThat(policies.getFirst()).contains("dynamodb:DescribeTable", "dynamodb:Query", "dynamodb:ListTables");
  }

  @Test
  void streamDiscoveryAndReadingUseTheVisibleTablesCurrentStream() throws Exception {
    String arn = "arn:aws:dynamodb:eu-central-1:412398765012:table/orders/stream/2026-01-01T00:00:00.000";
    String describe = "{\"Table\":{\"TableName\":\"orders\",\"LatestStreamArn\":\"%s\",\"StreamSpecification\":{\"StreamEnabled\":true}}}";
    handlers.put("DescribeTable", r -> json(200, describe.formatted(arn)));
    handlers.put("DescribeStream", r -> json(200, "{\"StreamDescription\":{\"TableName\":\"orders\",\"StreamArn\":\"" + arn
        + "\",\"Shards\":[{\"ShardId\":\"shard-1\"}]}}"));
    handlers.put("GetShardIterator", r -> json(200, "{\"ShardIterator\":\"iterator\"}"));
    handlers.put("GetRecords", r -> json(200, "{\"NextShardIterator\":\"next\",\"Records\":[{\"dynamodb\":{\"SequenceNumber\":\"10\"}}]}"));
    ConnectionConfig cfg = config(Env.DEV, true, "orders");
    ToolCall list = call(DynamoTools.STREAMS, "{\"table\":\"orders\"}");
    assertThat(dynamo.execute(list, cfg, secrets, TestCtx.of()).structuredContent().path("shards").get(0).asString())
        .isEqualTo("shard-1");
    ToolCall read = call(DynamoTools.STREAMS, "{\"table\":\"orders\",\"shard\":\"shard-1\"}");
    TestCtx ctx = TestCtx.of();
    JsonNode result = dynamo.execute(read, cfg, secrets, ctx).structuredContent();
    assertThat(result.path("records").size()).isEqualTo(1);
    assertThat(policyOf(to("AssumeRole").getLast())).contains("dynamodb:GetRecords", arn).doesNotContain("dynamodb:GetItem");
    read.arguments().put("cursor", result.path("nextCursor").asString());
    dynamo.execute(read, cfg, secrets, ctx.next());
    assertThat(body(to("GetRecords").getLast()).path("ShardIterator").asString()).isEqualTo("next");
    handlers.put("DescribeTable", r -> json(200, describe.formatted(arn.replace("table/orders", "table/other"))));
    assertThatThrownBy(() -> dynamo.execute(read, cfg, secrets, ctx.next())).hasMessageContaining("enabled stream");
    assertThat(to("GetRecords")).hasSize(2);
  }

  private ToolDefinition tool(String name) {
    return dynamo.manifest().tools().stream().filter(t -> t.name().equals(name)).findFirst().orElseThrow();
  }

  /** The rules every tool keeps: names, schemas, the note of a change, annotations and modes that need a person. */
  @Test
  void everyToolKeepsTheRulesOfAPublishedTool() {
    JsonNode connection = JSON.readTree("{\"type\": \"string\"}");
    JsonNode note = JSON.readTree("{\"type\": \"string\", \"maxLength\": 500, \"description\": \"Why you need this "
        + "change. Shown to the approver as unverified.\"}");
    for (ToolDefinition t : dynamo.manifest().tools()) {
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("dynamodb_");
      assertThat(t.title()).as(t.name()).isNotBlank().isNotEqualTo(t.name());
      assertThat(t.description()).as(t.name()).isNotBlank();
      assertThat(t.annotations()).as(t.name()).isNotNull();
      JsonNode schema = t.inputSchema();
      assertThat(schema.path("$schema").asString()).isEqualTo("https://json-schema.org/draft/2020-12/schema");
      assertThat(schema.path("type").asString()).as(t.name()).isEqualTo("object");
      assertThat(schema.path("additionalProperties").isBoolean() && !schema.get("additionalProperties").asBoolean())
          .as(t.name()).isTrue();
      assertThat(schema.at("/properties/connection")).as(t.name()).isEqualTo(connection);
      assertThat(schema.has("oneOf") || schema.has("anyOf")).as(t.name()).isFalse();
      if (t.mutating()) {
        assertThat(t.nature()).as(t.name()).isEqualTo(ToolDefinition.Nature.MUTATION);
        assertThat(t.annotations()).as(t.name()).isEqualTo(ToolDefinition.Annotations.write(true));
        assertThat(t.outputSchema()).as(t.name()).isNull();
        assertThat(List.of(t.defaultMode(), t.prodDefaultMode())).as(t.name())
            .containsOnly(ToolDefinition.Mode.APPROVAL);
        assertThat(schema.at("/properties/note")).as(t.name()).isEqualTo(note);
      } else {
        assertThat(List.of(t.defaultMode(), t.prodDefaultMode())).as(t.name())
            .doesNotContain(ToolDefinition.Mode.OFF, ToolDefinition.Mode.BYPASS);
      }
    }
  }

  @Test
  void partiqlIsRoutedByWhatTheStatementDoes() {
    assertThat(classify("dynamodb_partiql", "{\"statement\": \"SELECT * FROM \\\"orders\\\" WHERE id = ?\", "
        + "\"parameters\": [{\"S\": \"o-1\"}]}").kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify("dynamodb_partiql", "{\"statement\": \"DELETE FROM orders WHERE id = 'o-1'\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    Classification change = classify("dynamodb_execute", "{\"statement\": \"UPDATE \\\"orders\\\" SET status = "
        + "'paid' WHERE id = 'o-1'\"}");
    assertThat(change.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(change.facts().path("table").asString()).isEqualTo("orders");
    assertThat(classify("dynamodb_execute", "{\"statement\": \"SELECT * FROM orders\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    for (String statement : List.of("SELECT * FROM orders -- WHERE x", "SELECT * FROM orders /* c */",
        "SELECT * FROM orders; DELETE FROM orders WHERE id = 'x'", "SELECT * FROM orders WHERE id = 'open",
        "EXISTS(SELECT * FROM orders)", "SELECT * FROM \"a\"")) {
      assertThat(classify("dynamodb_partiql", JSON.writeValueAsString(Map.of("statement", statement))).kind())
          .as(statement).isEqualTo(Classification.Kind.DENY);
    }
    // The table of 'FROM' inside a string isn't the statement's.
    assertThat(PartiQl.read("SELECT * FROM \"orders\" WHERE note = 'FROM secrets'").table()).isEqualTo("orders");
    assertThat(PartiQl.read("SELECT * FROM \"orders\".\"by_status\" WHERE status = 'x'").table()).isEqualTo("orders");
    assertThat(PartiQl.read("INSERT INTO \"or\"\"ders\" VALUE {'id': 'x'}").table()).isEqualTo("or\"ders");
    // One statement has one table: with a second FROM, which of them names it is not the reader's to guess.
    for (String twice : new String[] {"SELECT TRIM(BOTH ' ' FROM orders) FROM audit",
        "SELECT * FROM orders WHERE id IN (SELECT id FROM audit)", "DELETE FROM orders WHERE x = SUBSTRING(y FROM 2)",
        "INSERT INTO orders VALUE {'id': 'x'} INTO audit"}) {
      PartiQl.Statement read = PartiQl.read(twice);
      assertThat(read.table()).as(twice).isNull();
      assertThat(read.problem()).as(twice).contains("couldn't find the table");
    }
    // The table's own name and a column may still spell the word, as a quoted name.
    assertThat(PartiQl.read("SELECT \"from\" FROM \"orders\" WHERE \"from\" = 'x'").table()).isEqualTo("orders");
    assertThat(PartiQl.read("UPDATE orders SET note = 'x' WHERE id = 'o-1'").table()).isEqualTo("orders");
  }

  @Test
  void onlyListedTablesAndTypedValuesPass() {
    assertThat(classify("dynamodb_query", "{\"table\": \"orders\", \"keyCondition\": \"id = :id\", \"values\": "
        + "{\":id\": {\"S\": \"o-1\"}}}", "orders", "audit-*").kind()).isEqualTo(Classification.Kind.READ);
    assertThat(classify("dynamodb_query", "{\"table\": \"secrets\", \"keyCondition\": \"id = :id\"}", "orders",
        "audit-*").kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(classify("dynamodb_scan", "{\"table\": \"audit-2026\"}", "orders", "audit-*").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify("dynamodb_partiql", "{\"statement\": \"SELECT * FROM secrets\"}", "orders").kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify("dynamodb_partiql", "{\"statement\": \"SELECT TRIM(BOTH ' ' FROM orders) FROM secrets\"}",
        "orders").kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(classify("dynamodb_execute", "{\"statement\": \"DELETE FROM secrets WHERE id = 'x'\"}", "orders")
        .kind()).isEqualTo(Classification.Kind.DENY);
    for (String values : List.of("{\":id\": \"o-1\"}", "{\":id\": {\"S\": 1}}", "{\":id\": {\"N\": \"ten\"}}",
        "{\":id\": {\"X\": \"1\"}}", "{\":id\": {\"S\": \"a\", \"N\": \"1\"}}", "{\":id\": {\"NS\": []}}")) {
      assertThat(classify("dynamodb_query", "{\"table\": \"orders\", \"keyCondition\": \"id = :id\", \"values\": "
          + values + "}").kind()).as(values).isEqualTo(Classification.Kind.DENY);
    }
  }

  // ── What is sent and what comes back ───────────────────────────────────────────────────────────────────────

  @Test
  void aQueryIsSignedWithItsTargetAndPagesWithASealedCursor() throws Exception {
    handlers.put("Query", r -> body(r).has("ExclusiveStartKey")
        ? json(200, "{\"Items\": [{\"id\": {\"S\": \"o-3\"}}], \"Count\": 1, \"ScannedCount\": 1}")
        : json(200, "{\"Items\": [{\"id\": {\"S\": \"o-1\"}, \"total\": {\"N\": \"12.5\"}, \"qty\": {\"N\": \"3\"}, "
            + "\"big\": {\"N\": \"123456789012345678901\"}, \"tags\": {\"SS\": [\"a\", \"b\"]}, \"meta\": {\"M\": "
            + "{\"paid\": {\"BOOL\": true}, \"notes\": {\"L\": [{\"NULL\": true}]}}}, \"raw\": {\"B\": \"AP8Q\"}}, "
            + "{\"id\": {\"S\": \"o-2\"}}], \"Count\": 2, \"ScannedCount\": 2, \"LastEvaluatedKey\": {\"id\": {\"S\": "
            + "\"o-2\"}}, \"ConsumedCapacity\": {\"TableName\": \"orders\", \"CapacityUnits\": 0.5}}"));
    ConnectionConfig cfg = config(Env.DEV);
    String args = "{\"table\": \"orders\", \"keyCondition\": \"customer_id = :c\", \"values\": {\":c\": {\"S\": "
        + "\"c-42\"}}, \"limit\": 2}";
    TestCtx ctx = TestCtx.of();
    ToolResult first = dynamo.execute(call("dynamodb_query", args), cfg, secrets, ctx);

    RecordedRequest sent = to("Query").getFirst();
    assertThat(sent.getHeaders().get("Content-Type")).isEqualTo("application/x-amz-json-1.0");
    assertThat(sent.getHeaders().get("Authorization")).contains("AWS4-HMAC-SHA256", "/eu-central-1/dynamodb/",
        "x-amz-target");
    JsonNode req = body(sent);
    assertThat(req.path("TableName").asString()).isEqualTo("orders");
    assertThat(req.path("KeyConditionExpression").asString()).isEqualTo("customer_id = :c");
    assertThat(req.path("ExpressionAttributeValues").path(":c").path("S").asString()).isEqualTo("c-42");
    assertThat(req.path("Limit").asInt()).isEqualTo(2);
    assertThat(req.path("ReturnConsumedCapacity").asString()).isEqualTo("TOTAL");

    JsonNode out = first.structuredContent();
    JsonNode item = out.path("items").get(0);
    assertThat(item.path("id").asString()).isEqualTo("o-1");
    assertThat(item.path("total").asDouble()).isEqualTo(12.5);
    assertThat(item.path("qty").isIntegralNumber()).isTrue();
    assertThat(item.path("big").asString()).isEqualTo("123456789012345678901");
    assertThat(item.path("tags").toString()).isEqualTo("[\"a\",\"b\"]");
    assertThat(item.path("meta").path("paid").asBoolean()).isTrue();
    assertThat(item.path("meta").path("notes").get(0).isNull()).isTrue();
    assertThat(item.path("raw").asString()).isEqualTo("\\x00ff10");
    assertThat(out.path("consumedCapacity").asDouble()).isEqualTo(0.5);
    String cursor = out.path("nextCursor").asString();
    assertThat(cursor).startsWith("dd1.");
    assertThat(first.content().getFirst().text()).contains("2 items from orders", "More items");

    ObjectNode more = (ObjectNode) JSON.readTree(args);
    more.put("cursor", cursor);
    ToolResult second = dynamo.execute(call("dynamodb_query", more.toString()), cfg, secrets, ctx.next());
    assertThat(body(to("Query").getLast()).path("ExclusiveStartKey").path("id").path("S").asString()).isEqualTo("o-2");
    assertThat(second.structuredContent().path("items").get(0).path("id").asString()).isEqualTo("o-3");
    assertThat(second.structuredContent().has("nextCursor")).isFalse();

    // The cursor belongs to this request of this connection.
    ObjectNode other = (ObjectNode) JSON.readTree(args);
    other.put("keyCondition", "customer_id = :other").put("cursor", cursor);
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_query", other.toString()), cfg, secrets, ctx.next()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
  }

  @Test
  void aScanReadsOnWhileAFilterKeepsFewItems() throws Exception {
    handlers.put("Scan", r -> body(r).has("ExclusiveStartKey")
        ? json(200, "{\"Items\": [{\"id\": {\"S\": \"b\"}}, {\"id\": {\"S\": \"c\"}}], \"Count\": 2, "
            + "\"ScannedCount\": 40}")
        : json(200, "{\"Items\": [{\"id\": {\"S\": \"a\"}}], \"Count\": 1, \"ScannedCount\": 60, "
            + "\"LastEvaluatedKey\": {\"id\": {\"S\": \"z\"}}}"));
    ToolResult r = dynamo.execute(call("dynamodb_scan", "{\"table\": \"orders\", \"filter\": \"#s = :s\", \"names\": "
        + "{\"#s\": \"status\"}, \"values\": {\":s\": {\"S\": \"open\"}}, \"limit\": 3}"), config(Env.DEV), secrets,
        TestCtx.of());
    assertThat(to("Scan")).hasSize(2);
    assertThat(body(to("Scan").get(1)).path("Limit").asInt()).isEqualTo(2);
    assertThat(r.structuredContent().path("count").asInt()).isEqualTo(3);
    assertThat(r.structuredContent().path("scannedCount").asInt()).isEqualTo(100);
    assertThat(body(to("Scan").getFirst()).path("ExpressionAttributeNames").path("#s").asString()).isEqualTo("status");
  }

  @Test
  void withARoleEachCallAssumesItUnderTheSessionPolicyOfWhatItDoes() throws Exception {
    handlers.put("ExecuteStatement", r -> json(200, "{\"Items\": [], \"ConsumedCapacity\": {\"CapacityUnits\": 1}}"));
    ConnectionConfig cfg = config(Env.DEV, true, "orders");
    dynamo.execute(call("dynamodb_partiql", "{\"statement\": \"SELECT * FROM orders WHERE id = ?\", \"parameters\": "
        + "[{\"S\": \"o-1\"}]}"), cfg, secrets, TestCtx.of());
    String readPolicy = policyOf(to("AssumeRole").getLast());
    assertThat(readPolicy).contains("dynamodb:PartiQLSelect", "dynamodb:Query",
        "arn:aws:dynamodb:eu-central-1:*:table/orders").doesNotContain("PartiQLInsert", "PartiQLDelete");
    JsonNode sent = body(to("ExecuteStatement").getLast());
    assertThat(sent.path("Parameters").get(0).path("S").asString()).isEqualTo("o-1");

    String statement = "INSERT INTO \"orders\" VALUE {'id': ?, 'status': 'new'}";
    ObjectNode approved = JsonNodeFactory.instance.objectNode().put("statement", statement);
    approved.putArray("parameters").addObject().put("S", "o-9");
    // The call's own arguments say something else: what runs is what the person approved.
    ToolResult done = dynamo.execute(call("dynamodb_execute", "{\"statement\": \"DELETE FROM orders WHERE id = "
        + "'o-1'\"}"), cfg, secrets, TestCtx.of().approved(approved));
    assertThat(body(to("ExecuteStatement").getLast()).path("Statement").asString()).isEqualTo(statement);
    String writePolicy = policyOf(to("AssumeRole").getLast());
    assertThat(writePolicy).contains("dynamodb:PartiQLInsert", "table/orders").doesNotContain("dynamodb:Scan",
        "table/*");
    assertThat(done.structuredContent().path("committed").asBoolean()).isTrue();
    assertThat(done.content().getFirst().text()).isEqualTo("1 item inserted into orders.");
  }

  private static String policyOf(RecordedRequest assumeRole) {
    for (String pair : assumeRole.getBody().utf8().split("&")) {
      if (pair.startsWith("Policy=")) {
        return URLDecoder.decode(pair.substring(7), StandardCharsets.UTF_8);
      }
    }
    return "";
  }

  @Test
  void aChangeNeedsApprovalAndALostAnswerIsUnknown() {
    String statement = "UPDATE orders SET status = 'paid' WHERE id = 'o-1'";
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_execute", JSON.writeValueAsString(Map.of("statement",
        statement))), config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    handlers.put("ExecuteStatement", r -> json(500, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#"
        + "InternalServerError\", \"message\": \"Internal server error\"}"));
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_execute", "{}"), config(Env.DEV), secrets,
        TestCtx.of().approved(JsonNodeFactory.instance.objectNode().put("statement", statement))))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
  }

  @Test
  void dynamoErrorsSayWhatToDo() {
    handlers.put("DescribeTable", r -> json(400, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#"
        + "ResourceNotFoundException\", \"message\": \"Requested resource not found: Table: orders not found\"}"));
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_describe_table", "{\"table\": \"orders\"}"),
        config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).contains("Table: orders not found", "dynamodb_list_tables");
        });
    handlers.put("Query", r -> json(400, "{\"__type\": \"com.amazon.coral.service#AccessDeniedException\", "
        + "\"Message\": \"User is not authorized to perform: dynamodb:Query\"}"));
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_query", "{\"table\": \"orders\", \"keyCondition\": "
        + "\"id = :i\", \"values\": {\":i\": {\"S\": \"x\"}}}"), config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
            .contains("may not do this", "dynamodb:Query"));
  }

  @Test
  void describesTheTableItsIndexesAndTimeToLive() throws Exception {
    handlers.put("DescribeTable", r -> json(200, "{\"Table\": {\"TableName\": \"orders\", \"TableStatus\": \"ACTIVE\", "
        + "\"KeySchema\": [{\"AttributeName\": \"customer_id\", \"KeyType\": \"HASH\"}, {\"AttributeName\": "
        + "\"created\", \"KeyType\": \"RANGE\"}], \"AttributeDefinitions\": [{\"AttributeName\": \"customer_id\", "
        + "\"AttributeType\": \"S\"}, {\"AttributeName\": \"created\", \"AttributeType\": \"S\"}, {\"AttributeName\": "
        + "\"status\", \"AttributeType\": \"S\"}], \"ItemCount\": 1204, \"TableSizeBytes\": 52011, "
        + "\"BillingModeSummary\": {\"BillingMode\": \"PAY_PER_REQUEST\"}, \"GlobalSecondaryIndexes\": [{"
        + "\"IndexName\": \"by_status\", \"KeySchema\": [{\"AttributeName\": \"status\", \"KeyType\": \"HASH\"}], "
        + "\"Projection\": {\"ProjectionType\": \"ALL\"}, \"IndexStatus\": \"ACTIVE\"}]}}"));
    handlers.put("DescribeTimeToLive", r -> json(200, "{\"TimeToLiveDescription\": {\"TimeToLiveStatus\": "
        + "\"ENABLED\", \"AttributeName\": \"expires_at\"}}"));
    ToolResult r = dynamo.execute(call("dynamodb_describe_table", "{\"table\": \"orders\"}"), config(Env.DEV),
        secrets, TestCtx.of());
    JsonNode d = r.structuredContent();
    assertThat(d.path("key").get(1).path("role").asString()).isEqualTo("sort");
    assertThat(d.path("indexes").get(0).path("name").asString()).isEqualTo("by_status");
    assertThat(d.path("billingMode").asString()).isEqualTo("PAY_PER_REQUEST");
    assertThat(d.path("ttlAttribute").asString()).isEqualTo("expires_at");
    assertThat(r.content().getFirst().text()).isEqualTo("orders (ACTIVE, ~1,204 items): customer_id S partition, "
        + "created S sort · indexes: by_status (global) · TTL on expires_at");
  }

  @Test
  void listingKeepsToTheListedTablesAndGoesOnAfterTheLastShown() throws Exception {
    handlers.put("ListTables", r -> body(r).has("ExclusiveStartTableName")
        ? json(200, "{\"TableNames\": [\"orders-2\", \"users\"]}")
        : json(200, "{\"TableNames\": [\"audit\", \"orders-1\", \"orders-2\"], \"LastEvaluatedTableName\": "
            + "\"orders-2\"}"));
    ConnectionConfig cfg = config(Env.DEV, "orders-*");
    ToolResult page = dynamo.execute(call("dynamodb_list_tables", "{\"limit\": 1}"), cfg, secrets, TestCtx.of());
    assertThat(page.structuredContent().path("tables").toString()).isEqualTo("[\"orders-1\"]");
    String cursor = page.structuredContent().path("nextCursor").asString();
    ToolResult rest = dynamo.execute(call("dynamodb_list_tables", "{\"limit\": 5, \"cursor\": \"" + cursor + "\"}"),
        cfg, secrets, TestCtx.of());
    assertThat(body(to("ListTables").getLast()).path("ExclusiveStartTableName").asString()).isEqualTo("orders-1");
    assertThat(rest.structuredContent().path("tables").toString()).doesNotContain("users", "audit");
  }

  @Test
  void testConnectionNamesTheIdentityAndAdvisesARole() {
    handlers.put("ListTables", r -> json(200, "{\"TableNames\": [\"orders\", \"users\"]}"));
    TestResult r = dynamo.test(config(Env.PROD), secrets, TestCtx.of().env(Env.PROD));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("arn:aws:iam::412398765012:user/reader");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("identity", "tables");
    assertThat(r.hints()).anySatisfy(h -> {
      assertThat(h.code()).isEqualTo("dynamodb.no-role");
      assertThat(h.severity()).isEqualTo(TestResult.Severity.WARNING);
    });
    assertThat(r.metadataUpdate().path("account").asString()).isEqualTo("412398765012");
    TestResult withRole = dynamo.test(config(Env.PROD, true), secrets, TestCtx.of().env(Env.PROD));
    assertThat(withRole.identity()).contains("assumed-role/gw-dynamodb");
    assertThat(withRole.hints()).noneSatisfy(h -> assertThat(h.code()).isEqualTo("dynamodb.no-role"));
  }

  @Test
  void anIncompleteConnectionIsRefusedWithoutAnyRequest() {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "nowhere");
    ConnectionConfig broken = new ConnectionConfig("conn-x", "x", "dynamodb", Env.DEV, 1, c, Set.of(), null);
    assertThat(dynamo.classify(call("dynamodb_list_tables", "{}"), broken, policy(Env.DEV)).kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(dynamo.test(broken, secrets, TestCtx.of()).error().code()).isEqualTo("dynamodb.settings");
    assertThat(requests).isEmpty();
  }

  // ── Batch writes ────────────────────────────────────────────────────────────────────────────────────────────

  private static final String ITEM_1 = "{\"customer_id\": {\"S\": \"c-1\"}, \"created\": {\"S\": \"2026-11-01\"}, "
      + "\"total\": {\"N\": \"12.50\"}, \"tags\": {\"SS\": [\"b\", \"a\"]}}";
  private static final String PUT_1 = "{\"put\": " + ITEM_1 + "}";
  private static final String PUT_2 = "{\"put\": {\"customer_id\": {\"S\": \"c-2\"}, \"created\": {\"S\": "
      + "\"2026-11-02\"}, \"status\": {\"S\": \"open\"}}}";
  private static final String KEY_3 = "{\"customer_id\": {\"S\": \"c-1\"}, \"created\": {\"S\": \"2026-10-01\"}}";
  private static final String DELETE_3 = "{\"delete\": " + KEY_3 + "}";
  private static final String ORDERS_POLICY = "\"Resource\":[\"arn:aws:dynamodb:eu-central-1:*:table/orders\"]";

  private static String batch(String mode, String... entries) {
    return "{\"table\": \"orders\"" + (mode == null ? "" : ", \"mode\": \"" + mode + "\"") + ", \"operations\": ["
        + String.join(", ", entries) + "], \"note\": \"Close October\"}";
  }

  private void describeOrders() {
    handlers.put("DescribeTable", r -> json(200, "{\"Table\": {\"TableName\": \"orders\", \"KeySchema\": ["
        + "{\"AttributeName\": \"customer_id\", \"KeyType\": \"HASH\"}, {\"AttributeName\": \"created\", \"KeyType\": "
        + "\"RANGE\"}], \"AttributeDefinitions\": [{\"AttributeName\": \"customer_id\", \"AttributeType\": \"S\"}, "
        + "{\"AttributeName\": \"created\", \"AttributeType\": \"S\"}]}}"));
  }

  private ActionPreview prepared(String args, ConnectionConfig cfg) throws ConnectorException {
    PreparedAction p = dynamo.prepare(call("dynamodb_batch_write", args), cfg, secrets, TestCtx.of());
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    return p.preview();
  }

  @Test
  void aBatchWriteIsClassifiedWithoutIoAndRefusedOutsideItsRules() {
    Classification c = classify("dynamodb_batch_write", batch(null, PUT_1, DELETE_3), "orders");
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.reason()).isEqualTo("BatchWriteItem of 1 put and 1 delete on orders changes data");
    assertThat(c.facts().toString()).isEqualTo("{\"mode\":\"batch\",\"table\":\"orders\",\"puts\":1,\"deletes\":1}");
    assertThat(classify("dynamodb_batch_write", batch("transaction", PUT_1), "orders").reason())
        .isEqualTo("TransactWriteItems of 1 put on orders changes data");
    StringBuilder many = new StringBuilder();
    for (int i = 0; i < 101; i++) {
      many.append(i == 0 ? "" : ", ").append("{\"delete\": {\"id\": {\"N\": \"").append(i).append("\"}}}");
    }
    String big = "{\"put\": {\"id\": {\"S\": \"o-9\"}, \"blob\": {\"S\": \"" + "z".repeat(300_000) + "\"}}}";
    Map<String, String> refused = new LinkedHashMap<>();
    refused.put(batch(null, PUT_1).replace("orders", "secrets"), "table-not-allowed|isn't one of the tables");
    refused.put("{\"table\": \"orders\", \"operations\": []}", "bad-argument|operations lists the entries");
    refused.put(batch(null, many.substring(0, many.indexOf("{\"delete\": {\"id\": {\"N\": \"26\"")).replaceAll(
        ", $", "")), "bad-argument|BatchWriteItem takes at most 25 entries, not 26");
    refused.put(batch("transaction", many.toString()), "bad-argument|TransactWriteItems takes at most 100 entries, not "
        + "101");
    refused.put(batch(null, "{\"put\": " + ITEM_1 + ", \"delete\": " + KEY_3 + "}"), "bad-argument|both put and delete");
    refused.put(batch(null, "{}"), "bad-argument|neither put nor delete");
    refused.put(batch(null, "{\"update\": " + KEY_3 + "}"), "bad-argument|has update");
    refused.put(batch(null, "{\"put\": {}}"), "bad-argument|the whole item");
    refused.put(batch(null, "{\"put\": {\"id\": {\"S\": 1}}}"), "bad-argument|S takes a string");
    refused.put(batch(null, "{\"delete\": {\"a\": {\"S\": \"1\"}, \"b\": {\"S\": \"2\"}, \"c\": {\"S\": \"3\"}}}"),
        "bad-argument|full primary key");
    refused.put(batch(null, "{\"delete\": {\"id\": {\"BOOL\": true}}}"), "bad-argument|a string, a number or binary");
    refused.put(batch(null, "{\"put\": " + ITEM_1 + ", \"condition\": \"attribute_not_exists(id)\"}"),
        "bad-argument|which BatchWriteItem doesn't take");
    refused.put(batch("transaction", "{\"put\": " + ITEM_1 + ", \"names\": {\"#s\": \"status\"}}"),
        "bad-argument|names and values belong to a condition");
    refused.put(batch("transaction", "{\"put\": " + ITEM_1 + ", \"condition\": \"a = b\\u0007\"}"),
        "bad-argument|control character");
    refused.put(batch("transaction", "{\"put\": " + ITEM_1 + ", \"condition\": \"#s = :v\", \"values\": {\":v\": "
        + "{\"X\": \"1\"}}}"), "bad-argument|unknown type X");
    refused.put(batch("transaction", "{\"put\": " + ITEM_1 + ", \"condition\": \"s = :v\", \"names\": {\"s\": "
        + "\"status\"}}"), "bad-argument|isn't one");
    refused.put(batch(null, "{\"delete\": {\"id\": {\"N\": \"1.0\"}}}", "{\"delete\": {\"id\": {\"N\": \"1\"}}}"),
        "bad-argument|Entries 1 and 2 name the same item");
    refused.put(batch("transaction", PUT_2, PUT_2), "bad-argument|Entries 1 and 2 name the same item");
    refused.put(batch("bulk", PUT_1), "bad-argument|mode is batch");
    refused.put(batch(null, big), "too-large|larger than the 256 KB a change may send on this endpoint");
    refused.forEach((args, expected) -> {
      Classification d = classify("dynamodb_batch_write", args, "orders");
      String[] rule = expected.split("\\|", 2);
      assertThat(d.kind()).as(expected).isEqualTo(Classification.Kind.DENY);
      assertThat(d.ruleId()).as(expected).isEqualTo("dev.dynamodb." + rule[0]);
      assertThat(d.reason()).as(expected).contains(rule[1]);
    });
    assertThat(requests).isEmpty();
  }

  @Test
  void aBatchIsOneBatchWriteItemShownAndSentByteForByte() throws Exception {
    describeOrders();
    handlers.put("BatchWriteItem", r -> json(200, "{\"UnprocessedItems\": {}, \"ConsumedCapacity\": [{\"TableName\": "
        + "\"orders\", \"CapacityUnits\": 3.0}]}"));
    ConnectionConfig cfg = config(Env.DEV, true, "orders");
    ActionPreview preview = prepared(batch(null, PUT_1, PUT_2, DELETE_3), cfg);
    // DescribeTable ran under the read session, before any approval.
    assertThat(policyOf(to("AssumeRole").getLast())).contains("dynamodb:DescribeTable").doesNotContain("Write");

    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.JSON);
    assertThat(JSON.readTree(preview.text())).isEqualTo(JSON.readTree("{\"RequestItems\": {\"orders\": ["
        + "{\"PutRequest\": {\"Item\": " + ITEM_1 + "}}, {\"PutRequest\": {\"Item\": {\"customer_id\": {\"S\": \"c-2\"}, "
        + "\"created\": {\"S\": \"2026-11-02\"}, \"status\": {\"S\": \"open\"}}}}, {\"DeleteRequest\": {\"Key\": " + KEY_3
        + "}}]}, \"ReturnConsumedCapacity\": \"TOTAL\"}"));
    assertThat(preview.text()).startsWith("{\n  \"RequestItems\" : {\n    \"orders\" : [ {\n      \"PutRequest\" : {")
        .doesNotContain("Close October");
    assertThat(preview.payload().path("request").asString()).isEqualTo(preview.text());
    assertThat(preview.payload().path("key").toString()).isEqualTo("[{\"name\":\"customer_id\",\"type\":\"S\"},"
        + "{\"name\":\"created\",\"type\":\"S\"}]");
    assertThat(preview.payload().toString()).doesNotContain("Close October");
    assertThat(preview.target()).isEqualTo("dev-ddb · eu-central-1 · orders");
    assertThat(preview.summary()).isEqualTo("dynamodb_batch_write on dev-ddb: BatchWriteItem, 2 puts and 1 delete in "
        + "orders");
    assertThat(preview.fields()).extracting(ActionPreview.Field::label, ActionPreview.Field::value).contains(
        org.assertj.core.groups.Tuple.tuple("Table", "orders"), org.assertj.core.groups.Tuple.tuple("Puts", "2"),
        org.assertj.core.groups.Tuple.tuple("Deletes", "1"),
        org.assertj.core.groups.Tuple.tuple("Key", "customer_id (S) and created (S): each item appears once"),
        org.assertj.core.groups.Tuple.tuple("Session limited to", "dynamodb:BatchWriteItem on orders"));
    assertThat(preview.warnings()).isEmpty();
    assertThat(preview.auditFacets()).containsEntry("mode", "batch").containsEntry("puts", "2");

    // The call's own arguments say something else: what runs is what the person approved.
    ToolResult done = dynamo.execute(call("dynamodb_batch_write", batch(null, DELETE_3)), cfg, secrets,
        TestCtx.of().approved(preview.payload()));
    RecordedRequest sent = to("BatchWriteItem").getFirst();
    assertThat(sent.getBody().utf8()).isEqualTo(preview.text());
    assertThat(sent.getHeaders().get("X-Amz-Target")).isEqualTo("DynamoDB_20120810.BatchWriteItem");
    assertThat(sent.getHeaders().get("Authorization")).contains("AWS4-HMAC-SHA256", "Credential=ASIATESTSESSION00001/",
        "/eu-central-1/dynamodb/");
    assertThat(policyOf(to("AssumeRole").getLast())).isEqualTo("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":"
        + "\"Allow\",\"Action\":[\"dynamodb:BatchWriteItem\"]," + ORDERS_POLICY + "}]}");
    JsonNode out = done.structuredContent();
    assertThat(out.path("complete").asBoolean()).isTrue();
    assertThat(out.path("written").asInt()).isEqualTo(3);
    assertThat(out.path("notWritten").isEmpty()).isTrue();
    assertThat(done.content().getFirst().text()).isEqualTo("3 entries written to orders: 2 puts and 1 delete · 3.0 "
        + "write capacity units.");
  }

  @Test
  void unprocessedEntriesAreReportedAsNotWrittenAndNeverSentAgain() throws Exception {
    handlers.put("BatchWriteItem", r -> json(200, "{\"UnprocessedItems\": {\"orders\": [{\"PutRequest\": {\"Item\": "
        + "{\"tags\": {\"SS\": [\"a\", \"b\"]}, \"customer_id\": {\"S\": \"c-1\"}, \"created\": {\"S\": \"2026-11-01\"}, "
        + "\"total\": {\"N\": \"12.5\"}}}}, {\"DeleteRequest\": {\"Key\": {\"created\": {\"S\": \"2026-10-01\"}, "
        + "\"customer_id\": {\"S\": \"c-1\"}}}}]}, \"ConsumedCapacity\": [{\"TableName\": \"orders\", "
        + "\"CapacityUnits\": 1.0}]}"));
    ConnectionConfig cfg = config(Env.DEV, "orders");
    ActionPreview preview = dynamo.describeAction(call("dynamodb_batch_write", batch(null, PUT_1, PUT_2, DELETE_3)),
        cfg);
    assertThat(preview.warnings()).containsExactly("AWS doesn't limit this change to orders: the credentials' own "
        + "permissions apply.");
    ToolResult r = dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(preview.payload()));
    assertThat(to("BatchWriteItem")).as("never sent again").hasSize(1);
    JsonNode out = r.structuredContent();
    assertThat(out.path("complete").asBoolean()).isFalse();
    assertThat(out.path("written").asInt()).isEqualTo(1);
    assertThat(out.path("notWritten").toString()).isEqualTo("[{\"entry\":1,\"operation\":\"put\"},{\"entry\":3,"
        + "\"operation\":\"delete\"}]");
    assertThat(r.isError()).isFalse();
    assertThat(r.content().getFirst().text()).contains("1 of 3 entries written to orders",
        "Not written, left unprocessed by DynamoDB: entries 1 (put), 3 (delete).", "doesn't send unprocessed entries "
        + "again");

    // A request DynamoDB returns that is none of the entries leaves part of the outcome unknown, and says so.
    handlers.put("BatchWriteItem", r2 -> json(200, "{\"UnprocessedItems\": {\"orders\": [{\"DeleteRequest\": {\"Key\": "
        + "{\"customer_id\": {\"S\": \"c-9\"}, \"created\": {\"S\": \"x\"}}}}]}}"));
    JsonNode odd = dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(preview.payload())).structuredContent();
    assertThat(odd.path("unmatchedUnprocessed").asInt()).isEqualTo(1);
    assertThat(odd.path("complete").asBoolean()).isFalse();
    assertThat(odd.path("written").asInt()).isEqualTo(2);
  }

  @Test
  void aTransactionIsAllOrNothingAndACancellationNamesEachReason() throws Exception {
    describeOrders();
    String conditional = "{\"put\": " + ITEM_1 + ", \"condition\": \"attribute_not_exists(customer_id)\"}";
    String guarded = "{\"delete\": " + KEY_3 + ", \"condition\": \"#s = :closed\", \"names\": {\"#s\": \"status\"}, "
        + "\"values\": {\":closed\": {\"S\": \"closed\"}}}";
    ConnectionConfig cfg = config(Env.DEV, true, "orders");
    String args = batch("transaction", conditional, guarded);
    assertThat(classify("dynamodb_batch_write", args, "orders").kind()).isEqualTo(Classification.Kind.MUTATION);
    ActionPreview preview = prepared(args, cfg);
    assertThat(JSON.readTree(preview.text())).isEqualTo(JSON.readTree("{\"TransactItems\": [{\"Put\": {\"TableName\": "
        + "\"orders\", \"Item\": " + ITEM_1 + ", \"ConditionExpression\": \"attribute_not_exists(customer_id)\"}}, "
        + "{\"Delete\": {\"TableName\": \"orders\", \"Key\": " + KEY_3 + ", \"ConditionExpression\": \"#s = :closed\", "
        + "\"ExpressionAttributeNames\": {\"#s\": \"status\"}, \"ExpressionAttributeValues\": {\":closed\": {\"S\": "
        + "\"closed\"}}}}], \"ReturnConsumedCapacity\": \"TOTAL\"}"));
    assertThat(preview.fields()).extracting(ActionPreview.Field::label, ActionPreview.Field::value).contains(
        org.assertj.core.groups.Tuple.tuple("Conditions", "2"),
        org.assertj.core.groups.Tuple.tuple("Session limited to", "dynamodb:PutItem, dynamodb:DeleteItem on orders"));
    assertThat(preview.impact()).extracting(ActionPreview.Field::value).anyMatch(v -> v.startsWith("Yes: a condition "
        + "that fails"));

    handlers.put("TransactWriteItems", r -> json(400, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#"
        + "TransactionCanceledException\", \"Message\": \"Transaction cancelled, please refer cancellation reasons for "
        + "specific reasons [ConditionalCheckFailed, None]\", \"CancellationReasons\": [{\"Code\": "
        + "\"ConditionalCheckFailed\", \"Message\": \"The conditional request failed\"}, {\"Code\": \"None\"}]}"));
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(preview.payload())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).isEqualTo("DynamoDB cancelled the transaction, so nothing was written. Entry 1: "
              + "ConditionalCheckFailed (The conditional request failed). Entry 2: None, no problem of its own.");
        });
    RecordedRequest sent = to("TransactWriteItems").getFirst();
    assertThat(sent.getBody().utf8()).isEqualTo(preview.text());
    assertThat(policyOf(to("AssumeRole").getLast())).isEqualTo("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":"
        + "\"Allow\",\"Action\":[\"dynamodb:PutItem\",\"dynamodb:DeleteItem\"]," + ORDERS_POLICY + "}]}");

    handlers.put("TransactWriteItems", r -> json(200, "{\"ConsumedCapacity\": [{\"TableName\": \"orders\", "
        + "\"CapacityUnits\": 4.0}]}"));
    ToolResult done = dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(preview.payload()));
    assertThat(to("TransactWriteItems")).as("one request per approved call").hasSize(2);
    assertThat(done.structuredContent().path("committed").asBoolean()).isTrue();
    assertThat(done.content().getFirst().text()).isEqualTo("Transaction committed on orders: 1 put and 1 delete · 4.0 "
        + "write capacity units.");

    // A transaction of puts only may put, and nothing else.
    ActionPreview puts = prepared(batch("transaction", PUT_1, PUT_2), cfg);
    dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets, TestCtx.of().approved(puts.payload()));
    assertThat(policyOf(to("AssumeRole").getLast())).isEqualTo("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":"
        + "\"Allow\",\"Action\":[\"dynamodb:PutItem\"]," + ORDERS_POLICY + "}]}");
  }

  @Test
  void aBatchWriteRunsOnlyAsApprovedAndALostAnswerIsUnknown() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, "orders", "audit");
    ObjectNode good = (ObjectNode) dynamo.describeAction(call("dynamodb_batch_write", batch(null, PUT_1, DELETE_3)),
        cfg).payload();
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_batch_write", batch(null, PUT_1)), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    String text = good.path("request").asString();
    List<ObjectNode> tampered = List.of(
        with(good, "request", text.replace("\"N\" : \"12.50\"", "\"N\" :  \"12.50\"")),
        with(good, "request", JSON.readTree(text).toString()),
        with(good, "request", text.replace("\"ReturnConsumedCapacity\" : \"TOTAL\"", "\"ReturnConsumedCapacity\" : "
            + "\"TOTAL\",\n  \"ReturnItemCollectionMetrics\" : \"SIZE\"")),
        with(good, "request", text.replace("\"orders\" : [", "\"audit\" : [")),
        with(good, "table", "secrets"),
        with(good, "mode", "transaction"),
        with(good, "extra", "x"),
        withKey(good, "[{\"name\": \"customer_id\", \"type\": \"BOOL\"}]"));
    for (ObjectNode t : tampered) {
      assertThatThrownBy(() -> dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
          TestCtx.of().approved(t))).as(t.toString()).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
    // Checked again before sending: with the key schema of the approval, two entries of one item are refused.
    ObjectNode partitionOnly = withKey(good, "[{\"name\": \"customer_id\", \"type\": \"S\"}]");
    assertThatThrownBy(() -> dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
        TestCtx.of().approved(partitionOnly))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.getMessage()).contains("(delete) names a key of customer_id, created"));
    assertThat(to("BatchWriteItem")).isEmpty();

    Map<MockResponse, String> answers = new LinkedHashMap<>();
    answers.put(json(500, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#InternalServerError\", \"message\": "
        + "\"Internal server error\"}"), "OUTCOME_UNKNOWN");
    answers.put(new MockResponse.Builder().onResponseStart(SocketEffect.ShutdownConnection.INSTANCE).build(),
        "OUTCOME_UNKNOWN");
    answers.put(json(200, "<html>proxy</html>"), "OUTCOME_UNKNOWN");
    answers.put(json(400, "{\"__type\": \"com.amazon.coral.validate#ValidationException\", \"message\": \"Provided "
        + "list of item keys contains duplicates\"}"), "BAD_INPUT");
    answers.put(json(400, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException\", "
        + "\"message\": \"The level of configured provisioned throughput for the table was exceeded\"}"),
        "RESOURCE_ERROR");
    int sent = 0;
    for (Map.Entry<MockResponse, String> a : answers.entrySet()) {
      handlers.put("BatchWriteItem", r -> a.getKey());
      assertThatThrownBy(() -> dynamo.execute(call("dynamodb_batch_write", "{}"), cfg, secrets,
          TestCtx.of().approved(good))).as(a.getValue()).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind().name()).isEqualTo(a.getValue());
            if (!a.getValue().equals("OUTCOME_UNKNOWN")) {
              assertThat(e.getMessage()).endsWith("Nothing changed.");
            }
          });
      sent++;
      assertThat(to("BatchWriteItem")).as("never retried").hasSize(sent);
    }
  }

  private static ObjectNode with(ObjectNode tree, String key, String value) {
    ObjectNode copy = tree.deepCopy();
    copy.put(key, value);
    return copy;
  }

  private static ObjectNode withKey(ObjectNode tree, String key) {
    ObjectNode copy = tree.deepCopy();
    copy.set("key", JSON.readTree(key));
    return copy;
  }

  @Test
  void prepareReadsTheKeySchemaAndRefusesAnItemTwice() throws Exception {
    describeOrders();
    ConnectionConfig cfg = config(Env.DEV, "orders");
    Map<String, String> rejected = Map.of(
        batch(null, PUT_1, "{\"delete\": {\"created\": {\"S\": \"2026-11-01\"}, \"customer_id\": {\"S\": \"c-1\"}}}"),
        "Entries 1 and 2 name the same item (customer_id = \"c-1\", created = \"2026-11-01\")",
        batch(null, "{\"put\": {\"customer_id\": {\"S\": \"c-1\"}}}"), "lacks the table's sort key created (S)",
        batch(null, "{\"put\": {\"customer_id\": {\"S\": \"c-1\"}, \"created\": {\"N\": \"1\"}}}"),
        "has created as N, but the table's key holds S",
        batch(null, "{\"delete\": {\"customer_id\": {\"S\": \"c-1\"}}}"),
        "names a key of customer_id, but the table's key is customer_id (S) and created (S)");
    rejected.forEach((args, why) -> {
      try {
        PreparedAction p = dynamo.prepare(call("dynamodb_batch_write", args), cfg, secrets, TestCtx.of());
        assertThat(p.outcome()).as(args).isEqualTo(PreparedAction.Outcome.REJECT);
        assertThat(p.message()).as(args).contains(why);
      } catch (ConnectorException e) {
        throw new AssertionError(e);
      }
    });
    // Credentials that may not describe the table still get the approval, with what wasn't checked.
    handlers.put("DescribeTable", r -> json(400, "{\"__type\": \"com.amazon.coral.service#AccessDeniedException\", "
        + "\"Message\": \"User is not authorized to perform: dynamodb:DescribeTable\"}"));
    PreparedAction unread = dynamo.prepare(call("dynamodb_batch_write", batch(null, PUT_1, PUT_2)), cfg, secrets,
        TestCtx.of());
    assertThat(unread.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(unread.preview().warnings()).anyMatch(w -> w.startsWith("GateRook couldn't read the key schema of "
        + "orders"));
    assertThat(unread.preview().payload().has("key")).isFalse();
    handlers.put("DescribeTable", r -> json(400, "{\"__type\": \"com.amazonaws.dynamodb.v20120810#"
        + "ResourceNotFoundException\", \"message\": \"Requested resource not found: Table: orders not found\"}"));
    PreparedAction missing = dynamo.prepare(call("dynamodb_batch_write", batch(null, PUT_1)), cfg, secrets,
        TestCtx.of());
    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).contains("Table: orders not found");
    assertThat(to("BatchWriteItem")).isEmpty();
  }

  @Test
  void numbersStayExactAndStringsAreCut() {
    assertThat(Items.number("42").isIntegralNumber()).isTrue();
    assertThat(Items.number("1E+3").asLong()).isEqualTo(1000);
    assertThat(Items.number("9007199254740993").isString()).isTrue();
    assertThat(Items.number("0.1").asDouble()).isEqualTo(0.1);
    assertThat(Items.number("3.14159265358979323846").isString()).isTrue();
    assertThat(Items.text("x".repeat(20), 10).asString()).startsWith("xxxxxxxxxx…‹20");
  }
}
