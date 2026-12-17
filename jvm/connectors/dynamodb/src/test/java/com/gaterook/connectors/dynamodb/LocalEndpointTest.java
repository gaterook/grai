package com.gaterook.connectors.dynamodb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.cloudauth.CloudLocal;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A dev connection's local endpoint (DynamoDB Local, LocalStack): only a loopback address with its port, only on dev,
 * never with a role; its requests are signed and go to it alone, and neither AWS nor STS hears of them. The fake of
 * AWS here answers STS and DynamoDB, so that any request that strays to it is seen.
 */
class LocalEndpointTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();

  @TempDir
  Path home;

  private final MockWebServer aws = new MockWebServer();
  private final MockWebServer local = new MockWebServer();
  private final List<RecordedRequest> toAws = new CopyOnWriteArrayList<>();
  private final List<RecordedRequest> toLocal = new CopyOnWriteArrayList<>();
  private CloudCredentials cloud;
  private DynamoDbConnector dynamo;
  private final TestSecrets secrets = new TestSecrets().with("/credentials/secretAccessKey", "local-test-key");

  @BeforeEach
  void start() throws IOException {
    aws.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        toAws.add(request);
        return new MockResponse.Builder().code(500).body("AWS was asked").build();
      }
    });
    local.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        toLocal.add(request);
        String target = String.valueOf(request.getHeaders().get("X-Amz-Target"));
        String body = switch (target.substring(target.indexOf('.') + 1)) {
          case "ListTables" -> "{\"TableNames\": [\"orders\", \"scratch\"]}";
          case "Query" -> "{\"Items\": [{\"id\": {\"S\": \"o-1\"}}], \"Count\": 1, \"ScannedCount\": 1}";
          case "BatchWriteItem" -> "{\"UnprocessedItems\": {}}";
          default -> "{}";
        };
        return new MockResponse.Builder().code(200).addHeader("Content-Type", DynamoApi.CONTENT_TYPE).body(body)
            .build();
      }
    });
    aws.start(InetAddress.getByName("127.0.0.1"), 0);
    local.start(InetAddress.getByName("127.0.0.1"), 0);
    URI awsBase = URI.create("http://127.0.0.1:" + aws.getPort());
    CloudEndpoints endpoints = new CloudEndpoints(null, null, null, awsBase, home.resolve("config"),
        home.resolve("credentials"), Map.of("aws.dynamodb", awsBase));
    cloud = new CloudCredentials(endpoints, Clock.systemUTC());
    dynamo = new DynamoDbConnector(cloud, new CloudLocal(endpoints, Map.<String, String>of()::get, home));
  }

  @AfterEach
  void stop() throws IOException {
    dynamo.close();
    cloud.close();
    aws.close();
    local.close();
  }

  private ConnectionConfig config(Env env, String endpoint, boolean role) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "eu-central-1");
    ObjectNode credentials = c.putObject("credentials").put("source", "accessKey")
        .put("accessKeyId", "AKIAIOSFODNN7EXAMPLE");
    if (role) {
      credentials.put("roleArn", "arn:aws:iam::412398765012:role/gw-dynamodb");
    }
    if (endpoint != null) {
      c.putObject("advanced").put("endpoint", endpoint);
    }
    return new ConnectionConfig("conn-local-" + env.id(), "local-ddb", "dynamodb", env, 1, c,
        Set.of("/credentials/secretAccessKey"), null);
  }

  private String localUrl() {
    return "http://localhost:" + local.getPort();
  }

  @Test
  void theEndpointIsALoopbackAddressWithItsPortOnADevConnection() throws Exception {
    Map<String, String> good = Map.of(
        "http://localhost:8000", "http://localhost:8000/",
        "http://127.0.0.1:4566/", "http://127.0.0.1:4566/",
        "https://[::1]:8443", "https://[::1]:8443/",
        " HTTP://LOCALHOST:8000 ", "http://localhost:8000/");
    for (Map.Entry<String, String> e : good.entrySet()) {
      assertThat(DynamoSettings.localEndpoint(e.getKey(), Env.DEV)).as(e.getKey()).hasToString(e.getValue());
    }
    assertThat(DynamoSettings.localEndpoint(null, Env.PROD)).isNull();
    assertThat(DynamoSettings.localEndpoint("  ", Env.PROD)).isNull();
    for (String bad : List.of("http://localhost", "http://localhost:0", "http://localhost:65536",
        "http://127.0.0.2:8000", "http://0.0.0.0:8000", "http://10.0.0.5:8000", "http://[::ffff:127.0.0.1]:8000",
        "http://[0:0:0:0:0:0:0:1]:8000", "http://localhost.:8000", "http://localhost.localstack.cloud:4566",
        "https://dynamodb.eu-central-1.amazonaws.com", "http://dynamodb-local:8000", "ftp://localhost:8000",
        "http://user@localhost:8000", "http://localhost:8000/dynamodb", "http://localhost:8000?x=1",
        "http://localhost:8000#x", "localhost:8000", "http://local host:8000")) {
      assertThatThrownBy(() -> DynamoSettings.localEndpoint(bad, Env.DEV)).as(bad)
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    }
    for (Env env : List.of(Env.STAGE, Env.PROD)) {
      assertThatThrownBy(() -> DynamoSettings.of(config(env, "http://localhost:8000", false)))
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
              .isEqualTo("Local endpoint is for dev connections only: on " + env.id() + " requests go to AWS. Remove "
                  + "it, or make this a dev connection."));
      Classification c = dynamo.classify(new ToolCall("tc_1", "dynamodb_list_tables", "local-ddb",
          JsonNodeFactory.instance.objectNode(), null), config(env, "http://localhost:8000", false),
          new PolicyView(env, env.id() + ".dynamodb", JsonNodeFactory.instance.objectNode(), TestCtx.dev()));
      assertThat(c.ruleId()).isEqualTo(env.id() + ".dynamodb.bad-config");
      assertThat(dynamo.test(config(env, "http://localhost:8000", false), secrets, TestCtx.of().env(env)).error()
          .message()).contains("dev connections only");
    }
    assertThatThrownBy(() -> DynamoSettings.of(config(Env.DEV, "http://localhost:8000", true)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
            .startsWith("A local endpoint takes no role"));
    assertThat(toAws).isEmpty();
    assertThat(toLocal).isEmpty();
  }

  @Test
  void testConnectionReportsTheLocalEndpointWithoutAnIdentityAndAsksNeitherAwsNorSts() {
    TestResult r = dynamo.test(config(Env.DEV, localUrl(), false), secrets, TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isNull();
    assertThat(r.serverVersion()).isEqualTo("DynamoDB-compatible endpoint · " + localUrl());
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("endpoint", "tables");
    assertThat(r.checks().getFirst().detail()).isEqualTo("Local endpoint " + localUrl() + " on this computer: no AWS "
        + "identity, STS isn't asked");
    assertThat(r.checks().get(1).detail()).isEqualTo("2 tables agents may use: orders, scratch");
    assertThat(r.hints()).extracting(TestResult.Hint::code).containsExactly("dynamodb.local-endpoint");
    assertThat(r.hints().getFirst().field()).isEqualTo("/advanced/endpoint");
    assertThat(r.metadataUpdate().has("account")).isFalse();
    assertThat(r.metadataUpdate().path("endpoint").asString()).isEqualTo("local");
    RecordedRequest listed = toLocal.getFirst();
    assertThat(listed.getHeaders().get("X-Amz-Target")).isEqualTo("DynamoDB_20120810.ListTables");
    // Still signed with SigV4, for the connection's region: DynamoDB Local takes any key.
    assertThat(listed.getHeaders().get("Authorization")).contains("AWS4-HMAC-SHA256",
        "Credential=AKIAIOSFODNN7EXAMPLE/", "/eu-central-1/dynamodb/");
    assertThat(listed.getHeaders().get("Host")).isEqualTo("localhost:" + local.getPort());
    assertThat(toAws).isEmpty();
  }

  @Test
  void callsAndSuggestionsGoToTheLocalEndpointAlone() throws Exception {
    ConnectionConfig cfg = config(Env.DEV, localUrl(), false);
    ToolResult rows = dynamo.execute(new ToolCall("tc_2", "dynamodb_query", "local-ddb", (ObjectNode) JSON.readTree(
        "{\"table\": \"orders\", \"keyCondition\": \"id = :id\", \"values\": {\":id\": {\"S\": \"o-1\"}}}"), null), cfg,
        secrets, TestCtx.of());
    assertThat(rows.structuredContent().path("count").asInt()).isEqualTo(1);
    assertThat(dynamo.health(cfg, secrets, TestCtx.of()).state().name()).isEqualTo("HEALTHY");

    ConnectionConfig draft = new ConnectionConfig("draft-local", "local-ddb", "dynamodb", Env.DEV, 0, cfg.config(),
        cfg.secretFields(), null);
    Suggestions s = dynamo.suggest(draft, secrets, TestCtx.of(), Suggestions.Scope.SERVICE);
    assertThat(s.fields().get(DynamoSuggestions.TABLES).options()).extracting(Suggestions.Option::value)
        .containsExactly("orders", "scratch");
    assertThat(s.fields().get(DynamoSuggestions.TABLES).source()).isEqualTo("the local endpoint");
    assertThat(s.notes()).containsExactly("Local endpoint " + localUrl() + ", no AWS identity. 2 tables in "
        + "eu-central-1: choose the ones agents may use.");
    assertThat(cloud.issued()).isEmpty();

    String args = "{\"table\": \"orders\", \"operations\": [{\"put\": {\"id\": {\"S\": \"o-9\"}}}]}";
    ActionPreview preview = dynamo.describeAction(new ToolCall("tc_3", "dynamodb_batch_write", "local-ddb",
        (ObjectNode) JSON.readTree(args), null), cfg);
    assertThat(preview.target()).isEqualTo("local-ddb · " + localUrl() + " · orders");
    assertThat(preview.fields()).extracting(ActionPreview.Field::label, ActionPreview.Field::value)
        .contains(org.assertj.core.groups.Tuple.tuple("Endpoint", localUrl() + " on this computer, not AWS"));
    assertThat(preview.warnings()).isEmpty();
    ToolResult written = dynamo.execute(new ToolCall("tc_4", "dynamodb_batch_write", "local-ddb",
        JsonNodeFactory.instance.objectNode(), null), cfg, secrets, TestCtx.of().approved(preview.payload()));
    assertThat(written.structuredContent().path("complete").asBoolean()).isTrue();
    ActionPreview statement = dynamo.describeAction(new ToolCall("tc_5", "dynamodb_execute", "local-ddb",
        (ObjectNode) JSON.readTree("{\"statement\": \"DELETE FROM orders WHERE id = 'o-9'\"}"), null), cfg);
    assertThat(statement.target()).isEqualTo("local-ddb · " + localUrl() + " · orders");
    assertThat(statement.warnings()).isEmpty();
    assertThat(dynamo.describe(cfg, secrets, TestCtx.of(), null).orElseThrow().path("endpoint").asString())
        .startsWith("Local endpoint " + localUrl());
    assertThat(toLocal).extracting(r -> r.getHeaders().get("X-Amz-Target")).containsExactly(
        "DynamoDB_20120810.Query", "DynamoDB_20120810.ListTables", "DynamoDB_20120810.ListTables",
        "DynamoDB_20120810.BatchWriteItem");
    assertThat(toAws).isEmpty();
  }

  @Test
  void anEndpointThatDoesntAnswerSaysWhatToStart() throws IOException {
    int closed;
    try (java.net.ServerSocket s = new java.net.ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      closed = s.getLocalPort();
    }
    TestResult r = dynamo.test(config(Env.DEV, "http://127.0.0.1:" + closed, false), secrets, TestCtx.of());
    assertThat(r.ok()).isFalse();
    assertThat(r.error().code()).isEqualTo("dynamodb.unreachable");
    assertThat(r.error().message()).startsWith("Can't connect to the local endpoint http://127.0.0.1:" + closed)
        .endsWith("Check that DynamoDB Local or LocalStack runs on http://127.0.0.1:" + closed + ".");
    assertThat(toAws).isEmpty();
  }
}
