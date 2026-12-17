package com.gaterook.connectors.azure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import java.util.Map;
import mockwebserver3.MockResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class AzureDataTransferTest {
  private static final String ROOT = "/subscriptions/" + FakeAzure.SUB + "/resourceGroups/dev/providers/";
  private static final String STORAGE = ROOT + "Microsoft.Storage/storageAccounts/acmestage";
  private static final String QUEUE = STORAGE + "/queueServices/default/queues/orders";
  private static final String TABLE = STORAGE + "/tableServices/default/tables/Orders";
  private static final String NS = ROOT + "Microsoft.ServiceBus/namespaces/acme-stage-bus";
  private static final String BUS = NS + "/topics/updates";
  private static final String STORE = ROOT + "Microsoft.AppConfiguration/configurationStores/acme-stage";
  private FakeAzure azure;
  private AzureConnector connector;
  private ConnectionConfig cfg;

  @BeforeEach
  void setup() throws Exception {
    azure = new FakeAzure();
    connector = new AzureConnector(azure.cloud);
    var draft = Configs.stage();
    cfg = new ConnectionConfig(draft.id(), draft.name(), draft.type(), draft.env(), draft.version(), draft.config(),
        draft.secretFields(), TestCtx.JSON.createObjectNode().put("tenant", FakeAzure.TENANT));
    metadata(STORAGE, "westeurope", Map.of("primaryEndpoints", Map.of("queue", "https://acmestage.queue.core.windows.net/",
        "table", "https://acmestage.table.core.windows.net/")));
    metadata(NS, "westeurope", Map.of("serviceBusEndpoint", "https://acme-stage-bus.servicebus.windows.net:443/"));
    metadata(STORE, "westeurope", Map.of("endpoint", "https://acme-stage.azconfig.io"));
    for (String child : java.util.List.of(QUEUE, TABLE, BUS)) {
      metadata(child, "westeurope", Map.of());
    }
  }

  @AfterEach
  void stop() {
    connector.close();
    azure.close();
  }

  private void metadata(String id, String region, Map<String, ?> properties) {
    azure.on("GET " + id, r -> FakeAzure.json(200,
        TestCtx.JSON.writeValueAsString(Map.of("id", id, "location", region, "properties", properties))));
  }

  private ToolCall call(String tool, Map<String, ?> args) {
    return Configs.call(tool, cfg.name(), TestCtx.JSON.writeValueAsString(args));
  }

  private JsonNode prepare(ToolCall request) throws ConnectorException {
    assertThat(connector.classify(request, cfg, Configs.policy(Env.STAGE)).kind()).isEqualTo(Classification.Kind.MUTATION);
    return connector.prepare(request, cfg, Configs.secrets(), TestCtx.of()).preview().payload();
  }

  private void approve(ToolCall call, JsonNode approval) throws ConnectorException {
    connector.classify(call, cfg, Configs.policy(Env.STAGE));
    assertThatThrownBy(() -> connector.execute(call, cfg, Configs.secrets(), TestCtx.of().bypassed(approval)))
        .hasMessageContaining("human approval");
    connector.classify(call, cfg, Configs.policy(Env.STAGE));
    connector.execute(call, cfg, Configs.secrets(), TestCtx.of().approved(approval));
  }

  @Test
  void storageQueueVerifiesResourceAndShowsTheExactEncodedBody() throws Exception {
    ToolCall send = call(DataRequest.QUEUE, Map.of("resource", QUEUE, "body", "<& café\r"));
    String route = "POST /acmestage.queue.core.windows.net/orders/messages";
    azure.on(route, r -> FakeAzure.json(201, "{}"));
    JsonNode approved = prepare(send);
    assertThatThrownBy(() -> connector.execute(send, cfg, Configs.secrets(), TestCtx.of().bypassed(approved)))
        .hasMessageContaining("human approval");
    azure.on("GET " + QUEUE, r -> FakeAzure.json(200, "{\"id\":\"another-resource\"}"));
    assertThatThrownBy(() -> approve(send, approved)).hasMessageContaining("resource ID");
    assertThat(azure.to(route)).isEmpty();
    metadata(QUEUE, "westeurope", Map.of());
    approve(send, approved);
    String bytes = azure.to(route).getFirst().getBody().utf8();
    assertThat(bytes).isEqualTo("<QueueMessage><MessageText>&lt;&amp; café&#13;</MessageText></QueueMessage>");
    assertThat(bytes).isEqualTo(approved.at("/target/body").asString());
    assertThat(azure.scopes()).contains("https://storage.azure.com/.default");
  }

  @Test
  void tableReplacementUsesTheExactEntityAndCondition() throws Exception {
    ToolCall write = call(DataRequest.TABLE, Map.of("resource", TABLE, "operation", "replace", "partitionKey", "a'b",
        "rowKey", "5", "properties", Map.of("total", 7), "ifMatch", "W/\"v1\""));
    String route = "PUT /acmestage.table.core.windows.net/Orders(";
    azure.on(route, r -> FakeAzure.json(204, ""));
    JsonNode approved = prepare(write);
    approve(write, approved);
    var sent = azure.to(route).getFirst();
    assertThat(sent.getHeaders().get("If-Match")).isEqualTo("W/\"v1\"");
    assertThat(sent.getUrl().encodedPath()).contains("PartitionKey='a%27%27b',RowKey='5'");
    assertThat(sent.getBody().utf8()).isEqualTo(approved.at("/target/body").asString());
    var unsafe = call(DataRequest.TABLE, Map.of("resource", TABLE, "operation", "delete", "partitionKey", "a",
        "rowKey", "5", "ifMatch", "*"));
    assertThat(connector.classify(unsafe, cfg, Configs.policy(Env.STAGE)).kind()).isEqualTo(Classification.Kind.DENY);
  }

  @Test
  void sendOneMessageToAnAuthorizedTopic() throws Exception {
    ToolCall send = call(DataRequest.BUS, Map.of("resource", BUS, "body", "hello"));
    String route = "POST /acme-stage-bus.servicebus.windows.net/updates/messages";
    azure.on(route, r -> FakeAzure.json(201, "{}"));
    JsonNode approved = prepare(send);
    approve(send, approved);
    assertThat(azure.to(route)).hasSize(1);
    assertThat(azure.to(route).getFirst().getBody().utf8()).isEqualTo("hello");
    assertThat(azure.scopes()).contains("https://servicebus.azure.net/.default");
    metadata(NS, "westeurope", Map.of("serviceBusEndpoint", "https://another.servicebus.windows.net/"));
    assertThatThrownBy(() -> approve(send, approved)).hasMessageContaining("standard service host");
    assertThat(azure.to(route)).hasSize(1);
  }

  @Test
  void conditionalFeatureFlagsAndScopedSecretRedaction() throws Exception {
    String key = ".appconfig.featureflag/checkout";
    ToolCall create = call(DataRequest.CONFIG_CHANGE, Map.of("resource", STORE, "key", key, "operation", "create",
        "label", "v2", "flag", Map.of("id", "checkout", "enabled", true, "conditions", Map.of())));
    String route = "PUT /acme-stage.azconfig.io/kv/";
    azure.on(route, r -> FakeAzure.json(200, "{}"));
    JsonNode approved = prepare(create);
    approve(create, approved);
    var request = azure.to(route).getFirst();
    assertThat(request.getHeaders().get("If-None-Match")).isEqualTo("*");
    assertThat(request.getUrl().queryParameter("label")).isEqualTo("v2");
    assertThat(request.getBody().utf8()).isEqualTo(approved.at("/target/body").asString());
    assertThat(azure.scopes()).contains("https://appconfig.azure.com/.default");
    ToolCall read = call(DataRequest.CONFIG_READ, Map.of("resource", STORE, "key", "databasePassword"));
    azure.on("GET /acme-stage.azconfig.io/kv/databasePassword", r -> new MockResponse.Builder().code(200)
        .addHeader("ETag", "\"e3\"").body("{\"key\":\"databasePassword\",\"value\":\"fixture-private-value\"}").build());
    assertThat(connector.classify(read, cfg, Configs.policy(Env.STAGE)).kind()).isEqualTo(Classification.Kind.READ);
    var result = connector.execute(read, cfg, Configs.secrets(), TestCtx.of()).structuredContent();
    assertThat(result.path("value").asString()).isEqualTo(Redactor.MASK);
    assertThat(result.path("etag").asString()).isEqualTo("\"e3\"");
    var foreign = call(DataRequest.CONFIG_READ, Map.of("resource", STORE.replace(FakeAzure.SUB, FakeAzure.OTHER_SUB),
        "key", "public"));
    assertThat(connector.classify(foreign, cfg, Configs.policy(Env.STAGE)).kind()).isEqualTo(Classification.Kind.DENY);
  }
}
