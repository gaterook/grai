package com.gaterook.connectors.clickhouse;

import static com.gaterook.connectors.clickhouse.ClickHouseConnectorTest.scoped;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import tools.jackson.databind.node.ObjectNode;

/** A disposable local ClickHouse set up by src/test/resources/server-it.sql: analytics.events and its logins. */
@EnabledIfSystemProperty(named = "clickhouse.testPort", matches = "[0-9]+")
class ClickHouseServerIT {
  private final ClickHouseConnector connector = new ClickHouseConnector();
  private final ConnectionConfig cfg = TestCalls.local(Integer.getInteger("clickhouse.testPort"));
  private final TestCalls.Secrets secrets = new TestCalls.Secrets();

  @Test
  void serverWideActivityIsUnavailableToOrdinaryQueries() {
    var write = TestCalls.call("clickhouse_execute", """
        {"operation":"delete","database":"system","table":"query_log","where":{"type":"test"}}""");
    var settings = (ObjectNode) cfg.config().deepCopy();
    settings.put("database", "system").putArray("databases").add("system");
    var system = new ConnectionConfig(cfg.id(), cfg.name(), cfg.type(), cfg.env(), cfg.version(), settings,
        cfg.secretFields(), cfg.metadata());
    var decision = connector.classify(write, system,
        new PolicyView(system.env(), "dev.clickhouse", null, null));
    assertThat(decision.kind()).isEqualTo(Classification.Kind.DENY);
    ObjectNode retained = settings.objectNode().put("tool", "clickhouse_execute").put("connection", system.id())
        .put("version", system.version()).set("arguments", write.arguments());
    assertThatThrownBy(() -> connector.execute(write, system, secrets, scoped("first", retained)))
        .isInstanceOf(ConnectorException.class).hasMessageContaining("history");
    for (String tool : java.util.List.of("clickhouse_query", "clickhouse_explain")) {
      var call = TestCalls.call(tool, "{\"sql\":\"SELECT count() FROM `system`.`query_log`\"}");
      assertThatThrownBy(() -> connector.execute(call, cfg, secrets, scoped("first", null)))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("history");
    }
  }

  @Test
  void approvedInsertUpdateAndDeleteRunAgainstTheDatabase() throws Exception {
    long id = System.nanoTime();
    change("{\"table\":\"events\",\"operation\":\"insert\",\"rows\":[{\"id\":" + id + ",\"value\":\"start\"}]}");
    assertThat(value(id)).isEqualTo("start");
    change("{\"table\":\"events\",\"operation\":\"update\",\"set\":{\"value\":\"one ' quote\"},\"where\":{\"id\":" + id + "}}");
    awaitValue(id, "one ' quote");
    change("{\"table\":\"events\",\"operation\":\"delete\",\"where\":{\"id\":" + id + "}}");
    awaitValue(id, "");
  }

  private void change(String arguments) throws Exception {
    var call = TestCalls.call("clickhouse_execute", arguments);
    var prepared = connector.prepare(call, cfg, secrets, scoped("client", null));
    // A local, unsigned module gets the original approved arguments and its integrity-protected prepared state.
    var approved = new TestCalls.Context(true) {
      @Override public java.util.Optional<tools.jackson.databind.JsonNode> preparedState() {
        return java.util.Optional.of(prepared.preparedState());
      }
    };
    var result = connector.execute(call, cfg, secrets, approved);
    assertThat(result.isError()).as(result.content().toString()).isFalse();
  }

  private String value(long id) throws Exception {
    var read = TestCalls.call("clickhouse_query", "{\"sql\":\"SELECT value FROM events WHERE id = " + id + "\"}");
    return connector.execute(read, cfg, secrets, scoped("client", null)).table().rows().path(0).path(0).asString("");
  }

  private void awaitValue(long id, String expected) throws Exception {
    for (int i = 0; i < 80; i++) {
      if (expected.equals(value(id))) return;
      Thread.sleep(100);
    }
    assertThat(value(id)).isEqualTo(expected);
  }

  /** A read that reports progress and runs until a time limit unless something stops it. */
  private static final String LONG_READ = "SELECT sum(number) FROM numbers(100000000000)";

  @Test
  void onlyTheSubmittingClientCanCancelItsLiveRead() throws Exception {
    var slow = TestCalls.call("clickhouse_query", "{\"sql\":\"" + LONG_READ + "\"}");
    var list = TestCalls.call("clickhouse_running_queries", "{}");
    try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
      var reading = executor.submit(() -> connector.execute(slow, cfg, secrets, scoped("first", null)));
      String handle = handle(cfg, "first");
      assertThat(connector.execute(list, cfg, secrets, scoped("second", null)).table().rows()).isEmpty();
      var cancel = TestCalls.call("clickhouse_cancel_query", "{\"handle\":\"" + handle + "\"}");
      var approval = connector.prepare(cancel, cfg, secrets, scoped("first", null)).preview().payload();
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, scoped("second", approval)))
          .isInstanceOf(ConnectorException.class);
      var result = connector.execute(cancel, cfg, secrets, scoped("first", approval));
      assertThat(result.isError()).as(result.content().toString()).isFalse();
      ToolResult stopped = reading.get(6, TimeUnit.SECONDS);
      assertThat(stopped.content().getFirst().text()).contains("code 394");
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, scoped("first", approval)))
          .isInstanceOf(ConnectorException.class);
    }
  }

  @Test
  void readersWithNoGrantOnSystemTablesCancelTheirOwnReads() throws Exception {
    for (String user : List.of("gw_select", "gw_readonly")) {
      ConnectionConfig reader = as(user);
      try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
        var reading = executor.submit(() -> connector.execute(TestCalls.call("clickhouse_query",
            "{\"sql\":\"" + LONG_READ + "\"}"), reader, secrets, scoped("reader", null)));
        var cancel = TestCalls.call("clickhouse_cancel_query", "{\"handle\":\"" + handle(reader, "reader") + "\"}");
        var approval = connector.prepare(cancel, reader, secrets, scoped("reader", null)).preview().payload();
        ToolResult result = connector.execute(cancel, reader, secrets, scoped("reader", approval));
        assertThat(result.isError()).as(user + ": " + result.content()).isFalse();
        assertThat(reading.get(6, TimeUnit.SECONDS).content().getFirst().text()).as(user).contains("code 394");
      }
    }
  }

  @Test
  void clickHouseLetsOnlyTheSendingLoginReplaceARead() throws Exception {
    String id = "gaterook-" + UUID.randomUUID();
    ClickHouseClient owner = client("gw_select");
    owner.identify(id);
    try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
      var reading = executor.submit(() -> owner.query(LONG_READ, Map.of(), 1));
      Thread.sleep(1000); // A local server has registered the read long before.
      ClickHouseClient.Answer other = client("gw_readonly").replace(id);
      assertThat(other.ok()).isFalse();
      // QUERY_WITH_SAME_ID_IS_ALREADY_RUNNING: the read goes on.
      assertThat(other.failure().code()).as(other.failure().message()).isEqualTo(216);
      assertThat(reading.isDone()).isFalse();
      assertThat(client("gw_select").replace(id).ok()).isTrue();
      assertThat(reading.get(5, TimeUnit.SECONDS).failure().code()).isEqualTo(394); // QUERY_WAS_CANCELLED
    }
  }

  private ClickHouseClient client(String user) throws ConnectorException {
    return new ClickHouseClient(ClickHouseConfig.of(as(user)), secrets, new TestCalls.Context(false));
  }

  /** The handle of the client's one active read, as soon as the connector lists it. */
  private String handle(ConnectionConfig connection, String client) throws Exception {
    var list = TestCalls.call("clickhouse_running_queries", "{}");
    for (int i = 0; i < 50; i++) {
      String handle = connector.execute(list, connection, secrets, scoped(client, null)).table().rows().path(0)
          .path(0).asString("");
      if (!handle.isEmpty()) return handle;
      Thread.sleep(20);
    }
    throw new AssertionError("the read was never listed");
  }

  @Test
  void aReaderSetUpAsTheDocsAdvisePassesTheTestAndRunsEveryRead() throws Exception {
    for (String user : List.of("gw_select", "gw_readonly")) {
      ConnectionConfig reader = as(user);
      TestResult test = connector.test(reader, secrets, new TestCalls.Context(false));
      assertThat(test.ok()).as(user + ": " + test.error()).isTrue();
      assertThat(test.permissions().level()).isEqualTo(TestResult.Level.READ);
      assertThat(connector.discoverDatabases(reader, secrets, new TestCalls.Context(false)).ok()).isTrue();
      for (var call : List.of(TestCalls.call("clickhouse_query", "{\"sql\":\"SELECT count() FROM events\"}"),
          TestCalls.call("clickhouse_list_databases", "{}"), TestCalls.call("clickhouse_list_tables", "{}"),
          TestCalls.call("clickhouse_describe_table", "{\"table\":\"events\"}"),
          TestCalls.call("clickhouse_explain", "{\"sql\":\"SELECT * FROM events WHERE id = 1\"}"))) {
        ToolResult result = connector.execute(call, reader, secrets, scoped("reader", null));
        assertThat(result.isError()).as(user + " " + call.tool() + ": " + result.content()).isFalse();
      }
    }
  }

  @Test
  void aProfileWithReadonly2IsToldToDropIt() {
    TestResult test = connector.test(as("gw_readonly2"), secrets, new TestCalls.Context(false));
    assertThat(test.ok()).isFalse();
    assertThat(test.error().code()).isEqualTo("readonly-profile");
    assertThat(test.error().technical()).contains("Cannot modify 'readonly' setting");
    assertThat(test.error().message()).contains("Remove readonly from the profile");
  }

  private ConnectionConfig as(String user) {
    ObjectNode settings = ((ObjectNode) cfg.config().deepCopy()).put("user", user);
    return new ConnectionConfig(cfg.id(), cfg.name(), cfg.type(), cfg.env(), cfg.version(), settings,
        cfg.secretFields(), cfg.metadata());
  }
}
