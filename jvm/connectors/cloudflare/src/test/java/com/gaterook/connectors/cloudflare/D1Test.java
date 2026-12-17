package com.gaterook.connectors.cloudflare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** {@code cloudflare_d1}: databases, one database, its schema and one read, with D1's meta and the call's limits. */
class D1Test extends CloudflareTestBase {

  static final String DB = "6b2f5f6e-6c1d-4b8a-9a9e-0f1e2d3c4b5a";
  static final String D1 = "/accounts/" + ACCOUNT + "/d1/database";
  static final String META = "{\"rows_read\":3,\"rows_written\":0,\"duration\":0.41,\"changed_db\":false,"
      + "\"changes\":0,\"last_row_id\":0,\"served_by_primary\":true,\"served_by_region\":\"WEUR\",\"size_after\":"
      + "12288}";

  @BeforeEach
  void database() {
    cf.d1Database(ACCOUNT, DB, "app");
  }

  private static Limits limits(int maxRows, long maxResponseBytes, int maxCellChars) {
    return new Limits(maxRows, 1_000, maxResponseBytes, 256 * 1024, 256 * 1024, 64 * 1024, maxCellChars,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);
  }

  @Test
  void databasesAreListedAndOneIsReadByItsName() throws Exception {
    JsonNode list = s(read(call(CloudflareTools.D1, "{\"perPage\":10}"), cfg(null)));
    assertThat(list.path("view").asString()).isEqualTo("databases");
    assertThat(list.at("/items/0/uuid").asString()).isEqualTo(DB);
    assertThat(list.at("/items/0/file_size").asInt()).isEqualTo(12288);
    assertThat(list.at("/items/0/num_tables").asInt()).isEqualTo(3);
    assertThat(list.path("notes").toString()).contains("no longer accurate");
    assertThat(cf.sent("GET", D1).getFirst().getUrl().queryParameter("per_page")).isEqualTo("10");

    JsonNode one = s(read(call(CloudflareTools.D1, "{\"view\":\"database\",\"database\":\"app\"}"), cfg(null)));
    assertThat(one.at("/item/uuid").asString()).isEqualTo(DB);
    assertThat(one.at("/item/read_replication/mode").asString()).isEqualTo("disabled");
    assertThat(cf.sent("GET", D1).getLast().getUrl().queryParameter("name")).isEqualTo("app");
    assertThat(cf.sent("GET", D1 + "/" + DB)).hasSize(1);

    assertThatThrownBy(() -> connector.execute(call(CloudflareTools.D1, "{\"view\":\"database\",\"database\":"
        + "\"missing\"}"), cfg(null), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.BAD_INPUT))
        .hasMessageContaining("no D1 database named missing");
  }

  @Test
  void tablesComeFromTheSchemaWithoutCloudflaresOwn() throws Exception {
    AtomicReference<JsonNode> sent = new AtomicReference<>();
    cf.on("POST", D1 + "/" + DB + "/raw", r -> {
      sent.set(FakeCloudflare.body(r));
      return FakeCloudflare.envelope(200, FakeCloudflare.d1Raw("[\"type\",\"name\",\"tbl_name\",\"sql\"]",
          "[[\"table\",\"users\",\"users\",\"CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)\"],"
              + "[\"index\",\"users_email\",\"users\",\"CREATE INDEX users_email ON users (email)\"]]", META), null);
    });
    JsonNode s = s(read(call(CloudflareTools.D1, "{\"view\":\"tables\",\"database\":\"" + DB + "\"}"), cfg(null)));
    assertThat(s.path("items")).hasSize(2);
    assertThat(s.at("/items/0/type").asString()).isEqualTo("table");
    assertThat(s.at("/items/1/table").asString()).isEqualTo("users");
    assertThat(s.at("/items/1/sql").asString()).isEqualTo("CREATE INDEX users_email ON users (email)");
    assertThat(s.at("/database/uuid").asString()).isEqualTo(DB);
    assertThat(sent.get()).isEqualTo(json("{\"sql\":" + FakeCloudflare.JSON.writeValueAsString(D1Read.TABLES)
        + "}"));
    assertThat(D1Read.TABLES).contains("'_cf_'").contains("sqlite_schema");
    assertThat(cf.sent("GET", D1)).as("a uuid needs no lookup").isEmpty();
  }

  @Test
  void aReadRunsAsSentWithItsParamsAndComesBackAsATable() throws Exception {
    AtomicReference<JsonNode> sent = new AtomicReference<>();
    cf.on("POST", D1 + "/" + DB + "/raw", r -> {
      sent.set(FakeCloudflare.body(r));
      return FakeCloudflare.envelope(200, FakeCloudflare.d1Raw("[\"id\",\"email\",\"balance\",\"big\",\"avatar\","
          + "\"deleted_at\"]", "[[1,\"ada@example.com\",10.5,9007199254740993,[137,80,78,71],null],"
          + "[2,\"bob@example.com\",0,1,[],null]]", META), null);
    });
    String sql = "SELECT id, email, balance, big, avatar, deleted_at FROM users WHERE created_at > ? AND plan = ?";
    ToolCall call = call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"app\",\"sql\":\"" + sql + "\","
        + "\"params\":[\"2026-11-01\",\"pro\"]}");
    ToolResult r = read(call, cfg(null));
    assertThat(sent.get()).isEqualTo(json("{\"sql\":\"" + sql + "\",\"params\":[\"2026-11-01\",\"pro\"]}"));
    ToolResult.Table t = r.table();
    assertThat(t.columns()).extracting(ToolResult.Column::name).containsExactly("id", "email", "balance", "big",
        "avatar", "deleted_at");
    assertThat(t.columns()).extracting(ToolResult.Column::type).containsExactly("integer", "text", "real",
        "integer", "blob", "unknown");
    assertThat(t.rows()).hasSize(2);
    assertThat(t.rows().get(0).toString()).isEqualTo("[1,\"ada@example.com\",10.5,\"9007199254740993\","
        + "\"‹blob, 4 bytes›\",null]");
    JsonNode s = s(r);
    assertThat(s.path("statement").asString()).isEqualTo("SELECT");
    assertThat(s.at("/meta/rows_read").asInt()).isEqualTo(3);
    assertThat(s.at("/meta/duration").asDouble()).isEqualTo(0.41);
    assertThat(s.path("returned").asInt()).isEqualTo(2);
    assertThat(s.at("/database/name").asString()).isEqualTo("app");
    assertThat(s.has("wrote")).isFalse();
    assertThat(r.truncated()).isFalse();
    assertThat(r.content().getFirst().text()).contains("3 rows read · 0 written · 0.41 ms");
  }

  @Test
  void rowsAndCellsKeepToTheCallsLimits() throws Exception {
    String long1 = "a".repeat(10_000);
    StringBuilder rows = new StringBuilder("[");
    for (int i = 0; i < 5; i++) {
      rows.append(i == 0 ? "" : ",").append("[").append(i).append(",\"").append(long1).append("\"]");
    }
    rows.append(']');
    cf.on("POST", D1 + "/" + DB + "/raw", r -> FakeCloudflare.envelope(200, FakeCloudflare.d1Raw("[\"id\","
        + "\"body\"]", rows.toString(), META), null));
    ToolCall call = call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"" + DB + "\",\"sql\":\"SELECT id, "
        + "body FROM notes\"}");
    assertThat(classify(call, cfg(null)).kind()).isEqualTo(Classification.Kind.READ);

    ToolResult cut = valid(CloudflareTools.D1, connector.execute(call, cfg(null), secrets, TestCtx.of()
        .with(limits(2, 512 * 1024, 100))));
    assertThat(cut.table().rows()).hasSize(2);
    assertThat(cut.truncatedReason()).isEqualTo("row_limit");
    assertThat(cut.table().rows().get(0).get(1).asString()).hasSize(100 + "…‹10000 characters›".length())
        .endsWith("…‹10000 characters›");
    assertThat(s(cut).path("notes").toString()).contains("D1 returned 5 rows; the first 2 are shown");

    ToolResult small = valid(CloudflareTools.D1, connector.execute(call, cfg(null), secrets, TestCtx.of()
        .with(limits(1_000, 8 * 1024, 3_000))));
    assertThat(small.table().rows()).hasSize(1);
    assertThat(small.truncatedReason()).isEqualTo("size_limit");
  }

  @Test
  void aReadThatD1SaysWroteIsReportedLoudly() throws Exception {
    cf.on("POST", D1 + "/" + DB + "/raw", r -> FakeCloudflare.envelope(200, FakeCloudflare.d1Raw("[\"n\"]",
        "[[1]]", META.replace("\"rows_written\":0", "\"rows_written\":2")), null));
    ToolResult r = read(call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"" + DB + "\",\"sql\":"
        + "\"SELECT 1 AS n\"}"), cfg(null));
    assertThat(s(r).path("wrote").asBoolean()).isTrue();
    assertThat(s(r).path("warning").asString()).startsWith("Warning: D1 reports that this statement wrote 2 rows, "
        + "though GateRook read it as a read.");
    assertThat(r.content().getFirst().text()).contains("Warning: D1 reports");
    assertThat(D1Read.wrote(json("{\"rows_written\":0,\"changed_db\":true}"))).contains("changed the database");
    assertThat(D1Read.wrote(json("{\"rows_written\":0,\"changed_db\":false}"))).isNull();
  }

  @Test
  void aStatementThatIsntAReadNeverLeaves() {
    ToolCall delete = call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"app\",\"sql\":\"WITH x AS "
        + "(SELECT 1) DELETE FROM users\"}");
    Classification c = classify(delete, cfg(null));
    assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).isEqualTo("dev.cloudflare.d1_not_a_read");
    assertThat(c.hint()).contains("cloudflare_d1_execute");
    assertThatThrownBy(() -> connector.execute(delete, cfg(null), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(classify(call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"app\",\"sql\":\"SELECT ?\"}"),
        cfg(null)).reason()).contains("passes no params");
    assertThat(classify(call(CloudflareTools.D1, "{\"view\":\"tables\"}"), cfg(null)).reason())
        .contains("needs database");
    assertThat(classify(call(CloudflareTools.D1, "{\"view\":\"tables\",\"database\":\"app\",\"sql\":\"SELECT 1\"}"),
        cfg(null)).reason()).contains("sql doesn't apply to view tables");
    assertThat(classify(call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"my db\",\"sql\":\"SELECT 1\"}"),
        cfg(null)).reason()).contains("isn't a D1 database's uuid or name");
    assertThat(cf.requests).isEmpty();
  }

  @Test
  void d1sRefusalsSayWhatHappened() {
    ToolCall call = call(CloudflareTools.D1, "{\"view\":\"query\",\"database\":\"" + DB + "\",\"sql\":\"SELECT * "
        + "FROM missing\"}");
    cf.fail("POST", D1 + "/" + DB + "/raw", 400, 7500, "no such table: missing: SQLITE_ERROR");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.BAD_INPUT))
        .hasMessageContaining("Cloudflare refused the request (400): 7500 no such table: missing: SQLITE_ERROR");
    cf.fail("POST", D1 + "/" + DB + "/raw", 403, 10000, "Authentication error");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of()))
        .hasMessageContaining("D1 · Read, or D1 · Edit to change data or schema");
    cf.on("POST", D1 + "/" + DB + "/raw", r -> FakeCloudflare.envelope(200, "[]", null));
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of()))
        .hasMessageContaining("D1 answered without a result");
  }
}
