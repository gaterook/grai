package com.gaterook.connectors.cloudflare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cloudflare_d1_execute}: the exact request with every statement, the rows a statement without WHERE or a DROP
 * TABLE reaches, counted first and pinned, and statements that run only as approved and are never retried.
 */
class D1ExecuteTest extends CloudflareTestBase {

  private static final String DB = D1Test.DB;
  private static final String QUERY = D1Test.D1 + "/" + DB + "/query";
  private static final String RAW = D1Test.D1 + "/" + DB + "/raw";

  /** The rows of sessions in the fake; every other table has 7. */
  private final AtomicLong sessions = new AtomicLong(42);
  /** The statements GateRook read on the raw endpoint: its counts. */
  private final List<JsonNode> counted = new CopyOnWriteArrayList<>();

  @BeforeEach
  void database() {
    cf.d1Database(ACCOUNT, DB, "app");
    cf.on("POST", RAW, r -> {
      JsonNode body = FakeCloudflare.body(r);
      counted.add(body);
      long n = body.path("sql").asString().contains("\"sessions\"") ? sessions.get() : 7;
      return FakeCloudflare.envelope(200, FakeCloudflare.d1Raw("[\"COUNT(*)\"]", "[[" + n + "]]", D1Test.META),
          null);
    });
  }

  private static String ran(String... metas) {
    StringBuilder b = new StringBuilder("[");
    for (String meta : metas) {
      b.append(b.length() == 1 ? "" : ",").append("{\"results\":[],\"meta\":").append(meta)
          .append(",\"success\":true}");
    }
    return b.append(']').toString();
  }

  @Test
  void oneStatementShowsTheExactRequestAndRunsAsApproved() throws Exception {
    ToolCall call = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"UPDATE users SET plan = ? WHERE "
        + "id = ?\",\"params\":[\"pro\",7]}");
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ActionPreview preview = p.preview();
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(preview.text()).startsWith("POST " + cf.base() + QUERY + "\nAuthorization: Bearer ‹masked›\n"
        + "Content-Type: application/json\n\n{\n  \"sql\" : \"UPDATE users SET plan = ? WHERE id = ?\",\n  "
        + "\"params\" : [");
    assertThat(preview.payload().path("body")).isEqualTo(json("{\"sql\":\"UPDATE users SET plan = ? WHERE id = ?\","
        + "\"params\":[\"pro\",7]}"));
    assertThat(preview.summary()).isEqualTo("Run UPDATE users on app");
    assertThat(preview.fields()).extracting(ActionPreview.Field::label).containsExactly("Account", "Database",
        "Statement");
    assertThat(preview.fields().get(1).value()).isEqualTo("app (" + DB + ") · 12,288 bytes");
    assertThat(preview.fields().get(2).value()).isEqualTo("UPDATE users SET plan = ? WHERE id = ?");
    assertThat(preview.warnings()).isEmpty();
    assertThat(preview.auditFacets()).containsEntry("cloudflare.database", "app")
        .containsEntry("cloudflare.action", "d1.execute");
    assertThat(p.preparedState()).isEqualTo(json("{\"database\":\"" + DB + "\",\"counts\":{}}"));
    assertThat(counted).as("a statement with WHERE needs no count").isEmpty();
    assertThat(cf.sent("POST", QUERY)).as("nothing ran before the approval").isEmpty();

    cf.ok("POST", QUERY, ran("{\"changes\":1,\"last_row_id\":7,\"rows_read\":1,\"rows_written\":1,\"duration\":0.3,"
        + "\"changed_db\":true,\"served_by_region\":\"WEUR\"}"));
    ToolResult r = approve(call, cfg(null), p);
    assertThat(FakeCloudflare.body(cf.sent("POST", QUERY).getFirst())).isEqualTo(preview.payload().path("body"));
    JsonNode s = s(r);
    assertThat(s.path("view").asString()).isEqualTo("d1.execute");
    assertThat(s.at("/items/0/statement").asString()).isEqualTo("UPDATE users");
    assertThat(s.at("/items/0/meta/changes").asInt()).isEqualTo(1);
    assertThat(s.at("/items/0/meta/last_row_id").asInt()).isEqualTo(7);
    assertThat(s.at("/items/0/meta/rows_written").asInt()).isEqualTo(1);
    assertThat(s.at("/items/0/meta/duration").asDouble()).isEqualTo(0.3);
    assertThat(s.at("/items/0/meta/served_by_region").isMissingNode()).isTrue();
  }

  @Test
  void aDeleteWithoutWhereIsCountedFlaggedAndPinned() throws Exception {
    ToolCall call = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"" + DB + "\",\"sql\":\"DELETE FROM "
        + "sessions\"}");
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.preview().warnings()).containsExactly("DELETE FROM sessions has no WHERE: it deletes every row of "
        + "sessions (42 now).");
    assertThat(p.preview().impact()).extracting(ActionPreview.Field::label, ActionPreview.Field::value)
        .containsExactly(org.assertj.core.groups.Tuple.tuple("Rows of sessions", "42"));
    assertThat(counted).singleElement().isEqualTo(json("{\"sql\":\"SELECT COUNT(*) FROM \\\"sessions\\\"\"}"));
    assertThat(p.preparedState().at("/counts/sessions").asString()).isEqualTo("42");

    sessions.set(43);
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOf(ConnectorException.class)
        .hasMessageContaining("sessions has 43 rows now; the approval showed 42");
    assertThat(cf.sent("POST", QUERY)).isEmpty();

    sessions.set(42);
    cf.ok("POST", QUERY, ran("{\"changes\":42,\"rows_written\":42,\"duration\":1.2}"));
    approve(call, cfg(null), p);
    assertThat(FakeCloudflare.body(cf.sent("POST", QUERY).getFirst())).isEqualTo(json("{\"sql\":\"DELETE FROM "
        + "sessions\"}"));
  }

  @Test
  void severalStatementsRunAsOneBatchWithEveryStatementShown() throws Exception {
    String sql = "-- notes\nCREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);\nCREATE INDEX notes_body ON "
        + "notes (body);\nUPDATE accounts SET plan = 'free';\nDROP TABLE old_logs;";
    ObjectNode args = json("{\"database\":\"app\"}").put("sql", sql);
    ToolCall call = new ToolCall("tc_cloudflare_test", CloudflareTools.D1_EXECUTE, "cf-dev", args, null);
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.preview().payload().path("body")).isEqualTo(json("{\"batch\":[{\"sql\":\"CREATE TABLE notes (id "
        + "INTEGER PRIMARY KEY, body TEXT)\"},{\"sql\":\"CREATE INDEX notes_body ON notes (body)\"},{\"sql\":"
        + "\"UPDATE accounts SET plan = 'free'\"},{\"sql\":\"DROP TABLE old_logs\"}]}"));
    assertThat(p.preview().fields()).extracting(ActionPreview.Field::label).containsExactly("Account", "Database",
        "Runs", "Statement 1", "Statement 2", "Statement 3", "Statement 4");
    assertThat(p.preview().fields().get(2).value()).isEqualTo("4 statements as one D1 batch");
    assertThat(p.preview().warnings()).containsExactly(
        "UPDATE accounts has no WHERE: it changes every row of accounts (7 now).",
        "DROP TABLE old_logs drops the table and its rows (7 now): only D1 Time Travel, which restores the whole "
            + "database, brings them back.");
    assertThat(p.preview().summary()).isEqualTo("Run 4 statements on app");
    assertThat(p.preparedState().path("counts")).isEqualTo(json("{\"accounts\":\"7\",\"old_logs\":\"7\"}"));

    cf.ok("POST", QUERY, ran("{\"changes\":0,\"duration\":0.5}", "{\"changes\":0,\"duration\":0.4}",
        "{\"changes\":7,\"rows_written\":7,\"duration\":0.6}", "{\"changes\":0,\"duration\":0.2}"));
    ToolResult r = approve(call, cfg(null), p);
    assertThat(s(r).path("items")).hasSize(4);
    assertThat(s(r).at("/items/2/meta/changes").asInt()).isEqualTo(7);
    assertThat(s(r).at("/items/3/statement").asString()).isEqualTo("DROP TABLE old_logs");
  }

  @Test
  void returnedRowsAreBoundedAndMaskedLikeAnAnswer() throws Exception {
    ToolCall call = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"UPDATE users SET plan = 'pro' "
        + "WHERE team = ? RETURNING id, email, password_hash\",\"params\":[3]}");
    PreparedAction p = prepare(call, cfg(null));
    cf.ok("POST", QUERY, "[{\"results\":[{\"id\":1,\"email\":\"ada@example.com\",\"password_hash\":\"$2b$10$abc\"},"
        + "{\"id\":2,\"email\":\"bob@example.com\",\"password_hash\":\"$2b$10$def\"}],\"meta\":{\"changes\":2},"
        + "\"success\":true}]");
    Limits one = new Limits(1, 1_000, 512 * 1024, 256 * 1024, 256 * 1024, 64 * 1024, 8 * 1024,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);
    ToolResult r = connector.execute(call, cfg(null), secrets, TestCtx.of().with(one).approved(p.preview().payload(),
        p.preparedState()));
    JsonNode item = s(r).at("/items/0");
    assertThat(item.path("rows")).hasSize(1);
    assertThat(item.path("rowsCut").asBoolean()).isTrue();
    assertThat(item.at("/rows/0/email").asString()).isEqualTo("ada@example.com");
    assertThat(item.at("/rows/0/password_hash").asString()).isEqualTo(Redactor.MASK);
    assertThat(s(r).toString()).doesNotContain("$2b$10$abc");
  }

  @Test
  void statementsRunOnlyAsApproved() throws Exception {
    ToolCall call = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"DELETE FROM sessions WHERE id "
        + "= ?\",\"params\":[1]}");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of()))
        .hasMessageContaining("runs only after a person approved it");
    PreparedAction p = prepare(call, cfg(null));
    ObjectNode tampered = (ObjectNode) p.preview().payload().deepCopy();
    ((ObjectNode) tampered.get("body")).put("sql", "DELETE FROM sessions");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of().approved(tampered,
        p.preparedState()))).hasMessageContaining("doesn't match the request that was approved");
    ToolCall other = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"DELETE FROM sessions WHERE "
        + "id = ?\",\"params\":[2]}");
    assertThatThrownBy(() -> connector.execute(other, cfg(null), secrets, TestCtx.of().approved(p.preview().payload(),
        p.preparedState()))).hasMessageContaining("doesn't match the request that was approved");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of().approved(p.preview().payload(),
        null))).hasMessageContaining("no record of what these statements were approved against");
    assertThat(cf.sent("POST", QUERY)).isEmpty();
  }

  @Test
  void aLostAnswerIsAnUnknownOutcomeAndD1sRefusalsSayWhy() throws Exception {
    ToolCall call = call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"INSERT INTO notes (body) VALUES "
        + "(?)\",\"params\":[\"hello\"]}");
    PreparedAction p = prepare(call, cfg(null));
    cf.on("POST", QUERY, r -> new mockwebserver3.MockResponse.Builder()
        .onResponseStart(mockwebserver3.SocketEffect.ShutdownConnection.INSTANCE).build());
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN))
        .hasMessageContaining("may have been applied");
    cf.fail("POST", QUERY, 500, 7500, "internal error");
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    cf.fail("POST", QUERY, 400, 7500, "table notes has no column named body: SQLITE_ERROR");
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.BAD_INPUT))
        .hasMessageContaining("table notes has no column named body");
    assertThat(cf.sent("POST", QUERY)).as("each approved call sent once, never retried").hasSize(3);
  }

  @Test
  void aDatabaseThatIsntThereRejectsThePreparation() throws Exception {
    PreparedAction missing = prepare(call(CloudflareTools.D1_EXECUTE, "{\"database\":\"missing\",\"sql\":\"DELETE "
        + "FROM t WHERE id = 1\"}"), cfg(null));
    assertThat(missing.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(missing.message()).contains("no D1 database named missing");
    String gone = "0f5bd2bd-7d6d-4a31-8d43-2b2ca6c2e6e1";
    cf.fail("GET", D1Test.D1 + "/" + gone, 404, 7404, "The database could not be found");
    PreparedAction byUuid = prepare(call(CloudflareTools.D1_EXECUTE, "{\"database\":\"" + gone + "\",\"sql\":\"DELETE "
        + "FROM t WHERE id = 1\"}"), cfg(null));
    assertThat(byUuid.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(byUuid.message()).contains("no D1 database " + gone);
  }

  @Test
  void aCountThatFailsIsShownAsUnknownAndNotPinned() throws Exception {
    cf.on("POST", RAW, r -> FakeCloudflare.error(400, 7500, "no such table: ghosts: SQLITE_ERROR"));
    PreparedAction p = prepare(call(CloudflareTools.D1_EXECUTE, "{\"database\":\"app\",\"sql\":\"DROP TABLE IF EXISTS "
        + "ghosts\"}"), cfg(null));
    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().impact().getFirst().value()).startsWith("unknown: ").contains("no such table: ghosts");
    assertThat(p.preparedState().path("counts").isEmpty()).isTrue();
    assertThat(D1Execute.quote("we\"ird")).isEqualTo("\"we\"\"ird\"");
  }
}
