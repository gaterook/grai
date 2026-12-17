package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import java.nio.file.Path;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import tools.jackson.databind.JsonNode;

final class SqlActivityDriverChecks {
  private SqlActivityDriverChecks() {}

  static void verify(JdbcSqlConnector connector, ConnectionConfig cfg, Fixtures.Secrets secrets, Path work,
      String slowSql) throws Exception {
    var own = Fixtures.Context.of(Env.DEV, work).asCaller("one");
    var other = Fixtures.Context.of(Env.DEV, work).asCaller("two");
    var anonymous = Fixtures.Context.of(Env.DEV, work);
    var list = Fixtures.call(SqlTools.ACTIVITY, Fixtures.object());
    var settings = ConnectionSettings.of(cfg, connector.dialect());
    String systemTable = switch (connector.dialect().syntax()) {
      case POSTGRES -> "pg_catalog.pg_stat_activity";
      case MYSQL -> "information_schema.PROCESSLIST";
      case SQLSERVER -> "sys.dm_exec_requests";
      case ORACLE -> "V$SQL";
      case SQLITE -> "sqlite_stmt";
    };
    var raw = Fixtures.sql(SqlTools.QUERY, "SELECT * FROM " + systemTable);
    assertThatThrownBy(() -> connector.execute(raw, cfg, secrets,
        own.approved(Fixtures.object().put("sql", raw.string("sql")))))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    assertThatThrownBy(() -> connector.execute(list, cfg, secrets, anonymous)).isInstanceOf(ConnectorException.class);
    try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
      var original = threads.submit(() -> connector.runRead(cfg, settings, secrets, own,
          SqlExecutor.BoundSql.plain(slowSql), 1));
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      JsonNode queries;
      do {
        queries = connector.execute(list, cfg, secrets, own).structuredContent().path("queries");
        if (queries.size() > 0) break;
        Thread.sleep(10);
      } while (System.nanoTime() < deadline);
      assertThat(queries.size()).isOne();
      assertThat(queries.toString()).doesNotContain(slowSql);
      if (connector.dialect().mysql() || connector.dialect().syntax() == SqlSyntax.POSTGRES) {
        assertThat(queries.get(0).has("waitingOnLock")).isTrue();
      }
      if (connector.dialect().syntax() == SqlSyntax.POSTGRES) assertThat(queries.get(0).has("transactionAgeMs")).isTrue();
      assertThat(connector.execute(list, cfg, secrets, other).structuredContent().path("queries").size()).isZero();
      var cancel = Fixtures.call(SqlTools.CANCEL, Fixtures.object().put("queryHandle", queries.get(0)
          .path("queryHandle").asString()));
      var payload = connector.prepare(cancel, cfg, secrets, own).preview().payload();
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, own.bypassed(payload)))
          .isInstanceOf(ConnectorException.class).hasMessageContaining("Approve the query handle");
      assertThatThrownBy(() -> connector.prepare(cancel, cfg, secrets, other)).isInstanceOf(ConnectorException.class);
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, other.approved(payload)))
          .isInstanceOf(ConnectorException.class);
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, own)).isInstanceOf(ConnectorException.class);
      assertThat(connector.prepare(cancel, cfg, secrets, own).preview().payload()).isEqualTo(payload);
      // All JDBC slots are occupied, including one owned by another caller. Listing the handle and cancelling
      // it must finish before the reads' own deadline, without borrowing another connection.
      var others = new java.util.ArrayList<java.util.concurrent.Future<?>>();
      for (int i = 1; i < settings.poolSize(); i++) {
        others.add(threads.submit(() -> connector.runRead(cfg, settings, secrets, other,
            SqlExecutor.BoundSql.plain(slowSql), 1)));
      }
      long saturateBy = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
      do {
        if (connector.execute(list, cfg, secrets, other).structuredContent().path("queries").size() == others.size()) break;
        Thread.sleep(10);
      } while (System.nanoTime() < saturateBy);
      var activeOthers = connector.execute(list, cfg, secrets, other).structuredContent().path("queries");
      assertThat(activeOthers.size()).isEqualTo(others.size());
      long start = System.nanoTime();
      assertThat(connector.execute(list, cfg, secrets, own).structuredContent().at("/queries/0/queryHandle").asString())
          .isEqualTo(queries.get(0).path("queryHandle").asString());
      assertThat(System.nanoTime() - start).isLessThan(TimeUnit.SECONDS.toNanos(1));
      // Execution must use the handle the person approved, even if the caller supplies a different argument now.
      ToolCall different = Fixtures.call(SqlTools.CANCEL, Fixtures.object().put("queryHandle", "different"));
      assertThat(connector.execute(different, cfg, secrets, own.approved(payload)).structuredContent()
          .path("cancellationRequested").asBoolean()).isTrue();
      assertThatThrownBy(() -> original.get(4, TimeUnit.SECONDS)).isInstanceOf(ExecutionException.class);
      assertThatThrownBy(() -> connector.execute(cancel, cfg, secrets, own.approved(payload)))
          .isInstanceOf(ConnectorException.class);
      for (var row : activeOthers) {
        var otherCancel = Fixtures.call(SqlTools.CANCEL, Fixtures.object().put("queryHandle", row.path("queryHandle").asString()));
        var otherPayload = connector.prepare(otherCancel, cfg, secrets, other).preview().payload();
        connector.execute(otherCancel, cfg, secrets, other.approved(otherPayload));
      }
      for (var read : others) {
        assertThatThrownBy(() -> read.get(4, TimeUnit.SECONDS)).isInstanceOf(ExecutionException.class);
      }
      assertThat(connector.runRead(cfg, settings, secrets, own, SqlExecutor.BoundSql.plain(
              connector.dialect().syntax() == SqlSyntax.ORACLE ? "SELECT 1 FROM DUAL" : "SELECT 1"), 1)
          .table().rows().get(0).get(0).asInt()).isOne();
    }
  }
}
