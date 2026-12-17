package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class JdbcSqlHistoryTest {
  private final JdbcSqlHistory policy = new JdbcSqlHistory();

  @ParameterizedTest
  @CsvSource(delimiter = '|', textBlock = """
      postgres | SELECT query FROM "pg_catalog"."pg_stat_activity"
      postgres | SELECT query FROM public.pg_stat_statements
      postgres | SELECT pg_stat_get_backend_activity(1)
      postgres | SHOW ALL CLUSTER QUERIES
      postgres | SELECT * FROM crdb_internal.cluster_sessions
      mysql | SELECT * FROM performance_schema.events_statements_history_long
      mysql | SELECT * FROM orders, threads
      mysql | SHOW FULL PROCESSLIST
      mysql | SELECT * FROM `sys`.`x$statement_analysis`
      mysql | SELECT * FROM mysql.slow_log
      sqlserver | SELECT * FROM [sys].[dm_exec_requests]
      sqlserver | SELECT * FROM sys.query_store_query_text
      sqlserver | SELECT * FROM master..sysprocesses
      oracle | SELECT * FROM v$sql
      oracle | SELECT * FROM sys.gv_$active_session_history
      oracle | SELECT * FROM dba_hist_sqltext
      sqlite | SELECT * FROM main.sqlite_stmt
      h2 | SELECT * FROM INFORMATION_SCHEMA.SESSIONS
      h2 | SELECT * FROM INFORMATION_SCHEMA.QUERY_STATISTICS
      duckdb | FROM duckdb_logs()
      clickhouse | SELECT * FROM "system".`query_log`
      clickhouse | SELECT * FROM merge('system', 'query_log')
      clickhouse | SELECT * FROM loop(system, query_log)
      clickhouse | SELECT * FROM system.text_log_1
      clickhouse | SHOW PROCESSLIST
      """)
  void rejectsDirectSystemHistory(String type, String sql) {
    assertThat(policy.permits(type, sql)).isFalse();
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', textBlock = """
      postgres | SELECT relname FROM pg_catalog.pg_class
      postgres | SELECT idx_scan FROM pg_stat_all_indexes
      postgres | SELECT 'pg_stat_activity' AS sample FROM app.orders
      postgres | SHOW search_path
      mysql | SELECT id, session AS threads FROM app.threads
      mysql | SELECT * FROM app.threads
      mysql | SELECT 'events_statements_history' AS label FROM app.orders
      mysql | SELECT * FROM performance_schema.table_io_waits_summary_by_index_usage
      oracle | SELECT * FROM sys.dba_indexes
      sqlserver | SELECT * FROM sys.dm_db_index_usage_stats
      sqlite | SELECT * FROM main.sqlite_schema
      h2 | SELECT * FROM app.sessions
      duckdb | SELECT * FROM duckdb_tables()
      clickhouse | SELECT * FROM merge('analytics', 'reports')
      clickhouse | SELECT * FROM system.tables
      clickhouse | SELECT * FROM loop(analytics.events)
      clickhouse | SELECT * FROM loop(numbers(1))
      clickhouse | SELECT * FROM app.query_log
      """)
  void permitsOrdinaryQueriesAndStructuralDiagnostics(String type, String sql) {
    assertThat(policy.permits(type, sql)).isTrue();
  }

  @Test
  void enginesWithNontransactionalSequencesDeclineRehearsalsBeforePlanning() throws Exception {
    for (SqlDialect dialect : List.of(new PostgresDialect(), new MySqlDialect(), new SqlServerDialect(),
        new OracleDialect())) {
      var db = new JdbcSqlConnector(dialect);
      var call = Fixtures.call("sql_execute", Fixtures.object().put("sql", "INSERT INTO orders(id) VALUES (2)")
          .put("rehearse", true));
      var cfg = Fixtures.config(db.manifest().id(), Env.DEV, "db.example.test", 1433, "app", "admin", null, null);
      assertThat(db.prepare(call, cfg, null, null).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    }
  }

  @Test
  void aProtectedReferenceDeniesTheWholeBatchInEitherOrder() {
    String unclassified = "COMMENT ON TABLE orders IS 'Example'";
    String history = "SELECT * FROM pg_stat_activity";
    for (String batch : List.of(unclassified + "; " + history, history + "; " + unclassified)) {
      assertThat(SqlClassifier.analyze(batch, SqlSyntax.POSTGRES).kind()).isEqualTo(SqlClassifier.Kind.FORBIDDEN);
    }
  }

  @Test
  void everySqlEntryPointRejectsHistoryBeforePreparingWork() throws Exception {
    var db = new JdbcSqlConnector(new PostgresDialect());
    var cfg = Fixtures.config("postgres", Env.DEV, "db.example.test", 5432, "app", "admin", null, null);
    for (String tool : List.of("sql_query", "sql_execute", "sql_explain")) {
      var call = Fixtures.sql(tool, "SELECT * FROM pg_catalog.pg_stat_activity");
      var decision = db.classify(call, cfg, Fixtures.policy(Env.DEV, Fixtures.object()));
      assertThat(decision.kind()).isEqualTo(Classification.Kind.DENY);
      assertThat(db.prepare(call, cfg, null, null).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
      var reviewed = Fixtures.Context.of(Env.DEV, null).approved(Fixtures.object().put("sql", call.string("sql")));
      var ordinary = Fixtures.sql(tool, "SELECT 1");
      assertThatThrownBy(() -> db.execute(ordinary, cfg, null, reviewed))
          .isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
  }
}
