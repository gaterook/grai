package com.gaterook.connectors.sql;

import com.gaterook.connectors.support.SqlHistoryPolicy;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Checks user-supplied SQL. The connector's own bound activity queries use separate driver calls. */
public final class JdbcSqlHistory implements SqlHistoryPolicy {
  private static final Pattern ORACLE_HISTORY =
      Pattern.compile("(dba|cdb|awr[a-z_]*)_(hist_)?(sql.*|active_sess_history|reports.*)");
  private static final Pattern STATEMENTS_EXTENSION = Pattern.compile("pg_stat_statements(?:_[0-9_]+)?");
  static final String STATEMENT_TYPE = "system query history";
  static final String REFUSAL = "System query history is restricted to the authenticated client and connection. "
      + "Use the connector's own activity or job tools when available.";
  private static final Pattern MARKS = Pattern.compile("\\p{M}+");
  private static final Set<String> MYSQL_SCHEMAS = Set.of("sys", "information_schema", "performance_schema", "mysql");
  private static final Set<String> MYSQL = Set.of("processlist", "threads", "session", "prepared_statements_instances",
      "innodb_trx", "innodb_lock_waits", "statement_analysis", "general_log", "slow_log",
      "events_transactions_current", "events_transactions_history", "events_transactions_history_long");
  private static final Set<String> SQLSERVER = Set.of("sysprocesses", "syscacheobjects", "dm_exec_requests",
      "dm_exec_sessions", "dm_exec_connections", "dm_exec_input_buffer", "dm_exec_sql_text", "dm_exec_cached_plans",
      "dm_exec_query_plan", "dm_exec_text_query_plan", "dm_exec_plan_attributes", "dm_exec_procedure_stats",
      "dm_exec_trigger_stats", "dm_exec_function_stats", "fn_get_sql", "fn_trace_gettable", "fn_get_audit_file",
      "fn_get_audit_file_v2", "fn_xe_file_target_read_file", "dm_xe_session_targets", "dm_xe_database_session_targets");
  private static final Set<String> ORACLE_SESSION = Set.of("session", "session_longops", "session_wait",
      "active_session_history", "all_sql_monitor", "open_cursor", "session_cursor_cache", "diag_trace_file_contents");
  private static final Set<String> CLICKHOUSE = Set.of("processes", "user_processes", "query_cache",
      "asynchronous_inserts", "distributed_ddl_queue", "mutations", "backups", "opentelemetry_span_log",
      "text_log", "trace_log", "session_log", "processors_profile_log", "part_log", "asynchronous_insert_log");
  private static final Set<String> COCKROACH = Set.of("cluster_queries", "node_queries", "cluster_sessions",
      "node_sessions", "cluster_transactions", "node_transactions", "statement_statistics", "transaction_statistics",
      "statement_activity", "transaction_activity", "statement_diagnostics", "statement_diagnostics_requests",
      "transaction_contention_events", "cluster_execution_insights", "node_execution_insights",
      "cluster_txn_execution_insights", "node_txn_execution_insights", "cluster_contention_events",
      "node_contention_events", "node_statement_statistics", "node_transaction_statistics",
      "cluster_statement_statistics", "cluster_transaction_statistics", "cluster_execution_insights_persisted",
      "statement_execution_insights", "transaction_execution_insights");
  private static final Set<String> SHOW_HISTORY = Set.of("queries", "sessions", "transactions", "statements",
      "processlist", "profiles", "profile", "trace", "traces");
  private static final Set<String> RELATION = Set.of("from", "join", "using", "apply", "table", "only", "exists",
      "update", "into", "lateral", "view", "desc", "describe", "pivot", "unpivot", "summarize");
  private static final Set<String> END_FROM = Set.of("select", "where", "group", "having", "order", "union",
      "intersect", "except", "returning", "values", ";");

  @Override
  public boolean permits(String type, String sql) {
    SqlSyntax syntax = switch (type) {
      case "postgres", "postgresql", "cockroachdb", "h2", "duckdb" -> SqlSyntax.POSTGRES;
      case "mysql", "mariadb", "clickhouse" -> SqlSyntax.MYSQL;
      case "oracle" -> SqlSyntax.ORACLE;
      case "sqlserver" -> SqlSyntax.SQLSERVER;
      case "sqlite" -> SqlSyntax.SQLITE;
      default -> null;
    };
    if (syntax == null || sql == null || sql.length() > SqlClassifier.MAX_LENGTH) return false;
    SqlLexer.Scan scan = type.equals("clickhouse") ? SqlLexer.scanBackslashSql(sql, true)
        : SqlLexer.scan(SqlClassifier.serverCode(sql, syntax), syntax);
    return !scan.unterminated() && permits(switch (type) {
      case "postgresql", "cockroachdb" -> "postgres";
      case "mariadb" -> "mysql";
      default -> type;
    }, scan);
  }

  static boolean rawPermitted(SqlSyntax syntax, String sql) {
    return sql.length() <= SqlClassifier.MAX_LENGTH && permits(syntax.name().toLowerCase(Locale.ROOT),
        SqlLexer.scan(SqlClassifier.serverCode(sql, syntax), syntax));
  }

  static boolean permits(String type, SqlLexer.Scan scan) {
    // Parameterized or escaped identifiers cannot be compared with a protected catalog name before binding.
    List<String> tokens = new ArrayList<>();
    BitSet quoted = new BitSet();
    for (SqlLexer.Segment s : scan.segments()) {
      String part = scan.sql().substring(s.start(), s.end());
      switch (s.kind()) {
        case QUOTED_IDENTIFIER -> {
          if (s.start() >= 2 && scan.sql().regionMatches(true, s.start() - 2, "u&", 0, 2)) return false;
          if (part.length() < 2 || type.equals("clickhouse") && part.contains("\\")) return false;
          quoted.set(tokens.size());
          tokens.add(fold(part.substring(1, part.length() - 1), type));
        }
        case CODE -> {
          for (int i = 0; i < part.length();) {
            char c = part.charAt(i);
            if (SqlLexer.identifierPart(c) || Character.getType(c) == Character.NON_SPACING_MARK) {
              int start = i++;
              while (i < part.length() && (SqlLexer.identifierPart(part.charAt(i))
                  || Character.getType(part.charAt(i)) == Character.NON_SPACING_MARK)) i++;
              tokens.add(fold(part.substring(start, i), type));
            } else {
              if (!Character.isWhitespace(c)) tokens.add(String.valueOf(c));
              i++;
            }
          }
        }
        case STRING -> {
          quoted.set(tokens.size());
          if (type.equals("clickhouse")) {
            tokens.add(part.startsWith("'") ? "'" + part.substring(1, part.length() - 1).toLowerCase(Locale.ROOT) : "'");
            break;
          }
          // SQLite and DuckDB also accept a string as a table name in a relation position.
          boolean relationLiteral = Set.of("sqlite", "duckdb").contains(type) && !tokens.isEmpty()
              && (RELATION.contains(tokens.getLast()) || Set.of(".", ",", "(").contains(tokens.getLast()));
          tokens.add(relationLiteral && part.length() >= 2 ? fold(part.substring(1, part.length() - 1), type) : "'");
        }
        default -> { /* Comments have no identifier. */ }
      }
    }
    BitSet from = new BitSet();
    int depth = 0;
    for (int i = 0; i < tokens.size(); i++) {
      String name = tokens.get(i);
      String previous = i == 0 ? "" : tokens.get(i - 1);
      boolean previousIsSyntax = i == 0 || !quoted.get(i - 1);
      String schema = previousIsSyntax && previous.equals(".") && i >= 2 ? tokens.get(i - 2) : "";
      boolean reference = !schema.isEmpty() || previousIsSyntax && (RELATION.contains(previous)
          || (previous.equals(",") || previous.equals("(")) && from.get(depth))
          || i + 1 < tokens.size() && tokens.get(i + 1).equals("(");
      if (reference && historyName(type, schema, name)) return false;
      if (type.equals("clickhouse") && i + 1 < tokens.size() && tokens.get(i + 1).equals("(")
          && !clickHouseFunction(name, tokens, i + 2)) return false;
      if (type.equals("clickhouse") && name.equals("identifier") && previous.equals(":")) return false;
      if (quoted.get(i)) continue;
      if (name.equals("show") && historyCommand(tokens, i + 1, type)) return false;
      if (type.equals("mysql") && name.equals("for") && i + 1 < tokens.size()
          && tokens.get(i + 1).equals("connection")) return false;
      if (name.equals("(")) {
        boolean nestedRelation = from.get(depth) && (RELATION.contains(previous) || previous.equals(",") || previous.equals("("));
        from.set(++depth, nestedRelation);
      } else if (name.equals(")") && depth > 0) {
        from.clear(depth--);
      } else if (name.equals("from") || name.equals("join")) {
        from.set(depth);
      } else if (END_FROM.contains(name)) {
        from.clear(depth);
      }
    }
    return true;
  }

  /** Check table functions whose arguments select source tables by name or supply SQL text. */
  private static boolean clickHouseFunction(String name, List<String> tokens, int first) {
    if (name.equals("eval")) return false;
    if (!name.equals("loop") && !name.equals("merge")) return true;
    if (first + 1 >= tokens.size()) return false;
    String source = tokens.get(first);
    boolean literal = source.startsWith("'");
    if (literal) source = source.substring(1);
    String separator = tokens.get(first + 1);
    if (name.equals("merge")) {
      return literal && source.matches("[a-z0-9_]+") && !source.equals("system") && separator.equals(",");
    }
    if (separator.equals("(")) {
      return Set.of("numbers", "numbers_mt", "zeros", "zeros_mt", "generate_series", "loop", "merge").contains(source);
    }
    if (separator.equals(")")) {
      String[] parts = source.split("\\.", -1);
      return parts.length <= 2 && !historyName("clickhouse", parts.length == 1 ? "" : parts[0], parts[parts.length - 1])
          && java.util.Arrays.stream(parts).allMatch(part -> part.matches("[a-z0-9_]+"));
    }
    if ((!separator.equals(",") && !separator.equals(".")) || first + 3 >= tokens.size()
        || !tokens.get(first + 3).equals(")")) return false;
    String table = tokens.get(first + 2);
    if (table.startsWith("'")) table = table.substring(1);
    return source.matches("[a-z0-9_]+") && table.matches("[a-z0-9_]+") && !historyName("clickhouse", source, table);
  }

  private static String fold(String text, String type) {
    if (type.equals("sqlserver") && !text.chars().allMatch(c -> c < 128)) {
      text = MARKS.matcher(Normalizer.normalize(text, Normalizer.Form.NFKD)).replaceAll("");
    }
    return text.stripTrailing().toLowerCase(Locale.ROOT);
  }

  private static boolean historyCommand(List<String> tokens, int index, String type) {
    if (!Set.of("mysql", "postgres", "clickhouse").contains(type)) return false;
    while (index < tokens.size() && Set.of("all", "full", "cluster", "local").contains(tokens.get(index))) index++;
    if (index >= tokens.size()) return false;
    String command = tokens.get(index);
    return SHOW_HISTORY.contains(command) || type.equals("mysql") && (command.equals("engine")
        && index + 2 < tokens.size() && tokens.get(index + 2).equals("status")
        || Set.of("binlog", "relaylog", "explain", "analyze").contains(command));
  }

  /** Also inspect resolved table references from the SQL parser, including nested joins and subqueries. */
  static boolean permitsTables(List<String> tables, SqlSyntax syntax) {
    if (tables == null) return true;
    String type = syntax.name().toLowerCase(Locale.ROOT);
    for (String table : tables) {
      var parts = IdentifierRules.parts(table, syntax);
      if (parts.isEmpty()) continue;
      String schema = parts.size() == 1 ? "" : fold(parts.get(parts.size() - 2).text(), type);
      if (historyName(type, schema, fold(parts.getLast().text(), type))) return false;
    }
    return true;
  }

  private static boolean historyName(String type, String schema, String name) {
    return switch (type) {
      case "postgres" -> name.startsWith("pg_stat_statements") && STATEMENTS_EXTENSION.matcher(name).matches()
          || (schema.isEmpty() || schema.equals("pg_catalog")) && (name.equals("pg_stat_activity")
              || name.equals("pg_stat_get_activity") || name.startsWith("pg_stat_get_backend_activity")
              || name.equals("pg_prepared_statements") || name.equals("pg_cursors"))
          || (schema.isEmpty() || schema.equals("crdb_internal") || schema.equals("system"))
              && (COCKROACH.contains(name) || name.endsWith("_statement_activity")
                  || name.endsWith("_transaction_activity"));
      case "mysql" -> (schema.isEmpty() || MYSQL_SCHEMAS.contains(schema)) && mysql(name);
      case "oracle" -> (schema.isEmpty() || schema.equals("sys") || schema.equals("audsys")) && oracle(name);
      case "sqlserver" -> (schema.isEmpty() || schema.equals("sys") || schema.equals("dbo") || schema.equals("."))
          && (SQLSERVER.contains(name) || name.startsWith("dm_exec_query_") || name.startsWith("query_store_")
              || name.equals("dm_exec_cached_plan_dependent_objects") || name.equals("dm_exec_plan_statistics_xml")
              || name.startsWith("dm_pdw_exec_"));
      case "sqlite" -> name.equals("sqlite_stmt");
      case "h2" -> (schema.isEmpty() || schema.equals("information_schema"))
          && Set.of("sessions", "query_statistics").contains(name);
      case "duckdb" -> name.equals("duckdb_logs") || name.equals("duckdb_logs_parsed")
          || name.equals("duckdb_log_contexts") || name.equals("duckdb_prepared_statements")
          || name.equals("duckdb_log_storage") || name.equals("pragma_last_profiling_output")
          || name.equals("pragma_detailed_profiling_output");
      case "clickhouse" -> (schema.isEmpty() || schema.equals("system")) && (clickHouseLog(name)
          || name.startsWith("query_") && name.contains("log") || name.startsWith("user_query_log")
          || name.startsWith("zookeeper_log"));
      default -> false;
    };
  }

  private static boolean clickHouseLog(String name) {
    if (CLICKHOUSE.contains(name)) return true;
    int revision = name.lastIndexOf('_');
    return revision > 0 && revision + 1 < name.length() && Character.isDigit(name.charAt(revision + 1))
        && CLICKHOUSE.contains(name.substring(0, revision));
  }

  private static boolean mysql(String name) {
    String view = name.startsWith("x$") ? name.substring(2) : name;
    return MYSQL.contains(view) || view.startsWith("events_statements_") || view.startsWith("statements_with_")
        || view.startsWith("ps_thread_") || view.equals("schema_table_lock_waits");
  }

  private static boolean oracle(String name) {
    if (name.startsWith("gv_$") || name.startsWith("v_$") || name.startsWith("gv$") || name.startsWith("v$")) {
      String table = name.substring(name.indexOf('$') + 1);
      return table.startsWith("sql") && !Set.of("sqlcommand", "sqlfn_metadata", "sqlfn_arg_metadata",
          "sql_hint", "sql_feature", "sql_feature_hierarchy", "sql_reserved_words").contains(table)
          || ORACLE_SESSION.contains(table);
    }
    return ORACLE_HISTORY.matcher(name).matches()
        || name.startsWith("wrh$_sql") || name.equals("wrh$_active_session_history")
        || name.equals("unified_audit_trail") || name.equals("dba_audit_trail") || name.equals("fga_log$") || name.equals("dba_common_audit_trail")
        || name.equals("dba_fga_audit_trail") || name.equals("aud$") || name.equals("aud$unified");
  }
}
