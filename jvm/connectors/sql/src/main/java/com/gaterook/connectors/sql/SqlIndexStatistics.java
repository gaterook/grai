package com.gaterook.connectors.sql;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Set;
import tools.jackson.databind.node.ObjectNode;

/** Optional engine counters for the one table already resolved by the connector's catalog. */
final class SqlIndexStatistics {
  private SqlIndexStatistics() {}

  static void add(Connection c, SqlSyntax syntax, IdentifierRules.TableRef table, ObjectNode health,
      int seconds, int limit, String catalogName, String kind) throws SQLException {
    switch (syntax) {
      case POSTGRES -> postgres(c, table, health, seconds, limit);
      case MYSQL -> mysql(c, table, health, seconds, limit);
      case SQLSERVER -> sqlServer(c, table, health, seconds, limit);
      case ORACLE -> usage(c, table, health, seconds, limit, "SELECT i.INDEX_NAME, u.TOTAL_ACCESS_COUNT "
          + "FROM SYS.ALL_INDEXES i JOIN SYS.DBA_INDEX_USAGE u ON u.OWNER=i.OWNER AND u.NAME=i.INDEX_NAME "
          + "JOIN SYS.ALL_OBJECTS o ON o.OBJECT_ID=u.OBJECT_ID AND o.OWNER=i.OWNER AND o.OBJECT_NAME=i.INDEX_NAME "
          + "WHERE i.TABLE_OWNER=? AND i.TABLE_NAME=? ORDER BY i.INDEX_NAME", "recorded_accesses");
      case SQLITE -> {
        if ("table".equals(kind)) sqlite(c, catalogName, health, seconds, limit);
      }
    }
  }

  static void cockroach(Connection c, IdentifierRules.TableRef table, ObjectNode health, int seconds, int limit)
      throws SQLException {
    // Per-table index IDs come directly from the usage view. Mapping IDs to names requires unsafe internals on
    // recent CockroachDB releases. Keep the session's provider safety settings and return the scoped IDs.
    String query = "SELECT u.index_id, u.total_reads FROM crdb_internal.index_usage_statistics u WHERE u.table_id="
        + "(SELECT t.oid::INT8 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace s ON s.oid=t.relnamespace "
        + "WHERE s.nspname=? AND t.relname=?) ORDER BY u.index_id";
    usage(c, table, health, seconds, limit, query, "recorded_index_reads");
  }

  private static void postgres(Connection c, IdentifierRules.TableRef table, ObjectNode health, int seconds,
      int limit) throws SQLException {
    String heap = "SELECT n_live_tup, n_dead_tup, (SELECT stats_reset FROM pg_catalog.pg_stat_database "
        + "WHERE datname=pg_catalog.current_database()) FROM pg_catalog.pg_stat_all_tables "
        + "WHERE schemaname=? AND relname=? AND pg_catalog.current_setting('track_counts')='on'";
    try (PreparedStatement st = scoped(c, heap, table, seconds, 1); ResultSet rs = st.executeQuery()) {
      if (!rs.next()) return;
      String live = rs.getString(1);
      String dead = rs.getString(2);
      if (live != null && dead != null) health.putObject("heapTupleEstimate").put("live", live).put("dead", dead);
      var reset = rs.getTimestamp(3);
      if (reset != null) health.put("databaseStatisticsResetAt", reset.toInstant().toString());
    } catch (SQLException e) {
      if (!unavailable(e)) throw e;
      // PostgreSQL aborts a transaction after denied metadata access. The outer read rolls it back.
      return;
    }
    usage(c, table, health, seconds, limit, "SELECT indexrelname, idx_scan FROM pg_catalog.pg_stat_all_indexes "
        + "WHERE schemaname=? AND relname=? ORDER BY indexrelname", "index_scans");
  }

  private static void mysql(Connection c, IdentifierRules.TableRef table, ObjectNode health, int seconds, int limit)
      throws SQLException {
    try (var st = c.createStatement()) {
      st.setQueryTimeout(seconds);
      try (var rs = st.executeQuery("SELECT ENABLED FROM performance_schema.setup_instruments WHERE NAME='wait/io/table/sql/handler'")) {
        if (!rs.next() || !"YES".equals(rs.getString(1))) return;
      }
    } catch (SQLException e) {
      if (!unavailable(e)) throw e;
      return;
    }
    usage(c, table, health, seconds, limit,
        "SELECT INDEX_NAME, COUNT_FETCH FROM performance_schema.table_io_waits_summary_by_index_usage "
            + "WHERE BINARY OBJECT_SCHEMA=BINARY ? AND BINARY OBJECT_NAME=BINARY ? AND INDEX_NAME IS NOT NULL "
            + "ORDER BY INDEX_NAME", "recorded_fetches");
  }

  private static void sqlServer(Connection c, IdentifierRules.TableRef table, ObjectNode health, int seconds,
      int limit) throws SQLException {
    String objects = " FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id ";
    String filter = " WHERE s.name=? AND t.name=?";
    // The engine keeps only recent suggestions and usage entries. A missing usage row is never converted to a zero.
    String missing = "SELECT COUNT_BIG(*)" + objects
        + "JOIN sys.dm_db_missing_index_details d ON d.database_id=DB_ID() AND d.object_id=t.object_id" + filter;
    try (PreparedStatement st = scoped(c, missing, table, seconds, 1); ResultSet rs = st.executeQuery()) {
      if (rs.next()) health.put("missingIndexSuggestions", rs.getString(1));
    } catch (SQLException e) {
      if (!unavailable(e)) throw e;
    }
    usage(c, table, health, seconds, limit, "SELECT i.name, CONVERT(decimal(38,0), u.user_seeks) "
        + "+ u.user_scans + u.user_lookups" + objects + "JOIN sys.indexes i ON i.object_id=t.object_id "
        + "JOIN sys.dm_db_index_usage_stats u ON u.database_id=DB_ID() AND u.object_id=i.object_id "
        + "AND u.index_id=i.index_id" + filter + " AND i.name IS NOT NULL ORDER BY i.name", "seeks_scans_lookups");
  }

  private static void sqlite(Connection c, String name, ObjectNode health, int seconds, int limit) throws SQLException {
    // A schema object could shadow the built-in dbstat virtual table. Bind the catalog's canonical table name.
    try (var st = c.createStatement()) {
      st.setQueryTimeout(seconds);
      // dbstat can follow a cell's whole overflow chain while decoding one leaf. Bound the file as well as output rows.
      try (ResultSet rs = st.executeQuery("PRAGMA main.page_count")) {
        if (!rs.next() || rs.getLong(1) > 256) return;
      }
      try (ResultSet rs = st.executeQuery("SELECT sqlite_compileoption_used('ENABLE_DBSTAT_VTAB') WHERE NOT EXISTS "
          + "(SELECT 1 FROM main.sqlite_schema WHERE name='dbstat' COLLATE NOCASE UNION ALL SELECT 1 FROM "
          + "temp.sqlite_schema WHERE name='dbstat' COLLATE NOCASE)")) {
        if (!rs.next() || !rs.getBoolean(1)) return;
      }
    }
    // Read at most the smaller of the configured row limit and 256 pages, plus one to detect truncation.
    int pages = 0;
    long unused = 0;
    long bytes = 0;
    int cap = Math.min(256, limit);
    try (var st = c.prepareStatement("SELECT unused, pgsize FROM main.dbstat('main') WHERE name=? LIMIT ?")) {
      st.setQueryTimeout(seconds);
      st.setString(1, name);
      st.setInt(2, cap + 1);
      try (ResultSet rs = st.executeQuery()) {
        boolean complete = true;
        while (rs.next()) {
          if (pages == cap) {
            complete = false;
            health.put("truncated", true);
            break;
          }
          pages++;
          unused += rs.getLong(1);
          bytes += rs.getLong(2);
        }
        if (pages > 0) health.putObject("tablePageSample").put("pages", pages).put("unusedBytes", unused)
            .put("pageBytes", bytes).put("complete", complete);
      }
    }
  }

  private static void usage(Connection c, IdentifierRules.TableRef table, ObjectNode health, int seconds, int limit,
      String query, String metric) throws SQLException {
    try (PreparedStatement st = scoped(c, query, table, seconds, limit + 1); ResultSet rs = st.executeQuery()) {
      var rows = tools.jackson.databind.node.JsonNodeFactory.instance.arrayNode();
      while (rs.next()) {
        if (rows.size() == limit) {
          health.put("truncated", true);
          break;
        }
        String count = rs.getString(2);
        if (count != null) {
          String key = metric.equals("recorded_index_reads") ? "indexId" : "index";
          rows.addObject().put(key, rs.getString(1)).put("observedReads", count);
        }
      }
      health.put("usageMetric", metric);
      health.set("indexUsage", rows);
    } catch (SQLException e) {
      if (!unavailable(e)) throw e;
    }
  }

  private static PreparedStatement scoped(Connection c, String query, IdentifierRules.TableRef table, int seconds,
      int rows) throws SQLException {
    PreparedStatement st = c.prepareStatement(query);
    try {
      st.setQueryTimeout(seconds);
      st.setMaxRows(rows);
      st.setString(1, table.schema());
      st.setString(2, table.name());
      return st;
    } catch (SQLException e) {
      st.close();
      throw e;
    }
  }

  private static boolean unavailable(SQLException e) {
    String state = e.getSQLState();
    return "42501".equals(state) || "42P01".equals(state) || "42S02".equals(state)
        || Set.of(208, 229, 297, 300, 942, 1031, 1044, 1142, 1146).contains(e.getErrorCode());
  }
}
