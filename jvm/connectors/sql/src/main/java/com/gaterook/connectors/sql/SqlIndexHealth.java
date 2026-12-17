package com.gaterook.connectors.sql;

import com.gaterook.connector.api.ExecContext;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import tools.jackson.databind.node.ObjectNode;

/** Index status and statistics for one table whose visibility the dialect catalog has already verified. */
final class SqlIndexHealth {
  private SqlIndexHealth() {}

  static void add(Connection c, SqlDialect dialect, SqlDialect.ServerInfo server, IdentifierRules.TableRef table,
      ObjectNode description, ExecContext ctx, long timeoutMs) throws SQLException {
    var health = description.putObject("indexHealth");
    health.put("declaredIndexes", description.path("indexes").size());
    health.put("hasPrimaryKey", !description.path("primaryKey").isEmpty());
    var issues = health.putArray("issues");
    if (description.path("indexes").isEmpty() && description.path("primaryKey").isEmpty()) {
      issues.addObject().put("state", "no_declared_index");
    }
    String query = switch (dialect.syntax()) {
      case POSTGRES -> server.cockroach() ? null :
          "SELECT i.relname, CASE WHEN NOT x.indisvalid THEN 'invalid' WHEN NOT x.indisready THEN 'not_ready' "
              + "ELSE 'being_dropped' END FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid "
              + "JOIN pg_catalog.pg_class t ON t.oid=x.indrelid JOIN pg_catalog.pg_namespace s ON s.oid=t.relnamespace "
              + "WHERE s.nspname=? AND t.relname=? AND NOT (x.indisvalid AND x.indisready AND x.indislive) ORDER BY 1";
      case MYSQL -> {
        String hidden = server.mariaDb() ? "IGNORED='YES'" : "IS_VISIBLE='NO'";
        boolean supported = server.mariaDb() ? server.major() > 10 || server.major() == 10 && server.minor() >= 6
            : server.major() >= 8;
        yield supported ? "SELECT DISTINCT INDEX_NAME, 'invisible' FROM information_schema.STATISTICS "
            + "WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND " + hidden + " ORDER BY 1" : null;
      }
      case SQLSERVER -> "SELECT i.name, CASE WHEN i.is_disabled=1 THEN 'disabled' ELSE 'hypothetical' END "
          + "FROM sys.indexes i JOIN sys.tables t ON t.object_id=i.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id "
          + "WHERE s.name=? AND t.name=? AND (i.is_disabled=1 OR i.is_hypothetical=1) ORDER BY 1";
      case ORACLE -> "SELECT INDEX_NAME, 'unusable' FROM SYS.ALL_INDEXES WHERE TABLE_OWNER=? AND TABLE_NAME=? "
          + "AND STATUS='UNUSABLE' ORDER BY 1";
      case SQLITE -> null;
    };
    health.put("checkedIndexStatus", query != null);
    health.put("truncated", false);
    int limit = Math.min(100, Math.max(1, ctx.limits().maxRows()));
    int seconds = (int) Math.max(1, (timeoutMs + 999) / 1000);
    if (query != null) status(c, query, table, health, seconds, limit);
    if (server.cockroach()) {
      SqlIndexStatistics.cockroach(c, table, health, seconds, limit);
    } else {
      SqlIndexStatistics.add(c, dialect.syntax(), table, health, seconds, limit, description.path("name").asString(""),
          description.path("kind").asString(""));
    }
  }

  private static void status(Connection c, String query, IdentifierRules.TableRef table, ObjectNode health,
      int seconds, int limit) throws SQLException {
    var issues = (tools.jackson.databind.node.ArrayNode) health.get("issues");
    try (PreparedStatement st = c.prepareStatement(query)) {
      st.setQueryTimeout(seconds);
      st.setMaxRows(limit + 1);
      st.setString(1, table.schema());
      st.setString(2, table.name());
      try (ResultSet rs = st.executeQuery()) {
        for (int n = 0; rs.next(); n++) {
          if (n == limit) {
            health.put("truncated", true);
            break;
          }
          issues.addObject().put("index", rs.getString(1)).put("state", rs.getString(2));
        }
      }
    }
  }
}
