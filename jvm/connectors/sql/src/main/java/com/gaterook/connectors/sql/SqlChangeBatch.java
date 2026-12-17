package com.gaterook.connectors.sql;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;
import java.util.TreeSet;

/** Admit bounded DML batches only and verify the tables on the same transaction that will change them. */
final class SqlChangeBatch {
  static final String REHEARSAL_UNAVAILABLE =
      "This connection cannot guarantee a side-effect-free rehearsal. SQLite supports transactional rehearsals.";
  private static final Set<String> DML = Set.of("INSERT", "UPDATE", "DELETE");

  private SqlChangeBatch() {}

  static boolean requiresHumanApproval(SqlClassifier.Analysis analysis, SqlSyntax syntax, boolean rehearse) {
    return rehearse || (analysis.count() > 1 && syntax != SqlSyntax.POSTGRES);
  }

  static String problem(SqlClassifier.Analysis analysis, SqlSyntax syntax, boolean rehearse) {
    if (rehearse && syntax != SqlSyntax.SQLITE) {
      return REHEARSAL_UNAVAILABLE;
    }
    if (!rehearse && (analysis.count() <= 1 || syntax == SqlSyntax.POSTGRES)) return null;
    if (syntax == SqlSyntax.ORACLE) return "Oracle runs one statement per sql_execute.";
    if (!analysis.parsed() || analysis.statements().isEmpty() || analysis.statements().stream().anyMatch(s ->
        s.kind() != SqlClassifier.Kind.DML || !DML.contains(s.type()) || s.tables() == null || s.targets() == null
            || s.targets().size() != 1 || !s.functions().isEmpty())) {
      return "Use fully analyzed INSERT, UPDATE or DELETE statements, each with one target and no function calls, "
          + "for this transactional batch or rehearsal.";
    }
    return null;
  }

  static void check(Connection c, SqlSyntax syntax, ConnectionSettings settings, SqlDialect.ServerInfo server,
      SqlClassifier.Analysis analysis, ExecContext ctx, long timeoutMs) throws SQLException, ConnectorException {
    int seconds = (int) Math.max(1, (timeoutMs + 999) / 1000);
    // Acquire metadata locks in a stable order before checking any engine or trigger, and before the first write.
    Set<String> names = new TreeSet<>();
    for (var statement : analysis.statements()) {
      names.addAll(statement.targets());
      names.addAll(statement.tables());
    }
    if (syntax == SqlSyntax.SQLITE) {
      try (Statement st = c.createStatement()) {
        st.setQueryTimeout(seconds);
        try (ResultSet r = st.executeQuery("PRAGMA main.journal_mode")) {
          if (!r.next() || "off".equalsIgnoreCase(r.getString(1))) throw unsupported();
        }
        // A transaction cannot promise what an external virtual-table implementation or trigger does.
        try (ResultSet r = st.executeQuery("SELECT 1 FROM main.sqlite_schema WHERE type='trigger' "
            + "UNION ALL SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' UNION ALL "
            + "SELECT 1 FROM pragma_table_list WHERE type IN ('virtual','shadow') LIMIT 1")) {
          if (r.next()) throw unsupported();
        }
      }
      return;
    }
    if (syntax == SqlSyntax.MYSQL && !server.mariaDb() && server.major() >= 8) {
      try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("SELECT @@GLOBAL.partial_revokes")) {
        if (!rs.next() || rs.getBoolean(1)) throw unsupported();
      }
    }
    for (String written : names) {
      if (ctx.cancelled() || Thread.currentThread().isInterrupted()) throw ConnectorException.denied("Batch cancelled.");
      var ref = IdentifierRules.table(written, syntax, settings.defaultSchema());
      if (ref == null || ref.schema() == null) throw unsupported();
      String table = IdentifierRules.quote(ref.schema(), syntax) + "." + IdentifierRules.quote(ref.name(), syntax);
      if (syntax == SqlSyntax.MYSQL) {
        mysql(c, ref, table, seconds);
      } else if (syntax == SqlSyntax.SQLSERVER) {
        sqlServer(c, ref, table, seconds);
      } else throw unsupported();
    }
  }

  private static ConnectorException unsupported() {
    return ConnectorException.denied("Could not verify transactional tables and their triggers. Submit the "
        + "statements separately, or use a database with verifiable transactional storage.");
  }

  private static void mysql(Connection c, IdentifierRules.TableRef ref, String table, int seconds)
      throws SQLException, ConnectorException {
    try (Statement st = c.createStatement()) {
      st.setQueryTimeout(seconds);
      try (ResultSet ignored = st.executeQuery("SELECT 1 FROM " + table + " LIMIT 0")) {
        // MySQL retains the table's metadata lock until this transaction ends.
      }
      try (ResultSet r = st.executeQuery("SHOW CREATE TABLE " + table)) {
        if (!r.next() || !r.getString(2).startsWith("CREATE TABLE ")) throw unsupported();
      }
    }
    // TRIGGERS only lists triggers the login may inspect. Prove the direct TRIGGER privilege before accepting
    // an empty result. Role-only grants that the privilege views cannot verify fail closed.
    String account = "CONCAT(QUOTE(LEFT(CURRENT_USER(), CHAR_LENGTH(CURRENT_USER()) "
        + "- CHAR_LENGTH(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)) - 1)), '@', "
        + "QUOTE(SUBSTRING_INDEX(CURRENT_USER(), '@', -1)))";
    String visible = "SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE BINARY GRANTEE=BINARY " + account
        + " AND PRIVILEGE_TYPE='TRIGGER' UNION ALL SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES "
        + "WHERE BINARY GRANTEE=BINARY " + account + " AND PRIVILEGE_TYPE='TRIGGER' AND BINARY TABLE_SCHEMA=BINARY ? "
        + "UNION ALL SELECT 1 FROM information_schema.TABLE_PRIVILEGES WHERE BINARY GRANTEE=BINARY " + account
        + " AND PRIVILEGE_TYPE='TRIGGER' AND BINARY TABLE_SCHEMA=BINARY ? AND BINARY TABLE_NAME=BINARY ?";
    try (PreparedStatement ps = c.prepareStatement(visible)) {
      ps.setQueryTimeout(seconds);
      ps.setString(1, ref.schema());
      ps.setString(2, ref.schema());
      ps.setString(3, ref.name());
      try (ResultSet r = ps.executeQuery()) {
        if (!r.next()) throw unsupported();
      }
    }
    String query = "SELECT 1 FROM information_schema.TABLES t WHERE BINARY t.TABLE_SCHEMA=BINARY ? "
        + "AND BINARY t.TABLE_NAME=BINARY ? AND t.TABLE_TYPE='BASE TABLE' AND t.ENGINE='InnoDB' AND NOT EXISTS "
        + "(SELECT 1 FROM information_schema.TRIGGERS g WHERE g.EVENT_OBJECT_SCHEMA=t.TABLE_SCHEMA "
        + "AND g.EVENT_OBJECT_TABLE=t.TABLE_NAME)";
    try (PreparedStatement ps = c.prepareStatement(query)) {
      ps.setQueryTimeout(seconds);
      ps.setString(1, ref.schema());
      ps.setString(2, ref.name());
      try (ResultSet r = ps.executeQuery()) {
        if (!r.next()) throw unsupported();
      }
    }
  }

  private static void sqlServer(Connection c, IdentifierRules.TableRef ref, String table, int seconds)
      throws SQLException, ConnectorException {
    try (Statement st = c.createStatement()) {
      st.setQueryTimeout(seconds);
      try (ResultSet ignored = st.executeQuery("SELECT TOP (1) 1 FROM " + table + " WITH (TABLOCK, HOLDLOCK)")) {
        // Keep the definition stable until commit. The table lock is disclosed before approval.
      }
    }
    String query = "SELECT 1 FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=? "
        + "AND t.name=? AND t.is_external=0 AND HAS_PERMS_BY_NAME(?, 'OBJECT', 'VIEW DEFINITION')=1 "
        + "AND NOT EXISTS (SELECT 1 FROM sys.triggers g WHERE g.parent_id=t.object_id AND g.is_disabled=0) "
        // Child tables and their foreign keys can be hidden from the caller. This property belongs to the target.
        + "AND OBJECTPROPERTYEX(t.object_id, 'TableHasForeignRef')=0";
    try (PreparedStatement ps = c.prepareStatement(query)) {
      ps.setQueryTimeout(seconds);
      ps.setString(1, ref.schema());
      ps.setString(2, ref.name());
      ps.setString(3, table);
      try (ResultSet r = ps.executeQuery()) {
        if (!r.next()) throw unsupported();
      }
    }
  }
}
