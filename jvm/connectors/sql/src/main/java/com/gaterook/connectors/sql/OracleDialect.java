package com.gaterook.connectors.sql;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.OptionalLong;
import java.util.Properties;

/** Oracle Database 19c and later through the JDBC Thin driver and service-name connections. */
public final class OracleDialect implements SqlDialect {
  private final OracleCatalog catalog = new OracleCatalog();
  private final OracleProbe probe = new OracleProbe();

  @Override public String type() { return "oracle"; }
  @Override public String displayName() { return "Oracle Database"; }
  @Override public String description() {
    return "Schemas, tables, views, routines, queries and their plans on Oracle Database 19c and later. Writes wait "
        + "for approval.";
  }
  @Override public String configSchemaName() { return "oracle.config"; }
  @Override public boolean mysql() { return false; }
  @Override public SqlSyntax syntax() { return SqlSyntax.ORACLE; }
  @Override public String pingSql() { return "SELECT 1 FROM DUAL"; }
  @Override public Driver driver() { return new oracle.jdbc.OracleDriver(); }

  @Override
  public String url(ConnectionSettings s) {
    String protocol = "disable".equals(s.sslMode()) ? "tcp" : "tcps";
    return "jdbc:oracle:thin:@" + protocol + "://" + s.host() + ":" + s.port() + "/" + s.database();
  }

  @Override
  public Properties properties(ConnectionSettings s, Path certificates, int socketTimeoutMs) throws IOException {
    Properties p = new Properties();
    p.setProperty("oracle.net.CONNECT_TIMEOUT", Integer.toString(s.connectTimeoutMs()));
    p.setProperty("oracle.net.OUTBOUND_CONNECT_TIMEOUT", Integer.toString(s.connectTimeoutMs()));
    p.setProperty("oracle.jdbc.ReadTimeout", Integer.toString(Math.max(1, socketTimeoutMs)));
    p.setProperty("oracle.net.keepAlive", "true");
    p.setProperty("oracle.jdbc.fanEnabled", "false");
    p.setProperty("oracle.jdbc.timezoneAsRegion", "false");
    p.setProperty("oracle.net.ssl_server_dn_match", Boolean.toString("verify-full".equals(s.sslMode())));
    if (!"disable".equals(s.sslMode()) && s.caCertificate() != null) {
      if (certificates == null) throw new IOException("The connector has no work folder for the CA certificate.");
      p.setProperty("javax.net.ssl.trustStore", CertificateFiles.pkcs12(certificates, s.caCertificate()).toString());
      p.setProperty("javax.net.ssl.trustStoreType", "PKCS12");
      p.setProperty("javax.net.ssl.trustStorePassword", CertificateFiles.TRUST_STORE_PASSWORD);
    }
    return p;
  }

  @Override
  public ServerInfo identify(Connection c) throws SQLException {
    var metadata = c.getMetaData();
    return new ServerInfo("Oracle Database", metadata.getDatabaseMajorVersion() + "."
        + metadata.getDatabaseMinorVersion(), metadata.getDatabaseMajorVersion(), metadata.getDatabaseMinorVersion());
  }

  @Override
  public void prelude(Connection c, ServerInfo server, ConnectionSettings s, long timeoutMs, boolean readOnly)
      throws SQLException {
    try (Statement st = c.createStatement()) {
      st.setEscapeProcessing(false);
      st.setQueryTimeout((int) Math.max(1, (timeoutMs + 999) / 1000));
      // JDBC setReadOnly is only a hint on Oracle. This statement enforces the transaction on the server.
      st.execute(readOnly ? "SET TRANSACTION READ ONLY" : "SET TRANSACTION READ WRITE");
      String user;
      try (ResultSet rows = st.executeQuery("SELECT SYS_CONTEXT('USERENV', 'SESSION_USER') FROM DUAL")) {
        if (!rows.next()) throw new SQLException("The session identity could not be checked.", "25000");
        user = rows.getString(1);
      }
      if (readOnly && "SYS".equals(user)) {
        throw new SQLException("Oracle does not enforce read-only transactions for SYS. Use a dedicated user.",
            "25000");
      }
      String schema = s.defaultSchema() == null ? user : s.defaultSchema();
      st.execute("ALTER SESSION SET CURRENT_SCHEMA = " + IdentifierRules.quote(schema, false));
      st.execute("ALTER SESSION SET TIME_ZONE = '+00:00'");
      st.execute("ALTER SESSION SET DDL_LOCK_TIMEOUT = " + Math.max(1, (timeoutMs + 999) / 1000));
    }
  }

  @Override
  public OptionalLong estimateRows(Connection c, ServerInfo server, SqlExecutor.BoundSql statement) {
    // EXPLAIN PLAN writes PLAN_TABLE. Approval preparation must not mutate the connected database.
    return OptionalLong.empty();
  }

  @Override public boolean explainNeedsWrite() { return false; }

  @Override
  public String analyzeRefusal() {
    return "Oracle's plans come from EXPLAIN PLAN, which never runs the query, so there are no actual rows or times "
        + "to measure.";
  }

  /** EXPLAIN PLAN inserts its rows: its transaction is read-write, and rolled back like every other. */
  @Override public boolean planWrites() { return true; }

  /** Oracle's own plan table, named so that no table of that name in the current schema takes the rows instead. */
  static final String PLAN_TABLE = "SYS.PLAN_TABLE$";
  private static final java.security.SecureRandom IDS = new java.security.SecureRandom();

  /**
   * {@code EXPLAIN PLAN SET STATEMENT_ID = '<generated>' INTO SYS.PLAN_TABLE$ FOR <statement>}, then the plan's rows
   * and {@code DBMS_XPLAN.DISPLAY} of that id. EXPLAIN PLAN parses and optimizes the statement and never runs it; its
   * rows go into Oracle's temporary plan table in a transaction that the call rolls back, so nothing of it stays.
   */
  @Override
  public SqlPlans.Plan explain(Connection c, ServerInfo server, SqlPlans.Request r) throws SQLException {
    if (r.analyze()) {
      return SqlPlans.Plan.refused(analyzeRefusal());
    }
    String id = statementId();
    try (Statement st = r.statement(c)) {
      st.execute(explainPlan(id, r.sql()));
    }
    java.util.List<SqlPlans.OracleRow> rows = new java.util.ArrayList<>();
    try (java.sql.PreparedStatement st = r.prepared(c, "SELECT ID, DEPTH, OPERATION, OPTIONS, OBJECT_OWNER, "
        + "OBJECT_NAME, OBJECT_TYPE, CARDINALITY, COST FROM " + PLAN_TABLE + " WHERE STATEMENT_ID = ? ORDER BY ID")) {
      st.setString(1, id);
      st.setMaxRows(10_000);
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          rows.add(new SqlPlans.OracleRow(rs.getInt(1), rs.getInt(2), rs.getString(3), rs.getString(4),
              rs.getString(5), rs.getString(6), rs.getString(7), number(rs, 8), number(rs, 9)));
        }
      }
    }
    SqlBounds.Lines display;
    try (java.sql.PreparedStatement st = r.prepared(c, "SELECT PLAN_TABLE_OUTPUT FROM TABLE(DBMS_XPLAN.DISPLAY('"
        + PLAN_TABLE + "', ?, 'TYPICAL'))")) {
      st.setString(1, id);
      java.util.List<String> lines = new java.util.ArrayList<>();
      boolean cut = false;
      long chars = 0;
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          String line = rs.getString(1);
          chars += line == null ? 1 : line.length() + 1;
          if (chars > r.maxChars() || lines.size() >= 40_000) {
            cut = true;
            break;
          }
          lines.add(line == null ? "" : line);
        }
      }
      display = new SqlBounds.Lines(java.util.List.copyOf(lines), cut);
    }
    return SqlPlans.oracle("EXPLAIN PLAN INTO " + PLAN_TABLE, rows, display.lines(), display.truncated());
  }

  /** The exact statement sql_explain sends: the id is the connector's, the statement the admitted read. */
  static String explainPlan(String id, String sql) {
    if (!id.matches("GW[0-9A-F]{24}")) {
      throw new IllegalArgumentException("Not a statement id of the connector");
    }
    return "EXPLAIN PLAN SET STATEMENT_ID = '" + id + "' INTO " + PLAN_TABLE + " FOR " + sql;
  }

  /** {@code GW} and 24 hexadecimal digits: unique per call, and nothing an agent wrote. */
  static String statementId() {
    byte[] bytes = new byte[12];
    IDS.nextBytes(bytes);
    return "GW" + java.util.HexFormat.of().withUpperCase().formatHex(bytes);
  }

  private static Double number(ResultSet rs, int column) throws SQLException {
    double v = rs.getDouble(column);
    return rs.wasNull() ? null : v;
  }

  @Override public SqlCatalog catalog() { return catalog; }
  @Override public SqlProbe probe() { return probe; }

  @Override
  public void changePassword(Connection c, ServerInfo server, String user, char[] next) throws SQLException {
    if (next.length == 0) throw new SQLException("The Oracle password cannot be empty.", "22023");
    for (char ch : next) {
      if (ch == '"' || Character.isISOControl(ch)) {
        throw new SQLException("The Oracle password cannot contain double quotes or control characters.", "22023");
      }
    }
    String identity;
    try (Statement st = c.createStatement();
         ResultSet rows = st.executeQuery("SELECT SYS_CONTEXT('USERENV', 'SESSION_USER') FROM DUAL")) {
      if (!rows.next()) throw new SQLException("The session identity could not be checked.", "25000");
      identity = rows.getString(1);
    }
    StringBuilder sql = new StringBuilder("ALTER USER ").append(IdentifierRules.quote(identity, false))
        .append(" IDENTIFIED BY \"").append(next).append('"');
    try (Statement st = c.createStatement()) {
      st.setEscapeProcessing(false);
      st.execute(sql.toString());
    } finally {
      for (int i = 0; i < sql.length(); i++) sql.setCharAt(i, '\0');
    }
  }
}
