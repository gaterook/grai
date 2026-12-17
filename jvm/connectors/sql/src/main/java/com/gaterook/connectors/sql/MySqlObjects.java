package com.gaterook.connectors.sql;

import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import com.gaterook.connectors.sql.SqlDialect.ServerInfo;
import com.gaterook.connectors.sql.SqlObjects.Description;
import com.gaterook.connectors.sql.SqlObjects.Entry;
import com.gaterook.connectors.sql.SqlObjects.Filter;
import com.gaterook.connectors.sql.SqlObjects.Kind;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Views, routines, triggers and MariaDB's sequences from {@code information_schema}, which shows each user what it
 * has some privilege on: a routine's body and a view's query only to their definer and to users who may see them
 * ({@code SHOW_ROUTINE}, {@code SHOW VIEW}), a trigger only to users with {@code TRIGGER} on its table. MySQL has no
 * materialized views, user-defined types or sequences; MariaDB has sequences from 10.3 on.
 */
final class MySqlObjects {

  private MySqlObjects() {}

  static String missing(Kind kind, ServerInfo server) {
    String product = server != null && server.mariaDb() ? "MariaDB" : "MySQL";
    return switch (kind) {
      case MATERIALIZED_VIEW -> product + " has no materialized views.";
      case TYPE -> product + " has no user-defined types.";
      case SEQUENCE -> server != null && server.mariaDb() ? server.major() > 10 || (server.major() == 10
          && server.minor() >= 3) ? null : "MariaDB has sequences from 10.3 on."
          : "MySQL has no sequences: an AUTO_INCREMENT column counts in their place.";
      default -> null;
    };
  }

  // ── Listing ─────────────────────────────────────────────────────────────────────────────────────────────────

  static SqlObjects.Listing list(Connection c, String onlySchema, String pattern, Set<Kind> kinds, Filter allowed,
      int limit) throws SQLException {
    List<Entry> all = new ArrayList<>();
    boolean cut = false;
    List<String> tableTypes = new ArrayList<>();
    if (kinds.contains(Kind.VIEW)) {
      tableTypes.add("'VIEW'");
    }
    if (kinds.contains(Kind.SEQUENCE)) {
      tableTypes.add("'SEQUENCE'");
    }
    if (!tableTypes.isEmpty()) {
      try (PreparedStatement st = c.prepareStatement(tablesSql(String.join(", ", tableTypes)))) {
        bindFilters(st, onlySchema, pattern);
        cut |= PostgresObjects.scan(st, rs -> new Entry("SEQUENCE".equals(rs.getString(3)) ? Kind.SEQUENCE
            : Kind.VIEW, rs.getString(1), rs.getString(2), null, null, null, null, null,
            comment(rs.getString(4))), allowed, all);
      }
    }
    String routineTypes = routineTypes(kinds);
    if (!routineTypes.isEmpty()) {
      Map<String, String> signatures = parameters(c, onlySchema, pattern);
      try (PreparedStatement st = c.prepareStatement(routinesSql(routineTypes))) {
        bindFilters(st, onlySchema, pattern);
        cut |= PostgresObjects.scan(st, rs -> {
          boolean procedure = "PROCEDURE".equals(rs.getString(3));
          String name = rs.getString(2);
          String signature = signatures.getOrDefault(key(rs.getString(1), name, rs.getString(3)),
              IdentifierRules.quoteIfNeeded(name, SqlSyntax.MYSQL) + "()");
          return new Entry(procedure ? Kind.PROCEDURE : Kind.FUNCTION, rs.getString(1), name, signature,
              procedure ? null : rs.getString(4), null, null, null, comment(rs.getString(5)));
        }, allowed, all);
      }
    }
    if (kinds.contains(Kind.TRIGGER)) {
      try (PreparedStatement st = c.prepareStatement(triggersSql())) {
        bindFilters(st, onlySchema, pattern);
        cut |= PostgresObjects.scan(st, rs -> new Entry(Kind.TRIGGER, rs.getString(1), rs.getString(2), null, null,
            rs.getString(3), rs.getString(4), rs.getString(5) + " " + rs.getString(6) + " FOR EACH "
            + rs.getString(7), null), allowed, all);
      }
    }
    return SqlObjects.finish(all, limit, cut);
  }

  static String tablesSql(String tableTypes) {
    return "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, TABLE_COMMENT FROM information_schema.TABLES "
        + "WHERE TABLE_TYPE IN (" + tableTypes + ") AND TABLE_SCHEMA NOT IN (" + MySqlCatalog.SYSTEM_SCHEMAS + ") "
        + "AND (? IS NULL OR TABLE_SCHEMA = ?) AND (? IS NULL OR TABLE_NAME LIKE ?) ORDER BY 1, 2 LIMIT "
        + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  static String routinesSql(String routineTypes) {
    return "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DTD_IDENTIFIER, ROUTINE_COMMENT "
        + "FROM information_schema.ROUTINES WHERE ROUTINE_TYPE IN (" + routineTypes + ") AND ROUTINE_SCHEMA NOT IN ("
        + MySqlCatalog.SYSTEM_SCHEMAS + ") AND (? IS NULL OR ROUTINE_SCHEMA = ?) AND (? IS NULL OR ROUTINE_NAME "
        + "LIKE ?) ORDER BY 1, 2, 3 LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  static String triggersSql() {
    return "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_SCHEMA, EVENT_OBJECT_TABLE, ACTION_TIMING, "
        + "EVENT_MANIPULATION, ACTION_ORIENTATION FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ("
        + MySqlCatalog.SYSTEM_SCHEMAS + ") AND (? IS NULL OR TRIGGER_SCHEMA = ?) AND (? IS NULL OR TRIGGER_NAME "
        + "LIKE ?) ORDER BY 1, 2 LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  private static String routineTypes(Set<Kind> kinds) {
    List<String> out = new ArrayList<>();
    if (kinds.contains(Kind.FUNCTION)) {
      out.add("'FUNCTION'");
    }
    if (kinds.contains(Kind.PROCEDURE)) {
      out.add("'PROCEDURE'");
    }
    return String.join(", ", out);
  }

  /** The signatures of the routines that match, by schema, name and type: {@code f(IN a int, OUT b text)}. */
  private static Map<String, String> parameters(Connection c, String onlySchema, String pattern)
      throws SQLException {
    Map<String, List<String>> arguments = new LinkedHashMap<>();
    try (PreparedStatement st = c.prepareStatement("SELECT SPECIFIC_SCHEMA, SPECIFIC_NAME, ROUTINE_TYPE, "
        + "ORDINAL_POSITION, PARAMETER_MODE, PARAMETER_NAME, DTD_IDENTIFIER FROM information_schema.PARAMETERS "
        + "WHERE SPECIFIC_SCHEMA NOT IN (" + MySqlCatalog.SYSTEM_SCHEMAS + ") AND (? IS NULL OR SPECIFIC_SCHEMA = ?) "
        + "AND (? IS NULL OR SPECIFIC_NAME LIKE ?) AND ORDINAL_POSITION > 0 ORDER BY 1, 2, 3, 4 LIMIT 100001")) {
      bindFilters(st, onlySchema, pattern);
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          arguments.computeIfAbsent(key(rs.getString(1), rs.getString(2), rs.getString(3)), k -> new ArrayList<>())
              .add(argument("PROCEDURE".equals(rs.getString(3)), rs.getString(5), rs.getString(6), rs.getString(7)));
        }
      }
    }
    Map<String, String> out = new LinkedHashMap<>();
    arguments.forEach((key, list) -> out.put(key, IdentifierRules.quoteIfNeeded(key.split("\u0000", 3)[1],
        SqlSyntax.MYSQL) + "(" + String.join(", ", list) + ")"));
    return out;
  }

  private static String key(String schema, String name, String type) {
    return schema + "\u0000" + name + "\u0000" + type;
  }

  private static String argument(boolean procedure, String mode, String name, String type) {
    return (procedure && mode != null ? mode + " " : "") + (name == null ? "" : IdentifierRules.quoteIfNeeded(name,
        SqlSyntax.MYSQL) + " ") + type;
  }

  // ── Description ─────────────────────────────────────────────────────────────────────────────────────────────

  static List<Description> describe(Connection c, ServerInfo server, TableRef name, Kind kind, int maxChars)
      throws SQLException {
    List<Description> out = new ArrayList<>();
    Set<Kind> kinds = kind == null ? Set.of(Kind.values()) : Set.of(kind);
    if (kinds.contains(Kind.VIEW)) {
      try (PreparedStatement st = c.prepareStatement("SELECT v.TABLE_SCHEMA, v.TABLE_NAME, v.CHECK_OPTION, "
          + "v.IS_UPDATABLE, v.SECURITY_TYPE, t.TABLE_COMMENT, v.VIEW_DEFINITION FROM information_schema.VIEWS v "
          + "LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = v.TABLE_SCHEMA AND t.TABLE_NAME = v.TABLE_NAME "
          + "WHERE v.TABLE_SCHEMA = ? AND v.TABLE_NAME = ?")) {
        st.setString(1, name.schema());
        st.setString(2, name.name());
        try (ResultSet rs = st.executeQuery()) {
          while (rs.next()) {
            ObjectNode p = JsonNodeFactory.instance.objectNode().put("checkOption", rs.getString(3))
                .put("updatable", SqlObjects.yes(rs.getString(4))).put("security", rs.getString(5));
            SqlBounds.Text definition = SqlBounds.read(rs, 7, maxChars);
            boolean hidden = definition == null || definition.text().isEmpty();
            out.add(new Description(Kind.VIEW, rs.getString(1), rs.getString(2), null, null, null, null, null, null,
                p, comment(rs.getString(6)), hidden ? null : definition, hidden ? "The database shows a view's query "
                + "only to its definer and to users with SHOW VIEW." : null));
          }
        }
      }
    }
    String routineTypes = routineTypes(kinds);
    if (!routineTypes.isEmpty()) {
      describeRoutines(c, name, routineTypes, maxChars, out);
    }
    if (kinds.contains(Kind.TRIGGER)) {
      try (PreparedStatement st = c.prepareStatement("SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_SCHEMA, "
          + "EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, ACTION_ORIENTATION, ACTION_STATEMENT "
          + "FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = ? AND TRIGGER_NAME = ?")) {
        st.setString(1, name.schema());
        st.setString(2, name.name());
        try (ResultSet rs = st.executeQuery()) {
          while (rs.next()) {
            String timing = rs.getString(5) + " " + rs.getString(6) + " FOR EACH " + rs.getString(7);
            SqlBounds.Text body = SqlBounds.read(rs, 8, maxChars);
            String head = "CREATE TRIGGER " + SqlObjects.table(rs.getString(1), rs.getString(2), SqlSyntax.MYSQL)
                + " " + rs.getString(5) + " " + rs.getString(6) + " ON " + SqlObjects.table(rs.getString(3),
                rs.getString(4), SqlSyntax.MYSQL) + " FOR EACH " + rs.getString(7) + "\n";
            out.add(new Description(Kind.TRIGGER, rs.getString(1), rs.getString(2), null, null, null,
                rs.getString(3), rs.getString(4), timing, null, null, body == null ? null
                : new SqlBounds.Text(head + body.text(), body.cut()), null));
          }
        }
      }
    }
    if (kinds.contains(Kind.SEQUENCE) && missing(Kind.SEQUENCE, server) == null) {
      describeSequence(c, name, out);
    }
    return out;
  }

  private static void describeRoutines(Connection c, TableRef name, String routineTypes, int maxChars,
      List<Description> out) throws SQLException {
    Map<String, List<String>> arguments = new LinkedHashMap<>();
    try (PreparedStatement st = c.prepareStatement("SELECT ROUTINE_TYPE, PARAMETER_MODE, PARAMETER_NAME, "
        + "DTD_IDENTIFIER FROM information_schema.PARAMETERS WHERE SPECIFIC_SCHEMA = ? AND SPECIFIC_NAME = ? "
        + "AND ORDINAL_POSITION > 0 ORDER BY ROUTINE_TYPE, ORDINAL_POSITION")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          arguments.computeIfAbsent(rs.getString(1), k -> new ArrayList<>()).add(argument(
              "PROCEDURE".equals(rs.getString(1)), rs.getString(2), rs.getString(3), rs.getString(4)));
        }
      }
    }
    try (PreparedStatement st = c.prepareStatement("SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, "
        + "DTD_IDENTIFIER, ROUTINE_BODY, IS_DETERMINISTIC, SQL_DATA_ACCESS, SECURITY_TYPE, ROUTINE_COMMENT, "
        + "ROUTINE_DEFINITION FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ? AND ROUTINE_NAME = ? "
        + "AND ROUTINE_TYPE IN (" + routineTypes + ") ORDER BY ROUTINE_TYPE")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          boolean procedure = "PROCEDURE".equals(rs.getString(3));
          String signature = IdentifierRules.quoteIfNeeded(rs.getString(2), SqlSyntax.MYSQL) + "("
              + String.join(", ", arguments.getOrDefault(rs.getString(3), List.of())) + ")";
          String returns = procedure ? null : rs.getString(4);
          ObjectNode p = JsonNodeFactory.instance.objectNode().put("deterministic", SqlObjects.yes(rs.getString(6)))
              .put("dataAccess", rs.getString(7)).put("security", rs.getString(8));
          SqlBounds.Text body = SqlBounds.read(rs, 10, maxChars);
          String head = "CREATE " + rs.getString(3) + " " + SqlObjects.table(rs.getString(1), rs.getString(2),
              SqlSyntax.MYSQL) + signature.substring(signature.indexOf('(')) + (returns == null ? ""
              : " RETURNS " + returns) + "\n";
          out.add(new Description(procedure ? Kind.PROCEDURE : Kind.FUNCTION, rs.getString(1), rs.getString(2),
              signature, returns, rs.getString(5), null, null, null, p, comment(rs.getString(9)), body == null ? null
              : new SqlBounds.Text(head + body.text(), body.cut()), body == null ? "The database shows a routine's "
              + "body only to its definer and to users who may see it (SHOW_ROUTINE)." : null));
        }
      }
    }
  }

  /** A MariaDB sequence read as the table it is: its state, which reading doesn't advance. */
  private static void describeSequence(Connection c, TableRef name, List<Description> out) throws SQLException {
    String schema = null;
    String table = null;
    String comment = null;
    try (PreparedStatement st = c.prepareStatement("SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_COMMENT "
        + "FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND TABLE_TYPE = 'SEQUENCE'")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        if (rs.next()) {
          schema = rs.getString(1);
          table = rs.getString(2);
          comment = comment(rs.getString(3));
        }
      }
    }
    if (schema == null) {
      return;
    }
    ObjectNode p = JsonNodeFactory.instance.objectNode();
    String note = null;
    // The catalog's own spelling of the name, quoted: nothing of the agent's text reaches this statement.
    try (Statement st = c.createStatement()) {
      st.setEscapeProcessing(false);
      try (ResultSet rs = st.executeQuery("SELECT start_value, increment, minimum_value, maximum_value, cache_size, "
          + "cycle_option FROM " + IdentifierRules.quote(schema, SqlSyntax.MYSQL) + "."
          + IdentifierRules.quote(table, SqlSyntax.MYSQL))) {
        if (rs.next()) {
          p.set("start", SqlObjects.value(rs.getString(1)));
          p.set("increment", SqlObjects.value(rs.getString(2)));
          p.set("minimum", SqlObjects.value(rs.getString(3)));
          p.set("maximum", SqlObjects.value(rs.getString(4)));
          p.set("cache", SqlObjects.value(rs.getString(5)));
          p.put("cycle", SqlObjects.yes(rs.getString(6)));
        }
      }
    } catch (SQLException e) {
      note = "The sequence's parameters couldn't be read: " + SqlErrors.describe(e) + ".";
    }
    out.add(new Description(Kind.SEQUENCE, schema, table, null, null, null, null, null, null, p, comment, null,
        note));
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static void bindFilters(PreparedStatement st, String onlySchema, String pattern) throws SQLException {
    bind(st, 1, onlySchema);
    bind(st, 2, onlySchema);
    bind(st, 3, pattern);
    bind(st, 4, pattern);
  }

  private static void bind(PreparedStatement st, int index, String value) throws SQLException {
    if (value == null) {
      st.setNull(index, Types.VARCHAR);
    } else {
      st.setString(index, value);
    }
  }

  /** A view's comment is the word "VIEW", and an empty comment is none. */
  private static String comment(String comment) {
    return comment == null || comment.isBlank() || "VIEW".equals(comment) ? null : comment;
  }
}
