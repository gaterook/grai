package com.gaterook.connectors.sql;

import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import com.gaterook.connectors.sql.SqlObjects.Description;
import com.gaterook.connectors.sql.SqlObjects.Entry;
import com.gaterook.connectors.sql.SqlObjects.Filter;
import com.gaterook.connectors.sql.SqlObjects.Kind;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Views, routines, DML triggers, sequences and user-defined types of the call's database from SQL Server's
 * {@code sys} catalog, which shows a user only the objects it has some permission on; a module's source
 * ({@code OBJECT_DEFINITION}) needs {@code VIEW DEFINITION} and is never shown for an encrypted one. An indexed view
 * is a view here: SQL Server has no materialized views of their own.
 */
final class SqlServerObjects {

  /** {@code sys.objects} types of each kind: views, scalar, table-valued and CLR functions, procedures, triggers. */
  private static final Map<Kind, List<String>> TYPES = Map.of(Kind.VIEW, List.of("V"),
      Kind.FUNCTION, List.of("FN", "IF", "TF", "FS", "FT"), Kind.PROCEDURE, List.of("P", "PC"),
      Kind.TRIGGER, List.of("TR"), Kind.SEQUENCE, List.of("SO"));
  private static final String FROM = " FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id "
      + "LEFT JOIN sys.extended_properties ep ON ep.class = 1 AND ep.major_id = o.object_id AND ep.minor_id = 0 "
      + "AND ep.name = 'MS_Description'";
  private static final String FIELDS = "o.object_id, s.name, o.name, o.type, CONVERT(nvarchar(4000), ep.value), "
      + "OBJECT_SCHEMA_NAME(o.parent_object_id), OBJECT_NAME(o.parent_object_id), "
      + "CASE WHEN o.type = 'TR' THEN OBJECTPROPERTY(o.object_id, 'ExecIsInsteadOfTrigger') END, "
      + "CASE WHEN o.type = 'TR' THEN OBJECTPROPERTY(o.object_id, 'ExecIsInsertTrigger') END, "
      + "CASE WHEN o.type = 'TR' THEN OBJECTPROPERTY(o.object_id, 'ExecIsUpdateTrigger') END, "
      + "CASE WHEN o.type = 'TR' THEN OBJECTPROPERTY(o.object_id, 'ExecIsDeleteTrigger') END";

  private SqlServerObjects() {}

  static String missing(Kind kind) {
    return kind == Kind.MATERIALIZED_VIEW ? "SQL Server has no materialized views: an indexed view is listed with "
        + "the views." : null;
  }

  static String types(Set<Kind> kinds) {
    List<String> out = new ArrayList<>();
    for (Kind k : Kind.values()) {
      if (kinds.contains(k) && TYPES.containsKey(k)) {
        TYPES.get(k).forEach(t -> out.add("'" + t + "'"));
      }
    }
    return String.join(", ", out);
  }

  static String objectsSql(String types) {
    return "SELECT TOP (" + (SqlServerCatalog.SCAN_LIMIT + 1) + ") " + FIELDS + FROM + " WHERE o.is_ms_shipped = 0 "
        + "AND o.type IN (" + types + ") AND (? IS NULL OR s.name = ?) AND (? IS NULL OR o.name LIKE ?) "
        + "ORDER BY s.name, o.name";
  }

  // ── Listing ─────────────────────────────────────────────────────────────────────────────────────────────────

  static SqlObjects.Listing list(Connection c, String onlySchema, String pattern, Set<Kind> kinds, Filter allowed,
      int limit) throws SQLException {
    List<Entry> all = new ArrayList<>();
    boolean cut = false;
    String types = types(kinds);
    if (!types.isEmpty()) {
      Map<Integer, List<String>> parameters = kinds.contains(Kind.FUNCTION) || kinds.contains(Kind.PROCEDURE)
          ? parameters(c, onlySchema, pattern, null) : Map.of();
      Map<Integer, String> returns = new HashMap<>();
      parameters.forEach((id, list) -> {
        if (!list.isEmpty() && list.getFirst().startsWith("\u0000")) {
          returns.put(id, list.getFirst().substring(1));
        }
      });
      try (PreparedStatement st = c.prepareStatement(objectsSql(types))) {
        st.setString(1, onlySchema);
        st.setString(2, onlySchema);
        st.setString(3, pattern);
        st.setString(4, pattern);
        cut = PostgresObjects.scan(st, rs -> {
          Kind kind = kind(rs.getString(4));
          int id = rs.getInt(1);
          String signature = kind == Kind.FUNCTION || kind == Kind.PROCEDURE ? signature(rs.getString(3),
              parameters.getOrDefault(id, List.of())) : null;
          String returnType = kind == Kind.FUNCTION ? returns.getOrDefault(id, "TABLE") : null;
          return new Entry(kind, rs.getString(2), rs.getString(3), signature, returnType,
              kind == Kind.TRIGGER ? rs.getString(6) : null, kind == Kind.TRIGGER ? rs.getString(7) : null,
              kind == Kind.TRIGGER ? timing(rs.getInt(8), rs.getInt(9), rs.getInt(10), rs.getInt(11)) : null,
              rs.getString(5));
        }, allowed, all);
      }
    }
    if (kinds.contains(Kind.TYPE)) {
      try (PreparedStatement st = c.prepareStatement("SELECT TOP (" + (SqlServerCatalog.SCAN_LIMIT + 1) + ") "
          + "s.name, t.name, t.is_table_type FROM sys.types t JOIN sys.schemas s ON s.schema_id = t.schema_id "
          + "WHERE t.is_user_defined = 1 AND (? IS NULL OR s.name = ?) AND (? IS NULL OR t.name LIKE ?) "
          + "ORDER BY s.name, t.name")) {
        st.setString(1, onlySchema);
        st.setString(2, onlySchema);
        st.setString(3, pattern);
        st.setString(4, pattern);
        cut |= PostgresObjects.scan(st, rs -> new Entry(Kind.TYPE, rs.getString(1), rs.getString(2), null, null,
            null, null, null, null), allowed, all);
      }
    }
    return SqlObjects.finish(all, limit, cut);
  }

  /**
   * The parameters of the routines that match, by object id, in order: the return value of a scalar function first,
   * marked with a leading NUL ({@code parameter_id} 0).
   */
  private static Map<Integer, List<String>> parameters(Connection c, String onlySchema, String pattern,
      Integer objectId) throws SQLException {
    Map<Integer, List<String>> out = new LinkedHashMap<>();
    String where = objectId != null ? "p.object_id = ?" : "p.object_id IN (SELECT o.object_id FROM sys.objects o "
        + "JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.is_ms_shipped = 0 AND o.type IN ("
        + types(Set.of(Kind.FUNCTION, Kind.PROCEDURE)) + ") AND (? IS NULL OR s.name = ?) AND (? IS NULL OR o.name "
        + "LIKE ?))";
    try (PreparedStatement st = c.prepareStatement("SELECT TOP (100001) p.object_id, p.parameter_id, p.name, t.name, "
        + "p.max_length, p.precision, p.scale, p.is_output FROM sys.parameters p JOIN sys.types t "
        + "ON t.user_type_id = p.user_type_id WHERE " + where + " ORDER BY p.object_id, p.parameter_id")) {
      if (objectId != null) {
        st.setInt(1, objectId);
      } else {
        st.setString(1, onlySchema);
        st.setString(2, onlySchema);
        st.setString(3, pattern);
        st.setString(4, pattern);
      }
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          String type = SqlServerCatalog.columnType(rs.getString(4), rs.getInt(5), rs.getInt(6), rs.getInt(7));
          String text = rs.getInt(2) == 0 ? "\u0000" + type : rs.getString(3) + " " + type
              + (rs.getBoolean(8) ? " OUTPUT" : "");
          out.computeIfAbsent(rs.getInt(1), k -> new ArrayList<>()).add(text);
        }
      }
    }
    return out;
  }

  private static String signature(String name, List<String> parameters) {
    List<String> arguments = parameters.stream().filter(p -> !p.startsWith("\u0000")).toList();
    return SqlServerCatalog.quote(name) + "(" + String.join(", ", arguments) + ")";
  }

  // ── Description ─────────────────────────────────────────────────────────────────────────────────────────────

  static List<Description> describe(Connection c, TableRef name, Kind kind, int maxChars) throws SQLException {
    Set<Kind> kinds = kind == null ? Set.of(Kind.values()) : Set.of(kind);
    List<Description> out = new ArrayList<>();
    String types = types(kinds);
    if (!types.isEmpty()) {
      record Found(int id, Kind kind, String schema, String name, String comment, String tableSchema, String table,
          String timing, SqlBounds.Text definition) {}
      List<Found> found = new ArrayList<>();
      try (PreparedStatement st = c.prepareStatement("SELECT TOP (" + (SqlObjects.MAX_DESCRIBED + 1) + ") " + FIELDS
          + ", OBJECT_DEFINITION(o.object_id)" + FROM + " WHERE o.is_ms_shipped = 0 AND o.type IN (" + types + ") "
          + "AND s.name = ? AND o.name = ? ORDER BY o.type")) {
        st.setString(1, name.schema());
        st.setString(2, name.name());
        try (ResultSet rs = st.executeQuery()) {
          while (rs.next()) {
            Kind k = kind(rs.getString(4));
            found.add(new Found(rs.getInt(1), k, rs.getString(2), rs.getString(3), rs.getString(5),
                k == Kind.TRIGGER ? rs.getString(6) : null, k == Kind.TRIGGER ? rs.getString(7) : null,
                k == Kind.TRIGGER ? timing(rs.getInt(8), rs.getInt(9), rs.getInt(10), rs.getInt(11)) : null,
                SqlBounds.read(rs, 12, maxChars)));
          }
        }
      }
      for (Found f : found) {
        String signature = null;
        String returns = null;
        ObjectNode parameters = null;
        if (f.kind() == Kind.FUNCTION || f.kind() == Kind.PROCEDURE) {
          List<String> list = parameters(c, null, null, f.id()).getOrDefault(f.id(), List.of());
          signature = signature(f.name(), list);
          if (f.kind() == Kind.FUNCTION) {
            returns = !list.isEmpty() && list.getFirst().startsWith("\u0000") ? list.getFirst().substring(1)
                : "TABLE";
          }
        } else if (f.kind() == Kind.SEQUENCE) {
          parameters = sequence(c, f.id());
        }
        out.add(new Description(f.kind(), f.schema(), f.name(), signature, returns, null, f.tableSchema(),
            f.table(), f.timing(), parameters, f.comment(), f.definition(), f.definition() == null
            && f.kind() != Kind.SEQUENCE ? "SQL Server shows a module's source only to users with VIEW DEFINITION, "
            + "and never an encrypted one's." : null));
      }
    }
    if (kinds.contains(Kind.TYPE)) {
      describeTypes(c, name, out);
    }
    return out;
  }

  private static ObjectNode sequence(Connection c, int id) throws SQLException {
    ObjectNode p = JsonNodeFactory.instance.objectNode();
    try (PreparedStatement st = c.prepareStatement("SELECT TYPE_NAME(sq.user_type_id), "
        + "CONVERT(nvarchar(64), sq.start_value), CONVERT(nvarchar(64), sq.increment), "
        + "CONVERT(nvarchar(64), sq.minimum_value), CONVERT(nvarchar(64), sq.maximum_value), sq.is_cycling, "
        + "sq.is_cached, sq.cache_size FROM sys.sequences sq WHERE sq.object_id = ?")) {
      st.setInt(1, id);
      try (ResultSet rs = st.executeQuery()) {
        if (rs.next()) {
          p.put("type", rs.getString(1));
          p.set("start", SqlObjects.value(rs.getString(2)));
          p.set("increment", SqlObjects.value(rs.getString(3)));
          p.set("minimum", SqlObjects.value(rs.getString(4)));
          p.set("maximum", SqlObjects.value(rs.getString(5)));
          p.put("cycle", rs.getBoolean(6));
          boolean cached = rs.getBoolean(7);
          int cache = rs.getInt(8);
          boolean defaultCache = rs.wasNull();
          p.set("cache", !cached ? JsonNodeFactory.instance.numberNode(0) : defaultCache
              ? JsonNodeFactory.instance.stringNode("default") : JsonNodeFactory.instance.numberNode(cache));
        }
      }
    }
    return p;
  }

  private static void describeTypes(Connection c, TableRef name, List<Description> out) throws SQLException {
    record Found(int id, String schema, String name, boolean table, String base, boolean nullable) {}
    List<Found> found = new ArrayList<>();
    try (PreparedStatement st = c.prepareStatement("SELECT t.user_type_id, s.name, t.name, t.is_table_type, "
        + "bt.name, t.max_length, t.precision, t.scale, t.is_nullable FROM sys.types t JOIN sys.schemas s "
        + "ON s.schema_id = t.schema_id LEFT JOIN sys.types bt ON bt.user_type_id = t.system_type_id "
        + "WHERE t.is_user_defined = 1 AND s.name = ? AND t.name = ?")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          String base = rs.getBoolean(4) || rs.getString(5) == null ? null
              : SqlServerCatalog.columnType(rs.getString(5), rs.getInt(6), rs.getInt(7), rs.getInt(8));
          found.add(new Found(rs.getInt(1), rs.getString(2), rs.getString(3), rs.getBoolean(4), base,
              rs.getBoolean(9)));
        }
      }
    }
    for (Found t : found) {
      String qualified = SqlServerCatalog.quote(t.schema()) + "." + SqlServerCatalog.quote(t.name());
      String definition;
      if (t.table()) {
        List<String> columns = new ArrayList<>();
        try (PreparedStatement st = c.prepareStatement("SELECT c.name, ty.name, c.max_length, c.precision, c.scale, "
            + "c.is_nullable FROM sys.table_types tt JOIN sys.columns c ON c.object_id = tt.type_table_object_id "
            + "JOIN sys.types ty ON ty.user_type_id = c.user_type_id WHERE tt.user_type_id = ? ORDER BY c.column_id")) {
          st.setInt(1, t.id());
          try (ResultSet rs = st.executeQuery()) {
            while (rs.next()) {
              columns.add(SqlServerCatalog.quote(rs.getString(1)) + " " + SqlServerCatalog.columnType(rs.getString(2),
                  rs.getInt(3), rs.getInt(4), rs.getInt(5)) + (rs.getBoolean(6) ? " NULL" : " NOT NULL"));
            }
          }
        }
        definition = "CREATE TYPE " + qualified + " AS TABLE (" + String.join(", ", columns) + ")";
      } else {
        definition = "CREATE TYPE " + qualified + " FROM " + t.base() + (t.nullable() ? " NULL" : " NOT NULL");
      }
      ObjectNode p = JsonNodeFactory.instance.objectNode().put("form", t.table() ? "table" : "alias");
      out.add(new Description(Kind.TYPE, t.schema(), t.name(), null, null, null, null, null, null, p, null,
          new SqlBounds.Text(definition, false), null));
    }
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static Kind kind(String type) {
    return switch (type == null ? "" : type.strip()) {
      case "V" -> Kind.VIEW;
      case "P", "PC" -> Kind.PROCEDURE;
      case "TR" -> Kind.TRIGGER;
      case "SO" -> Kind.SEQUENCE;
      default -> Kind.FUNCTION;
    };
  }

  /** {@code AFTER INSERT, UPDATE}, from the trigger's object properties. */
  static String timing(int insteadOf, int insert, int update, int delete) {
    List<String> events = new ArrayList<>();
    if (insert == 1) {
      events.add("INSERT");
    }
    if (update == 1) {
      events.add("UPDATE");
    }
    if (delete == 1) {
      events.add("DELETE");
    }
    return (insteadOf == 1 ? "INSTEAD OF " : "AFTER ") + String.join(", ", events);
  }
}
