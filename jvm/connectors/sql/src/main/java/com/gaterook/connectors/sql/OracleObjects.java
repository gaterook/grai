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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Views, materialized views, standalone functions and procedures, triggers, sequences and types from Oracle's
 * {@code ALL_*} dictionary views, which show the objects the user may access; the schemas Oracle maintains are left
 * out, as in table listings. A routine's or a type's source comes from {@code ALL_SOURCE}, a view's query from
 * {@code ALL_VIEWS}. The routines of packages are not listed: packages are no kind of these tools.
 */
final class OracleObjects {

  /** Prepares a dictionary query with the call's remaining budget and cancellation ({@link OracleCatalog}). */
  @FunctionalInterface
  interface Prepare {
    PreparedStatement prepare(Connection c, String sql) throws SQLException;
  }

  private static final Map<Kind, String> TYPES = Map.of(Kind.VIEW, "VIEW", Kind.MATERIALIZED_VIEW,
      "MATERIALIZED VIEW", Kind.FUNCTION, "FUNCTION", Kind.PROCEDURE, "PROCEDURE", Kind.TRIGGER, "TRIGGER",
      Kind.SEQUENCE, "SEQUENCE", Kind.TYPE, "TYPE");
  /** Lines of {@code ALL_SOURCE} read for one object at most. */
  private static final int MAX_SOURCE_LINES = 100_000;

  private final Prepare prepare;

  OracleObjects(Prepare prepare) {
    this.prepare = prepare;
  }

  static String types(Set<Kind> kinds) {
    List<String> out = new ArrayList<>();
    for (Kind k : Kind.values()) {
      if (kinds.contains(k)) {
        out.add("'" + TYPES.get(k) + "'");
      }
    }
    return String.join(", ", out);
  }

  static String objectsSql(String types) {
    return "SELECT o.OWNER, o.OBJECT_NAME, o.OBJECT_TYPE, tc.COMMENTS, mc.COMMENTS, tr.TABLE_OWNER, tr.TABLE_NAME, "
        + "tr.TRIGGER_TYPE, tr.TRIGGERING_EVENT FROM ALL_OBJECTS o JOIN ALL_USERS u ON u.USERNAME = o.OWNER "
        + "LEFT JOIN ALL_TAB_COMMENTS tc ON o.OBJECT_TYPE = 'VIEW' AND tc.OWNER = o.OWNER "
        + "AND tc.TABLE_NAME = o.OBJECT_NAME "
        + "LEFT JOIN ALL_MVIEW_COMMENTS mc ON o.OBJECT_TYPE = 'MATERIALIZED VIEW' AND mc.OWNER = o.OWNER "
        + "AND mc.MVIEW_NAME = o.OBJECT_NAME "
        + "LEFT JOIN ALL_TRIGGERS tr ON o.OBJECT_TYPE = 'TRIGGER' AND tr.OWNER = o.OWNER "
        + "AND tr.TRIGGER_NAME = o.OBJECT_NAME "
        + "WHERE o.OBJECT_TYPE IN (" + types + ") AND o.SUBOBJECT_NAME IS NULL AND u.ORACLE_MAINTAINED = 'N' "
        + "AND (? IS NULL OR o.OWNER = ?) AND (? IS NULL OR o.OBJECT_NAME LIKE ?) ORDER BY 1, 2, 3";
  }

  static String argumentsSql(boolean one) {
    return "SELECT a.OWNER, a.OBJECT_NAME, a.POSITION, a.ARGUMENT_NAME, a.DATA_TYPE, a.IN_OUT FROM ALL_ARGUMENTS a "
        + "WHERE a.PACKAGE_NAME IS NULL AND a.DATA_LEVEL = 0 AND a.DATA_TYPE IS NOT NULL AND " + (one
        ? "a.OWNER = ? AND a.OBJECT_NAME = ?" : "a.OWNER IN (SELECT USERNAME FROM ALL_USERS WHERE "
        + "ORACLE_MAINTAINED = 'N') AND (? IS NULL OR a.OWNER = ?) AND (? IS NULL OR a.OBJECT_NAME LIKE ?)")
        + " ORDER BY a.OWNER, a.OBJECT_NAME, a.SEQUENCE";
  }

  // ── Listing ─────────────────────────────────────────────────────────────────────────────────────────────────

  SqlObjects.Listing list(Connection c, String onlySchema, String pattern, Set<Kind> kinds, Filter allowed,
      int limit) throws SQLException {
    String types = types(kinds);
    if (types.isEmpty()) {
      return new SqlObjects.Listing(List.of(), false);
    }
    Map<String, Signature> signatures = kinds.contains(Kind.FUNCTION) || kinds.contains(Kind.PROCEDURE)
        ? arguments(c, onlySchema, pattern, null) : Map.of();
    List<Entry> all = new ArrayList<>();
    boolean cut;
    try (PreparedStatement st = prepare.prepare(c, objectsSql(types))) {
      st.setString(1, onlySchema);
      st.setString(2, onlySchema);
      st.setString(3, pattern);
      st.setString(4, pattern);
      st.setMaxRows(PostgresCatalog.SCAN_LIMIT + 1);
      cut = PostgresObjects.scan(st, rs -> {
        Kind kind = kind(rs.getString(3));
        String owner = rs.getString(1);
        String name = rs.getString(2);
        Signature s = signatures.get(owner + "\u0000" + name);
        boolean routine = kind == Kind.FUNCTION || kind == Kind.PROCEDURE;
        return new Entry(kind, owner, name, routine ? signature(name, s) : null,
            kind == Kind.FUNCTION && s != null ? s.returns() : null, kind == Kind.TRIGGER ? rs.getString(6) : null,
            kind == Kind.TRIGGER ? rs.getString(7) : null, kind == Kind.TRIGGER ? timing(rs.getString(8),
            rs.getString(9)) : null, kind == Kind.MATERIALIZED_VIEW ? rs.getString(5) : rs.getString(4));
      }, allowed, all);
    }
    return SqlObjects.finish(all, limit, cut);
  }

  /** A routine's arguments in order and its return type, from {@code ALL_ARGUMENTS}. */
  private record Signature(List<String> arguments, String returns) {}

  private Map<String, Signature> arguments(Connection c, String onlySchema, String pattern, TableRef one)
      throws SQLException {
    Map<String, List<String>> arguments = new LinkedHashMap<>();
    Map<String, String> returns = new LinkedHashMap<>();
    try (PreparedStatement st = prepare.prepare(c, argumentsSql(one != null))) {
      if (one != null) {
        st.setString(1, one.schema());
        st.setString(2, one.name());
      } else {
        st.setString(1, onlySchema);
        st.setString(2, onlySchema);
        st.setString(3, pattern);
        st.setString(4, pattern);
      }
      st.setMaxRows(100_001);
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          String key = rs.getString(1) + "\u0000" + rs.getString(2);
          List<String> list = arguments.computeIfAbsent(key, k -> new ArrayList<>());
          if (rs.getInt(3) == 0 && rs.getString(4) == null) {
            returns.put(key, rs.getString(5));
          } else {
            list.add((rs.getString(4) == null ? "" : IdentifierRules.quoteIfNeeded(rs.getString(4), SqlSyntax.ORACLE)
                + " ") + (rs.getString(6) == null ? "" : rs.getString(6) + " ") + rs.getString(5));
          }
        }
      }
    }
    Map<String, Signature> out = new LinkedHashMap<>();
    arguments.forEach((key, list) -> out.put(key, new Signature(List.copyOf(list), returns.get(key))));
    return out;
  }

  private static String signature(String name, Signature s) {
    return IdentifierRules.quoteIfNeeded(name, SqlSyntax.ORACLE) + "(" + (s == null ? ""
        : String.join(", ", s.arguments())) + ")";
  }

  // ── Description ─────────────────────────────────────────────────────────────────────────────────────────────

  List<Description> describe(Connection c, TableRef name, Kind kind, int maxChars) throws SQLException {
    String types = types(kind == null ? Set.of(Kind.values()) : Set.of(kind));
    record Found(Kind kind, String owner, String name, String comment, String tableOwner, String table,
        String timing) {}
    List<Found> found = new ArrayList<>();
    try (PreparedStatement st = prepare.prepare(c, objectsSql(types).replace(
        "AND (? IS NULL OR o.OWNER = ?) AND (? IS NULL OR o.OBJECT_NAME LIKE ?)", "AND o.OWNER = ? "
            + "AND o.OBJECT_NAME = ?"))) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      st.setMaxRows(SqlObjects.MAX_DESCRIBED);
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          Kind k = kind(rs.getString(3));
          found.add(new Found(k, rs.getString(1), rs.getString(2), k == Kind.MATERIALIZED_VIEW ? rs.getString(5)
              : rs.getString(4), k == Kind.TRIGGER ? rs.getString(6) : null, k == Kind.TRIGGER ? rs.getString(7)
              : null, k == Kind.TRIGGER ? timing(rs.getString(8), rs.getString(9)) : null));
        }
      }
    }
    List<Description> out = new ArrayList<>();
    for (Found f : found) {
      TableRef ref = new TableRef(f.owner(), f.name());
      switch (f.kind()) {
        case VIEW -> out.add(new Description(Kind.VIEW, f.owner(), f.name(), null, null, null, null, null, null,
            null, f.comment(), longText(c, "SELECT TEXT FROM ALL_VIEWS WHERE OWNER = ? AND VIEW_NAME = ?", ref,
            maxChars), null));
        case MATERIALIZED_VIEW -> {
          ObjectNode p = JsonNodeFactory.instance.objectNode();
          try (PreparedStatement st = prepare.prepare(c, "SELECT REFRESH_MODE, REFRESH_METHOD, BUILD_MODE, STALENESS "
              + "FROM ALL_MVIEWS WHERE OWNER = ? AND MVIEW_NAME = ?")) {
            st.setString(1, f.owner());
            st.setString(2, f.name());
            try (ResultSet rs = st.executeQuery()) {
              if (rs.next()) {
                p.put("refreshMode", rs.getString(1)).put("refreshMethod", rs.getString(2))
                    .put("buildMode", rs.getString(3)).put("staleness", rs.getString(4));
              }
            }
          }
          out.add(new Description(Kind.MATERIALIZED_VIEW, f.owner(), f.name(), null, null, null, null, null, null, p,
              f.comment(), longText(c, "SELECT QUERY FROM ALL_MVIEWS WHERE OWNER = ? AND MVIEW_NAME = ?", ref,
              maxChars), null));
        }
        case FUNCTION, PROCEDURE -> {
          Signature s = arguments(c, null, null, ref).get(f.owner() + "\u0000" + f.name());
          SqlBounds.Text source = source(c, ref, f.kind() == Kind.FUNCTION ? "FUNCTION" : "PROCEDURE", maxChars);
          out.add(new Description(f.kind(), f.owner(), f.name(), signature(f.name(), s), f.kind() == Kind.FUNCTION
              && s != null ? s.returns() : null, "PL/SQL", null, null, null, null, null, source, source == null
              ? "Oracle shows a routine's source only to its owner and to users who may execute it." : null));
        }
        case TRIGGER -> out.add(new Description(Kind.TRIGGER, f.owner(), f.name(), null, null, "PL/SQL",
            f.tableOwner(), f.table(), f.timing(), null, null, source(c, ref, "TRIGGER", maxChars), null));
        case TYPE -> out.add(new Description(Kind.TYPE, f.owner(), f.name(), null, null, null, null, null, null,
            null, null, source(c, ref, "TYPE", maxChars), null));
        case SEQUENCE -> out.add(new Description(Kind.SEQUENCE, f.owner(), f.name(), null, null, null, null, null,
            null, sequence(c, ref), null, null, null));
      }
    }
    return out;
  }

  /** The lines of {@code ALL_SOURCE} for one object, up to {@code maxChars}; {@code null} when it shows none. */
  private SqlBounds.Text source(Connection c, TableRef ref, String type, int maxChars) throws SQLException {
    StringBuilder text = new StringBuilder();
    boolean any = false;
    boolean cut = false;
    try (PreparedStatement st = prepare.prepare(c, "SELECT TEXT FROM ALL_SOURCE WHERE OWNER = ? AND NAME = ? "
        + "AND TYPE = ? ORDER BY LINE")) {
      st.setString(1, ref.schema());
      st.setString(2, ref.name());
      st.setString(3, type);
      st.setMaxRows(MAX_SOURCE_LINES + 1);
      try (ResultSet rs = st.executeQuery()) {
        int lines = 0;
        while (rs.next()) {
          any = true;
          if (++lines > MAX_SOURCE_LINES || text.length() > maxChars) {
            cut = true;
            break;
          }
          String line = rs.getString(1);
          text.append(line == null ? "" : line);
          if (line != null && !line.endsWith("\n")) {
            text.append('\n');
          }
        }
      }
    }
    if (!any) {
      return null;
    }
    String all = text.toString();
    return new SqlBounds.Text(SqlBounds.cutAt(all, maxChars), cut || all.length() > maxChars);
  }

  /** A LONG column of one dictionary row, through its stream: Oracle can't return its length cheaply. */
  private SqlBounds.Text longText(Connection c, String sql, TableRef ref, int maxChars) throws SQLException {
    try (PreparedStatement st = prepare.prepare(c, sql)) {
      st.setString(1, ref.schema());
      st.setString(2, ref.name());
      try (ResultSet rs = st.executeQuery()) {
        return rs.next() ? SqlBounds.read(rs, 1, maxChars) : null;
      }
    }
  }

  private ObjectNode sequence(Connection c, TableRef ref) throws SQLException {
    ObjectNode p = JsonNodeFactory.instance.objectNode();
    try (PreparedStatement st = prepare.prepare(c, "SELECT TO_CHAR(MIN_VALUE), TO_CHAR(MAX_VALUE), "
        + "TO_CHAR(INCREMENT_BY), CYCLE_FLAG, ORDER_FLAG, CACHE_SIZE FROM ALL_SEQUENCES WHERE SEQUENCE_OWNER = ? "
        + "AND SEQUENCE_NAME = ?")) {
      st.setString(1, ref.schema());
      st.setString(2, ref.name());
      try (ResultSet rs = st.executeQuery()) {
        if (rs.next()) {
          p.set("minimum", SqlObjects.value(rs.getString(1)));
          p.set("maximum", SqlObjects.value(rs.getString(2)));
          p.set("increment", SqlObjects.value(rs.getString(3)));
          p.put("cycle", SqlObjects.yes(rs.getString(4)));
          p.put("ordered", SqlObjects.yes(rs.getString(5)));
          p.set("cache", SqlObjects.value(rs.getString(6)));
        }
      }
    }
    return p;
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  private static Kind kind(String type) {
    return switch (type == null ? "" : type) {
      case "MATERIALIZED VIEW" -> Kind.MATERIALIZED_VIEW;
      case "FUNCTION" -> Kind.FUNCTION;
      case "PROCEDURE" -> Kind.PROCEDURE;
      case "TRIGGER" -> Kind.TRIGGER;
      case "SEQUENCE" -> Kind.SEQUENCE;
      case "TYPE" -> Kind.TYPE;
      default -> Kind.VIEW;
    };
  }

  /** {@code BEFORE EACH ROW} and {@code INSERT OR UPDATE} as {@code BEFORE INSERT OR UPDATE FOR EACH ROW}. */
  static String timing(String type, String event) {
    if (type == null) {
      return event;
    }
    String when = type.startsWith("INSTEAD OF") ? "INSTEAD OF" : type.split(" ")[0];
    String level = type.contains("EACH ROW") || type.startsWith("INSTEAD OF") ? " FOR EACH ROW"
        : type.endsWith("STATEMENT") ? " FOR EACH STATEMENT" : "";
    return when + (event == null ? "" : " " + event.strip()) + level;
  }
}
