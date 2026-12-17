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
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Views, materialized views, sequences, routines, triggers and types of PostgreSQL and CockroachDB from
 * {@code pg_catalog}, with every name bound. Objects of PostgreSQL's and CockroachDB's own schemas, and those an
 * extension owns (PostGIS's functions), are left out, as are the sequences of identity columns. Privileges are checked
 * outside a {@code MATERIALIZED} step, as for tables ({@link PostgresCatalog}): views with {@code SELECT}, sequences
 * with {@code USAGE} or {@code SELECT}, routines with {@code EXECUTE}, triggers on tables with {@code SELECT}, types
 * with {@code USAGE}.
 */
final class PostgresObjects {

  private static final String SCHEMAS = PostgresCatalog.NOT_DATA + " AND n.nspname NOT LIKE 'pg\\_%' "
      + "AND has_schema_privilege(n.oid, 'USAGE')";
  private static final String NOT_EXTENSION = "NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = "
      + "'%s'::regclass AND d.objid = %s AND d.deptype IN (%s))";
  private static final String COMPOSITE = "(ty.typtype IN ('e', 'd', 'r') OR (ty.typtype = 'c' AND EXISTS (SELECT 1 "
      + "FROM pg_class r WHERE r.oid = ty.typrelid AND r.relkind = 'c')))";

  private PostgresObjects() {}

  // ── Listing ─────────────────────────────────────────────────────────────────────────────────────────────────

  static SqlObjects.Listing list(Connection c, String onlySchema, String pattern, Set<Kind> kinds, Filter allowed,
      int limit) throws SQLException {
    List<Entry> all = new ArrayList<>();
    boolean cut = false;
    String relkinds = relkinds(kinds);
    if (!relkinds.isEmpty()) {
      cut |= relations(c, relkinds, onlySchema, pattern, allowed, all);
    }
    String prokinds = prokinds(kinds);
    if (!prokinds.isEmpty()) {
      cut |= routines(c, prokinds, onlySchema, pattern, allowed, all);
    }
    if (kinds.contains(Kind.TRIGGER)) {
      cut |= triggers(c, onlySchema, pattern, allowed, all);
    }
    if (kinds.contains(Kind.TYPE)) {
      cut |= types(c, onlySchema, pattern, allowed, all);
    }
    return SqlObjects.finish(all, limit, cut);
  }

  /** The relkinds of the kinds asked for: views, materialized views, sequences. */
  static String relkinds(Set<Kind> kinds) {
    List<String> out = new ArrayList<>();
    if (kinds.contains(Kind.VIEW)) {
      out.add("'v'");
    }
    if (kinds.contains(Kind.MATERIALIZED_VIEW)) {
      out.add("'m'");
    }
    if (kinds.contains(Kind.SEQUENCE)) {
      out.add("'S'");
    }
    return String.join(", ", out);
  }

  /** The prokinds of the kinds asked for: functions with aggregates and window functions, procedures. */
  static String prokinds(Set<Kind> kinds) {
    List<String> out = new ArrayList<>();
    if (kinds.contains(Kind.FUNCTION)) {
      out.addAll(List.of("'f'", "'a'", "'w'"));
    }
    if (kinds.contains(Kind.PROCEDURE)) {
      out.add("'p'");
    }
    return String.join(", ", out);
  }

  static String relationsSql(String relkinds) {
    return "WITH o AS MATERIALIZED (SELECT c.oid, n.nspname, c.relname, c.relkind FROM pg_class c "
        + "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN (" + relkinds + ") AND " + SCHEMAS
        + " AND " + NOT_EXTENSION.formatted("pg_class", "c.oid", "'e', 'i'")
        + " AND (?::text IS NULL OR n.nspname = ?) AND (?::text IS NULL OR c.relname LIKE ?)) "
        + "SELECT nspname, relname, relkind, obj_description(oid, 'pg_class') FROM o WHERE CASE WHEN relkind = 'S' "
        + "THEN has_sequence_privilege(oid, 'USAGE, SELECT') ELSE has_table_privilege(oid, 'SELECT') END "
        + "ORDER BY 1, 2 LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  private static boolean relations(Connection c, String relkinds, String onlySchema, String pattern, Filter allowed,
      List<Entry> out) throws SQLException {
    try (PreparedStatement st = c.prepareStatement(relationsSql(relkinds))) {
      bindFilters(st, onlySchema, pattern);
      return scan(st, rs -> {
        Kind kind = relkind(rs.getString(3));
        return new Entry(kind, rs.getString(1), rs.getString(2), null, null, null, null, null, rs.getString(4));
      }, allowed, out);
    }
  }

  static String routinesSql(String prokinds) {
    return "WITH f AS MATERIALIZED (SELECT p.oid, n.nspname, p.proname, p.prokind FROM pg_proc p "
        + "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.prokind IN (" + prokinds + ") AND " + SCHEMAS
        + " AND " + NOT_EXTENSION.formatted("pg_proc", "p.oid", "'e'")
        + " AND (?::text IS NULL OR n.nspname = ?) AND (?::text IS NULL OR p.proname LIKE ?)) "
        + "SELECT nspname, proname, prokind, pg_get_function_identity_arguments(oid), pg_get_function_result(oid), "
        + "obj_description(oid, 'pg_proc') FROM f WHERE has_function_privilege(oid, 'EXECUTE') ORDER BY 1, 2, 4 "
        + "LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  private static boolean routines(Connection c, String prokinds, String onlySchema, String pattern, Filter allowed,
      List<Entry> out) throws SQLException {
    try (PreparedStatement st = c.prepareStatement(routinesSql(prokinds))) {
      bindFilters(st, onlySchema, pattern);
      return scan(st, rs -> {
        Kind kind = "p".equals(rs.getString(3)) ? Kind.PROCEDURE : Kind.FUNCTION;
        String name = rs.getString(2);
        return new Entry(kind, rs.getString(1), name, signature(name, rs.getString(4)),
            kind == Kind.PROCEDURE ? null : rs.getString(5), null, null, null, rs.getString(6));
      }, allowed, out);
    }
  }

  static String triggersSql() {
    return "WITH t AS MATERIALIZED (SELECT t.oid, n.nspname, t.tgname, c.relname, c.oid AS reloid, t.tgtype "
        + "FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
        + "WHERE NOT t.tgisinternal AND " + SCHEMAS
        + " AND (?::text IS NULL OR n.nspname = ?) AND (?::text IS NULL OR t.tgname LIKE ?)) "
        + "SELECT nspname, tgname, relname, tgtype, obj_description(oid, 'pg_trigger') FROM t "
        + "WHERE has_table_privilege(reloid, 'SELECT') ORDER BY 1, 2, 3 LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  private static boolean triggers(Connection c, String onlySchema, String pattern, Filter allowed, List<Entry> out)
      throws SQLException {
    try (PreparedStatement st = c.prepareStatement(triggersSql())) {
      bindFilters(st, onlySchema, pattern);
      return scan(st, rs -> new Entry(Kind.TRIGGER, rs.getString(1), rs.getString(2), null, null, rs.getString(1),
          rs.getString(3), timing(rs.getInt(4)), rs.getString(5)), allowed, out);
    }
  }

  static String typesSql() {
    return "WITH t AS MATERIALIZED (SELECT ty.oid, n.nspname, ty.typname, ty.typtype FROM pg_type ty "
        + "JOIN pg_namespace n ON n.oid = ty.typnamespace WHERE " + COMPOSITE + " AND " + SCHEMAS
        + " AND " + NOT_EXTENSION.formatted("pg_type", "ty.oid", "'e'")
        + " AND (?::text IS NULL OR n.nspname = ?) AND (?::text IS NULL OR ty.typname LIKE ?)) "
        + "SELECT nspname, typname, typtype, obj_description(oid, 'pg_type') FROM t "
        + "WHERE has_type_privilege(oid, 'USAGE') ORDER BY 1, 2 LIMIT " + (PostgresCatalog.SCAN_LIMIT + 1);
  }

  private static boolean types(Connection c, String onlySchema, String pattern, Filter allowed, List<Entry> out)
      throws SQLException {
    try (PreparedStatement st = c.prepareStatement(typesSql())) {
      bindFilters(st, onlySchema, pattern);
      return scan(st, rs -> new Entry(Kind.TYPE, rs.getString(1), rs.getString(2), null, null, null, null, null,
          rs.getString(4)), allowed, out);
    }
  }

  // ── Description ─────────────────────────────────────────────────────────────────────────────────────────────

  static List<Description> describe(Connection c, TableRef name, Kind kind, int maxChars) throws SQLException {
    List<Description> out = new ArrayList<>();
    Set<Kind> kinds = kind == null ? Set.of(Kind.values()) : Set.of(kind);
    String relkinds = relkinds(kinds);
    if (!relkinds.isEmpty()) {
      describeRelations(c, name, relkinds, maxChars, out);
    }
    String prokinds = prokinds(kinds);
    if (!prokinds.isEmpty()) {
      describeRoutines(c, name, prokinds, maxChars, out);
    }
    if (kinds.contains(Kind.TRIGGER)) {
      describeTriggers(c, name, maxChars, out);
    }
    if (kinds.contains(Kind.TYPE)) {
      describeTypes(c, name, out);
    }
    return out;
  }

  private static void describeRelations(Connection c, TableRef name, String relkinds, int maxChars,
      List<Description> out) throws SQLException {
    List<Integer> sequences = new ArrayList<>();
    try (PreparedStatement st = c.prepareStatement("WITH o AS MATERIALIZED (SELECT c.oid, n.nspname, c.relname, "
        + "c.relkind, c.relispopulated FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE "
        + "n.nspname = ? AND c.relname = ? AND c.relkind IN (" + relkinds + ") AND n.nspname NOT IN "
        + "('crdb_internal', 'pg_extension') AND has_schema_privilege(n.oid, 'USAGE')) "
        + "SELECT oid, nspname, relname, relkind, relispopulated, obj_description(oid, 'pg_class'), CASE WHEN "
        + "relkind IN ('v', 'm') THEN pg_get_viewdef(oid, true) END FROM o WHERE CASE WHEN relkind = 'S' THEN "
        + "has_sequence_privilege(oid, 'USAGE, SELECT') ELSE has_table_privilege(oid, 'SELECT') END")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next() && out.size() < SqlObjects.MAX_DESCRIBED) {
          Kind kind = relkind(rs.getString(4));
          ObjectNode parameters = JsonNodeFactory.instance.objectNode();
          boolean populated = rs.getBoolean(5);
          if (kind == Kind.MATERIALIZED_VIEW && !rs.wasNull()) {
            // CockroachDB leaves relispopulated NULL.
            parameters.put("populated", populated);
          }
          if (kind == Kind.SEQUENCE) {
            sequences.add(out.size());
          }
          out.add(new Description(kind, rs.getString(2), rs.getString(3), null, null, null, null, null, null,
              parameters, rs.getString(6), kind == Kind.SEQUENCE ? null : SqlBounds.read(rs, 7, maxChars), null));
        }
      }
    }
    for (int i : sequences) {
      Description d = out.get(i);
      out.set(i, new Description(d.kind(), d.schema(), d.name(), null, null, null, null, null, null,
          sequence(c, d.schema(), d.name()), d.comment(), null, null));
    }
  }

  /** {@code information_schema.sequences}: what PostgreSQL and CockroachDB both have. */
  private static ObjectNode sequence(Connection c, String schema, String name) throws SQLException {
    ObjectNode p = JsonNodeFactory.instance.objectNode();
    try (PreparedStatement st = c.prepareStatement("SELECT data_type, start_value, increment, minimum_value, "
        + "maximum_value, cycle_option FROM information_schema.sequences WHERE sequence_schema = ? "
        + "AND sequence_name = ?")) {
      st.setString(1, schema);
      st.setString(2, name);
      try (ResultSet rs = st.executeQuery()) {
        if (rs.next()) {
          p.put("type", rs.getString(1));
          p.set("start", SqlObjects.value(rs.getString(2)));
          p.set("increment", SqlObjects.value(rs.getString(3)));
          p.set("minimum", SqlObjects.value(rs.getString(4)));
          p.set("maximum", SqlObjects.value(rs.getString(5)));
          p.put("cycle", SqlObjects.yes(rs.getString(6)));
        }
      }
    }
    return p;
  }

  private static void describeRoutines(Connection c, TableRef name, String prokinds, int maxChars,
      List<Description> out) throws SQLException {
    try (PreparedStatement st = c.prepareStatement("WITH f AS MATERIALIZED (SELECT p.oid, n.nspname, p.proname, "
        + "p.prokind, p.prolang FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = ? "
        + "AND p.proname = ? AND p.prokind IN (" + prokinds + ") AND has_schema_privilege(n.oid, 'USAGE')) "
        + "SELECT nspname, proname, prokind, pg_get_function_identity_arguments(oid), pg_get_function_result(oid), "
        + "(SELECT l.lanname FROM pg_language l WHERE l.oid = f.prolang), obj_description(oid, 'pg_proc'), "
        + "CASE WHEN prokind <> 'a' THEN pg_get_functiondef(oid) END FROM f "
        + "WHERE has_function_privilege(oid, 'EXECUTE') ORDER BY 4 LIMIT " + (SqlObjects.MAX_DESCRIBED + 1))) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next() && out.size() < SqlObjects.MAX_DESCRIBED) {
          String prokind = rs.getString(3);
          Kind kind = "p".equals(prokind) ? Kind.PROCEDURE : Kind.FUNCTION;
          out.add(new Description(kind, rs.getString(1), rs.getString(2), signature(rs.getString(2),
              rs.getString(4)), kind == Kind.PROCEDURE ? null : rs.getString(5), rs.getString(6), null, null, null,
              null, rs.getString(7), SqlBounds.read(rs, 8, maxChars),
              "a".equals(prokind) ? "An aggregate has no source of its own: pg_aggregate holds its functions." : null));
        }
      }
    }
  }

  private static void describeTriggers(Connection c, TableRef name, int maxChars, List<Description> out)
      throws SQLException {
    try (PreparedStatement st = c.prepareStatement("WITH t AS MATERIALIZED (SELECT t.oid, n.nspname, t.tgname, "
        + "c.relname, c.oid AS reloid, t.tgtype FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
        + "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? AND t.tgname = ? AND NOT t.tgisinternal "
        + "AND has_schema_privilege(n.oid, 'USAGE')) SELECT nspname, tgname, relname, tgtype, "
        + "obj_description(oid, 'pg_trigger'), pg_get_triggerdef(oid, true) FROM t "
        + "WHERE has_table_privilege(reloid, 'SELECT') ORDER BY 3 LIMIT " + (SqlObjects.MAX_DESCRIBED + 1))) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next() && out.size() < SqlObjects.MAX_DESCRIBED) {
          out.add(new Description(Kind.TRIGGER, rs.getString(1), rs.getString(2), null, null, null, rs.getString(1),
              rs.getString(3), timing(rs.getInt(4)), null, rs.getString(5), SqlBounds.read(rs, 6, maxChars), null));
        }
      }
    }
  }

  private static void describeTypes(Connection c, TableRef name, List<Description> out) throws SQLException {
    record Found(long oid, String schema, String name, String typtype, long relid, String base, boolean notNull,
        String dflt, String comment) {}
    List<Found> found = new ArrayList<>();
    try (PreparedStatement st = c.prepareStatement("WITH t AS MATERIALIZED (SELECT ty.oid, n.nspname, ty.typname, "
        + "ty.typtype, ty.typrelid, ty.typbasetype, ty.typtypmod, ty.typnotnull, ty.typdefault FROM pg_type ty "
        + "JOIN pg_namespace n ON n.oid = ty.typnamespace WHERE n.nspname = ? AND ty.typname = ? AND " + COMPOSITE
        + " AND has_schema_privilege(n.oid, 'USAGE')) SELECT oid, nspname, typname, typtype, typrelid, "
        + "CASE WHEN typtype = 'd' THEN format_type(typbasetype, typtypmod) END, typnotnull, typdefault, "
        + "obj_description(oid, 'pg_type') FROM t WHERE has_type_privilege(oid, 'USAGE')")) {
      st.setString(1, name.schema());
      st.setString(2, name.name());
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next()) {
          found.add(new Found(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getLong(5),
              rs.getString(6), rs.getBoolean(7), rs.getString(8), rs.getString(9)));
        }
      }
    }
    for (Found t : found) {
      if (out.size() >= SqlObjects.MAX_DESCRIBED) {
        break;
      }
      String qualified = SqlObjects.table(t.schema(), t.name(), SqlSyntax.POSTGRES);
      String definition = switch (t.typtype()) {
        case "e" -> "CREATE TYPE " + qualified + " AS ENUM (" + String.join(", ", strings(c, "SELECT "
            + "quote_literal(enumlabel) FROM pg_enum WHERE enumtypid = ?::oid ORDER BY enumsortorder", t.oid())) + ")";
        case "d" -> "CREATE DOMAIN " + qualified + " AS " + t.base() + (t.notNull() ? " NOT NULL" : "")
            + (t.dflt() == null ? "" : " DEFAULT " + t.dflt()) + String.join("", strings(c, "SELECT ' ' || "
            + "pg_get_constraintdef(oid, true) FROM pg_constraint WHERE contypid = ?::oid ORDER BY conname", t.oid()));
        case "c" -> "CREATE TYPE " + qualified + " AS (" + String.join(", ", strings(c, "SELECT quote_ident(attname) "
            + "|| ' ' || format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = ?::oid AND attnum > 0 "
            + "AND NOT attisdropped ORDER BY attnum", t.relid())) + ")";
        case "r" -> "CREATE TYPE " + qualified + " AS RANGE (SUBTYPE = " + String.join("", strings(c, "SELECT "
            + "format_type(rngsubtype, NULL) FROM pg_range WHERE rngtypid = ?::oid", t.oid())) + ")";
        default -> null;
      };
      ObjectNode parameters = JsonNodeFactory.instance.objectNode().put("form", typeKind(t.typtype()));
      out.add(new Description(Kind.TYPE, t.schema(), t.name(), null, null, null, null, null, null, parameters,
          t.comment(), definition == null ? null : new SqlBounds.Text(definition, false), null));
    }
  }

  private static List<String> strings(Connection c, String sql, long oid) throws SQLException {
    List<String> out = new ArrayList<>();
    try (PreparedStatement st = c.prepareStatement(sql)) {
      st.setLong(1, oid);
      try (ResultSet rs = st.executeQuery()) {
        while (rs.next() && out.size() < 10_000) {
          out.add(rs.getString(1));
        }
      }
    }
    return out;
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

  @FunctionalInterface
  interface Row {
    Entry read(ResultSet rs) throws SQLException;
  }

  /** Reads entries that {@code allowed} lets through; true when the query stopped at the scan limit. */
  static boolean scan(PreparedStatement st, Row row, Filter allowed, List<Entry> out) throws SQLException {
    st.setFetchSize(500);
    int scanned = 0;
    try (ResultSet rs = st.executeQuery()) {
      while (rs.next()) {
        if (++scanned > PostgresCatalog.SCAN_LIMIT) {
          return true;
        }
        Entry e = row.read(rs);
        if (allowed.allows(e)) {
          out.add(e);
        }
      }
    }
    return false;
  }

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

  private static Kind relkind(String relkind) {
    return switch (relkind) {
      case "m" -> Kind.MATERIALIZED_VIEW;
      case "S" -> Kind.SEQUENCE;
      default -> Kind.VIEW;
    };
  }

  private static String typeKind(String typtype) {
    return switch (typtype == null ? "" : typtype) {
      case "e" -> "enum";
      case "d" -> "domain";
      case "c" -> "composite";
      case "r" -> "range";
      default -> null;
    };
  }

  /** {@code f_read(x integer)}: the name as it is written, its identity arguments as the server prints them. */
  static String signature(String name, String arguments) {
    return IdentifierRules.quoteIfNeeded(name, SqlSyntax.POSTGRES) + "(" + (arguments == null ? "" : arguments) + ")";
  }

  /**
   * {@code tgtype} in words: {@code BEFORE INSERT OR UPDATE FOR EACH ROW}. Its bits: 1 row, 2 before, 4 insert,
   * 8 delete, 16 update, 32 truncate, 64 instead of.
   */
  static String timing(int tgtype) {
    String when = (tgtype & 64) != 0 ? "INSTEAD OF" : (tgtype & 2) != 0 ? "BEFORE" : "AFTER";
    List<String> events = new ArrayList<>();
    if ((tgtype & 4) != 0) {
      events.add("INSERT");
    }
    if ((tgtype & 16) != 0) {
      events.add("UPDATE");
    }
    if ((tgtype & 8) != 0) {
      events.add("DELETE");
    }
    if ((tgtype & 32) != 0) {
      events.add("TRUNCATE");
    }
    return when + " " + String.join(" OR ", events) + ((tgtype & 1) != 0 ? " FOR EACH ROW" : " FOR EACH STATEMENT");
  }
}
