package com.gaterook.connectors.clickhouse;

import com.gaterook.connector.api.ConnectorException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/** Builds one literal-only change on one table in the database selected by the connection. */
final class RowChange {
  private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z_0-9]{0,127}");

  private RowChange() {}

  static String statement(JsonNode args, String database) throws ConnectorException {
    String name = args.path("table").asString("");
    String table = identifier(name);
    if ("system".equalsIgnoreCase(database) && ReadOnlySql.historyTable(name.toLowerCase(java.util.Locale.ROOT))) {
      throw ConnectorException.denied("Server-wide query history cannot be changed through this connector.");
    }
    String operation = args.path("operation").asString("");
    Set<String> fields = switch (operation) {
      case "insert" -> Set.of("connection", "database", "operation", "table", "rows");
      case "update" -> Set.of("connection", "database", "operation", "table", "set", "where");
      case "delete" -> Set.of("connection", "database", "operation", "table", "where");
      default -> throw ConnectorException.badInput("Choose insert, update or delete.");
    };
    if (!fields.containsAll(args.propertyNames()) || Manifests.JSON.writeValueAsBytes(args).length > 32_768) {
      throw ConnectorException.badInput("The arguments must match the operation and fit in 32 KiB.");
    }
    if (operation.equals("insert")) {
      JsonNode rows = args.path("rows");
      if (!rows.isArray() || rows.isEmpty() || rows.size() > 100) {
        throw ConnectorException.badInput("An insert takes 1 to 100 rows.");
      }
      StringBuilder sql = new StringBuilder("INSERT INTO ").append(table).append(" FORMAT JSONEachRow");
      for (JsonNode row : rows) {
        columns(row);
        sql.append('\n').append(Manifests.JSON.writeValueAsString(row));
      }
      return sql.toString();
    }
    String where = assignments(args.path("where"), true);
    return "ALTER TABLE " + table + (operation.equals("delete") ? " DELETE"
        : " UPDATE " + assignments(args.path("set"), false)) + " WHERE " + where;
  }

  private static String assignments(JsonNode values, boolean predicate) throws ConnectorException {
    columns(values);
    List<String> parts = new ArrayList<>();
    for (var entry : values.properties()) {
      String column = identifier(entry.getKey());
      JsonNode value = entry.getValue();
      if (predicate && value.isNull()) {
        parts.add("isNull(" + column + ")");
      } else {
        String literal;
        if (value.isString()) {
          // Representation is independent of SQL escaping, connection encodings and backslash settings.
          String hex = java.util.HexFormat.of().formatHex(value.asString().getBytes(StandardCharsets.UTF_8));
          literal = "unhex('" + hex + "')";
        } else {
          literal = value.isNull() ? "NULL" : Manifests.JSON.writeValueAsString(value);
        }
        parts.add(column + " = " + literal);
      }
    }
    return String.join(predicate ? " AND " : ", ", parts);
  }

  private static void columns(JsonNode row) throws ConnectorException {
    if (!row.isObject() || row.isEmpty() || row.size() > 64) {
      throw ConnectorException.badInput("Supply 1 to 64 named scalar columns.");
    }
    for (var entry : row.properties()) {
      identifier(entry.getKey());
      if (entry.getValue().isObject() || entry.getValue().isArray()) {
        throw ConnectorException.badInput("Column values must be JSON scalars.");
      }
    }
  }

  private static String identifier(String value) throws ConnectorException {
    if (!IDENTIFIER.matcher(value).matches()) throw ConnectorException.badInput("Invalid table or column identifier.");
    return "`" + value + "`";
  }
}
