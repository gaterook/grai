package com.gaterook.connectors.snowflake;

import com.gaterook.connectors.snowflake.SnowflakeLexer.Scan;
import com.gaterook.connectors.snowflake.SnowflakeLexer.Token;
import com.gaterook.connectors.snowflake.SnowflakeLexer.Type;
import java.util.Locale;
import java.util.Set;

/** Direct access to executions of the shared Snowflake principal, including saved results and table functions. */
final class SnowflakeHistory {

  static final String REASON = "Use snowflake_job_history for jobs submitted by this client.";
  private static final Set<String> USAGE = Set.of("ACCOUNT_USAGE", "READER_ACCOUNT_USAGE", "ORGANIZATION_USAGE");
  private static final Set<String> EXECUTION_FUNCTIONS = Set.of("RESULT_SCAN", "LAST_QUERY_ID", "TO_QUERY",
      "SYSTEM$GET_QUERY_STATUS", "SYSTEM$GET_QUERY_STATS", "SYSTEM$GET_RESULTSET_STATUS",
      "GET_QUERY_OPERATOR_STATS", "GET_QUERY_OPERATOR_STATS_V2", "QUERY_HISTORY", "QUERY_HISTORY_BY_SESSION",
      "QUERY_HISTORY_BY_USER", "QUERY_HISTORY_BY_WAREHOUSE", "QUERY_HISTORY_BY_USER_NAME");
  private static final Set<String> QUERY_DETAILS = Set.of("QUERY_INSIGHTS", "SESSIONS", "QUERY_ACCELERATION_ELIGIBLE",
      "QUERY_ATTRIBUTION_HISTORY", "ACCESS_HISTORY");

  // Snowflake may search another database/schema for a bare relation even when the connection supplies defaults.
  private static final Set<String> HISTORY_RELATIONS = Set.of("QUERY_HISTORY", "AGGREGATE_QUERY_HISTORY",
      "QUERY_ATTRIBUTION_HISTORY", "QUERY_INSIGHTS", "ACCESS_HISTORY", "AGGREGATE_ACCESS_HISTORY", "TASK_HISTORY",
      "COMPLETE_TASK_GRAPHS", "COPY_HISTORY", "LOGIN_HISTORY", "SESSIONS", "QUERY_ACCELERATION_ELIGIBLE",
      "WAREHOUSE_METERING_HISTORY", "PIPE_USAGE_HISTORY", "METERING_HISTORY");

  private SnowflakeHistory() {}

  static boolean table(ObjectName name, SnowflakeSettings settings) {
    String object = name.table().toUpperCase(Locale.ROOT);
    String database = name.database() == null ? settings.database() : name.database();
    String schema = name.schema() == null ? settings.schema() : name.schema();
    boolean usage = schema == null || USAGE.contains(schema.toUpperCase(Locale.ROOT));
    return usage && (database == null || database.equalsIgnoreCase("SNOWFLAKE"))
        && (object.contains("HISTORY") || QUERY_DETAILS.contains(object));
  }

  static boolean restricted(Scan scan, SnowflakeSettings settings) {
    for (int i = 0; i < scan.tokens().size(); i++) {
      Token start = scan.at(i);
      if (!start.name() || scan.qualified(i)) {
        continue;
      }
      if ((start.word("DESCRIBE") || start.word("DESC")) && scan.at(i + 1) != null && scan.at(i + 1).word("RESULT")) {
        return true;
      }
      if (start.word("IDENTIFIER") && scan.called(i)) {
        if (dynamicName(scan, i, settings)) {
          return true;
        }
        continue;
      }
      if (start.word("TABLE") && scan.called(i)) {
        Token argument = scan.at(i + 2);
        ObjectName.Read function = ObjectName.read(scan, i + 2);
        if (argument == null || (function == null || !scan.called(function.next() - 1))
            && dynamicName(scan, i, settings)) {
          return true;
        }
      }
      ObjectName.Read read = ObjectName.read(scan, i);
      if (read == null) {
        continue;
      }
      ObjectName name = read.name();
      boolean called = scan.called(read.next() - 1);
      if (name.parts().size() == 1 && HISTORY_RELATIONS.contains(name.table().toUpperCase(Locale.ROOT))
          && relationContext(scan.at(i - 1))) {
        return true;
      }
      if (table(name, settings) || called && executionFunction(name, settings)) {
        return true;
      }
      i = read.next() - 1;
    }
    return false;
  }

  private static boolean relationContext(Token previous) {
    return previous != null && (previous.word("FROM") || previous.word("JOIN") || previous.word("USING")
        || previous.word("TABLE") || previous.word("LIKE") || previous.word("CLONE")
        || previous.symbol(",") || previous.symbol("("));
  }

  private static boolean dynamicName(Scan scan, int i, SnowflakeSettings settings) {
    Token argument = scan.at(i + 2);
    Token end = scan.at(i + 3);
    if (argument == null || argument.type() != Type.STRING || end == null || !end.symbol(")")
        || argument.text().contains("\\")) {
      return true;
    }
    ObjectName name = ObjectName.parse(argument.text());
    return name == null || table(name, settings) || executionFunction(name, settings)
        || name.parts().size() == 1 && HISTORY_RELATIONS.contains(name.table().toUpperCase(Locale.ROOT));
  }

  private static boolean executionFunction(ObjectName name, SnowflakeSettings settings) {
    String function = name.table().toUpperCase(Locale.ROOT);
    String schema = name.schema() == null ? settings.schema() : name.schema();
    if (name.parts().size() == 1 && EXECUTION_FUNCTIONS.contains(function)) {
      return true;
    }
    return (schema == null || schema.equalsIgnoreCase("INFORMATION_SCHEMA"))
        && (function.contains("HISTORY") || EXECUTION_FUNCTIONS.contains(function));
  }
}
