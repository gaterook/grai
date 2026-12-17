package com.gaterook.connectors.cassandra;

import com.datastax.oss.driver.api.core.CqlSession;
import com.datastax.oss.driver.api.core.cql.ExecutionInfo;
import com.datastax.oss.driver.api.core.cql.SimpleStatement;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import java.math.BigInteger;
import java.time.Duration;
import java.util.Comparator;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Fixed, bounded diagnostics. A caller can never select a stored trace by id. */
final class CassandraDiagnostics {
  private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
  private static final String NAME = "[a-zA-Z_][a-zA-Z_0-9]*";
  private static final Pattern TRACE_SAFE = Pattern.compile("(?i)\\s*SELECT\\s+(?:\\*|" + NAME
      + "(?:\\s*,\\s*" + NAME + ")*+)\\s+FROM\\s+" + NAME + "(?:\\." + NAME
      + ")?(?:\\s+LIMIT\\s+[1-9][0-9]{0,5})?\\s*;?\\s*");
  private CassandraDiagnostics() {}

  static String traceProblem(JsonNode args) {
    if (args.has("traceId")) return "Stored trace IDs cannot be requested.";
    if (!args.has("trace")) return null;
    if (!args.path("trace").isBoolean()) return "trace must be a boolean.";
    if (!args.path("trace").asBoolean()) return null;
    JsonNode values = args.get("values");
    boolean parameterFree = values == null || (values.isArray() || values.isObject()) && values.isEmpty();
    if (!parameterFree || !TRACE_SAFE.matcher(args.path("statement").asString("")).matches()) {
      return "Cassandra can persist statement text and parameters when tracing. Trace a plain SELECT of columns "
          + "from one table with an optional LIMIT and no values, comments or predicates.";
    }
    return null;
  }

  static CassandraRules.Refusal clusterScope(JsonNode args, CassandraSettings settings, Env env) {
    if (!args.has("table")) return null;
    Cql.Name name = Cql.tableName(args.path("table").asString(""));
    if (name == null) return new CassandraRules.Refusal("bad-argument", "Supply a table name for size estimates.", null);
    return CassandraRules.keyspace(name, settings, false, env);
  }

  static ToolResult cluster(CqlSession session, CassandraSettings settings, JsonNode args, ExecContext ctx)
      throws ConnectorException {
    var out = JSON.objectNode();
    var nodes = out.putArray("nodes");
    int cap = Math.max(1, Math.min(100, ctx.limits().maxRows()));
    var known = session.getMetadata().getNodes();
    for (var entry : known.entrySet().stream().sorted(Comparator.comparing(e -> e.getKey().toString())).limit(cap).toList()) {
      var node = entry.getValue();
      var item = nodes.addObject().put("id", entry.getKey().toString()).put("state", node.getState().name());
      if (node.getDatacenter() != null) item.put("datacenter", node.getDatacenter());
      if (node.getSchemaVersion() != null) item.put("schemaVersion", node.getSchemaVersion().toString());
    }
    out.put("nodesTruncated", known.size() > cap);
    if (args.has("table")) {
      var table = Cql.tableName(args.path("table").asString());
      String ks = table.qualified() ? table.keyspace() : settings.keyspace();
      String qualified = Cql.quote(ks) + "." + Cql.quote(table.name());
      // Schema tables can be visible even when a role cannot read this table. A constant projection tests SELECT
      // at the target and reads at most one constant, without fetching a business column.
      CassandraConnector.rows(session, SimpleStatement.newInstance("SELECT (int) 1 FROM " + qualified + " LIMIT 1"),
          1, ctx, "Verifying table access");
      var size = out.putObject("coordinatorEstimate").put("table", qualified);
      var rows = CassandraConnector.rows(session, SimpleStatement.newInstance(
          "SELECT mean_partition_size, partitions_count FROM system.size_estimates WHERE keyspace_name = ? "
              + "AND table_name = ? LIMIT ?", ks, table.name(), cap + 1), cap + 1, ctx, "Reading local size estimates");
      BigInteger partitions = BigInteger.ZERO;
      BigInteger bytes = BigInteger.ZERO;
      for (var row : rows.subList(0, Math.min(rows.size(), cap))) {
        var count = BigInteger.valueOf(Math.max(0, row.getLong("partitions_count")));
        partitions = partitions.add(count);
        bytes = bytes.add(count.multiply(BigInteger.valueOf(Math.max(0, row.getLong("mean_partition_size")))));
      }
      size.put("available", !rows.isEmpty()).put("truncated", rows.size() > cap);
      if (!rows.isEmpty()) size.put("partitions", partitions.toString()).put("bytes", bytes.toString());
    }
    return ToolResult.json(out, nodes.size() + " known Cassandra node(s).");
  }

  static ObjectNode trace(CqlSession session, ExecutionInfo execution, ExecContext ctx) throws ConnectorException {
    var out = JSON.objectNode();
    UUID id = execution.getTracingId();
    out.put("recorded", id != null);
    if (id == null) return out;
    int cap = Math.max(1, Math.min(32, ctx.limits().maxRows()));
    // The server persists traces asynchronously. Report partial availability without accepting arbitrary IDs or
    // fetching query text, parameter values, event descriptions, endpoints or session details.
    try {
      var summary = CassandraConnector.rows(session, SimpleStatement.newInstance(
          "SELECT duration FROM system_traces.sessions WHERE session_id = ?", id).setTimeout(Duration.ofMillis(500)),
          1, ctx, "Reading the current query's trace duration");
      if (!summary.isEmpty() && !summary.getFirst().isNull("duration")) out.put("durationUs", summary.getFirst().getInt("duration"));
      var events = CassandraConnector.rows(session, SimpleStatement.newInstance(
          "SELECT source_elapsed FROM system_traces.events WHERE session_id = ? LIMIT ?", id, cap + 1)
          .setTimeout(Duration.ofMillis(500)), cap + 1, ctx, "Reading the current query's trace timing");
      var elapsed = out.putArray("eventElapsedUs");
      for (var e : events.subList(0, Math.min(events.size(), cap))) {
        if (!e.isNull("source_elapsed")) elapsed.add(e.getInt("source_elapsed"));
      }
      out.put("truncated", events.size() > cap);
      out.put("available", out.has("durationUs") || !elapsed.isEmpty());
    } catch (ConnectorException e) {
      if (ctx.cancelled() || Thread.currentThread().isInterrupted()) throw e;
      out.put("available", false);
    }
    return out;
  }
}
