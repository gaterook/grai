package com.gaterook.connectors.sql;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.HashMap;
import java.util.Collections;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import tools.jackson.databind.node.JsonNodeFactory;

/** Live JDBC reads, scoped to the verified caller and the exact database pool that owns the borrowed connection. */
final class SqlActivity {
  record Owner(String callerScope, UUID poolId) {}

  @FunctionalInterface
  interface Cancel {
    void run() throws SQLException;
  }

  interface Registration extends AutoCloseable {
    @Override void close();
  }

  private final ConcurrentHashMap<String, Read> reads = new ConcurrentHashMap<>();

  // No JDBC objects, SQL text or arguments are retained in history. A new database pool gets a new UUID.
  private static final int HISTORY_LIMIT = 1_024;
  private static final long HISTORY_NANOS = TimeUnit.MINUTES.toNanos(15);
  private record Sample(Owner owner, String callId, long elapsedMs, long end) {}
  private final ArrayDeque<Sample> samples = new ArrayDeque<>();

  private static final class Read {
    final Owner owner;
    final String handle = UUID.randomUUID().toString();
    final long started = System.nanoTime();
    final Long session;
    final String callId;
    final Cancel cancel;
    boolean open = true;
    boolean requested;

    Read(Owner owner, String callId, Long session, Cancel cancel) {
      this.session = session;
      this.callId = callId;
      this.owner = owner;
      this.cancel = cancel;
    }
  }

  Registration start(Owner owner, String callId, Long session, Cancel cancel) {
    if (owner == null || owner.poolId() == null) return () -> {};
    Read read = new Read(owner, callId, session, cancel);
    reads.put(read.handle, read);
    return () -> {
      synchronized (read) {
        // The caller closes this registration before releasing the statement or returning its connection to the pool.
        read.open = false;
        if (reads.remove(read.handle, read)) {
          synchronized (samples) {
            long end = System.nanoTime();
            trimSamples(end);
            if (samples.size() == HISTORY_LIMIT) samples.removeFirst();
            samples.addLast(new Sample(owner, callId, TimeUnit.NANOSECONDS.toMillis(end - read.started), end));
          }
        }
      }
    };
  }

  ToolResult list(Owner owner, ExecContext ctx) {
    var out = JsonNodeFactory.instance.objectNode();
    var rows = out.putArray("queries");
    int limit = rowLimit(ctx);
    boolean truncated = false;
    for (Read read : reads.values().stream().filter(r -> r.owner.equals(owner))
        .sorted(Comparator.comparingLong(r -> r.started)).toList()) {
      synchronized (read) {
        if (!read.open) continue;
        if (rows.size() == limit) {
          truncated = true;
          break;
        }
        rows.addObject().put("queryHandle", read.handle).put("callId", read.callId)
            .put("elapsedMs", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - read.started))
            .put("cancellationRequested", read.requested);
      }
    }
    out.put("truncated", truncated);
    return ToolResult.json(out, rows.size() + " active SQL read(s) for this client on the selected database.");
  }

  static Long session(Connection c, SqlSyntax syntax) {
    try {
      // Both values belong to the actual JDBC connection. They are used only for a read of wait status and are
      // never returned, accepted from the client or used to cancel a query.
      return switch (syntax) {
        case POSTGRES -> (long) c.unwrap(org.postgresql.PGConnection.class).getBackendPID();
        case MYSQL -> c.unwrap(com.mysql.cj.jdbc.JdbcConnection.class).getId();
        default -> null;
      };
    } catch (SQLException e) {
      return null;
    }
  }

  record Wait(boolean lock, Long transactionMs, List<Long> blockers) {}

  Map<String, Long> sessions(Owner owner, ToolResult listed) {
    Map<String, Long> sessions = new LinkedHashMap<>();
    for (var row : listed.structuredContent().path("queries")) {
      String handle = row.path("queryHandle").asString();
      Read read = reads.get(handle);
      if (read != null && read.owner.equals(owner) && read.session != null) sessions.put(handle, read.session);
    }
    return sessions;
  }

  static Map<Long, Wait> waits(Connection c, SqlSyntax syntax, SqlDialect.ServerInfo server,
      Map<String, Long> sessions, long timeoutMs) throws SQLException {
    if (sessions.isEmpty() || server.cockroach()) return Map.of();
    String ids = String.join(",", Collections.nCopies(sessions.size(), "?"));
    String sql = syntax == SqlSyntax.POSTGRES
        ? "SELECT pid, wait_event_type='Lock', (EXTRACT(epoch FROM (pg_catalog.clock_timestamp()-xact_start))"
            + "*1000)::bigint, ARRAY(SELECT b FROM pg_catalog.unnest(pg_catalog.pg_blocking_pids(pid)) b "
            + "WHERE b IN (" + ids + ")) FROM pg_catalog.pg_stat_activity WHERE datname=pg_catalog.current_database() "
            + "AND usename=current_user AND pid IN (" + ids + ")"
        : "SELECT ID, LOWER(COALESCE(STATE,'')) LIKE '%lock%', NULL FROM information_schema.PROCESSLIST "
            + "WHERE DB=DATABASE() AND ID IN (" + ids + ")";
    Map<Long, Wait> waits = new HashMap<>();
    try (var ps = c.prepareStatement(sql)) {
      ps.setQueryTimeout((int) Math.max(1, Math.min(2, (timeoutMs + 999) / 1000)));
      int i = 0;
      if (syntax == SqlSyntax.POSTGRES) {
        for (Long id : sessions.values()) ps.setLong(++i, id);
      }
      for (Long id : sessions.values()) ps.setLong(++i, id);
      try (var r = ps.executeQuery()) {
        while (r.next()) {
          long duration = r.getLong(3);
          Long age = r.wasNull() ? null : Math.max(0, duration);
          List<Long> blockers = new ArrayList<>();
          if (syntax == SqlSyntax.POSTGRES) {
            var array = r.getArray(4);
            try {
              if (array.getArray() instanceof Object[] idsFound) {
                for (Object item : idsFound) if (item instanceof Number id) blockers.add(id.longValue());
              }
            } finally {
              array.free();
            }
          }
          waits.put(r.getLong(1), new Wait(r.getBoolean(2), age, List.copyOf(blockers)));
        }
      }
    }
    return waits;
  }

  void addWaits(Owner owner, ToolResult result, Map<String, Long> sessions, Map<Long, Wait> waits) {
    for (var row : result.structuredContent().path("queries")) {
      String handle = row.path("queryHandle").asString();
      var read = reads.get(handle);
      if (read == null || !read.owner.equals(owner) || !sessions.containsKey(handle)) continue;
      synchronized (read) {
        Wait wait = waits.get(sessions.get(handle));
        if (read.open && wait != null && row instanceof tools.jackson.databind.node.ObjectNode item) {
          item.put("waitingOnLock", wait.lock());
          if (wait.transactionMs() != null) item.put("transactionAgeMs", wait.transactionMs());
          var known = item.putArray("blockedBy");
          for (var other : sessions.entrySet()) {
            if (!wait.blockers().contains(other.getValue())) continue;
            var blocking = reads.get(other.getKey());
            if (blocking != null && blocking.owner.equals(owner)) known.add(blocking.handle);
          }
        }
      }
    }
  }

  private void trimSamples(long now) {
    while (!samples.isEmpty() && now - samples.getFirst().end() > HISTORY_NANOS) samples.removeFirst();
  }

  private static int rowLimit(ExecContext ctx) {
    return Math.max(0, Math.min(ctx.limits().maxRows(), (int) Math.min(100, ctx.limits().maxResponseBytes() / 256)));
  }

  ToolResult slowest(Owner owner, ExecContext ctx) {
    var out = JsonNodeFactory.instance.objectNode();
    var rows = out.putArray("queries");
    int limit = rowLimit(ctx);
    synchronized (samples) {
      trimSamples(System.nanoTime());
      var sorted = samples.stream().filter(sample -> sample.owner().equals(owner))
          .sorted(Comparator.comparingLong(Sample::elapsedMs).reversed()).limit(limit + 1L).toList();
      out.put("truncated", sorted.size() > limit);
      for (Sample sample : sorted.subList(0, Math.min(limit, sorted.size()))) {
        rows.addObject().put("callId", sample.callId()).put("elapsedMs", sample.elapsedMs());
      }
    }
    return ToolResult.json(out, rows.size() + " recent SQL read(s), longest first.");
  }

  private static ConnectorException unavailable() {
    return ConnectorException.denied("This query handle is no longer active for this client and database.");
  }

  private Read find(Owner owner, String handle) throws ConnectorException {
    Read read = handle == null ? null : reads.get(handle);
    if (read == null || !read.owner.equals(owner)) throw unavailable();
    return read;
  }

  void check(Owner owner, String handle) throws ConnectorException {
    Read read = find(owner, handle);
    synchronized (read) {
      if (!read.open || read.requested) throw unavailable();
    }
  }

  ToolResult cancel(Owner owner, String handle) throws ConnectorException {
    Read read = find(owner, handle);
    synchronized (read) {
      if (!read.open || read.requested) throw unavailable();
      read.requested = true;
      try {
        read.cancel.run();
      } catch (SQLException | RuntimeException e) {
        throw ConnectorException.outcomeUnknown("The driver could not confirm the cancellation request. "
            + "Check the original SQL call.", e);
      }
    }
    return ToolResult.json(JsonNodeFactory.instance.objectNode().put("cancellationRequested", true),
        "Cancellation requested. Check the original SQL call for its outcome.");
  }
}
