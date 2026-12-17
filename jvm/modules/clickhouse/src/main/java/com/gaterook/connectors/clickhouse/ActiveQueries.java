package com.gaterook.connectors.clickhouse;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import tools.jackson.databind.node.ArrayNode;

/** Only queries submitted by this module are addressable. Server identifiers stay inside the module. */
final class ActiveQueries {
  private record Owner(String connection, long version, String client) {}
  /** A read this module sent; {@code ended} opens when its call has its answer. */
  record Entry(String handle, String serverId, String database, long started, Owner owner, CountDownLatch ended) {}
  private final Map<String, Entry> entries = new LinkedHashMap<>();

  synchronized Entry begin(ConnectionConfig cfg, String database, ExecContext ctx) throws ConnectorException {
    // Reserve one of the four connector slots for listing, preparation and cancellation.
    if (entries.values().stream().filter(e -> e.owner().connection().equals(cfg.id())).count() >= 3) {
      throw ConnectorException.resourceError("Three reads are already running on this connection.", null);
    }
    String client = ctx.callerScope().filter(scope -> !scope.isBlank()).orElse(null);
    var query = new Entry(UUID.randomUUID().toString(), client == null ? null : "gaterook-" + UUID.randomUUID(),
        database, System.nanoTime(), new Owner(cfg.id(), cfg.version(), client), new CountDownLatch(1));
    entries.put(query.handle(), query);
    return query;
  }

  synchronized void finish(Entry query) {
    if (query == null) return;
    entries.remove(query.handle(), query);
    query.ended().countDown();
  }

  private static Owner owner(ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    return new Owner(cfg.id(), cfg.version(), ctx.callerScope().filter(s -> !s.isBlank()).orElseThrow(() ->
        ConnectorException.denied("This call has no verified client identity.")));
  }

  synchronized ToolResult list(ConnectionConfig cfg, ExecContext ctx, int limit) throws ConnectorException {
    Owner caller = owner(cfg, ctx);
    var result = Manifests.JSON.createObjectNode();
    ArrayNode rows = result.putArray("rows");
    for (var q : entries.values()) {
      if (q.owner().equals(caller) && rows.size() < limit) {
        rows.addArray().add(q.handle()).add(q.database()).add((System.nanoTime() - q.started()) / 1_000_000);
      }
    }
    return ToolResult.table(new ToolResult.Table(List.of(
        new ToolResult.Column("handle", "String", null, null, null),
        new ToolResult.Column("database", "String", null, null, null),
        new ToolResult.Column("elapsedMs", "Int64", null, null, null)), rows, null), result);
  }

  synchronized Entry require(String handle, ConnectionConfig cfg, ExecContext ctx) throws ConnectorException {
    Owner caller = owner(cfg, ctx);
    Entry q = entries.get(handle);
    if (q == null || !q.owner().equals(caller)) {
      throw ConnectorException.denied("This query is no longer active for this connection and client.");
    }
    return q;
  }
}
