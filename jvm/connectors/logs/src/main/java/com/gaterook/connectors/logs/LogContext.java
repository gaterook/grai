package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import tools.jackson.databind.node.ObjectNode;

/** Read the closest entries on each side of an anchor, without a cursor or a tail wait. */
final class LogContext {

  private LogContext() {}

  static ToolResult run(Backend backend, LogsRequest r, Settings settings, ExecContext ctx) throws ConnectorException {
    long from = Search.nanos(r.from());
    long to = Search.nanos(r.to());
    long anchor = from + (to - from) / 2;
    int want = r.limit() + 1;
    Page before = backend.before(r.query(), r.source(), from, anchor - 1, want);
    if (before.aggregate() != null) {
      throw ConnectorException.badInput("Context requires individual log entries. Use a log query without aggregates.");
    }
    Page after = backend.oldest(r.query(), r.source(), anchor, to, want);
    if (after.aggregate() != null) {
      throw ConnectorException.badInput("Context requires individual log entries. Use a log query without aggregates.");
    }
    List<LogEntry> nearest = new ArrayList<>();
    before.entries().stream().filter(e -> e.nanos() >= from && e.nanos() < anchor).forEach(nearest::add);
    after.entries().stream().filter(e -> e.nanos() >= anchor && e.nanos() <= to).forEach(nearest::add);
    nearest.sort(Comparator.comparingLong((LogEntry e) -> Math.abs(e.nanos() - anchor))
        .thenComparing(LokiBackend.OLDEST_FIRST));
    List<LogEntry> kept = new ArrayList<>();
    long bytes = 0;
    String reason = before.partial() != null ? before.partial() : after.partial();
    if (reason == null && (before.more() || after.more() || nearest.size() > r.limit())) {
      reason = "limit";
    }
    long budget = Math.min(Results.budget(ctx.limits()), ctx.limits().maxResponseBytes());
    for (LogEntry entry : nearest) {
      if (kept.size() == r.limit()) {
        break;
      }
      bytes += Results.cost(entry);
      if (bytes > budget) {
        reason = "size";
        break;
      }
      kept.add(entry);
    }
    kept.sort(LokiBackend.OLDEST_FIRST);
    ObjectNode out = Results.base(settings, kept, reason, null, false, before.stats().plus(after.stats()), r.notes());
    out.put("from", r.from().toString()).put("to", r.to().toString());
    StringBuilder text = new StringBuilder("Nearby log entries in chronological order: ").append(kept.size());
    kept.forEach(e -> text.append('\n').append(Results.line(e)));
    if (reason != null) {
      text.append("\nContext is incomplete: ").append(reason).append('.');
    }
    return Results.finish(ToolResult.json(out, text.toString()), reason);
  }
}
