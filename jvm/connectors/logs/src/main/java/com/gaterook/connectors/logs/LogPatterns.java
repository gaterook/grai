package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Native pattern counts where available, otherwise the frequency of message templates in a bounded sample. */
final class LogPatterns {

  record Row(String pattern, long count) {}
  record Groups(String method, List<Row> rows, Integer sampleSize, String partial) {}

  private LogPatterns() {}

  static ToolResult run(Backend backend, LogsRequest r, Settings settings, ExecContext ctx) throws ConnectorException {
    long from = Search.nanos(r.from());
    long to = Search.nanos(r.to());
    int limit = Math.min(100, Math.min(r.limit(), ctx.limits().maxRows()));
    Groups groups;
    if (backend instanceof LokiBackend loki) {
      groups = loki.patterns(r.query(), from, to);
    } else if (backend instanceof CloudWatchBackend cloud && settings instanceof Settings.CloudWatch cw && cw.insights()) {
      groups = cloud.patterns(r.source(), from, to, limit + 1);
    } else {
      int sampleLimit = Math.min(500, Math.max(1, ctx.limits().maxLines()));
      Page page = backend.before(r.query(), r.source(), from, to, sampleLimit + 1);
      Map<String, Long> counts = new HashMap<>();
      int sample = 0;
      for (LogEntry entry : page.entries()) {
        if (sample < sampleLimit && entry.nanos() >= from && entry.nanos() <= to) {
          counts.merge(template(entry.message()), 1L, Long::sum);
          sample++;
        }
      }
      String reason = page.partial();
      if (reason == null && (page.more() || page.entries().size() > sampleLimit)) {
        reason = "sample_limit";
      }
      groups = new Groups("sample", counts.entrySet().stream().map(e -> new Row(e.getKey(), e.getValue())).toList(),
          sample, reason);
    }
    List<Row> ordered = new ArrayList<>(groups.rows());
    ordered.sort(Comparator.comparingLong(Row::count).reversed().thenComparing(Row::pattern));
    ObjectNode out = JsonNodeFactory.instance.objectNode().put("backend", settings.backend())
        .put("from", r.from().toString()).put("to", r.to().toString()).put("method", groups.method());
    if (groups.sampleSize() != null) {
      out.put("sampleSize", groups.sampleSize());
    }
    ArrayNode rows = out.putArray("patterns");
    long bytes = 256;
    String reason = groups.partial();
    for (Row row : ordered) {
      if (rows.size() >= limit) {
        if (reason == null) reason = "limit";
        break;
      }
      String pattern = OutputSanitizer.sanitize(row.pattern());
      int chars = Math.min(ctx.limits().maxCellChars(), 2048);
      if (pattern.length() > chars) {
        pattern = pattern.substring(0, Math.max(0, chars - 1)) + "…";
        if (reason == null) reason = "size";
      }
      ObjectNode item = JsonNodeFactory.instance.objectNode().put("pattern", pattern).put("count", row.count());
      bytes += item.toString().getBytes(StandardCharsets.UTF_8).length + 1L;
      if (bytes > ctx.limits().maxResponseBytes()) {
        reason = "size";
        break;
      }
      rows.add(item);
    }
    out.put("truncated", reason != null).put("truncatedReason", reason);
    return Results.finish(ToolResult.json(out, rows.size() + " patterns (" + groups.method() + ")"
        + (reason == null ? "." : ", incomplete: " + reason + ".")), reason);
  }

  /** Keep standalone words and replace variable tokens as a whole, including paths, identifiers and key/value pairs. */
  private static String template(String message) {
    StringBuilder out = new StringBuilder();
    for (String token : message.strip().split("\\s+", 65)) {
      if (!out.isEmpty()) out.append(' ');
      boolean word = !token.isEmpty() && token.length() <= 24 && token.chars().allMatch(Character::isLetter);
      out.append(word ? token : "<*>");
    }
    return out.toString();
  }
}
