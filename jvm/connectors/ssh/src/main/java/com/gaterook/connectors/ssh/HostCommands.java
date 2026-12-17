package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolCall;
import java.util.Arrays;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Fixed, noninteractive Linux health and systemd operations over the connection's pinned SSH session. */
final class HostCommands {

  static final String HOST = "ssh_host_status";
  static final String STATUS = "ssh_systemd_status";
  static final String JOURNAL = "ssh_systemd_journal";
  static final String RESTART = "ssh_systemd_restart";
  static final Set<String> TOOLS = Set.of(HOST, STATUS, JOURNAL, RESTART);
  private static final Pattern UNIT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:@-]{0,244}\\.service");
  private static final String ENV = "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; LC_ALL=C; export LC_ALL; ";
  private static final String SNAPSHOT = """
      printf 'Uptime and load\\n'
      uptime
      printf '\\nMemory (MiB)\\n'
      free -m
      printf '\\nLocal filesystems\\n'
      df -P -l -h | head -n 21
      printf '\\nTop processes (CPU)\\n'
      ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 11
      printf '\\nListening ports (transport, local port)\\n'
      ss -H -lntu | awk '{port=$5; sub(/^.*:/,"",port); print $1,port}' | sort -u | head -n 30
      """.strip();

  private HostCommands() {}

  record Request(String tool, String wire) {
    ObjectNode payload(ConnectionConfig cfg) {
      return JsonNodeFactory.instance.objectNode().put("tool", tool).put("wire", wire)
          .put("connectionId", cfg.id()).put("connectionVersion", Long.toString(cfg.version()));
    }

    ActionPreview preview(ConnectionConfig cfg, SshSettings s) {
      return ActionPreview.of(ActionPreview.Kind.COMMAND, "sh", wire, cfg.name() + " · " + s.targetLabel(),
          tool + " on " + cfg.name()).withPayload(payload(cfg));
    }
  }

  static Request plan(ToolCall call, SshSettings s, Limits limits) throws ConnectorException {
    String command;
    if (HOST.equals(call.tool())) {
      command = SNAPSHOT;
    } else {
      String unit = call.string("unit");
      if (unit == null || !UNIT.matcher(unit).matches() || unit.contains("..")) {
        throw ConnectorException.badInput("unit must be the exact name of one systemd .service, such as api.service.");
      }
      String name = ShellQuote.quote(unit);
      command = switch (call.tool()) {
        case STATUS -> "systemctl --no-pager --no-ask-password show --property=Id,LoadState,ActiveState,SubState,"
            + "MainPID,Result,ActiveEnterTimestamp -- " + name;
        case JOURNAL -> {
          JsonNode lines = call.arguments().get("lines");
          int n = call.integer("lines", 50);
          if ((lines != null && (!lines.isIntegralNumber() || !lines.canConvertToInt())) || n < 1 || n > 500
              || (limits != null && n > limits.maxLines())) {
            throw ConnectorException.badInput("lines must be between 1 and 500 and within the endpoint's line limit.");
          }
          yield "journalctl --quiet --no-pager --output=short-iso --lines=" + n + " --unit=" + name;
        }
        case RESTART -> {
          if (s.runbooksOnly()) {
            throw ConnectorException.denied("This connection runs only approved runbooks.");
          }
          if (!s.restartableUnits().contains(unit)) {
            throw ConnectorException.denied("The connection owner has not allowed this exact unit for restart.");
          }
          yield "systemctl --no-ask-password restart -- " + name;
        }
        default -> throw ConnectorException.badInput("Unknown host operation.");
      };
    }
    return new Request(call.tool(), SshActions.execWire(ENV + command, s));
  }

  /** Enforce a combined stdout/stderr line limit even for messages containing embedded newlines. */
  static SshExec.Result limitLines(SshExec.Result r, int limit) {
    byte[][] data = { r.stdout(), r.stderr() };
    int left = Math.max(0, limit);
    boolean cut = false;
    for (int stream = 0; stream < data.length; stream++) {
      byte[] bytes = data[stream];
      int i = 0;
      for (; i < bytes.length && left > 0; i++) {
        if (bytes[i] == '\n' || i == bytes.length - 1) left--;
      }
      if (i < bytes.length) {
        data[stream] = Arrays.copyOf(bytes, i);
        cut = true;
      }
    }
    return cut ? new SshExec.Result(r.exitStatus(), r.exitSignal(), data[0], data[1], r.stdoutTotal(),
        r.stderrTotal(), r.truncatedReason() == null ? "row_limit" : r.truncatedReason(), r.timedOut(), r.cancelled(),
        r.durationMs()) : r;
  }
}
