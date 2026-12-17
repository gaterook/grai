package com.gaterook.connectors.logs;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.ssh.SshTunnels;
import java.time.Duration;
import tools.jackson.databind.node.ObjectNode;

/**
 * One log backend, everything that does I/O (report 07 §7). The tools' logic — limits, cursors, the tail loop, the
 * answer — is shared ({@link Search}, {@link Tail}); a backend only answers "the newest {@code want} entries of this
 * window" and "the oldest {@code want} entries of this window", each in its own API and query language. Built for one
 * call: it holds the call's secrets and context.
 */
sealed interface Backend permits LokiBackend, GcpLoggingBackend, CloudWatchBackend, OpenSearchBackend,
    AzureMonitorBackend {

  /**
   * What one call gives a backend.
   *
   * @param maxChars longest message kept per entry (the policy's cell limit, 8 KB)
   */
  record Call(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Clients clients, CloudCredentials cloud,
      int maxChars, SshTunnels.Route tunnel) {

    Call(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Clients clients, CloudCredentials cloud,
        int maxChars) {
      this(cfg, secrets, ctx, clients, cloud, maxChars, null);
    }

    /** The HTTP proxy of the connection's SSH tunnel to {@code base}'s host and port, or {@code null} without one. */
    SshTunnels.HttpProxy proxy(java.net.URI base) throws ConnectorException {
      if (tunnel == null) {
        return null;
      }
      int port = base.getPort() >= 0 ? base.getPort() : "https".equalsIgnoreCase(base.getScheme()) ? 443 : 80;
      try {
        return tunnel.httpProxy(base.getHost(), port);
      } catch (java.io.IOException e) {
        throw ConnectorException.unavailable("The SSH tunnel to " + tunnel.address() + " couldn't start its proxy: "
            + e.getMessage(), e);
      }
    }
  }

  /**
   * Entries of {@code [fromNs, toNs]} (both inclusive), newest first, at most {@code want}.
   *
   * @param continuation the backend's token from an earlier page of this same window, or {@code null}
   */
  Page newest(String query, String source, long fromNs, long toNs, int want, String continuation)
      throws ConnectorException;

  /** The earlier half of a context query uses the same language as the later half. */
  default Page before(String query, String source, long fromNs, long toNs, int want) throws ConnectorException {
    return newest(query, source, fromNs, toNs, want, null);
  }

  /** Entries of {@code [fromNs, toNs]} (both inclusive), oldest first, at most {@code want}: one poll of a tail. */
  Page oldest(String query, String source, long fromNs, long toNs, int want) throws ConnectorException;

  /** How often {@code logs_tail} asks again within one call. */
  Duration pollEvery();

  /**
   * How far behind now a tail reads: entries arrive after their timestamp (Loki's {@code delay_for}); reading up to
   * now would skip the ones still in flight.
   */
  Duration delay();

  /** Whether a truncated search gives a cursor; Logs Insights doesn't (narrow {@code to} instead). */
  default boolean searchCursor() {
    return true;
  }

  /** Test connection: every step with its time, the version, what the account may do, hints. Writes nothing. */
  TestResult test();

  /** A cheap liveness check for the health scheduler; never spends the backend's query quota. */
  HealthResult health();

  /**
   * What {@code describe_connection} adds (≤ 2 s): sources, labels or fields worth knowing; {@code object} narrows it
   * to a label (Loki), a log group (CloudWatch) or an index pattern (OpenSearch).
   */
  ObjectNode describe(String object) throws ConnectorException;

  /**
   * {@code logs_fields}: the names a query of this backend can use, within the connection's scope only (its tenant,
   * log groups, projects and scope filter, workspaces, index patterns). Bounded by the call's limit and deadline.
   */
  Discovered fields(Discovery d) throws ConnectorException;

  /**
   * {@code logs_field_values}: the values of one name, most frequent first where the backend counts them, read only
   * from the connection's sources and the call's range. Bounded by the call's limit and deadline.
   */
  Discovered values(Discovery d) throws ConnectorException;

  static Backend of(Settings s, Call call) {
    return switch (s) {
      case Settings.Loki l -> new LokiBackend(l, call);
      case Settings.Gcp g -> new GcpLoggingBackend(g, call);
      case Settings.CloudWatch c -> new CloudWatchBackend(c, call);
      case Settings.OpenSearch o -> new OpenSearchBackend(o, call);
      case Settings.AzureMonitor a -> new AzureMonitorBackend(a, call);
    };
  }
}
