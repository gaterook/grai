package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connectors.ssh.SshTunnels;

/**
 * What the SSH tunnel says when MongoDB's driver couldn't connect through it: the driver hears only a SOCKS reply
 * code from the route's proxy, the route knows why ({@link SshTunnels.Route#lastFailure}).
 */
final class MongoTunnel {

  private MongoTunnel() {}

  /** {@code result}, or the tunnel's own failure when the driver's came from it. */
  static TestResult failure(SshTunnels.Route route, TestResult result) {
    if (route == null || result.ok() || result.needsConfirmation() != null) {
      return result;
    }
    SshTunnels.TunnelException tunnel = route.lastFailure();
    if (tunnel == null) {
      return result;
    }
    return TestResult.failure(tunnel.code(), tunnel.getMessage(), result.error() == null ? null
        : result.error().technical()).withChecks(result.checks());
  }

  /** A call's failure to reach MongoDB, said as the tunnel's failure when that was the cause. */
  static ConnectorException call(SshTunnels.Route route, ConnectorException e) {
    String tunnel = message(route);
    if (tunnel == null || e.kind() != ConnectorException.Kind.RESOURCE_UNAVAILABLE) {
      return e;
    }
    return ConnectorException.unavailable(tunnel, e);
  }

  /** The tunnel's failure behind a call's connection failure, or {@code null}. */
  static String message(SshTunnels.Route route) {
    SshTunnels.TunnelException tunnel = route == null ? null : route.lastFailure();
    return tunnel == null ? null : tunnel.getMessage();
  }
}
