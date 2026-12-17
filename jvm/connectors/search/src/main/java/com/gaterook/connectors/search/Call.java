package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connectors.ssh.SshTunnels;

/**
 * One call's way to the store: the connection, its secrets and the call's context.
 *
 * @param tunnel the connection's SSH tunnel (docs/ssh-tunnels.md), {@code null} without one
 */
record Call(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, SshTunnels.Route tunnel) {

  /** A call without a tunnel. */
  Call(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    this(cfg, secrets, ctx, null);
  }

  /** The same call for {@code other}, a variant of its connection (another database of the same server). */
  Call with(ConnectionConfig other) {
    return new Call(other, secrets, ctx, tunnel);
  }
}
