/**
 * Redis connector ({@code redis}), report 05.
 *
 * <p>{@code redis_get} and {@code redis_scan} use a read-only command allowlist, {@code redis_info} one of its own
 * ({@code INFO} of a listed section and {@code DBSIZE}). Sixteen typed change tools — writes, deletions of keys and
 * elements, pops, expirations, counters, pub/sub messages and stream entries — use a separate, bounded allowlist,
 * default to approval, run only with the approved request and never retry a command after losing its reply. All tools
 * enforce the connection's database and key scopes; a channel is held to the key lists as a key is. Raw commands,
 * scripts, transactions and administrative commands are not exposed.
 */
package com.gaterook.connectors.redis;
