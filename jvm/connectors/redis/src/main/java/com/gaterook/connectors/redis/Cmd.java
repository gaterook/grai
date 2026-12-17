package com.gaterook.connectors.redis;

import java.nio.charset.StandardCharsets;
import redis.clients.jedis.commands.ProtocolCommand;

/**
 * Every command this connector builds. Separate executor modes allow reads of keys, bounded writes, the server's state
 * or exact connection probes. The agent never supplies a command name.
 */
enum Cmd implements ProtocolCommand {
  // Reads (report 05 §3.4–3.7; all O(limit), no KEYS, no HGETALL/SMEMBERS, strings by GETRANGE past the limit).
  PING, HELLO, CLIENT, TYPE, PTTL, MEMORY, DBSIZE, SCAN,
  STRLEN, GET, GETRANGE, HLEN, HSCAN, LLEN, LRANGE, SCARD, SSCAN, ZCARD, ZRANGE, XLEN, XREVRANGE,
  JSON_GET("JSON.GET"), FT_INFO("FT.INFO"), FT_SEARCH("FT.SEARCH"), XINFO, XPENDING,
  // Writes: one validated key (DEL: up to 1,000, PUBLISH: a channel) and bounded values; SET also has a non-writing
  // permission probe shape.
  SET, HSET, LPUSH, RPUSH, SADD, ZADD, DEL, PEXPIRE, PERSIST, HDEL, SREM, ZREM, LPOP, RPOP, INCRBY, PUBLISH, XADD, RENAMENX,
  // Test connection only: they can't change anything in the shape the probe executor allows. INFO of a listed
  // section is also redis_info's, in an executor mode of its own.
  ACL, CONFIG, COMMAND, INFO;

  private final byte[] raw;

  Cmd() {
    this.raw = name().getBytes(StandardCharsets.US_ASCII);
  }

  Cmd(String wire) {
    this.raw = wire.getBytes(StandardCharsets.US_ASCII);
  }

  @Override
  public byte[] getRaw() {
    return raw.clone();
  }

  /** The name on the wire, {@code JSON.GET} for {@link #JSON_GET}. */
  String wire() {
    return new String(raw, StandardCharsets.US_ASCII);
  }
}
