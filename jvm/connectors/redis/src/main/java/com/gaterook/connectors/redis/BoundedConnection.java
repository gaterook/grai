package com.gaterook.connectors.redis;

import java.util.ArrayList;
import java.util.List;
import redis.clients.jedis.Connection;
import redis.clients.jedis.JedisClientConfig;
import redis.clients.jedis.JedisSocketFactory;
import redis.clients.jedis.Protocol;
import redis.clients.jedis.PushConsumerChain;
import redis.clients.jedis.exceptions.JedisConnectionException;
import redis.clients.jedis.exceptions.JedisDataException;
import redis.clients.jedis.util.RedisInputStream;

/**
 * A Jedis connection whose replies can keep only the head of each long bulk string. Jedis allocates a bulk string
 * whole as soon as it reads its length, so a page of large list elements would take their full size from the core's
 * heap even though the answer shows a few kilobytes of each. While {@link #keep} is set, a longer bulk string is read
 * off the socket in small pieces and only its head is kept, as a {@link Cut} that knows the whole length. The reply
 * stays aligned, so the connection stays usable; error replies are read by Jedis itself.
 */
final class BoundedConnection extends Connection {

  /** The first bytes of a bulk string of {@code length} bytes. */
  record Cut(byte[] head, long length) {}

  private static final int SKIP_CHUNK = 8 * 1024;

  /**
   * Bytes kept of each bulk string; 0 or less: whole, read by Jedis. No initializer: Jedis' constructor already reads
   * the handshake's replies, before this class' fields are set. One session uses a connection at a time.
   */
  private int keep;
  private int inspectionBytes;

  void inspectionBytes(int bytes) {
    inspectionBytes = bytes;
  }

  static final class Oversized extends JedisConnectionException {
    private static final long serialVersionUID = 1L;
    Oversized() { super("The Redis metadata response exceeds its size or nesting limit."); }
  }

  private static final class ReplyLimit {
    int left;
    ReplyLimit(int bytes) { left = bytes; }
    void consume(long count) {
      if (count < 0 || count > left) throw new Oversized();
      left -= (int) count;
    }
  }

  BoundedConnection(JedisSocketFactory sockets, JedisClientConfig config) {
    super(sockets, config);
  }

  /** Bulk strings of the next replies keep at most {@code bytes} bytes; 0 or less: whole, as Jedis reads them. */
  void keep(int bytes) {
    keep = bytes;
  }

  @Override
  protected Object protocolRead(RedisInputStream is, PushConsumerChain consumer) {
    int k = keep;
    if (inspectionBytes > 0) {
      return inspect(is, k, inspectionBytes);
    }
    return k <= 0 || is.peek(Protocol.MINUS_BYTE) ? super.protocolRead(is, consumer) : read(is, k);
  }

  /**
   * A RESP2 reply as {@link Protocol#read} returns it, except that a bulk string longer than {@code keep} bytes is a
   * {@link Cut}. The connection asks for RESP2, so other types are a broken stream.
   */
  static Object read(RedisInputStream is, int keep) {
    return read(is, keep, null, 0);
  }

  static Object inspect(RedisInputStream is, int keep, int bytes) {
    return read(is, keep, new ReplyLimit(bytes), 0);
  }

  private static Object read(RedisInputStream is, int keep, ReplyLimit limit, int depth) {
    if (limit != null) {
      if (depth > 12) throw new Oversized();
      limit.consume(24);
    }
    byte b = is.readByte();
    return switch (b) {
      case Protocol.PLUS_BYTE -> limit == null ? is.readLineBytes() : line(is, limit);
      case Protocol.MINUS_BYTE -> {
        if (limit == null || depth > 0) throw new JedisConnectionException("Unexpected nested Redis error.");
        throw new JedisDataException(new String(line(is, limit), java.nio.charset.StandardCharsets.UTF_8));
      }
      case Protocol.COLON_BYTE -> is.readLongCrLf();
      case Protocol.DOLLAR_BYTE -> bulk(is, keep, limit);
      case Protocol.ASTERISK_BYTE -> array(is, keep, limit, depth);
      default -> throw new JedisConnectionException("Unknown reply: " + (char) b);
    };
  }

  private static byte[] line(RedisInputStream input, ReplyLimit limit) {
    var data = new java.io.ByteArrayOutputStream();
    while (true) {
      byte next = input.readByte();
      limit.consume(1);
      if (next == '\r') {
        if (input.readByte() != '\n') throw new JedisConnectionException("Malformed Redis metadata response.");
        return data.toByteArray();
      }
      data.write(next);
    }
  }

  private static List<Object> array(RedisInputStream is, int keep, ReplyLimit limit, int depth) {
    int n = is.readIntCrLf();
    if (n < 0) {
      return null;
    }
    if (limit != null) limit.consume((long) n * 8);
    // The count is the server's: room grows with what actually arrives.
    List<Object> out = new ArrayList<>(Math.min(n, 1_024));
    for (int i = 0; i < n; i++) {
      if (limit == null && is.peek(Protocol.MINUS_BYTE)) {
        try {
          out.add(Protocol.read(is));
        } catch (JedisDataException e) {
          out.add(e);
        }
      } else {
        out.add(read(is, keep, limit, depth + 1));
      }
    }
    return out;
  }

  private static Object bulk(RedisInputStream is, int keep, ReplyLimit limit) {
    long length = is.readLongCrLf();
    if (length == -1) {
      return null;
    }
    if (length < 0) {
      throw new JedisConnectionException("Invalid bulk length " + length);
    }
    if (limit != null) limit.consume(length);
    byte[] head = new byte[(int) Math.min(length, keep)];
    fill(is, head, head.length);
    long left = length - head.length;
    if (left > 0) {
      byte[] scratch = new byte[(int) Math.min(left, SKIP_CHUNK)];
      while (left > 0) {
        left -= fill(is, scratch, (int) Math.min(left, scratch.length));
      }
    }
    is.readByte();
    is.readByte();
    return head.length == length ? head : new Cut(head, length);
  }

  private static int fill(RedisInputStream is, byte[] into, int length) {
    int offset = 0;
    while (offset < length) {
      int n = is.read(into, offset, length - offset);
      if (n < 0) {
        throw new JedisConnectionException("It seems like server has closed the connection.");
      }
      offset += n;
    }
    return length;
  }
}
