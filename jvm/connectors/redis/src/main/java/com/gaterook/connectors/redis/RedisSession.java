package com.gaterook.connectors.redis;

import com.gaterook.connector.api.ConnectorException;
import java.net.SocketTimeoutException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import redis.clients.jedis.BuilderFactory;
import redis.clients.jedis.CommandArguments;
import redis.clients.jedis.CommandObject;
import redis.clients.jedis.exceptions.JedisConnectionException;
import redis.clients.jedis.exceptions.JedisDataException;

/**
 * One call's connection of a pool: the commands of the call go one after the other through its
 * {@link RedisCommandExecutor}. A socket that served an earlier call and turns out dead on the first read is
 * replaced once. Writes use a separate executor mode and are never retried; {@code redis_info}'s reads of the server's
 * state use one more. {@link #abort()} cuts a cancelled call; {@link #close()} returns a healthy connection to its
 * pool and drops a broken one.
 */
final class RedisSession implements AutoCloseable {

  private final RedisClients.Pool pool;
  private final Clock clock;
  private final Instant deadline;
  private BoundedConnection connection;
  private RedisCommandExecutor executor;
  private int keep = -1;
  private int inspectionBytes;
  private boolean reused;
  private boolean sentAny;
  private volatile boolean aborted;

  RedisSession(RedisClients.Pool pool, RedisClients.Borrowed borrowed, Clock clock, Instant deadline)
      throws ConnectorException {
    this.pool = pool;
    this.clock = clock;
    this.deadline = deadline;
    attach(borrowed);
  }

  RedisSettings settings() {
    return pool.settings;
  }

  /** A command on the wire, as its raw reply (RESP2: {@code byte[]}, {@code Long}, {@code List}, {@code null}). */
  Object call(Cmd command, Object... args) throws ConnectorException {
    return call(RedisCommandExecutor.Mode.READS, command, args);
  }

  /**
   * A read of the server's state for {@code redis_info} ({@code INFO} of a section, {@code DBSIZE}): through an
   * executor of its own mode, whose allowlist holds only these; each bulk string keeps at most {@code bytes} bytes
   * ({@link #read}), all of it for 0 or less.
   */
  Object state(int bytes, Cmd command, Object... args) throws ConnectorException {
    keep = bytes;
    try {
      return call(RedisCommandExecutor.Mode.STATE, command, args);
    } finally {
      keep = -1;
      if (connection != null) {
        connection.keep(-1);
      }
    }
  }

  private Object call(RedisCommandExecutor.Mode mode, Cmd command, Object... args) throws ConnectorException {
    CommandArguments a = args(command, args);
    while (true) {
      connection.keep(keep);
      connection.inspectionBytes(inspectionBytes);
      try {
        RedisCommandExecutor x = mode == RedisCommandExecutor.Mode.READS ? executor
            : new RedisCommandExecutor(connection, mode, clock, deadline, pool.settings.commandTimeoutMs());
        Object reply = x.executeCommand(new CommandObject<>(a, BuilderFactory.RAW_OBJECT));
        sentAny = true;
        return reply;
      } catch (JedisConnectionException e) {
        if (!retry(e)) {
          throw e;
        }
      }
    }
  }

  Object inspect(int bytes, int cell, Cmd command, Object... args) throws ConnectorException {
    inspectionBytes = bytes;
    try {
      return read(cell, command, args);
    } catch (BoundedConnection.Oversized e) {
      abort(); // The unread tail must not become the next call's response.
      throw ConnectorException.resourceError(e.getMessage(), null);
    } finally {
      inspectionBytes = 0;
      if (connection != null) connection.inspectionBytes(0);
    }
  }

  /** {@link #write(RedisWrite, int)} with the whole reply. */
  Object write(RedisWrite write) throws ConnectorException {
    return write(write, -1);
  }

  /**
   * A write is never retried: losing its reply does not mean Redis did not apply it, so a connection that fails once
   * the write was sent is an unknown outcome ({@code OUTCOME_UNKNOWN}: the core never runs the request again, and the
   * circuit breaker doesn't count it). A connection that served an earlier call is checked with a {@code PING} first,
   * which {@link #call} replaces once if it went stale, so that a dead pooled socket is an ordinary failure before
   * anything was written rather than an unknown outcome. Each bulk string of the reply (the values LPOP and RPOP
   * remove) keeps at most {@code bytes} bytes, as in {@link #read}; all of it for 0 or less.
   */
  Object write(RedisWrite write, int bytes) throws ConnectorException {
    if (aborted) {
      throw ConnectorException.timeout("The call was stopped before the command was sent.");
    }
    if (reused && !sentAny) {
      call(Cmd.PING);
    }
    RedisCommandExecutor writer = new RedisCommandExecutor(connection, RedisCommandExecutor.Mode.WRITES, clock,
        deadline, pool.settings.commandTimeoutMs());
    sentAny = true;
    connection.keep(bytes);
    try {
      return writer.executeCommand(new CommandObject<>(args(write.command(), write.arguments().toArray()),
          BuilderFactory.RAW_OBJECT));
    } catch (JedisConnectionException e) {
      abort();
      throw ConnectorException.outcomeUnknown("Outcome unknown: Redis did not confirm the write on "
          + pool.settings.hostPort() + "; " + write.unconfirmed(), e);
    } finally {
      if (connection != null) {
        connection.keep(-1);
      }
    }
  }

  /**
   * A read of values: like {@link #call}, but each bulk string of the reply keeps at most {@code bytes} bytes. A longer
   * one is a {@link BoundedConnection.Cut}, its rest read off the socket without being held.
   */
  Object read(int bytes, Cmd command, Object... args) throws ConnectorException {
    keep = bytes;
    try {
      return call(command, args);
    } finally {
      keep = -1;
      if (connection != null) {
        connection.keep(-1);
      }
    }
  }

  /** {@code commands} in one round trip: each reply, or the {@link JedisDataException} the server answered. */
  List<Object> batch(List<CommandArguments> commands) throws ConnectorException {
    while (true) {
      try {
        List<Object> replies = executor.executeBatch(commands);
        sentAny = true;
        return replies;
      } catch (JedisConnectionException e) {
        if (!retry(e)) {
          throw e;
        }
      }
    }
  }

  static CommandArguments args(Cmd command, Object... args) {
    CommandArguments a = new CommandArguments(command);
    for (Object o : args) {
      if (o instanceof byte[] b) {
        a.add(b);
      } else {
        a.add(String.valueOf(o));
      }
    }
    return a;
  }

  /** Cuts the socket: a cancelled call's command returns at once with an error, and the connection is dropped. */
  void abort() {
    aborted = true;
    BoundedConnection c = connection;
    if (c != null) {
      RedisClients.disconnect(c);
    }
  }

  @Override
  public void close() {
    BoundedConnection c = connection;
    connection = null;
    if (c != null) {
      pool.release(c, aborted);
    }
  }

  private void attach(RedisClients.Borrowed borrowed) throws ConnectorException {
    connection = borrowed.connection();
    reused = borrowed.reused();
    executor = new RedisCommandExecutor(connection, RedisCommandExecutor.Mode.READS, clock, deadline,
        pool.settings.commandTimeoutMs());
    if (!reused && pool.settings.noTouch() && !pool.noTouchUnsupported()) {
      // Reads of the agent shouldn't change what the server evicts next (Redis 7.2+, report 05 §6).
      try {
        executor.executeCommand(new CommandObject<>(args(Cmd.CLIENT, "NO-TOUCH", "ON"), BuilderFactory.RAW_OBJECT));
      } catch (JedisDataException e) {
        pool.noTouchUnsupported(true);
      } catch (RuntimeException e) {
        close();
        throw e;
      }
    }
  }

  private boolean retry(JedisConnectionException e) throws ConnectorException {
    if (aborted || sentAny || !reused || e instanceof BoundedConnection.Oversized || e.getCause() instanceof SocketTimeoutException) {
      return false;
    }
    pool.release(connection, true);
    connection = null;
    attach(pool.borrow(deadline));
    return true;
  }
}
