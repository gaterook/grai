package com.gaterook.connectors.kubernetes;

import io.fabric8.kubernetes.client.http.WebSocket;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import tools.jackson.databind.JsonNode;

/**
 * One exec stream as GateRook reads it: the remote command protocol of the {@code exec} subresource, binary WebSocket
 * messages whose first byte is the channel — 1 stdout, 2 stderr, 3 the {@code Status} that ends the command
 * ({@code v4.channel.k8s.io}), and with {@code v5.channel.k8s.io} also 255, the close of the channel named by the next
 * byte. stdout and stderr are kept apart, together within a byte and a line budget; the first byte past either is
 * where the reading ends ({@link End#CUT}). The Status, the server's close, a broken connection, a text message (the
 * binary protocols have none) and the caller's stop (its timeout, a cancellation) end it too.
 *
 * <p>Whatever arrives after the end is read and dropped, within a bound, so that the close handshake can finish. The
 * output is untrusted and may hold the container's secrets: nothing here logs it.
 */
final class ExecSession implements WebSocket.Listener {

  static final int STDOUT = 1;
  static final int STDERR = 2;
  static final int ERROR = 3;
  /** v5: the sender closed the channel named by the next byte. */
  static final int CLOSE = 255;
  /** A Status is a small JSON document; more than this on the error channel isn't one. */
  static final int MAX_STATUS_BYTES = 64 * 1024;
  /** What is read and dropped after the end before GateRook stops asking for more. */
  private static final long MAX_DRAINED_BYTES = 64L << 20;

  /** How the reading ended. */
  enum End {
    /** The Status arrived: the command is done, with an exit code or a failure without one. */
    STATUS,
    /** stdout and stderr reached the byte or the line budget. */
    CUT,
    /** The server closed the stream without a Status. */
    CLOSED,
    /** The connection broke. */
    BROKEN,
    /** A message the protocol doesn't have: text, or an error channel too long for a Status. */
    PROTOCOL,
    /** The caller stopped reading: its timeout or a cancellation. */
    STOPPED
  }

  private final String subprotocol;
  private final boolean v5;
  private final int maxBytes;
  private final int maxLines;
  private final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
  private final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
  private final ByteArrayOutputStream status = new ByteArrayOutputStream();
  private final Set<Integer> closedChannels = new TreeSet<>();
  private final CompletableFuture<End> done = new CompletableFuture<>();
  private long stdoutBytes;
  private long stderrBytes;
  private int lines;
  private boolean cutByLines;
  private JsonNode statusTree;
  private End end;
  private Throwable error;
  private long drained;

  /**
   * @param subprotocol the one the upgrade offered: v5 adds the close of a channel
   * @param maxBytes what stdout and stderr may hold together
   * @param maxLines how many lines they may hold together
   */
  ExecSession(String subprotocol, int maxBytes, int maxLines) {
    this.subprotocol = subprotocol;
    this.v5 = K8sApi.CHANNEL_V5.equals(subprotocol);
    this.maxBytes = Math.max(1, maxBytes);
    this.maxLines = Math.max(1, maxLines);
  }

  // ── what the WebSocket delivers, one message at a time ──────────────────────────────────────────────────────

  @Override
  public void onMessage(WebSocket ws, ByteBuffer bytes) {
    boolean more;
    synchronized (this) {
      if (end == null) {
        read(bytes);
        more = true;
      } else {
        drained += bytes.remaining();
        more = drained < MAX_DRAINED_BYTES;
      }
    }
    if (more) {
      ws.request();
    }
  }

  @Override
  public void onMessage(WebSocket ws, String text) {
    boolean more;
    synchronized (this) {
      drained += end == null ? 0 : text.length();
      finish(End.PROTOCOL, null);
      more = drained < MAX_DRAINED_BYTES;
    }
    if (more) {
      ws.request();
    }
  }

  @Override
  public synchronized void onClose(WebSocket ws, int code, String reason) {
    finish(End.CLOSED, null);
  }

  @Override
  public synchronized void onError(WebSocket ws, Throwable t) {
    finish(End.BROKEN, t);
  }

  /** One binary message: the channel, then its data. An empty message (the server's "ready") carries nothing. */
  private void read(ByteBuffer m) {
    if (!m.hasRemaining()) {
      return;
    }
    int channel = m.get() & 0xFF;
    switch (channel) {
      case STDOUT -> output(m, stdout, true);
      case STDERR -> output(m, stderr, false);
      case ERROR -> status(m);
      case CLOSE -> {
        if (v5 && m.hasRemaining()) {
          closedChannels.add(m.get() & 0xFF);
        }
      }
      default -> {
        // stdin (0) and resize (4) are the client's to send; nothing else is a channel of exec.
      }
    }
  }

  /** Keeps what fits the budget; the first byte that doesn't ends the reading. */
  private void output(ByteBuffer m, ByteArrayOutputStream into, boolean out) {
    int n = m.remaining();
    if (out) {
      stdoutBytes += n;
    } else {
      stderrBytes += n;
    }
    int keep = 0;
    while (keep < n) {
      if (stdout.size() + stderr.size() + keep >= maxBytes) {
        break;
      }
      if (lines >= maxLines) {
        cutByLines = true;
        break;
      }
      if (m.get(m.position() + keep) == '\n') {
        lines++;
      }
      keep++;
    }
    byte[] kept = new byte[keep];
    m.get(kept);
    into.write(kept, 0, keep);
    if (keep < n) {
      finish(End.CUT, null);
    }
  }

  /** The error channel: a Status, ended as soon as it is whole JSON. */
  private void status(ByteBuffer m) {
    if (status.size() + m.remaining() > MAX_STATUS_BYTES) {
      finish(End.PROTOCOL, null);
      return;
    }
    byte[] b = new byte[m.remaining()];
    m.get(b);
    status.write(b, 0, b.length);
    if (status.size() == 0) {
      return;
    }
    try {
      JsonNode tree = K8sApi.JSON.readTree(status.toByteArray());
      if (tree != null && tree.isObject()) {
        statusTree = tree;
        finish(End.STATUS, null);
      }
    } catch (RuntimeException partial) {
      // Not whole yet, or not JSON: the close tells which.
    }
  }

  private void finish(End e, Throwable t) {
    if (end == null) {
      end = e;
      error = t;
      done.complete(e);
    }
  }

  // ── what the call reads ─────────────────────────────────────────────────────────────────────────────────────

  /** The end, waiting at most {@code wait} for it; {@code null} when it hasn't come by then. */
  End await(Duration wait) throws InterruptedException {
    try {
      return done.get(Math.max(1, wait.toMillis()), TimeUnit.MILLISECONDS);
    } catch (TimeoutException e) {
      return null;
    } catch (ExecutionException e) {
      throw new IllegalStateException("The exec stream never fails its own end", e);
    }
  }

  /** Ends the reading for the caller unless it ended already; the end it has now. */
  synchronized End stop() {
    finish(End.STOPPED, null);
    return end;
  }

  String subprotocol() {
    return subprotocol;
  }

  synchronized End end() {
    return end;
  }

  /** What broke the connection, for {@link End#BROKEN}. */
  synchronized Throwable error() {
    return error;
  }

  /** What the reading kept of stdout. */
  synchronized byte[] stdout() {
    return stdout.toByteArray();
  }

  synchronized byte[] stderr() {
    return stderr.toByteArray();
  }

  /** Bytes that arrived on stdout, also those past the budget in the message that reached it. */
  synchronized long stdoutBytes() {
    return stdoutBytes;
  }

  synchronized long stderrBytes() {
    return stderrBytes;
  }

  /** Whether the line budget, not the byte budget, ended the reading. */
  synchronized boolean cutByLines() {
    return cutByLines;
  }

  /** The Status of the error channel, or {@code null} when none came whole. */
  synchronized JsonNode status() {
    return statusTree;
  }

  /** What came on the error channel without being a Status: a server's last word, or nothing. */
  synchronized byte[] statusBytes() {
    return status.toByteArray();
  }

  /** The channels a v5 server said it closed. */
  synchronized Set<Integer> closedChannels() {
    return Set.copyOf(closedChannels);
  }

  /**
   * {@code b} without a UTF-8 sequence that a cut left incomplete at its end, which would decode as a replacement
   * character.
   */
  static byte[] wholeCharacters(byte[] b) {
    for (int i = b.length - 1; i >= Math.max(0, b.length - 4); i--) {
      int v = b[i] & 0xFF;
      if (v < 0x80) {
        return b;
      }
      if (v >= 0xC0) {
        int length = v >= 0xF0 ? 4 : v >= 0xE0 ? 3 : 2;
        return b.length - i >= length ? b : Arrays.copyOf(b, i);
      }
    }
    return b;
  }
}
