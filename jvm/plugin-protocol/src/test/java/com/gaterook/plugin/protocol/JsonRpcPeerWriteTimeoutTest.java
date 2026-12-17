package com.gaterook.plugin.protocol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * A peer whose other side stops reading (a plugin host that no longer reads its input): with a write timeout no
 * sender waits longer than it, later frames fail at once, and closing doesn't wait for the stuck frame. Frames still
 * keep their order and conversations work as without a writer.
 */
class JsonRpcPeerWriteTimeoutTest {

  private static final Duration TIMEOUT = Duration.ofMillis(300);

  /** The input of a process that stopped reading: a write waits until the process ends, then fails. */
  private static final class Unread extends OutputStream {
    private final CountDownLatch ended = new CountDownLatch(1);
    private final CountDownLatch closed = new CountDownLatch(1);
    private final AtomicInteger writes = new AtomicInteger();

    @Override
    public void write(int b) throws IOException {
      write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      writes.incrementAndGet();
      try {
        ended.await();
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      throw new IOException("Broken pipe");
    }

    @Override
    public void close() {
      closed.countDown();
    }

    void end() {
      ended.countDown();
    }
  }

  private static JsonRpcPeer peer(OutputStream out) {
    return new JsonRpcPeer(new ByteArrayInputStream(new byte[0]), out, (method, params, call) -> null,
        JsonRpcPeer.Options.defaults().name("core").writeTimeout(TIMEOUT));
  }

  @Test
  void aSenderWaitsNoLongerThanTheWriteTimeoutWhenTheOtherSideStopsReading() {
    Unread out = new Unread();
    JsonRpcPeer peer = peer(out);
    try {
      JsonRpcPeer.Call<JsonNode> first = assertTimeoutPreemptively(Duration.ofSeconds(5),
          () -> peer.request(Gpp.HOST_PING, GppJson.object()));
      assertThatThrownBy(() -> first.get(Duration.ofSeconds(1))).isInstanceOf(JsonRpcPeer.PeerClosedException.class)
          .hasMessageContaining("no longer listens");

      // Nothing more reaches the stream: the other side isn't listening, and a sender learns it at once.
      JsonRpcPeer.Call<JsonNode> second = assertTimeoutPreemptively(Duration.ofSeconds(1),
          () -> peer.request(Gpp.HOST_PING, GppJson.object()));
      assertThatThrownBy(() -> second.get(Duration.ofMillis(100)))
          .isInstanceOf(JsonRpcPeer.PeerClosedException.class);
      assertTimeoutPreemptively(Duration.ofSeconds(1), () -> peer.notify("host/log", GppJson.object()));
      assertThat(out.writes.get()).as("frames handed to the stream").isEqualTo(1);

      assertTimeoutPreemptively(Duration.ofSeconds(5), peer::close);
    } finally {
      out.end();
    }
  }

  /**
   * Closing ends the conversation, so it waits for no frame: not for one the other side doesn't read, whatever time
   * that frame still has. Nothing more is accepted, the input closes at once, and the stream closes when the write
   * that waits in it ends.
   */
  @Test
  void closingDoesNotWaitForAFrameTheOtherSideDoesNotRead() throws Exception {
    Unread out = new Unread();
    CountDownLatch inputClosed = new CountDownLatch(1);
    InputStream in = new InputStream() {
      @Override
      public int read() {
        return -1;
      }

      @Override
      public void close() {
        inputClosed.countDown();
      }
    };
    // A write timeout long enough that a close which waited for the frame is seen to wait.
    JsonRpcPeer peer = new JsonRpcPeer(in, out, (method, params, call) -> null,
        JsonRpcPeer.Options.defaults().name("core").writeTimeout(Duration.ofSeconds(30)));
    Thread sender = Thread.ofPlatform().daemon().start(() -> peer.notify("host/log", GppJson.object()));
    try {
      for (int i = 0; i < 500 && out.writes.get() == 0; i++) {
        Thread.sleep(10);
      }
      assertThat(out.writes.get()).as("the frame waits in the stream").isEqualTo(1);

      assertTimeoutPreemptively(Duration.ofSeconds(5), peer::close);

      assertThat(inputClosed.getCount()).as("the input is closed").isZero();
      assertThatThrownBy(() -> peer.request(Gpp.HOST_PING, GppJson.object()).get(Duration.ofSeconds(1)))
          .isInstanceOf(JsonRpcPeer.PeerClosedException.class);
      assertThat(out.closed.getCount()).as("the stream stays open while the frame waits in it").isEqualTo(1);

      out.end();
      assertThat(out.closed.await(5, TimeUnit.SECONDS)).as("the stream closed when the write ended").isTrue();
      sender.join(5_000);
      assertThat(sender.isAlive()).as("the sender of the frame is told").isFalse();
      assertThat(out.writes.get()).as("frames handed to the stream").isEqualTo(1);
    } finally {
      out.end();
    }
  }

  @Test
  void anInterruptDoesNotCutAWriteShort() throws Exception {
    Unread out = new Unread();
    JsonRpcPeer peer = peer(out);
    try {
      Thread.currentThread().interrupt();
      long started = System.nanoTime();
      JsonRpcPeer.Call<JsonNode> call = peer.request(Gpp.HOST_PING, GppJson.object());
      long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

      assertThat(Thread.interrupted()).as("the interrupt is kept for the caller").isTrue();
      assertThat(waited).as("the frame was given its time").isGreaterThanOrEqualTo(TIMEOUT.toMillis() - 50);
      assertThatThrownBy(() -> call.get(Duration.ofMillis(100))).isInstanceOf(JsonRpcPeer.PeerClosedException.class);
    } finally {
      Thread.interrupted();
      out.end();
      peer.close();
    }
  }

  @Test
  void withAWriterFramesKeepTheirOrderAndAnswersArrive() throws Exception {
    MemoryPipe coreToHost = new MemoryPipe();
    MemoryPipe hostToCore = new MemoryPipe();
    List<String> seen = new CopyOnWriteArrayList<>();
    JsonRpcPeer host = new JsonRpcPeer(coreToHost.in(), hostToCore.out(), new JsonRpcPeer.Handler() {
      @Override
      public Object handle(String method, JsonNode params, JsonRpcPeer.Incoming call) {
        return GppJson.object().put("echo", params.path("n").asInt());
      }

      @Override
      public void notification(String method, JsonNode params) {
        seen.add(params.path("n").asString());
      }
    }, JsonRpcPeer.Options.defaults().name("host").hostIds(true)).start();
    JsonRpcPeer core = new JsonRpcPeer(hostToCore.in(), coreToHost.out(), (method, params, call) -> null,
        JsonRpcPeer.Options.defaults().name("core").writeTimeout(Duration.ofSeconds(5))).start();
    try {
      List<String> sent = new ArrayList<>();
      for (int i = 0; i < 200; i++) {
        core.notify("host/log", GppJson.object().put("n", String.valueOf(i)));
        sent.add(String.valueOf(i));
      }
      JsonNode answer = core.request("connector/test", GppJson.object().put("n", 7)).get(Duration.ofSeconds(5));

      assertThat(answer.path("echo").asInt()).isEqualTo(7);
      // Notifications are handled on the host's reader thread in order, and before the answer that follows them.
      assertThat(seen).containsExactlyElementsOf(sent);
    } finally {
      core.close();
      host.close();
    }
  }
}
