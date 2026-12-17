package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.ExecToolTest.frame;
import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connectors.kubernetes.ExecSession.End;
import io.fabric8.kubernetes.client.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * The frames of the remote command protocol as {@link ExecSession} reads them, one message at a time like the
 * WebSocket delivers them: what each channel carries, what ends the reading, and what is dropped after the end.
 */
class ExecSessionTest {

  /** A WebSocket that counts how often more was asked for. */
  private static final class Socket implements WebSocket {
    int requested;

    @Override
    public boolean send(ByteBuffer buffer) {
      return false;
    }

    @Override
    public boolean sendClose(int code, String reason) {
      return true;
    }

    @Override
    public long queueSize() {
      return 0;
    }

    @Override
    public void request() {
      requested++;
    }
  }

  private final Socket ws = new Socket();

  private static ByteBuffer message(byte[] bytes) {
    return ByteBuffer.wrap(bytes);
  }

  @Test
  void v5ChannelsArriveApartAndTheStatusEndsTheCommand() throws Exception {
    ExecSession s = new ExecSession(K8sApi.CHANNEL_V5, 1024, 100);

    s.onMessage(ws, message(frame(1, "")));
    s.onMessage(ws, message(frame(1, "out\n")));
    s.onMessage(ws, message(frame(2, "err\n")));
    s.onMessage(ws, message(new byte[] {(byte) 255, 2}));
    s.onMessage(ws, message(new byte[0]));
    s.onMessage(ws, message(frame(4, "{\"Width\":80}")));
    assertThat(s.end()).isNull();
    s.onMessage(ws, message(frame(3, "{\"metadata\":{},\"status\":\"Succ")));
    assertThat(s.end()).as("half a Status").isNull();
    s.onMessage(ws, message(frame(3, "ess\"}")));

    assertThat(s.await(Duration.ofMillis(10))).isEqualTo(End.STATUS);
    assertThat(s.status().path("status").asString()).isEqualTo("Success");
    assertThat(new String(s.stdout(), StandardCharsets.UTF_8)).isEqualTo("out\n");
    assertThat(new String(s.stderr(), StandardCharsets.UTF_8)).isEqualTo("err\n");
    assertThat(s.closedChannels()).containsExactly(2);
    assertThat(ws.requested).as("one request after each message").isEqualTo(8);
  }

  @Test
  void v4HasNoCloseChannel() {
    ExecSession s = new ExecSession(K8sApi.CHANNEL_V4, 1024, 100);

    s.onMessage(ws, message(new byte[] {(byte) 255, 1}));
    s.onMessage(ws, message(frame(1, "still open")));

    assertThat(s.closedChannels()).isEmpty();
    assertThat(new String(s.stdout(), StandardCharsets.UTF_8)).isEqualTo("still open");
  }

  @Test
  void theBudgetsAreSharedAndTheFirstByteOverEndsTheReading() {
    ExecSession bytes = new ExecSession(K8sApi.CHANNEL_V5, 10, 100);
    bytes.onMessage(ws, message(frame(1, "123456")));
    bytes.onMessage(ws, message(frame(2, "abcdef")));
    assertThat(bytes.end()).isEqualTo(End.CUT);
    assertThat(bytes.cutByLines()).isFalse();
    assertThat(new String(bytes.stderr(), StandardCharsets.UTF_8)).isEqualTo("abcd");
    assertThat(bytes.stderrBytes()).isEqualTo(6);

    ExecSession lines = new ExecSession(K8sApi.CHANNEL_V5, 1024, 2);
    lines.onMessage(ws, message(frame(2, "a\n")));
    lines.onMessage(ws, message(frame(1, "b\nc")));
    assertThat(lines.end()).isEqualTo(End.CUT);
    assertThat(lines.cutByLines()).isTrue();
    assertThat(new String(lines.stdout(), StandardCharsets.UTF_8)).isEqualTo("b\n");

    // Exactly at the budget is not over it.
    ExecSession exact = new ExecSession(K8sApi.CHANNEL_V5, 4, 2);
    exact.onMessage(ws, message(frame(1, "a\nb\n")));
    assertThat(exact.end()).isNull();
  }

  @Test
  void whatTheProtocolDoesNotHaveEndsTheReading() {
    ExecSession text = new ExecSession(K8sApi.CHANNEL_V5, 1024, 100);
    text.onMessage(ws, "1aGVsbG8=");
    assertThat(text.end()).isEqualTo(End.PROTOCOL);

    ExecSession huge = new ExecSession(K8sApi.CHANNEL_V5, 1024, 100);
    huge.onMessage(ws, message(frame(3, "x".repeat(ExecSession.MAX_STATUS_BYTES + 1))));
    assertThat(huge.end()).isEqualTo(End.PROTOCOL);

    // Not JSON, then the close: the server's last word stays for the answer.
    ExecSession words = new ExecSession(K8sApi.CHANNEL_V4, 1024, 100);
    words.onMessage(ws, message(frame(3, "error: unable to upgrade connection")));
    words.onClose(ws, 1000, "");
    assertThat(words.end()).isEqualTo(End.CLOSED);
    assertThat(new String(words.statusBytes(), StandardCharsets.UTF_8)).isEqualTo("error: unable to upgrade "
        + "connection");
  }

  @Test
  void afterTheEndMessagesAreDroppedUntilTheClose() {
    ExecSession s = new ExecSession(K8sApi.CHANNEL_V5, 4, 100);
    s.onMessage(ws, message(frame(1, "12345")));
    assertThat(s.end()).isEqualTo(End.CUT);
    int before = ws.requested;

    s.onMessage(ws, message(frame(1, "more")));
    s.onMessage(ws, message(frame(3, "{\"status\":\"Success\"}")));
    s.onClose(ws, 1000, "");

    assertThat(s.end()).as("the first end stays").isEqualTo(End.CUT);
    assertThat(new String(s.stdout(), StandardCharsets.UTF_8)).isEqualTo("1234");
    assertThat(s.status()).isNull();
    assertThat(ws.requested).as("draining asks for more until the close").isEqualTo(before + 2);
    assertThat(s.stop()).isEqualTo(End.CUT);
  }

  @Test
  void aBrokenConnectionAndTheCallersStopEndIt() throws Exception {
    ExecSession broken = new ExecSession(K8sApi.CHANNEL_V5, 1024, 100);
    broken.onError(ws, new java.io.IOException("connection reset"));
    assertThat(broken.end()).isEqualTo(End.BROKEN);
    assertThat(broken.error()).hasMessage("connection reset");

    ExecSession waiting = new ExecSession(K8sApi.CHANNEL_V5, 1024, 100);
    assertThat(waiting.await(Duration.ofMillis(20))).isNull();
    assertThat(waiting.stop()).isEqualTo(End.STOPPED);
  }

  @Test
  void aCutNeverLeavesHalfACharacter() {
    byte[] e = "é".getBytes(StandardCharsets.UTF_8);
    byte[] euro = "€".getBytes(StandardCharsets.UTF_8);

    assertThat(ExecSession.wholeCharacters(new byte[] {'a', e[0]})).containsExactly('a');
    assertThat(ExecSession.wholeCharacters(new byte[] {'a', e[0], e[1]})).containsExactly('a', e[0], e[1]);
    assertThat(ExecSession.wholeCharacters(new byte[] {'a', euro[0], euro[1]})).containsExactly('a');
    assertThat(ExecSession.wholeCharacters(new byte[] {'a', 'b'})).containsExactly('a', 'b');
    assertThat(ExecSession.wholeCharacters(new byte[0])).isEmpty();
  }
}
