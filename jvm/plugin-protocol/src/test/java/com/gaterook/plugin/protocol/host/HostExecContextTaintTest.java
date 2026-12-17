package com.gaterook.plugin.protocol.host;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Env;
import com.gaterook.plugin.protocol.Gpp;
import com.gaterook.plugin.protocol.GppJson;
import com.gaterook.plugin.protocol.JsonRpcPeer;
import com.gaterook.plugin.protocol.MemoryPipe;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * A value a plugin asks to mask ({@code taint/add}) reaches the core whatever its length. A peer doesn't send a
 * frame over the limit, and a value the core never heard of would leave the call's answer unmasked; so of a value
 * that may not fit a frame the start is sent, which is over what the core masks, and the core withholds the answer
 * as it does for the whole value.
 */
class HostExecContextTaintTest {

  private final MemoryPipe coreToHost = new MemoryPipe();
  private final MemoryPipe hostToCore = new MemoryPipe();
  private final List<String> values = new CopyOnWriteArrayList<>();
  private JsonRpcPeer core;
  private JsonRpcPeer host;

  @AfterEach
  void close() {
    if (core != null) {
      core.close();
    }
    if (host != null) {
      host.close();
    }
  }

  private HostExecContext context() {
    core = new JsonRpcPeer(hostToCore.in(), coreToHost.out(), new JsonRpcPeer.Handler() {
      @Override
      public Object handle(String method, JsonNode params, JsonRpcPeer.Incoming call) {
        return GppJson.object();
      }

      @Override
      public void notification(String method, JsonNode params) {
        if (Gpp.TAINT_ADD.equals(method)) {
          values.add(params.path("value").asString());
        }
      }
    }, JsonRpcPeer.Options.defaults().name("core")).start();
    host = new JsonRpcPeer(coreToHost.in(), hostToCore.out(), (method, params, call) -> null,
        JsonRpcPeer.Options.defaults().name("host").hostIds(true)).start();
    return new HostExecContext(host, null, new HostExecContext.Spec("tc_1", "ct_token", null, null, Env.DEV, null,
        Duration.ofSeconds(5), false, null, null, null, Path.of("."), null, "plugin.fixture",
        System.Logger.Level.INFO), Clock.systemUTC(), null);
  }

  @Test
  void aValueToMaskThatIsLongerThanAFrameReachesTheCoreByItsStart() throws Exception {
    HostExecContext ctx = context();
    String longer = "v".repeat(Gpp.MAX_FRAME_BYTES + 1);

    ctx.taint(longer);
    ctx.taint("example-derived-token");
    // Notifications are handled in order, before the answer that follows them.
    host.request(Gpp.SECRETS_META, GppJson.object()).get(Duration.ofSeconds(10));

    // Lengths, not the values: a megabyte of text helps nobody read a failure.
    assertThat(values).extracting(String::length).containsExactly(HostExecContext.MAX_TAINT_CHARS,
        "example-derived-token".length());
    assertThat(longer.startsWith(values.get(0))).as("the first value is the start of what was to be masked").isTrue();
    assertThat(values.get(1)).isEqualTo("example-derived-token");
  }

  @Test
  void theStartOfAValueNeverEndsInHalfASurrogatePair() throws Exception {
    HostExecContext ctx = context();
    // U+1F511 is two chars; the cut would fall between them.
    String value = "v".repeat(HostExecContext.MAX_TAINT_CHARS - 1) + "🔑" + "v".repeat(1_000);

    ctx.taint(value);
    host.request(Gpp.SECRETS_META, GppJson.object()).get(Duration.ofSeconds(10));

    assertThat(values).extracting(String::length).containsExactly(HostExecContext.MAX_TAINT_CHARS - 1);
    assertThat(value.startsWith(values.get(0))).as("the value sent is the start of what was to be masked").isTrue();
  }
}
