package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

class SqlActivityTest {
  private final SqlActivity activity = new SqlActivity();
  private final java.util.UUID pool = java.util.UUID.randomUUID();
  private final SqlActivity.Owner owner = new SqlActivity.Owner("client-a", pool);
  private final Fixtures.Context ctx = Fixtures.Context.of(Env.DEV, null);

  @Test
  void aHandleOnlyWorksForItsClientAndPoolWhileItsExactReadIsActive() throws Exception {
    AtomicBoolean cancelled = new AtomicBoolean();
    String handle;
    try (var read = activity.start(owner, "tc_owned", null, () -> cancelled.set(true))) {
      var rows = activity.list(owner, ctx).structuredContent().path("queries");
      assertThat(rows.size()).isOne();
      handle = rows.get(0).path("queryHandle").asString();
      for (var foreign : java.util.List.of(new SqlActivity.Owner("client-b", pool),
          new SqlActivity.Owner("client-a", java.util.UUID.randomUUID()))) {
        assertThat(activity.list(foreign, ctx).structuredContent().path("queries").size()).isZero();
        assertThatThrownBy(() -> activity.check(foreign, handle)).isInstanceOf(ConnectorException.class);
        assertThatThrownBy(() -> activity.cancel(foreign, handle)).isInstanceOf(ConnectorException.class);
      }
      assertThatThrownBy(() -> activity.cancel(owner, handle + "X")).isInstanceOf(ConnectorException.class);
      assertThat(cancelled).isFalse();
      activity.check(owner, handle);
      activity.cancel(owner, handle);
      assertThat(cancelled).isTrue();
      assertThatThrownBy(() -> activity.cancel(owner, handle)).isInstanceOf(ConnectorException.class);
    }
    assertThat(activity.slowest(owner, ctx).structuredContent().path("queries").get(0)
        .path("callId").asString()).isEqualTo("tc_owned");
    assertThat(activity.slowest(new SqlActivity.Owner("client-b", pool), ctx).structuredContent()
        .path("queries").size()).isZero();
    try (var nextRead = activity.start(owner, "tc_owned", null, () -> { throw new AssertionError("Cancelled another read"); })) {
      assertThatThrownBy(() -> activity.cancel(owner, handle)).isInstanceOf(ConnectorException.class);
    }
  }

  @Test
  void aReadWithoutCallerScopeIsNeverExposed() {
    try (var ignored = activity.start(null, "tc_other", null, () -> { throw new AssertionError(); })) {
      assertThat(activity.list(owner, ctx).structuredContent().path("queries").size()).isZero();
    }
  }
}
