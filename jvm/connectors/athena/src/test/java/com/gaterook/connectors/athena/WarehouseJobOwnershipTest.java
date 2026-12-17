package com.gaterook.connectors.athena;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.support.WarehouseJobs;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;

class WarehouseJobOwnershipTest {
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
  private static final WarehouseJobs.Resource JOB = new WarehouseJobs.Resource("provider-id", "group");
  private final WarehouseJobs jobs = new WarehouseJobs("athena");
  private final WarehouseJobs.Remote remote = mock(WarehouseJobs.Remote.class);

  private ConnectionConfig connection(String id, int version) {
    return new ConnectionConfig(id, id, "athena", Env.DEV, version, F.objectNode(), Set.of(), null);
  }

  private TestCtx caller(String caller, long hours) {
    return TestCtx.of().clock(Clock.fixed(START.plusSeconds(hours * 3600), ZoneOffset.UTC)).caller(caller);
  }

  private JsonNode history(ConnectionConfig cfg, TestCtx ctx) throws ConnectorException {
    var call = new ToolCall("history", "athena_job_history", cfg.name(), F.objectNode(), null);
    return jobs.execute(call, cfg, ctx, remote).structuredContent().path("jobs");
  }

  @Test
  void conflictingProviderIdsRevokeBothClientsAndCannotBeReclaimedWithinTheRetentionWindow() throws Exception {
    ConnectionConfig a = connection("Aa", 1);
    TestCtx alice = caller("alice", 0);
    jobs.submitted(a, alice, JOB, "query");
    jobs.submitted(a, alice, JOB, "query");
    var original = history(a, alice);
    assertThat(original).hasSize(1);
    TestCtx bob = caller("bob", 1);
    jobs.submitted(a, bob, JOB, "query");
    assertThat(history(a, bob)).isEmpty();
    assertThat(history(a, caller("alice", 1))).isEmpty();

    var status = new ToolCall("status", "athena_job_status", a.name(), F.objectNode()
        .put("handle", original.get(0).path("handle").asString()), null);
    assertThatThrownBy(() -> jobs.execute(status, a, caller("alice", 2), remote)).isInstanceOf(ConnectorException.class);
    assertThatThrownBy(() -> jobs.execute(status, a, caller("bob", 2), remote)).isInstanceOf(ConnectorException.class);
    var cancel = new ToolCall("cancel", "athena_job_cancel", a.name(), status.arguments(), null);
    assertThatThrownBy(() -> jobs.prepare(cancel, a, caller("alice", 2), remote)).isInstanceOf(ConnectorException.class);
    verifyNoInteractions(remote);

    jobs.forget(a.id());
    jobs.submitted(a, caller("third", 23), JOB, "query");
    assertThat(history(a, caller("third", 23))).isEmpty();
    ConnectionConfig anotherAccount = connection("BB", 1);
    jobs.submitted(anotherAccount, bob, JOB, "query");
    assertThat(history(anotherAccount, bob)).hasSize(1);
    ConnectionConfig newerRevision = connection("Aa", 2);
    jobs.submitted(newerRevision, bob, JOB, "query");
    assertThat(history(newerRevision, bob)).hasSize(1);
    jobs.submitted(a, caller("third", 48), JOB, "query");
    assertThat(history(a, caller("third", 48))).hasSize(1);
  }

  @Test
  void evictedOrUnattributedSubmissionsCannotBeAdoptedLater() throws Exception {
    var cfg = connection("account", 1);
    var owner = caller("alice", 0);
    jobs.submitted(cfg, owner, JOB, "query");
    for (int i = 0; i < 4097; i++) {
      jobs.submitted(cfg, owner, new WarehouseJobs.Resource("another-" + i, "group"), "query");
    }
    var other = caller("bob", 1);
    jobs.submitted(cfg, other, JOB, "query");
    assertThat(history(cfg, other)).isEmpty();
    var unowned = new WarehouseJobs.Resource("unverified", "group");
    jobs.submitted(cfg, caller(null, 1), unowned, "query");
    jobs.submitted(cfg, other, unowned, "query");
    assertThat(history(cfg, other)).isEmpty();
  }
}
