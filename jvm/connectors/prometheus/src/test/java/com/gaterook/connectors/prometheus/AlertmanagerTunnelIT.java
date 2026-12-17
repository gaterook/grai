package com.gaterook.connectors.prometheus;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.time.Clock;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Alertmanager through an SSH tunnel (docs/ssh-tunnels.md), on the SSH server's own computer: Test connection, a read,
 * and an approved silence, whose POST goes on a connection of its own through the tunnel's proxy as well.
 */
class AlertmanagerTunnelIT {

  private static final JsonMapper JSON = JsonMapper.builder().build();

  private FakeAlertmanager am;
  private TunnelSshd sshd;
  private AlertmanagerConnector connector;

  @BeforeEach
  void start() throws Exception {
    am = new FakeAlertmanager();
    am.alert("team-pager", "alertname", "HighLatency", "instance", "api-1");
    sshd = TunnelSshd.start();
    connector = new AlertmanagerConnector(Clock.systemUTC());
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
    am.close();
  }

  private ConnectionConfig cfg(boolean pinned) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("url", "http://localhost:" + am.port());
    c.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig("conn-am-tunnel", "dev-am", "alertmanager", Env.DEV, 1, c,
        Set.of("/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void testConnectionReadsAndAnApprovedSilenceGoThroughTheTunnel() throws Exception {
    assertThat(connector.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = connector.test(cfg(false), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(am.requests).isEmpty();

    TestResult t = connector.test(cfg(true), secrets(), TestCtx.of());
    assertThat(t.ok()).as(String.valueOf(t.error())).isTrue();
    assertThat(t.serverVersion()).isEqualTo("Alertmanager 0.35.0");
    assertThat(t.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key", "ssh tunnel sign-in",
        "server", "receivers");
    assertThat(sshd.requests()).contains("localhost:" + am.port());

    ToolResult alerts = connector.execute(new ToolCall("tc_1", "alertmanager_alerts", "dev-am",
        (ObjectNode) JSON.readTree("{}"), null), cfg(true), secrets(), TestCtx.of());
    assertThat(alerts.structuredContent().path("count").asInt()).isEqualTo(1);

    ToolCall create = new ToolCall("tc_2", "alertmanager_create_silence", "dev-am", (ObjectNode) JSON.readTree(
        "{\"matchers\": [{\"name\": \"alertname\", \"value\": \"HighLatency\"}], \"duration\": \"1h\", "
            + "\"comment\": \"Through the tunnel\"}"), null);
    PreparedAction p = connector.prepare(create, cfg(true), secrets(), TestCtx.of());
    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ToolResult made = connector.execute(create, cfg(true), secrets(), TestCtx.of().approved(p.preview().payload(),
        p.preparedState()));
    assertThat(am.silences).containsKey(made.structuredContent().path("silenceID").asString());
    assertThat(am.to("POST /api/v2/silences")).hasSize(1)
        .allSatisfy(r -> assertThat(r.getHeaders().get("Proxy-Authorization")).isNull());
  }
}
