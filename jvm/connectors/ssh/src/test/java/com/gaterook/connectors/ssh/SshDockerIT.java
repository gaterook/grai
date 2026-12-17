package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.testing.FakeDocker;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The Docker tools through a real SSH session (docs/ssh.md, "Docker"): an in-process SSH server whose Docker is
 * {@link FakeDocker}, reached the three ways a tunnel's Docker mode reaches it. Only {@code docker system dial-stdio}
 * (or a channel to the API address) reaches the host, a change runs on a fresh session after approval and only on the
 * container that was approved, and a host without Docker access says why.
 */
class SshDockerIT {

  private static final String NETWORK = "shop_default";

  private FakeDocker docker;
  private TestSshd sshd;
  private SshConnector connector;

  @BeforeEach
  void start() throws Exception {
    docker = new FakeDocker().network(NETWORK, "172.20.0.0/16")
        .compose("shop", "web", "nginx:1.27", NETWORK, "172.20.0.2", 80)
        .compose("shop", "db", "postgres:16", NETWORK, "172.20.0.3", 5432);
    docker.log("shop-web-1", 1, Instant.parse("2026-11-20T10:00:00Z"), "GET / 200")
        .log("shop-web-1", 2, Instant.parse("2026-11-20T10:00:01Z"), "upstream timed out");
    sshd = TestSshd.start(true);
    sshd.docker = docker;
    connector = new SshConnector();
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
    docker.close();
  }

  private ConnectionConfig cfg(long version, String access, String apiAddress) {
    return TestConfigs.connection("c1", "dev-vm", Env.DEV, version, TestConfigs.with(TestConfigs.password(sshd.port(),
        sshd.hostKeyLine()), c -> {
          if (access != null) {
            ObjectNode d = c.putObject("docker").put("access", access);
            if (apiAddress != null) {
              d.put("apiAddress", apiAddress);
            }
          }
        }));
  }

  private static TestSecrets password() {
    return new TestSecrets().with("/credentials/password", TestSshd.PASSWORD);
  }

  private static ToolCall call(String tool, String json) {
    return new ToolCall("tc_d", tool, "dev-vm", (ObjectNode) TestConfigs.json(json), null);
  }

  @Test
  void theReadsAskDockerThroughDialStdioAndRunNothingElse() throws Exception {
    ConnectionConfig cfg = cfg(1, null, null);

    JsonNode ps = connector.execute(call(DockerTools.PS, "{}"), cfg, password(), TestCtx.read()).structuredContent();
    JsonNode logs = connector.execute(call(DockerTools.LOGS, "{\"container\":\"shop-web-1\"}"), cfg, password(),
        TestCtx.read()).structuredContent();
    JsonNode inspect = connector.execute(call(DockerTools.INSPECT, "{\"container\":\"shop-db-1\"}"), cfg, password(),
        TestCtx.read()).structuredContent();

    assertThat(ps.path("containers")).extracting(c -> c.path("name").asString())
        .containsExactly("shop-web-1", "shop-db-1");
    assertThat(logs.path("entries")).extracting(e -> e.path("stream").asString() + " " + e.path("text").asString())
        .containsExactly("stdout GET / 200", "stderr upstream timed out");
    assertThat(inspect.path("environment").toString()).contains("DB_PASSWORD");
    assertThat(inspect.toString()).doesNotContain(FakeDocker.ENV_SECRET).doesNotContain(FakeDocker.SECRET);
    assertThat(sshd.commands).containsOnly(FakeDocker.CLI);
    assertThat(docker.commands()).containsOnly(FakeDocker.CLI);
    assertThat(docker.requests()).allSatisfy(r -> assertThat(r).startsWith("GET "));
    assertThat(sshd.sessions.get()).as("the reads share one pooled session").isEqualTo(1);
  }

  @Test
  void sudoAndADockerApiAddressAreTheOtherWays() throws Exception {
    connector.execute(call(DockerTools.PS, "{}"), cfg(1, "sudo", null), password(), TestCtx.read());
    assertThat(docker.commands()).containsOnly(FakeDocker.SUDO);

    docker.clear();
    sshd.commands.clear();
    int api = docker.apiPort();
    JsonNode ps = connector.execute(call(DockerTools.PS, "{\"all\":true}"), cfg(2, "api", "127.0.0.1:" + api),
        password(), TestCtx.read()).structuredContent();

    assertThat(ps.path("total").asInt()).isEqualTo(2);
    assertThat(sshd.commands).as("an API address needs no exec at all").isEmpty();
    assertThat(docker.requests()).containsExactly("GET /containers/json?all=1");
  }

  @Test
  void anApprovedRestartRunsOnAFreshSessionOnTheApprovedContainer() throws Exception {
    ConnectionConfig cfg = cfg(1, null, null);
    ToolCall restart = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\","
        + "\"note\":\"it hangs\"}");

    PreparedAction p = connector.prepare(restart, cfg, password(), TestCtx.read());
    int before = sshd.sessions.get();
    ToolResult r = connector.execute(restart, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()));

    assertThat(p.preview().text()).startsWith("POST /containers/" + docker.idOf("shop-web-1") + "/restart HTTP/1.1");
    assertThat(r.structuredContent().path("result").asString()).isEqualTo("done");
    assertThat(sshd.sessions.get()).as("a change has a session of its own").isEqualTo(before + 1);
    assertThat(docker.requests()).filteredOn(q -> q.startsWith("POST")).containsExactly("POST /containers/"
        + docker.idOf("shop-web-1") + "/restart");
  }

  @Test
  void aRecreatedContainerIsRefusedAndALostAnswerIsUnknown() throws Exception {
    ConnectionConfig cfg = cfg(1, null, null);
    ToolCall stop = call(DockerTools.ACTION, "{\"container\":\"shop-db-1\",\"action\":\"stop\",\"note\":\"n\"}");
    PreparedAction p = connector.prepare(stop, cfg, password(), TestCtx.read());
    docker.recreate("shop-db-1");

    assertThatThrownBy(() -> connector.execute(stop, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED))
        .hasMessageContaining("recreated after the approval");
    assertThat(docker.state("shop-db-1")).isEqualTo("running");

    PreparedAction again = connector.prepare(stop, cfg, password(), TestCtx.read());
    docker.dropChanges(true);
    assertThatThrownBy(() -> connector.execute(stop, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_2",
        again.preview().payload(), again.preparedState())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    assertThat(docker.requests()).filteredOn(q -> q.startsWith("POST")).hasSize(1);
  }

  @Test
  void aReadOnlyProxyRefusesTheActionWithItsReason() throws Exception {
    ConnectionConfig cfg = cfg(1, "api", "127.0.0.1:" + docker.apiPort());
    docker.readOnly(true);
    ToolCall start = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\",\"note\":\"n\"}");
    PreparedAction p = connector.prepare(start, cfg, password(), TestCtx.read());

    assertThatThrownBy(() -> connector.execute(start, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState())))
        .hasMessageContaining("403").hasMessageContaining("read-only Docker API proxy allows no changes");
  }

  @Test
  void aHostWithoutDockerAccessSaysWhatToChange() throws Exception {
    sshd.docker = null;
    assertThatThrownBy(() -> connector.execute(call(DockerTools.PS, "{}"), cfg(1, null, null), password(),
        TestCtx.read()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.RESOURCE_ERROR))
        .hasMessageContaining("no docker command on the PATH of deploy");

    sshd.docker = docker;
    docker.deny("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock",
        1);
    assertThatThrownBy(() -> connector.execute(call(DockerTools.PS, "{}"), cfg(2, null, null), password(),
        TestCtx.read())).hasMessageContaining("deploy may not use Docker").hasMessageContaining("docker group");

    int nothing;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      nothing = free.getLocalPort();
    }
    assertThatThrownBy(() -> connector.execute(call(DockerTools.PS, "{}"), cfg(3, "api", "127.0.0.1:" + nothing),
        password(), TestCtx.read())).hasMessageContaining("Docker API at 127.0.0.1:" + nothing);
  }

  @Test
  void testConnectionSaysWhetherDockerAnswers() throws Exception {
    TestResult ok = connector.test(cfg(1, "api", "127.0.0.1:" + docker.apiPort()), password(), TestCtx.read());

    assertThat(ok.ok()).isTrue();
    assertThat(ok.checks()).anySatisfy(c -> {
      assertThat(c.name()).isEqualTo("docker");
      assertThat(c.detail()).startsWith("Docker 29.5.2 · Docker API at 127.0.0.1:");
    });

    int nothing;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      nothing = free.getLocalPort();
    }
    TestResult down = connector.test(cfg(2, "api", "127.0.0.1:" + nothing), password(), TestCtx.read());
    assertThat(down.ok()).as("Docker is the Docker tools' business, not the connection's").isTrue();
    assertThat(down.hints()).anySatisfy(h -> {
      assertThat(h.code()).isEqualTo("ssh.docker");
      assertThat(h.field()).isEqualTo("/docker/access");
      assertThat(h.text()).startsWith("The Docker tools can't reach Docker:");
    });
  }
}
