package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.SshTunnels.TunnelException;
import com.gaterook.connectors.ssh.testing.FakeDocker;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

/**
 * The Docker tools against {@link FakeDocker} in this JVM, without a channel: what classify refuses, the exact
 * requests, the masked inspection, the demultiplexed logs, and that a change runs only after approval, only on the
 * container that was approved, once.
 */
class DockerToolsTest {

  private static final String NETWORK = "shop_default";

  private FakeDocker fake;
  private ConnectionConfig cfg;
  private SshSettings settings;
  private final List<String> sent = new ArrayList<>();
  private DockerTools.Docker docker;

  @BeforeEach
  void setUp() throws Exception {
    fake = new FakeDocker().network(NETWORK, "172.20.0.0/16")
        .compose("shop", "web", "nginx:1.27", NETWORK, "172.20.0.2", 80)
        .compose("shop", "db", "postgres:16", NETWORK, "172.20.0.3", 5432)
        .container("cron", null, null, "alpine:3.22", NETWORK, "172.20.0.4");
    fake.publish("shop-web-1", "0.0.0.0", 8080, 80).exited("cron", 2);
    cfg = TestConfigs.connection("c1", "dev-vm", Env.DEV, 1, TestConfigs.password(1, null));
    settings = SshSettings.of(cfg);
    docker = new DockerTools.Docker() {
      @Override
      public DockerApi.Response send(DockerApi.Request r, Duration timeout, long maxBody, boolean cut)
          throws TunnelException {
        sent.add(r.toString());
        FakeDocker.Exchange e = fake.exchange(r.method, r.path);
        if (e == null) {
          throw new DockerApi.NoAnswer(new TunnelException("ssh-tunnel.docker-access", "Docker on dev-vm closed "
              + "the stream without an answer.", null));
        }
        boolean over = e.body().length > maxBody;
        return new DockerApi.Response(e.status(), over ? java.util.Arrays.copyOf(e.body(), (int) maxBody) : e.body(),
            e.type(), over && cut);
      }

      @Override
      public String via() {
        return "docker system dial-stdio on deploy@127.0.0.1:1";
      }

      @Override
      public String where() {
        return "127.0.0.1:1";
      }
    };
  }

  private static ToolCall call(String tool, String json) {
    return new ToolCall("tc_d", tool, "dev-vm", (ObjectNode) TestConfigs.json(json), null);
  }

  private static PolicyView policy(String section) {
    return new PolicyView(Env.DEV, "dev.ssh", section == null ? null : TestConfigs.json(section), TestCtx.devLimits());
  }

  // ── Classify ────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void containerNamesActionsAndFiltersAreCheckedWithoutIo() {
    assertThat(DockerTools.classify(call(DockerTools.LOGS, "{\"container\":\"web; rm -rf /\"}"), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(DockerTools.classify(call(DockerTools.INSPECT, "{\"container\":\"-x\"}"), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(DockerTools.classify(call(DockerTools.ACTION, "{\"container\":\"web\",\"action\":\"rm\","
        + "\"note\":\"n\"}"), cfg, settings, policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(DockerTools.classify(call(DockerTools.LOGS, "{\"container\":\"web\",\"since\":\"1700000000\"}"), cfg,
        settings, policy(null)).reason()).contains("bare number");
    assertThat(DockerTools.classify(call(DockerTools.PS, "{\"label\":\"=x\"}"), cfg, settings, policy(null)).ruleId())
        .isEqualTo("dev.ssh.argument-invalid");
    assertThat(DockerTools.classify(call(DockerTools.PS, "{\"all\":true,\"label\":\"com.docker.compose.project=shop\"}"),
        cfg, settings, policy(null)).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(sent).isEmpty();
  }

  @Test
  void anActionNeedsWhatSshExecNeedsAndReadsStayAvailable() throws Exception {
    ToolCall restart = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\",\"note\":\"n\"}");
    ConnectionConfig runbooks = TestConfigs.connection("c1", "dev-vm", Env.DEV, 2,
        TestConfigs.with(TestConfigs.password(1, null), c -> c.put("runbooksOnly", true)));

    Classification ok = DockerTools.classify(restart, cfg, settings, policy(null));
    Classification off = DockerTools.classify(restart, cfg, settings, policy("{\"allowExec\":false}"));
    Classification only = DockerTools.classify(restart, runbooks, SshSettings.of(runbooks), policy(null));

    assertThat(ok.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(ok.reason()).isEqualTo("Restarts the container shop-web-1 on dev-vm.");
    assertThat(off.ruleId()).isEqualTo("dev.ssh.exec-not-allowed");
    assertThat(off.hint()).contains("Allow any shell command");
    assertThat(only.ruleId()).isEqualTo("dev.ssh.runbooks-only");
    for (String read : List.of(DockerTools.PS, DockerTools.LOGS, DockerTools.INSPECT)) {
      assertThat(DockerTools.classify(call(read, "{\"container\":\"web\"}"), runbooks, SshSettings.of(runbooks),
          policy("{\"allowExec\":false}")).kind()).as(read).isEqualTo(Classification.Kind.READ);
    }
  }

  @Test
  void dockerAccessIsTheConnectionsAndAnApiAddressStaysOnLoopback() throws Exception {
    ConnectionConfig api = TestConfigs.connection("c1", "dev-vm", Env.DEV, 3, TestConfigs.with(
        TestConfigs.password(1, null), c -> c.putObject("docker").put("access", "api").put("apiAddress",
            "10.0.0.5:2375")));
    ConnectionConfig sudo = TestConfigs.connection("c1", "dev-vm", Env.DEV, 4, TestConfigs.with(
        TestConfigs.password(1, null), c -> c.putObject("docker").put("access", "sudo")));

    assertThat(DockerTools.classify(call(DockerTools.PS, "{}"), api, SshSettings.of(api), policy(null)).ruleId())
        .isEqualTo("dev.ssh.docker-config");
    assertThat(DockerTools.access(cfg).access()).isEqualTo(SshTunnelSettings.Docker.Access.CLI);
    assertThat(DockerTools.access(sudo).access()).isEqualTo(SshTunnelSettings.Docker.Access.SUDO);
    assertThat(DockerTools.via(DockerTools.access(sudo), settings)).isEqualTo("sudo -n docker system dial-stdio on "
        + "deploy@127.0.0.1:1");
  }

  // ── The exact requests ──────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theRequestsAreFixedAndCarryOnlyCheckedValues() {
    String id = FakeDocker.id("shop-web-1");
    assertThat(DockerTools.nameRegex("web.1+x")).isEqualTo("(?i)web\\.1\\+x");
    assertThat(DockerApi.Request.containers(true, DockerTools.nameRegex("web.1"), "com.docker.compose.project")
        .toString()).isEqualTo("GET /containers/json?all=1&filters=%7B%22name%22%3A%5B%22%28%3Fi%29web%5C%5C.1%22%5D"
            + "%2C%22label%22%3A%5B%22com.docker.compose.project%22%5D%7D");
    assertThat(DockerApi.Request.containers(false, null, null).toString()).isEqualTo("GET /containers/json");
    assertThat(DockerApi.Request.inspect("/shop-web-1").toString()).isEqualTo("GET /containers/shop-web-1/json");
    assertThat(DockerApi.Request.logs(id, 200, 1_795_000_000L, true).toString()).isEqualTo("GET /containers/" + id
        + "/logs?stdout=1&stderr=1&tail=200&since=1795000000&timestamps=1");
    assertThat(DockerApi.Request.action(id, "stop").toString()).isEqualTo("POST /containers/" + id + "/stop");
    assertThat(DockerApi.Request.action(id, "stop").changes()).isTrue();
    assertThatThrownBy(() -> DockerApi.Request.action("shop-web-1", "stop")).as("an action takes a full ID only")
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> DockerApi.Request.action(id, "kill")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> DockerApi.Request.inspect("web/../../images")).isInstanceOf(
        IllegalArgumentException.class);
  }

  @Test
  void aReadInApprovalShowsItsRequestsAndAChangeItsExactPost() throws Exception {
    ActionPreview logs = DockerTools.describe(call(DockerTools.LOGS, "{\"container\":\"shop-web-1\",\"tail\":20}"), cfg,
        settings);
    assertThat(logs.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(logs.text()).isEqualTo("GET /containers/shop-web-1/json\nGET /containers/{its full ID}/logs?stdout=1&"
        + "stderr=1&tail=20");
    assertThat(logs.payload().path("arguments").path("tail").asInt()).isEqualTo(20);

    PreparedAction p = DockerTools.prepare(call(DockerTools.ACTION, "{\"container\":\"shop-web-1\","
        + "\"action\":\"restart\",\"note\":\"stuck\"}"), cfg, settings, TestCtx.read(), docker);
    String id = FakeDocker.id("shop-web-1");

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().text()).isEqualTo("POST /containers/" + id + "/restart HTTP/1.1\nHost: docker\n"
        + "Content-Length: 0");
    assertThat(p.preview().fields()).contains(new ActionPreview.Field("Container", "shop-web-1 · " + id.substring(0,
        12)), new ActionPreview.Field("Sent through", "docker system dial-stdio on deploy@127.0.0.1:1"));
    assertThat(p.preview().impact().toString()).contains("running").contains("unless-stopped");
    assertThat(p.preparedState().path("id").asString()).isEqualTo(id);
    assertThat(p.preview().payload().path("request").asString()).isEqualTo("POST /containers/" + id + "/restart");
    assertThat(sent).containsExactly("GET /containers/shop-web-1/json");
  }

  @Test
  void startingARunningContainerOrStoppingAStoppedOneChangesNothing() throws Exception {
    assertThat(DockerTools.prepare(call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"start\","
        + "\"note\":\"n\"}"), cfg, settings, TestCtx.read(), docker).outcome()).isEqualTo(
            PreparedAction.Outcome.NO_CHANGE);
    assertThat(DockerTools.prepare(call(DockerTools.ACTION, "{\"container\":\"cron\",\"action\":\"stop\","
        + "\"note\":\"n\"}"), cfg, settings, TestCtx.read(), docker).message()).contains("isn't running");
    assertThat(DockerTools.prepare(call(DockerTools.ACTION, "{\"container\":\"gone\",\"action\":\"stop\","
        + "\"note\":\"n\"}"), cfg, settings, TestCtx.read(), docker).message()).isEqualTo("There is no container gone "
            + "on 127.0.0.1:1. ssh_docker_ps lists them.");
    assertThat(sent).noneMatch(r -> r.startsWith("POST"));
  }

  // ── Execute a change ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anApprovedStopStopsTheApprovedContainerOnce() throws Exception {
    ToolCall stop = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"stop\",\"note\":\"n\"}");
    PreparedAction p = DockerTools.prepare(stop, cfg, settings, TestCtx.read(), docker);

    ToolResult r = DockerTools.execute(stop, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), docker);

    assertThat(fake.state("shop-web-1")).isEqualTo("exited");
    assertThat(r.structuredContent().path("result").asString()).isEqualTo("done");
    assertThat(r.structuredContent().path("state").path("status").asString()).isEqualTo("exited");
    assertThat(r.content().get(0).text()).startsWith("Stopped shop-web-1 on dev-vm (dev): exited");
    assertThat(sent.stream().filter(s -> s.startsWith("POST")).toList()).containsExactly("POST /containers/"
        + FakeDocker.id("shop-web-1") + "/stop");
  }

  @Test
  void aContainerRecreatedUnderItsNameIsRefused() throws Exception {
    ToolCall restart = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\",\"note\":\"n\"}");
    PreparedAction p = DockerTools.prepare(restart, cfg, settings, TestCtx.read(), docker);
    fake.recreate("shop-web-1");

    assertThatThrownBy(() -> DockerTools.execute(restart, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), docker))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED))
        .hasMessageContaining("is another container now").hasMessageContaining("Not executed.");
    assertThat(sent).noneMatch(r -> r.startsWith("POST"));
  }

  @Test
  void aChangeRunsOnlyWithItsApprovalAndOnlyAsApproved() throws Exception {
    ToolCall stop = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"stop\",\"note\":\"n\"}");
    PreparedAction p = DockerTools.prepare(stop, cfg, settings, TestCtx.read(), docker);
    ToolCall other = call(DockerTools.ACTION, "{\"container\":\"shop-db-1\",\"action\":\"stop\",\"note\":\"n\"}");
    ObjectNode forged = (ObjectNode) p.preparedState().deepCopy();
    forged.put("id", FakeDocker.id("shop-db-1"));

    assertThatThrownBy(() -> DockerTools.execute(stop, cfg, settings, TestCtx.read(), docker))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED));
    assertThatThrownBy(() -> DockerTools.execute(other, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), docker)).hasMessageContaining("doesn't match");
    assertThatThrownBy(() -> DockerTools.execute(stop, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), forged), docker)).hasMessageContaining("doesn't match");
    assertThatThrownBy(() -> DockerTools.execute(stop, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload()), docker)).hasMessageContaining("no container ID");
    assertThat(fake.state("shop-web-1")).isEqualTo("running");
    assertThat(fake.state("shop-db-1")).isEqualTo("running");
  }

  @Test
  void aChangeWhoseAnswerIsLostIsAnUnknownOutcomeAndIsNotRetried() throws Exception {
    ToolCall restart = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\",\"note\":\"n\"}");
    PreparedAction p = DockerTools.prepare(restart, cfg, settings, TestCtx.read(), docker);
    fake.dropChanges(true);

    assertThatThrownBy(() -> DockerTools.execute(restart, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), docker))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN))
        .hasMessageContaining("may have been restarted").hasMessageContaining("ssh_docker_inspect");
    assertThat(sent.stream().filter(s -> s.startsWith("POST")).count()).isEqualTo(1);
  }

  @Test
  void aReadOnlyProxySaysThatItAllowsNoChanges() throws Exception {
    ToolCall restart = call(DockerTools.ACTION, "{\"container\":\"shop-web-1\",\"action\":\"restart\",\"note\":\"n\"}");
    PreparedAction p = DockerTools.prepare(restart, cfg, settings, TestCtx.read(), docker);
    fake.readOnly(true);

    assertThatThrownBy(() -> DockerTools.execute(restart, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), docker))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.RESOURCE_ERROR))
        .hasMessageContaining("with 403").hasMessageContaining("It is now running")
        .hasMessageContaining("A read-only Docker API proxy allows no changes");
  }

  // ── Reads ───────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void psListsRunningContainersOrAllWithTheirPortsAndHealth() throws Exception {
    JsonNode running = DockerTools.execute(call(DockerTools.PS, "{}"), cfg, settings, TestCtx.read(), docker)
        .structuredContent();
    JsonNode all = DockerTools.execute(call(DockerTools.PS, "{\"all\":true,\"name\":\"WEB\"}"), cfg, settings,
        TestCtx.read(), docker).structuredContent();
    JsonNode stopped = DockerTools.execute(call(DockerTools.PS, "{\"all\":true}"), cfg, settings, TestCtx.read(),
        docker).structuredContent();

    assertThat(running.path("containers")).extracting(c -> c.path("name").asString())
        .containsExactly("shop-web-1", "shop-db-1");
    JsonNode web = running.path("containers").get(0);
    assertThat(web.path("id").asString()).hasSize(12);
    assertThat(web.path("image").asString()).isEqualTo("nginx:1.27");
    assertThat(web.path("state").asString()).isEqualTo("running");
    assertThat(web.path("status").asString()).isEqualTo("Up 3 days (healthy)");
    assertThat(web.path("health").asString()).isEqualTo("healthy");
    assertThat(web.path("created").asString()).isEqualTo(Instant.ofEpochSecond(1_795_000_000L).toString());
    assertThat(web.path("ports").toString()).isEqualTo("[\"80/tcp\",\"0.0.0.0:8080->80/tcp\"]");
    assertThat(web.path("project").asString()).isEqualTo("shop");
    assertThat(web.path("service").asString()).isEqualTo("web");
    assertThat(all.path("containers")).extracting(c -> c.path("name").asString()).containsExactly("shop-web-1");
    assertThat(stopped.path("total").asInt()).isEqualTo(3);
    assertThat(stopped.path("containers").get(2).path("status").asString()).isEqualTo("Exited (2) 2 hours ago");
    assertThat(stopped.path("containers").get(2).path("health").isNull()).isTrue();
    assertThat(running.toString()).doesNotContain(FakeDocker.SECRET);
  }

  @Test
  void aLabelsValueIsComparedAsTheAnswerShowsItSoAMaskedOneCantBeGuessed() throws Exception {
    TestCtx masking = TestCtx.read().withMasker(tree -> {
      JsonNode copy = tree.deepCopy();
      for (JsonNode labels : copy) {
        ((ObjectNode) labels).properties().forEach(e -> {
          if (e.getKey().contains("basicauth")) {
            e.setValue(StringNode.valueOf("‹masked›"));
          }
        });
      }
      return copy;
    });

    JsonNode guessed = DockerTools.execute(call(DockerTools.PS, "{\"label\":\"traefik.http.middlewares.auth."
        + "basicauth.users=admin:" + FakeDocker.SECRET + "\"}"), cfg, settings, masking, docker).structuredContent();
    JsonNode project = DockerTools.execute(call(DockerTools.PS, "{\"label\":\"com.docker.compose.service=db\"}"), cfg,
        settings, masking, docker).structuredContent();

    assertThat(guessed.path("total").asInt()).isZero();
    assertThat(project.path("containers")).extracting(c -> c.path("name").asString()).containsExactly("shop-db-1");
    assertThat(sent).allSatisfy(r -> assertThat(r).doesNotContain(FakeDocker.SECRET));
  }

  @Test
  void psStopsAtTheRowLimit() throws Exception {
    Limits rows = new Limits(1, 1000, 512 * 1024, 64 * 1024, 256 * 1024, 64 * 1024, 8192, Duration.ofSeconds(5),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);

    ToolResult r = DockerTools.execute(call(DockerTools.PS, "{}"), cfg, settings, TestCtx.of(rows), docker);

    assertThat(r.structuredContent().path("containers")).hasSize(1);
    assertThat(r.structuredContent().path("total").asInt()).isEqualTo(2);
    assertThat(r.structuredContent().path("truncatedReason").asString()).isEqualTo("row_limit");
    assertThat(r.truncated()).isTrue();
  }

  @Test
  void inspectGivesEnvironmentNamesOnlyAndMasksWhatIsNamedLikeASecret() throws Exception {
    JsonNode s = DockerTools.execute(call(DockerTools.INSPECT, "{\"container\":\"shop-db-1\"}"), cfg, settings,
        TestCtx.read(), docker).structuredContent();

    assertThat(s.path("environment").toString()).isEqualTo("[\"PATH\",\"DB_PASSWORD\",\"API_URL\"]");
    assertThat(s.toString()).doesNotContain(FakeDocker.ENV_SECRET).doesNotContain(FakeDocker.SECRET);
    assertThat(s.path("command").path("args").toString()).isEqualTo("[\"--requirepass\",\"‹masked›\",\"--port\","
        + "\"6379\"]");
    assertThat(s.path("command").path("cmd").toString()).isEqualTo("[\"redis-server\",\"--requirepass\","
        + "\"‹masked›\"]");
    assertThat(s.path("labels").path("traefik.http.middlewares.auth.basicauth.users").asString())
        .isEqualTo("‹masked›");
    assertThat(s.path("labels").path("com.docker.compose.service").asString()).isEqualTo("db");
    assertThat(s.path("state").path("status").asString()).isEqualTo("running");
    assertThat(s.path("state").path("health").path("log")).as("its last five checks").hasSize(5);
    assertThat(s.path("state").path("health").path("log").get(4).path("output").asString()).isEqualTo("check 6 ok\n");
    assertThat(s.path("restartPolicy").path("name").asString()).isEqualTo("unless-stopped");
    assertThat(s.path("mounts").get(0).path("destination").asString()).isEqualTo("/data");
    assertThat(s.path("networks").get(0).path("name").asString()).isEqualTo(NETWORK);
    assertThat(s.path("ports").get(0).path("container").asString()).isEqualTo("5432/tcp");
    assertThat(s.path("image").asString()).isEqualTo("postgres:16");
  }

  @Test
  void secretOptionsAndUrlPasswordsAreMaskedInCommandLines() {
    JsonNode words = TestConfigs.json("[\"app\",\"--password=hunter2\",\"--api-key\",\"k\",\"--auth\",\"--verbose\","
        + "\"PGPASSWORD=x\",\"postgres://app:pw@db/app\",\"--port\",\"5432\",\"--authors\",\"me\"]");

    assertThat(DockerTools.maskArgs(words).toString()).isEqualTo("[\"app\",\"--password=‹masked›\",\"--api-key\","
        + "\"‹masked›\",\"--auth\",\"--verbose\",\"PGPASSWORD=‹masked›\",\"postgres://app:‹masked›@db/app\","
        + "\"--port\",\"5432\",\"--authors\",\"me\"]");
  }

  @Test
  void logsAreDemultiplexedAndLabelledAndKeepTheNewestLines() throws Exception {
    Instant t = Instant.parse("2026-11-20T10:00:00Z");
    for (int i = 0; i < 6; i++) {
      fake.log("shop-web-1", i % 2 == 0 ? 1 : 2, t.plusSeconds(i), "line " + i);
    }
    Limits lines = new Limits(1000, 4, 512 * 1024, 64 * 1024, 256 * 1024, 64 * 1024, 8192, Duration.ofSeconds(5),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);

    ToolResult r = DockerTools.execute(call(DockerTools.LOGS, "{\"container\":\"shop-web-1\",\"tail\":50,"
        + "\"timestamps\":true}"), cfg, settings, TestCtx.of(lines), docker);
    JsonNode s = r.structuredContent();

    assertThat(s.path("tail").asInt()).as("capped by the call's line limit").isEqualTo(4);
    assertThat(s.path("notes").toString()).contains("tail was lowered to 4");
    assertThat(s.path("entries")).extracting(e -> e.path("stream").asString() + " " + e.path("text").asString())
        .containsExactly("stdout line 2", "stderr line 3", "stdout line 4", "stderr line 5");
    assertThat(s.path("entries").get(0).path("time").asString()).isEqualTo(t.plusSeconds(2).toString());
    assertThat(r.content().get(0).text()).contains("stderr | " + t.plusSeconds(3) + " line 3");
    assertThat(sent.getLast()).endsWith("/logs?stdout=1&stderr=1&tail=4&timestamps=1");
  }

  @Test
  void aTtysLogIsOneStream() throws Exception {
    fake.tty("shop-db-1").log("shop-db-1", 1, Instant.now(), "ready").log("shop-db-1", 1, Instant.now(), "again");

    JsonNode s = DockerTools.execute(call(DockerTools.LOGS, "{\"container\":\"shop-db-1\"}"), cfg, settings,
        TestCtx.read(), docker).structuredContent();

    assertThat(s.path("tty").asBoolean()).isTrue();
    assertThat(s.path("entries")).extracting(e -> e.path("stream").asString() + " " + e.path("text").asString())
        .containsExactly("tty ready", "tty again");
  }

  @Test
  void aFrameCutAtTheTransferLimitIsDropped() {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    frame(b, 1, "whole\n");
    frame(b, 2, "err\npartial");
    byte[] all = b.toByteArray();
    byte[] cut = java.util.Arrays.copyOf(all, all.length - 3);

    assertThat(DockerTools.demux(all, false)).extracting(e -> e[0] + ":" + e[1])
        .containsExactly("stdout:whole", "stderr:err", "stderr:partial");
    assertThat(DockerTools.demux(cut, false)).extracting(e -> e[0] + ":" + e[1]).containsExactly("stdout:whole");
  }

  @Test
  void aMissingContainerSaysHowToFindOne() {
    assertThatThrownBy(() -> DockerTools.execute(call(DockerTools.INSPECT, "{\"container\":\"nope\"}"), cfg, settings,
        TestCtx.read(), docker)).hasMessage("There is no container nope on 127.0.0.1:1. ssh_docker_ps lists them.");
  }

  private static void frame(ByteArrayOutputStream b, int stream, String text) {
    byte[] t = text.getBytes(StandardCharsets.UTF_8);
    b.write(stream);
    b.write(0);
    b.write(0);
    b.write(0);
    b.write(t.length >>> 24);
    b.write(t.length >>> 16);
    b.write(t.length >>> 8);
    b.write(t.length);
    b.writeBytes(t);
  }

  @Test
  void dockerAnswersNamesAreSanitized() {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("Id", "a".repeat(64)).put("Name", "/web\u001b[31m");
    assertThat(DockerTools.described(c).path("name").asString()).isEqualTo("web\\e[31m");
  }
}
