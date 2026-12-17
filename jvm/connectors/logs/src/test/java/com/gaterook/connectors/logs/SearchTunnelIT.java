package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.ssh.testing.TunnelSshd;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * OpenSearch and Elasticsearch through an SSH tunnel (docs/ssh-tunnels.md): their {@code java.net.http} client goes
 * through the route's HTTP proxy on loopback, to a URL whose host only the SSH server resolves — Test connection with
 * the SSH server's trust first, indices and a search, and health. Needs the Compose services' OpenSearch and
 * Elasticsearch.
 */
class SearchTunnelIT {

  private static CloudCredentials cloud;
  private static BackendConnector openSearch;
  private static BackendConnector elasticsearch;
  private static TunnelSshd sshd;

  @BeforeAll
  static void start() throws Exception {
    assumeTrue(TestServices.enabled(), "SearchTunnelIT needs the Compose services' OpenSearch and Elasticsearch");
    for (String port : new String[] {"GW_OPENSEARCH_PORT", "GW_ELASTICSEARCH_PORT"}) {
      Fixtures.awaitOk(URI.create("http://127.0.0.1:" + TestServices.port(port)
          + "/_cluster/health?wait_for_status=yellow&timeout=1s"), Duration.ofSeconds(120), null, null);
    }
    sshd = TunnelSshd.start();
    cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());
    openSearch = new BackendConnector("opensearch", cloud);
    elasticsearch = new BackendConnector("elasticsearch", cloud);
  }

  @AfterAll
  static void stop() throws Exception {
    if (openSearch != null) {
      openSearch.close();
      elasticsearch.close();
      cloud.close();
      sshd.close();
    }
  }

  private static ConnectionConfig cfg(String type, String portKey, long version, boolean pinned) {
    ObjectNode config = (ObjectNode) TestCtx.JSON.readTree("""
        {"backend":"%s","url":"http://%s:%d","apiAccess":"full","auth":{"mode":"none"}}
        """.formatted(type, TunnelSshd.NAME, TestServices.port(portKey)));
    config.set("sshTunnel", sshd.section(pinned));
    return new ConnectionConfig(type + "-tunnel", type + "-tunnel", type, Env.DEV, version, config,
        Set.of("/sshTunnel/credentials/password"), null);
  }

  private static TestSecrets secrets() {
    return new TestSecrets().with("/sshTunnel/credentials/password", TunnelSshd.PASSWORD);
  }

  @Test
  void openSearchTrustsTheSshServerFirstThenAnswersThroughTheTunnel() throws Exception {
    assertThat(openSearch.manifest().configSchema().path("properties").has("sshTunnel")).isTrue();
    TestResult first = openSearch.test(cfg("opensearch", "GW_OPENSEARCH_PORT", 1, false), secrets(), TestCtx.of());
    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().configPatch().at("/sshTunnel/hostKeys/pinned/0").asString())
        .isEqualTo(sshd.hostKeyLine());

    ConnectionConfig cfg = cfg("opensearch", "GW_OPENSEARCH_PORT", 2, true);
    TestResult r = openSearch.test(cfg, secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks()).extracting(TestResult.Check::name).startsWith("ssh tunnel host key",
        "ssh tunnel sign-in");

    ToolResult indices = openSearch.execute(Configs.call("opensearch_indices", "{}"), cfg, secrets(), TestCtx.of());
    assertThat(indices.isError()).as(String.valueOf(indices.structuredContent())).isFalse();
    ToolResult health = openSearch.execute(Configs.call("opensearch_query", "{\"path\":\"/_cluster/health\"}"), cfg,
        secrets(), TestCtx.of());
    assertThat(health.structuredContent().at("/body/status").asString()).isIn("green", "yellow");
    assertThat(openSearch.health(cfg, secrets(), TestCtx.of()).state()).isNotEqualTo(HealthResult.State.UNREACHABLE);
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + TestServices.port("GW_OPENSEARCH_PORT"));
  }

  @Test
  void elasticsearchAnswersThroughTheTunnel() throws Exception {
    ConnectionConfig cfg = cfg("elasticsearch", "GW_ELASTICSEARCH_PORT", 1, true);
    TestResult r = elasticsearch.test(cfg, secrets(), TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    ToolResult health = elasticsearch.execute(Configs.call("elasticsearch_query", "{\"path\":\"/_cluster/health\"}"),
        cfg, secrets(), TestCtx.of());
    assertThat(health.structuredContent().at("/body/status").asString()).isIn("green", "yellow");
    assertThat(sshd.requests()).contains(TunnelSshd.NAME + ":" + TestServices.port("GW_ELASTICSEARCH_PORT"));
  }

  @Test
  void withoutTheTunnelTheNameIsUnknownHere() {
    ObjectNode config = (ObjectNode) cfg("opensearch", "GW_OPENSEARCH_PORT", 3, true).config().deepCopy();
    config.remove("sshTunnel");
    TestResult r = openSearch.test(new ConnectionConfig("opensearch-direct", "opensearch-direct", "opensearch",
        Env.DEV, 3, config, Set.of(), null), new TestSecrets(), TestCtx.of());
    assertThat(r.ok()).isFalse();
  }
}
