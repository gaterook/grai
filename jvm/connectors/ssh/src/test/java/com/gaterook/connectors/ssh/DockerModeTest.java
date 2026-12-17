package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Docker mode's settings and rules without an SSH server (docs/ssh-tunnels.md, "A server in Docker on the SSH
 * server"): the section's checks, the names a container answers to, the subnets an address must lie in, and the image
 * names the setup help compares.
 */
class DockerModeTest {

  @Test
  void theSectionIsOffUnlessItsModeSaysHowToAskDocker() throws Exception {
    assertThat(SshTunnelSettings.docker(TestConfigs.json("{}"))).isNull();
    assertThat(SshTunnelSettings.docker(TestConfigs.json("{\"mode\":\"off\",\"network\":\"shop_db\"}"))).isNull();
    assertThat(SshTunnelSettings.docker(TestConfigs.json("null"))).isNull();
  }

  @Test
  void theModeIsHowGateRookAsksDocker() throws Exception {
    SshTunnelSettings.Docker d = SshTunnelSettings.docker(TestConfigs.json(
        "{\"mode\":\"cli\",\"network\":\" shop_db \"}"));
    assertThat(d.network()).isEqualTo("shop_db");
    assertThat(d.access()).isEqualTo(SshTunnelSettings.Docker.Access.CLI);
    assertThat(d.apiAddress()).isNull();
    assertThat(SshTunnelSettings.docker(TestConfigs.json(
        "{\"mode\":\"SUDO\",\"network\":\"shop_db\"}")).access()).isEqualTo(SshTunnelSettings.Docker.Access.SUDO);
    assertThatThrownBy(() -> SshTunnelSettings.docker(TestConfigs.json(
        "{\"mode\":\"exec\",\"network\":\"shop_db\"}"))).hasMessageContaining("off, cli, sudo or api");
  }

  @Test
  void aNetworkIsANameOrAnIdDockerAllowsOrNotChosenYet() throws Exception {
    assertThat(SshTunnelSettings.docker(TestConfigs.json("{\"mode\":\"cli\"}")).network()).isNull();
    assertThat(SshTunnelSettings.docker(TestConfigs.json("{\"mode\":\"cli\",\"network\":\" \"}")).network())
        .isNull();
    for (String bad : List.of("-shop", "shop db", "shop/db", "shop$db", "x".repeat(256))) {
      assertThatThrownBy(() -> SshTunnelSettings.docker(TestConfigs.json(
          "{\"mode\":\"cli\",\"network\":\"" + bad + "\"}"))).as(bad).hasMessageContaining("network's name");
    }
  }

  @Test
  void aDockerApiAddressIsOnTheSshServersOwnLoopback() throws Exception {
    for (String ok : List.of("127.0.0.1:2375", "localhost:2375", "[::1]:2375")) {
      SshTunnelSettings.Docker d = SshTunnelSettings.docker(TestConfigs.json(
          "{\"mode\":\"api\",\"network\":\"shop_db\",\"apiAddress\":\"" + ok + "\"}"));
      assertThat(d.access()).isEqualTo(SshTunnelSettings.Docker.Access.API);
      assertThat(d.apiPort()).isEqualTo(2375);
    }
    for (String bad : List.of("", "127.0.0.1", "10.0.0.5:2375", "docker.internal:2375", "127.0.0.1:0",
        "127.0.0.1:70000", "unix:///var/run/docker.sock")) {
      assertThatThrownBy(() -> SshTunnelSettings.docker(TestConfigs.json(
          "{\"mode\":\"api\",\"network\":\"shop_db\",\"apiAddress\":\"" + bad + "\"}")))
          .as(bad).hasMessageContaining("loopback");
    }
  }

  @Test
  void aContainerAnswersToItsNameItsServiceAndItsShortId() {
    DockerApi.Container c = container("shop-db-1", "shop", "db", false);
    assertThat(DockerNames.answers(c, "shop-db-1")).isTrue();
    assertThat(DockerNames.answers(c, "db")).isTrue();
    assertThat(DockerNames.answers(c, "c0c86e53f526")).isTrue();
    assertThat(DockerNames.answers(c, "c0c86e53f52")).as("too short for an ID").isFalse();
    assertThat(DockerNames.answers(c, "shop")).isFalse();
    assertThat(DockerNames.answers(container("shop-db-run-1", "shop", "db", true), "db")).as("a one-off").isFalse();
    assertThat(DockerNames.names(List.of(c, container("shop-web-1", "shop", "web", false))))
        .containsExactly("db", "web", "shop-db-1", "shop-web-1");
  }

  @Test
  void anAddressMustLieInOneOfTheNetworksSubnets() throws Exception {
    InetAddress v4 = InetAddress.getByName("172.19.0.2");
    assertThat(DockerNames.contains("172.19.0.0/16", v4)).isTrue();
    assertThat(DockerNames.contains("172.19.0.0/24", v4)).isTrue();
    assertThat(DockerNames.contains("172.20.0.0/16", v4)).isFalse();
    assertThat(DockerNames.contains("0.0.0.0/0", v4)).isTrue();
    assertThat(DockerNames.contains("172.19.0.2/32", v4)).isTrue();
    assertThat(DockerNames.contains("fd00:1::/64", v4)).as("another family").isFalse();
    assertThat(DockerNames.contains("fd00:1::/64", InetAddress.getByName("fd00:1::5"))).isTrue();
    assertThat(DockerNames.contains("fd00:1::/64", InetAddress.getByName("fd00:2::5"))).isFalse();
    assertThat(DockerNames.contains("bogus", v4)).isFalse();
    assertThat(DockerNames.contains("172.19.0.0/33", v4)).isFalse();
  }

  @Test
  void anImageIsComparedByItsRepository() {
    assertThat(DockerSuggestions.repository("mysql:8.4.8")).isEqualTo("mysql");
    assertThat(DockerSuggestions.repository("docker.io/library/postgres:16")).isEqualTo("postgres");
    assertThat(DockerSuggestions.repository("bitnami/redis:7.4")).isEqualTo("bitnami/redis");
    assertThat(DockerSuggestions.repository("registry.example.com:5000/team/mariadb")).isEqualTo(
        "registry.example.com:5000/team/mariadb");
    assertThat(DockerSuggestions.repository("MCR.microsoft.com/mssql/server:2022-latest")).isEqualTo(
        "mcr.microsoft.com/mssql/server");
  }

  @Test
  void aFoundContainerSaysWhereItIsAndHowItIs() {
    DockerNames.Found f = new DockerNames.Found("db", "shop-db-1", "c0c86e53f526", "172.19.0.2",
        "Up 2 minutes (unhealthy)", "shop_db");
    assertThat(f.shown()).isEqualTo("db → shop-db-1 · 172.19.0.2 in shop_db");
    assertThat(f.health()).isEqualTo("unhealthy");
    assertThat(new DockerNames.Found("db", "x", "y", "z", "Up 5 seconds (health: starting)", "n").health())
        .isEqualTo("starting");
    assertThat(new DockerNames.Found("db", "x", "y", "z", "Up 3 days (healthy)", "n").health()).isNull();
  }

  private static DockerApi.Container container(String name, String project, String service, boolean oneOff) {
    return new DockerApi.Container(com.gaterook.connectors.ssh.testing.FakeDocker.id(name), name, "postgres:16",
        "Up 3 days", project, service, oneOff, Map.of("shop_db", new DockerApi.Endpoint("172.19.0.2", "")),
        List.of(5432));
  }
}
