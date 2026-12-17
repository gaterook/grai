package com.gaterook.connectors.redis;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** INFO text as {@code redis_info} answers it: numbers as numbers, lists as objects, nothing that names an address. */
class RedisInfoTest {

  private static JsonNode section(String name, String text, Set<Integer> databases) {
    return RedisInfo.section(name, text.getBytes(StandardCharsets.ISO_8859_1), false, databases, 8 * 1024,
        new boolean[1]);
  }

  @Test
  void wholeNumbersAndDecimalsAreNumbersAndEverythingElseIsText() {
    JsonNode s = section("stats", "# Stats\r\ntotal_connections_received:42\r\ninstantaneous_input_kbps:0.01\r\n"
        + "rdb_last_bgsave_time_sec:-1\r\nredis_git_sha1:00000000\r\nrun_id:4ef2a9c71e8d\r\nos:Linux 6.10 aarch64\r\n"
        + "version:7.0.15\r\nexecutable:/usr/bin/redis-server\r\nempty:\r\nbig:9007199254740993\r\n"
        + "huge:99999999999999999999\r\nratio:1.5e3\r\n\r\n", Set.of(0));
    assertThat(s.toString()).isEqualTo("{\"total_connections_received\":42,\"instantaneous_input_kbps\":0.01,"
        + "\"rdb_last_bgsave_time_sec\":-1,\"redis_git_sha1\":\"00000000\",\"run_id\":\"4ef2a9c71e8d\","
        + "\"os\":\"Linux 6.10 aarch64\",\"version\":\"7.0.15\",\"executable\":\"/usr/bin/redis-server\","
        + "\"empty\":\"\",\"big\":\"9007199254740993\",\"huge\":\"99999999999999999999\",\"ratio\":\"1.5e3\"}");
  }

  @Test
  void keyspaceListsOnlyTheSelectedDatabases() {
    String keyspace = "# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\ndb2:keys=12,expires=1,avg_ttl=9,"
        + "subexpiry=0\r\ndb15:keys=1,expires=0,avg_ttl=0\r\n";
    assertThat(section("keyspace", keyspace, Set.of(0)).toString())
        .isEqualTo("{\"db0\":{\"keys\":3,\"expires\":0,\"avg_ttl\":0}}");
    assertThat(section("keyspace", keyspace, Set.of(2, 15)).propertyNames()).containsExactly("db2", "db15");
    assertThat(section("keyspace", keyspace, Set.of(5)).isEmpty()).isTrue();
  }

  @Test
  void replicationLeavesOutThePrimaryAndReplicaAddresses() {
    JsonNode primary = section("replication", "# Replication\r\nrole:master\r\nconnected_slaves:2\r\n"
        + "slave0:ip=10.0.0.5,port=6379,state=online,offset=1234,lag=0\r\n"
        + "slave1:ip=10.0.0.6,ip=10.0.0.7,port=6379\r\nslave2:10.0.0.8\r\nmaster_replid:8c2f\r\n", Set.of(0));
    assertThat(primary.toString()).isEqualTo("{\"role\":\"master\",\"connected_slaves\":2,\"slave0\":{\"port\":6379,"
        + "\"state\":\"online\",\"offset\":1234,\"lag\":0},\"master_replid\":\"8c2f\"}");
    JsonNode replica = section("replication", "# Replication\r\nrole:slave\r\nmaster_host:10.0.0.4\r\n"
        + "master_port:6379\r\nmaster_link_status:up\r\n", Set.of(0));
    assertThat(replica.toString()).isEqualTo("{\"role\":\"slave\",\"master_port\":6379,\"master_link_status\":"
        + "\"up\"}");
  }

  @Test
  void aListWithRepeatedOrOddPartsStaysText() {
    JsonNode s = section("server", "listener0:name=tcp,bind=*,bind=-::*,port=6379\r\nodd:a=1,b\r\n"
        + "eq:a==1\r\n", Set.of(0));
    assertThat(s.path("listener0").asString()).isEqualTo("name=tcp,bind=*,bind=-::*,port=6379");
    assertThat(s.path("odd").asString()).isEqualTo("a=1,b");
    assertThat(s.path("eq").asString()).isEqualTo("a==1");
  }

  @Test
  void aCutReplyLosesItsLastLineAndLongOrBinaryValuesAreShapedLikeValues() {
    byte[] reply = "# Server\r\nuptime_in_seconds:12\r\nuptime_in_days:123".getBytes(StandardCharsets.ISO_8859_1);
    assertThat(RedisInfo.section("server", reply, true, Set.of(0), 8 * 1024, new boolean[1]).toString())
        .isEqualTo("{\"uptime_in_seconds\":12}");
    boolean[] cut = new boolean[1];
    byte[] odd = ("path:" + "p".repeat(300) + "\r\nbin:").getBytes(StandardCharsets.ISO_8859_1);
    byte[] withBinary = java.util.Arrays.copyOf(odd, odd.length + 2);
    withBinary[odd.length] = (byte) 0xff;
    withBinary[odd.length + 1] = (byte) 0xfe;
    JsonNode s = RedisInfo.section("server", withBinary, false, Set.of(0), 256, cut);
    assertThat(cut[0]).isTrue();
    assertThat(s.path("path").asString()).startsWith("ppp").endsWith("…‹truncated 44 bytes›");
    assertThat(s.path("bin").toString()).isEqualTo("{\"$base64\":\"//4=\"}");
  }
}
