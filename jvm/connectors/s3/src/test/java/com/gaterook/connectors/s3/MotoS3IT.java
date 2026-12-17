package com.gaterook.connectors.s3;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The S3 connector against moto 5.2.4's S3 and STS (test-services, profile {@code s3}; run with {@code -Pservices}):
 * as another provider's endpoint (path style, an access key) and as Amazon S3 through a development build's test
 * endpoint (with and without a role). Every tool runs as an agent calls it, the changes after the approval of their
 * exact payload. moto checks no signature and enforces no session policy: signatures are checked against AWS's
 * published examples and the policies' contents against the fake in {@link S3ConnectorTest}. The buckets carry a
 * random suffix and are removed afterwards; moto's state is never reset, so that other test runs keep theirs.
 */
@Tag("cloud-it")
class MotoS3IT {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final TestSecrets SECRETS = new TestSecrets().with("/credentials/secretAccessKey", "moto-secret");
  private static final String BUCKET = "gw-s3-it-" + HexFormat.of().toHexDigits(ThreadLocalRandom.current().nextInt());
  private static final String ARCHIVE = BUCKET + "-archive";
  private static final String VERSIONED = BUCKET + "-versions";
  private static URI base;
  private static CloudCredentials cloud;
  private static S3Connector s3;
  private static ConnectionConfig custom;

  @BeforeAll
  static void buckets() throws Exception {
    assumeTrue(TestServices.enabled(), "moto runs in the Compose services: scripts/test-services.sh up s3, then "
        + "-Pservices");
    base = URI.create("http://127.0.0.1:" + TestServices.port("GW_MOTO_PORT"));
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, base, null, null, Map.of("aws.s3", base)),
        Clock.systemUTC());
    s3 = new S3Connector(cloud);
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("endpoint", base.toString()).put("region", "us-east-1");
    c.putObject("credentials").put("accessKeyId", "moto-access-key");
    c.putArray("buckets").add(BUCKET).add(ARCHIVE).add(VERSIONED);
    custom = new ConnectionConfig("conn-moto", "moto-s3", "s3", Env.DEV, 1, c, Set.of("/credentials/secretAccessKey"),
        null);
    for (String b : new String[] {BUCKET, ARCHIVE, VERSIONED}) {
      expect(raw(S3Request.of("CreateBucket", "PUT", b, null)), 200);
    }
    expect(raw(S3Request.of("PutBucketVersioning", "PUT", VERSIONED, null).param("versioning", "")
        .withBody(("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled"
            + "</Status></VersioningConfiguration>").getBytes(StandardCharsets.UTF_8))), 200);
    expect(raw(S3Request.of("PutObject", "PUT", BUCKET, "img/logo.png").header("content-type", "image/png")
        .withBody(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0, 0, 0, 13})), 200);
  }

  @AfterAll
  static void cleanUp() throws Exception {
    if (s3 == null) {
      return;
    }
    // Every version and delete marker, so that a versioned bucket can go too.
    for (String b : new String[] {BUCKET, ARCHIVE, VERSIONED}) {
      S3Api.Answer list = raw(S3Request.of("ListObjectVersions", "GET", b, null).param("versions", ""));
      for (org.w3c.dom.Element v : S3Xml.elements(S3Xml.parse(list.body()))) {
        String version = S3Xml.text(v, "VersionId");
        if (S3Xml.name(v).equals("Version") || S3Xml.name(v).equals("DeleteMarker")) {
          S3Request delete = S3Request.of("DeleteObject", "DELETE", b, S3Xml.text(v, "Key"));
          raw(version == null || version.equals("null") ? delete : delete.param("versionId", version));
        }
      }
      raw(S3Request.of("DeleteBucket", "DELETE", b, null));
    }
    s3.close();
    cloud.close();
  }

  /** A request the tools don't offer (buckets, a binary object), sent the connector's way. */
  private static S3Api.Answer raw(S3Request r) throws ConnectorException {
    return new S3Api(cloud).send(new S3Api.Call(custom, S3Settings.of(custom), SECRETS, TestCtx.of()), r, null,
        Reads.MAX_LIST);
  }

  private static void expect(S3Api.Answer a, int status) {
    assertThat(a.status()).as(new String(a.body(), StandardCharsets.UTF_8)).isEqualTo(status);
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_moto", tool, "moto-s3", (ObjectNode) JSON.readTree(args), null);
  }

  private static ToolResult run(ConnectionConfig cfg, String tool, String args) throws ConnectorException {
    return s3.execute(call(tool, args), cfg, SECRETS, TestCtx.of());
  }

  /** A change as the core runs it: its exact payload approved, then executed. */
  private static ToolResult approved(ConnectionConfig cfg, String tool, String args) throws ConnectorException {
    JsonNode payload = s3.prepare(call(tool, args), cfg, SECRETS, TestCtx.of()).preview().payload();
    return s3.execute(call(tool, args), cfg, SECRETS, TestCtx.of().approved(payload));
  }

  @Test
  void transfersOneBoundedBinaryObjectAndPreservesTheSensitiveKeyGuard() throws Exception {
    String data = "AAr/gDQ=";
    approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", "samples/image.bin",
        "base64", data, "overwrite", false)));
    String read = JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", "samples/image.bin", "format", "base64"));
    assertThat(run(custom, "s3_read_object", read).structuredContent().path("base64").asString()).isEqualTo(data);
    assertThatThrownBy(() -> run(custom, "s3_read_object", read.replace("image.bin", "private.pem")))
        .isInstanceOf(ConnectorException.class);
    assertThatThrownBy(() -> run(custom, "s3_read_object", read.replace("}", ",\"maxBytes\":2}")))
        .hasMessageContaining("complete object");
    assertThatThrownBy(() -> run(custom, "s3_read_object", read.replace("}", ",\"offset\":1}")))
        .hasMessageContaining("complete object");
  }

  @Test
  void everyToolOnAnS3CompatibleEndpoint() throws Exception {
    assertThat(run(custom, "s3_list_buckets", "{}").structuredContent().path("buckets").toString())
        .contains(BUCKET, ARCHIVE);
    String csv = "name,total\nPrüfung,12.5\nok,3\n";
    ToolResult put = approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key",
        "reports/2026/q3 final.csv", "content", csv, "contentType", "text/csv; charset=utf-8", "metadata",
        Map.of("source", "agent", "api-token", "tok-moto"))));
    assertThat(put.structuredContent().path("changed").asBoolean()).isTrue();
    approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", "reports/readme.md",
        "content", "# Reports")));
    assertThatThrownBy(() -> approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET,
        "key", "reports/readme.md", "content", "again", "overwrite", false))))
        .as("overwrite false keeps the object").isInstanceOf(ConnectorException.class);

    JsonNode top = run(custom, "s3_list_objects", "{\"bucket\": \"" + BUCKET + "\", \"prefix\": \"reports/\"}")
        .structuredContent();
    assertThat(top.path("prefixes").toString()).isEqualTo("[\"reports/2026/\"]");
    assertThat(top.path("objects").get(0).path("key").asString()).isEqualTo("reports/readme.md");
    JsonNode page = run(custom, "s3_list_objects", "{\"bucket\": \"" + BUCKET + "\", \"delimiter\": \"\", "
        + "\"limit\": 1}").structuredContent();
    assertThat(page.path("count").asInt()).isEqualTo(1);
    JsonNode next = run(custom, "s3_list_objects", "{\"bucket\": \"" + BUCKET + "\", \"delimiter\": \"\", "
        + "\"limit\": 1, \"cursor\": \"" + page.path("nextCursor").asString() + "\"}").structuredContent();
    assertThat(next.path("objects").get(0).path("key").asString())
        .isNotEqualTo(page.path("objects").get(0).path("key").asString());

    JsonNode head = run(custom, "s3_head_object", "{\"bucket\": \"" + BUCKET + "\", \"key\": \"reports/2026/q3 "
        + "final.csv\"}").structuredContent();
    assertThat(head.path("size").asLong()).isEqualTo(csv.getBytes(StandardCharsets.UTF_8).length);
    assertThat(head.path("metadata").path("source").asString()).isEqualTo("agent");
    assertThat(head.path("metadata").path("api-token").asString()).isEqualTo("‹masked›");

    ToolResult part = run(custom, "s3_read_object", "{\"bucket\": \"" + BUCKET + "\", \"key\": \"reports/2026/q3 "
        + "final.csv\", \"maxBytes\": 13}");
    assertThat(part.structuredContent().path("text").asString()).isEqualTo("name,total\nPr");
    long offset = part.structuredContent().path("nextOffset").asLong();
    assertThat(run(custom, "s3_read_object", "{\"bucket\": \"" + BUCKET + "\", \"key\": \"reports/2026/q3 final.csv\","
        + " \"offset\": " + offset + "}").structuredContent().path("text").asString()).isEqualTo("üfung,12.5\nok,3\n");
    assertThatThrownBy(() -> run(custom, "s3_read_object", "{\"bucket\": \"" + BUCKET + "\", \"key\": "
        + "\"img/logo.png\"}")).hasMessageContaining("image/png").hasMessageContaining("8 bytes");

    approved(custom, "s3_copy_object", JSON.writeValueAsString(Map.of("sourceBucket", BUCKET, "sourceKey",
        "reports/2026/q3 final.csv", "bucket", ARCHIVE, "key", "2026/q3.csv")));
    assertThat(run(custom, "s3_head_object", "{\"bucket\": \"" + ARCHIVE + "\", \"key\": \"2026/q3.csv\"}")
        .structuredContent().path("size").asLong()).isEqualTo(head.path("size").asLong());
    approved(custom, "s3_delete_object", "{\"bucket\": \"" + ARCHIVE + "\", \"key\": \"2026/q3.csv\"}");
    assertThatThrownBy(() -> run(custom, "s3_head_object", "{\"bucket\": \"" + ARCHIVE + "\", \"key\": "
        + "\"2026/q3.csv\"}")).hasMessageContaining("There is no object 2026/q3.csv");

    TestResult t = s3.test(custom, SECRETS, TestCtx.of());
    assertThat(t.ok()).as(String.valueOf(t.error())).isTrue();
    assertThat(t.checks().getLast().detail()).contains(BUCKET);
  }

  @Test
  void bucketSettingsVersionsTagsAndDeletesOfSeveralObjects() throws Exception {
    // Settings: what moto has of each section, each in its own state; nothing fails the call.
    JsonNode plain = run(custom, "s3_get_bucket", "{\"bucket\": \"" + BUCKET + "\"}").structuredContent();
    assertThat(plain.at("/versioning/state").asString()).isEqualTo("read");
    assertThat(plain.at("/versioning/status").asString()).isEqualTo("Unversioned");
    assertThat(plain.at("/cors/state").asString()).isEqualTo("absent");
    assertThat(plain.at("/lifecycle/state").asString()).isEqualTo("absent");
    for (String section : List.of("location", "encryption", "objectLock", "publicAccessBlock")) {
      assertThat(plain.at("/" + section + "/state").asString()).as(section)
          .isIn("read", "absent", "not readable", "not supported");
    }
    assertThat(run(custom, "s3_get_bucket", "{\"bucket\": \"" + VERSIONED + "\", \"sections\": [\"versioning\"]}")
        .structuredContent().at("/versioning/status").asString()).isEqualTo("Enabled");

    // Versions: two puts and a delete of the same key leave two versions behind a delete marker.
    String key = "runs/42/out put.json";
    for (String content : List.of("{\"run\": 1}", "{\"run\": 2}")) {
      approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", VERSIONED, "key", key, "content",
          content, "contentType", "application/json")));
    }
    PreparedAction look = s3.prepare(call("s3_delete_objects", JSON.writeValueAsString(Map.of("bucket", VERSIONED,
        "keys", List.of(key, "runs/42/never.json")))), custom, SECRETS, TestCtx.of());
    assertThat(look.preview().impact()).anySatisfy(f -> assertThat(f.value()).isEqualTo("1 holds an object now, 10 "
        + "bytes in all"));
    assertThat(look.preview().impact()).anySatisfy(f -> assertThat(f.value()).startsWith("On: each object gets a "
        + "delete marker"));
    JsonNode deleted = approved(custom, "s3_delete_objects", JSON.writeValueAsString(Map.of("bucket", VERSIONED,
        "keys", List.of(key, "runs/42/never.json")))).structuredContent();
    assertThat(deleted.path("errorCount").asInt()).isZero();
    assertThat(deleted.path("deleted").toString()).contains("\"deleteMarker\":true");
    JsonNode versions = run(custom, "s3_list_object_versions", "{\"bucket\": \"" + VERSIONED + "\", \"prefix\": "
        + "\"runs/42/out\"}").structuredContent();
    List<JsonNode> all = new ArrayList<>();
    versions.path("versions").forEach(all::add);
    assertThat(all).hasSize(3).allSatisfy(v -> assertThat(v.path("key").asString()).isEqualTo(key));
    assertThat(all).filteredOn(v -> v.path("deleteMarker").asBoolean()).singleElement()
        .satisfies(v -> assertThat(v.path("isLatest").asBoolean()).as("the marker is the latest").isTrue());
    assertThat(all).filteredOn(v -> !v.path("deleteMarker").asBoolean())
        .allSatisfy(v -> assertThat(v.path("size").asLong()).isEqualTo(10))
        .allSatisfy(v -> assertThat(v.path("isLatest").asBoolean()).isFalse());
    JsonNode page = run(custom, "s3_list_object_versions", "{\"bucket\": \"" + VERSIONED + "\", \"limit\": 1}")
        .structuredContent();
    assertThat(page.path("count").asInt()).isEqualTo(1);
    JsonNode next = run(custom, "s3_list_object_versions", "{\"bucket\": \"" + VERSIONED + "\", \"limit\": 1, "
        + "\"cursor\": \"" + page.path("nextCursor").asString() + "\"}").structuredContent();
    assertThat(next.at("/versions/0/versionId").asString()).isNotEqualTo(page.at("/versions/0/versionId").asString());

    // Tags: set, read with the secret masked, then replaced by a smaller set. (moto 5.2.4 fails a PutObjectTagging
    // with an empty TagSet, which removes every tag on Amazon S3: the unit tests cover that request.)
    String tagged = "reports/tagged.csv";
    approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", tagged, "content",
        "a,b\n")));
    PreparedAction before = s3.prepare(call("s3_put_object_tags", JSON.writeValueAsString(Map.of("bucket", BUCKET,
        "key", tagged, "tags", Map.of("env", "test", "api-token", "tok-moto")))), custom, SECRETS, TestCtx.of());
    assertThat(before.preview().impact()).anySatisfy(f -> assertThat(f.value()).isEqualTo("None"));
    approved(custom, "s3_put_object_tags", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", tagged, "tags",
        Map.of("env", "test", "api-token", "tok-moto"))));
    JsonNode tags = run(custom, "s3_get_object_tags", "{\"bucket\": \"" + BUCKET + "\", \"key\": \"" + tagged + "\"}")
        .structuredContent();
    assertThat(tags.at("/tags/env").asString()).isEqualTo("test");
    assertThat(tags.at("/tags/api-token").asString()).isEqualTo("‹masked›");
    assertThat(tags.toString()).doesNotContain("tok-moto");
    approved(custom, "s3_put_object_tags", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", tagged, "tags",
        Map.of("env", "prod"))));
    JsonNode replaced = run(custom, "s3_get_object_tags", "{\"bucket\": \"" + BUCKET + "\", \"key\": \"" + tagged
        + "\"}").structuredContent();
    assertThat(replaced.path("tags").toString()).isEqualTo("{\"env\":\"prod\"}");

    // Several objects at once, a key that held nothing among them: S3 reports it as deleted too.
    for (String k : List.of("tmp/a.txt", "tmp/b&c.txt")) {
      approved(custom, "s3_put_object", JSON.writeValueAsString(Map.of("bucket", BUCKET, "key", k, "content", "x")));
    }
    JsonNode gone = approved(custom, "s3_delete_objects", JSON.writeValueAsString(Map.of("bucket", BUCKET, "keys",
        List.of("tmp/a.txt", "tmp/b&c.txt", "tmp/never.txt", tagged)))).structuredContent();
    assertThat(gone.path("errorCount").asInt()).isZero();
    assertThat(gone.path("deletedCount").asInt()).isEqualTo(4);
    assertThat(gone.path("deleted").toString()).contains("tmp/b&c.txt");
    assertThat(run(custom, "s3_list_objects", "{\"bucket\": \"" + BUCKET + "\", \"prefix\": \"tmp/\"}")
        .structuredContent().path("count").asInt()).isZero();
  }

  @Test
  void amazonS3WithAndWithoutARole() throws Exception {
    for (boolean role : new boolean[] {false, true}) {
      ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "us-east-1").put("pathStyle", true);
      ObjectNode credentials = c.putObject("credentials").put("source", "accessKey")
          .put("accessKeyId", "AKIAIOSFODNN7EXAMPLE");
      if (role) {
        credentials.put("roleArn", "arn:aws:iam::123456789012:role/gw-s3").put("externalId", "gw-ext-0123456789ab");
      }
      ConnectionConfig cfg = new ConnectionConfig("conn-moto-aws-" + role, "moto-aws", "s3", Env.DEV, 1, c,
          Set.of("/credentials/secretAccessKey"), null);
      TestResult t = s3.test(cfg, SECRETS, TestCtx.of());
      assertThat(t.ok()).as(String.valueOf(t.error())).isTrue();
      assertThat(t.identity()).contains(role ? "assumed-role/gw-s3" : "arn:aws:");
      // Without a bucket list, requests carry the account STS names as the expected owner.
      assertThat(run(cfg, "s3_list_objects", "{\"bucket\": \"" + BUCKET + "\"}").structuredContent().path("count")
          .asInt()).isGreaterThanOrEqualTo(0);
      // The new reads, each under its own session policy with a role.
      assertThat(run(cfg, "s3_get_bucket", "{\"bucket\": \"" + VERSIONED + "\", \"sections\": [\"location\", "
          + "\"versioning\"]}").structuredContent().at("/versioning/status").asString()).isEqualTo("Enabled");
      assertThat(run(cfg, "s3_list_object_versions", "{\"bucket\": \"" + VERSIONED + "\"}").structuredContent()
          .path("count").asInt()).isGreaterThanOrEqualTo(0);
    }
  }
}
