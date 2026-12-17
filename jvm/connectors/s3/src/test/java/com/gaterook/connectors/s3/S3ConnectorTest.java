package com.gaterook.connectors.s3;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import mockwebserver3.SocketEffect;
import okio.Buffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The S3 connector against a fake of S3's REST API and STS, through the core's guarded egress: what is sent, how it is
 * signed (every request the fake receives passes {@link SigV4Check}), what comes back, and what is refused before
 * anything is sent.
 */
class S3ConnectorTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String ROLE = "arn:aws:iam::412398765012:role/gw-s3";
  private static final String KEY_SECRET = "test-only-secret-key";
  private static final String SESSION_SECRET = "session-secret";
  private static final String NS = "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"";

  private final MockWebServer server = new MockWebServer();
  private final List<RecordedRequest> sts = new CopyOnWriteArrayList<>();
  private final List<RecordedRequest> s3 = new CopyOnWriteArrayList<>();
  private final List<Route> routes = new CopyOnWriteArrayList<>();
  private final TestSecrets secrets = new TestSecrets().with("/credentials/secretAccessKey", KEY_SECRET);
  private CloudCredentials cloud;
  private S3Connector connector;
  private int port;

  private record Route(String method, String bucket, String key, Function<RecordedRequest, MockResponse> answer) {}

  @BeforeEach
  void start() throws IOException {
    server.setDispatcher(new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest r) {
        String body = r.getBody() == null ? "" : r.getBody().utf8();
        if (body.contains("Action=AssumeRole")) {
          sts.add(r);
          return xml(200, "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult>"
              + "<Credentials><AccessKeyId>ASIATESTSESSION00001</AccessKeyId><SecretAccessKey>" + SESSION_SECRET
              + "</SecretAccessKey><SessionToken>session-token</SessionToken><Expiration>"
              + Instant.now().plus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS) + "</Expiration>"
              + "</Credentials><AssumedRoleUser><AssumedRoleId>AROATEST:gaterook</AssumedRoleId><Arn>"
              + "arn:aws:sts::412398765012:assumed-role/gw-s3/gaterook</Arn></AssumedRoleUser></AssumeRoleResult>"
              + "<ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>");
        }
        if (body.contains("Action=GetCallerIdentity")) {
          sts.add(r);
          boolean session = String.valueOf(r.getHeaders().get("Authorization")).contains("Credential=ASIA");
          return xml(200, "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">"
              + "<GetCallerIdentityResult><Arn>" + (session ? "arn:aws:sts::412398765012:assumed-role/gw-s3/gaterook"
              : "arn:aws:iam::412398765012:user/reader") + "</Arn><UserId>AIDATEST</UserId><Account>412398765012"
              + "</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>2</RequestId></ResponseMetadata>"
              + "</GetCallerIdentityResponse>");
        }
        s3.add(r);
        String[] at = place(r);
        for (Route route : routes) {
          if (route.method().equals(r.getMethod()) && route.bucket().equals(at[0])
              && (route.key() == null ? at[1] == null : route.key().equals(at[1]))) {
            return route.answer().apply(r);
          }
        }
        return r.getMethod().equals("HEAD") ? new MockResponse.Builder().code(404).build()
            : xml(404, "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>");
      }
    });
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    port = server.getPort();
    URI base = URI.create("http://127.0.0.1:" + port);
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, base, null, null,
        Map.of("aws.s3", URI.create("http://s3.mock.test:" + port))), Clock.systemUTC());
    connector = new S3Connector(cloud);
  }

  @AfterEach
  void stop() throws IOException {
    connector.close();
    cloud.close();
    server.close();
  }

  /** Bucket and key of a request: from the host (virtual-hosted style) or the path (path style); "" for none. */
  private static String[] place(RecordedRequest r) {
    String host = r.getHeaders().get("Host");
    String target = r.getTarget();
    String path = target.contains("?") ? target.substring(0, target.indexOf('?')) : target;
    String decoded = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);
    if (host != null && host.contains(".s3.mock.test")) {
      String bucket = host.substring(0, host.indexOf(".s3.mock.test"));
      return new String[] {bucket, decoded.length() <= 1 ? null : decoded.substring(1)};
    }
    String rest = decoded.startsWith("/") ? decoded.substring(1) : decoded;
    if (rest.isEmpty()) {
      return new String[] {"", null};
    }
    int slash = rest.indexOf('/');
    return slash < 0 ? new String[] {rest, null} : new String[] {rest.substring(0, slash), rest.substring(slash + 1)};
  }

  private void on(String method, String bucket, String key, Function<RecordedRequest, MockResponse> answer) {
    routes.add(new Route(method, bucket, key, answer));
  }

  private static MockResponse xml(int code, String body) {
    return new MockResponse.Builder().code(code).addHeader("Content-Type", "application/xml").body(body).build();
  }

  /** The S3 requests the fake received, each checked as S3 checks a signature. */
  private List<RecordedRequest> sent(String secret) {
    for (RecordedRequest r : s3) {
      SigV4Check.Signed signed = SigV4Check.verify(r, secret);
      assertThat(signed.service()).isEqualTo("s3");
      assertThat(r.getTarget()).as("never a presigned URL").doesNotContain("X-Amz-Signature", "X-Amz-Credential");
    }
    return s3;
  }

  private static String query(RecordedRequest r, String name) {
    return r.getUrl().queryParameter(name);
  }

  /** Whether the request names the query parameter, such as a subresource ({@code ?versioning}). */
  private static boolean has(RecordedRequest r, String name) {
    return r.getUrl().queryParameterNames().contains(name);
  }

  private static final SchemaRegistry SCHEMAS = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);

  /** The answer keeps to the outputSchema its tool publishes, as an MCP client checks it. */
  private ToolResult valid(String tool, ToolResult r) {
    JsonNode output = connector.manifest().tools().stream().filter(t -> t.name().equals(tool)).findFirst()
        .orElseThrow().outputSchema();
    Schema schema = SCHEMAS.getSchema(SchemaLocation.of("urn:mcp-gateway:test:" + tool + ".output"), output);
    assertThat(r.isError()).isFalse();
    assertThat(schema.validate(r.structuredContent())).as(r.structuredContent().toString()).isEmpty();
    assertThat(r.content()).as("the answer as text too").isNotEmpty();
    return r;
  }

  /** Content-MD5 as S3 computes it on its side. */
  private static String md5(byte[] body) throws Exception {
    return Base64.getEncoder().encodeToString(MessageDigest.getInstance("MD5").digest(body));
  }

  // ── Configurations ──────────────────────────────────────────────────────────────────────────────────────────

  private static ConnectionConfig aws(Env env, boolean role, String... buckets) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "eu-central-1");
    ObjectNode credentials = c.putObject("credentials").put("source", "accessKey")
        .put("accessKeyId", "AKIAIOSFODNN7EXAMPLE");
    if (role) {
      credentials.put("roleArn", ROLE).put("externalId", "gw-ext-0123456789ab");
    }
    list(c, buckets);
    return new ConnectionConfig("conn-s3-" + env.id(), env.id() + "-s3", "s3", env, 1, c,
        Set.of("/credentials/secretAccessKey"), null);
  }

  private ConnectionConfig custom(String endpoint, String region, Boolean pathStyle, String... buckets) {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("endpoint", endpoint).put("region", region);
    if (pathStyle != null) {
      c.put("pathStyle", pathStyle);
    }
    c.putObject("credentials").put("accessKeyId", "r2-key-0123456789abcdef0123456789abcd");
    list(c, buckets);
    return new ConnectionConfig("conn-r2", "dev-r2", "s3", Env.DEV, 1, c, Set.of("/credentials/secretAccessKey"),
        null);
  }

  private static void list(ObjectNode c, String... buckets) {
    if (buckets.length > 0) {
      ArrayNode list = c.putArray("buckets");
      for (String b : buckets) {
        list.add(b);
      }
    }
  }

  private static PolicyView policy(Env env) {
    return new PolicyView(env, env.id() + ".s3", JsonNodeFactory.instance.objectNode(),
        env == Env.PROD ? TestCtx.prod() : TestCtx.dev());
  }

  private static ToolCall call(String tool, String args) {
    return new ToolCall("tc_" + Long.toHexString(System.nanoTime()), tool, "dev-s3", (ObjectNode) JSON.readTree(args),
        null);
  }

  private Classification classify(ConnectionConfig cfg, String tool, String args) {
    return connector.classify(call(tool, args), cfg, policy(cfg.env()));
  }

  private static String policyOf(RecordedRequest assumeRole) {
    for (String pair : assumeRole.getBody().utf8().split("&")) {
      if (pair.startsWith("Policy=")) {
        return URLDecoder.decode(pair.substring(7), StandardCharsets.UTF_8);
      }
    }
    return "";
  }

  private List<RecordedRequest> assumeRoles() {
    return sts.stream().filter(r -> r.getBody().utf8().contains("Action=AssumeRole")).toList();
  }

  // ── Tools and routes ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void publishesReadsAsReadOnlyAndChangesForApproval() {
    assertThat(connector.manifest().id()).isEqualTo("s3");
    assertThat(connector.manifest().group()).isEqualTo("Cloud");
    assertThat(connector.manifest().tools()).extracting(ToolDefinition::name).containsExactly("s3_list_buckets",
        "s3_get_bucket", "s3_list_objects", "s3_list_object_versions", "s3_head_object", "s3_get_object_tags",
        "s3_read_object", "s3_put_object", "s3_put_object_tags", "s3_copy_object", "s3_delete_object",
        "s3_delete_objects");
    Set<String> withOutput = Set.of("s3_get_bucket", "s3_list_object_versions", "s3_get_object_tags");
    SchemaRegistry registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    Schema meta = registry.getSchema(SchemaLocation.of("https://json-schema.org/draft/2020-12/schema"));
    for (ToolDefinition t : connector.manifest().tools()) {
      boolean change = S3Tools.CHANGES.contains(t.name());
      assertThat(t.name()).matches("^[a-z][a-z0-9_]{0,63}$").startsWith("s3_");
      assertThat(t.title()).as(t.name()).isNotBlank().isNotEqualTo(t.name());
      assertThat(t.description()).as(t.name()).isNotBlank();
      assertThat(t.mutating()).as(t.name()).isEqualTo(change);
      assertThat(t.nature()).as(t.name()).isEqualTo(change ? ToolDefinition.Nature.MUTATION
          : ToolDefinition.Nature.READ);
      assertThat(t.annotations()).as(t.name()).isEqualTo(change ? ToolDefinition.Annotations.write(true)
          : ToolDefinition.Annotations.read());
      assertThat(t.defaultMode()).as(t.name()).isEqualTo(change ? ToolDefinition.Mode.APPROVAL
          : ToolDefinition.Mode.READ_ONLY);
      assertThat(t.prodDefaultMode()).as(t.name()).isEqualTo(t.defaultMode());
      assertThat(t.readOnlyModeAllowed()).as(t.name()).isEqualTo(!change);
      assertThat(t.outputSchema() != null).as(t.name() + " publishes an outputSchema")
          .isEqualTo(withOutput.contains(t.name()));
      JsonNode input = t.inputSchema();
      assertThat(input.path("$schema").asString()).as(t.name()).isEqualTo(
          "https://json-schema.org/draft/2020-12/schema");
      assertThat(input.path("type").asString()).as(t.name()).isEqualTo("object");
      assertThat(input.path("additionalProperties").asBoolean(true)).as(t.name()).isFalse();
      assertThat(input.at("/properties/connection")).as(t.name())
          .isEqualTo(JsonNodeFactory.instance.objectNode().put("type", "string"));
      assertThat(List.of("oneOf", "anyOf", "allOf")).as(t.name()).noneMatch(input::has);
      assertThat(meta.validate(input)).as(t.name()).isEmpty();
      if (t.outputSchema() != null) {
        assertThat(meta.validate(t.outputSchema())).as(t.name() + " output").isEmpty();
      }
    }
  }

  @Test
  void bucketsKeysAndNamesAreCheckedBeforeAnyRequest() {
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    assertThat(classify(cfg, "s3_list_objects", "{\"bucket\": \"acme-reports\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    Classification other = classify(cfg, "s3_head_object", "{\"bucket\": \"payroll\", \"key\": \"a.csv\"}");
    assertThat(other.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(other.ruleId()).isEqualTo("dev.s3.bucket-not-allowed");
    for (String key : List.of("a/../b.csv", "./x", "x/.", "a/..;jsessionid=1/b", "back\\slash", "tab\there",
        "c1\u0085x", "lone\ud800surrogate", "")) {
      Classification c = classify(cfg, "s3_head_object", JSON.writeValueAsString(Map.of("bucket", "acme-reports",
          "key", key)));
      assertThat(c.kind()).as(key).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(key).isEqualTo("dev.s3.bad-argument");
    }
    assertThat(classify(cfg, "s3_head_object", "{\"bucket\": \"acme-reports\", \"key\": \"a b/ü+&=.csv\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    assertThat(classify(cfg, "s3_list_buckets", "{\"prefix\": \"acme/../x\"}").ruleId()).isEqualTo("dev.s3.bad-argument");
    assertThat(classify(cfg, "s3_list_objects", "{\"bucket\": \"acme-reports\", \"prefix\": \"a\\u0000b\"}").kind())
        .isEqualTo(Classification.Kind.DENY);
    // Amazon S3's own rules for bucket names, and its directory buckets.
    for (String bucket : List.of("Acme-Reports", "acme_reports", "acme..reports", "acme-a--use1-az4--x-s3")) {
      assertThat(classify(aws(Env.DEV, false), "s3_list_objects", "{\"bucket\": \"" + bucket + "\"}").kind())
          .as(bucket).isEqualTo(Classification.Kind.DENY);
    }
    assertThat(classify(custom("https://objectstorage.mock.test", "us-ashburn-1", null), "s3_list_objects",
        "{\"bucket\": \"Acme_Reports\"}").kind()).as("OCI allows upper case").isEqualTo(Classification.Kind.READ);
    Classification secret = classify(cfg, "s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": \"app/.env\"}");
    assertThat(secret.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(secret.ruleId()).isEqualTo("dev.s3.object-not-allowed");
    for (String name : List.of("deploy/terraform.tfstate", "keys/server.pem", "home/.ssh/id_ed25519", ".netrc")) {
      assertThat(classify(cfg, "s3_read_object", JSON.writeValueAsString(Map.of("bucket", "acme-x", "key", name)))
          .kind()).as(name).isEqualTo(Classification.Kind.DENY);
    }
    assertThat(classify(cfg, "s3_head_object", "{\"bucket\": \"acme-reports\", \"key\": \"app/.env\"}").kind())
        .as("its metadata is fine").isEqualTo(Classification.Kind.READ);
    assertThat(s3).isEmpty();
    assertThat(sts).isEmpty();
  }

  @Test
  void anIncompleteOrMisplacedConnectionIsRefused() {
    ObjectNode c = JsonNodeFactory.instance.objectNode().put("region", "nowhere");
    ConnectionConfig broken = new ConnectionConfig("conn-x", "x", "s3", Env.DEV, 1, c, Set.of(), null);
    assertThat(classify(broken, "s3_list_buckets", "{}").ruleId()).isEqualTo("dev.s3.bad-config");
    assertThat(connector.test(broken, secrets, TestCtx.of()).error().code()).isEqualTo("s3.settings");
    ConnectionConfig onAws = custom("https://s3.eu-central-1.amazonaws.com", "eu-central-1", null);
    assertThat(classify(onAws, "s3_list_buckets", "{}").reason()).contains("leave the endpoint empty");
    ObjectNode withRole = (ObjectNode) custom("https://r2.mock.test", "auto", null).config().deepCopy();
    ((ObjectNode) withRole.get("credentials")).put("roleArn", ROLE);
    assertThat(classify(new ConnectionConfig("conn-r", "r", "s3", Env.DEV, 1, withRole, Set.of(), null),
        "s3_list_buckets", "{}").reason()).contains("Only Amazon S3 assumes roles");
    for (String endpoint : List.of("ftp://files.mock.test", "https://user:pw@r2.mock.test", "https://r2.mock.test/?a=b",
        "https://r2.mock.test/a/../b")) {
      assertThat(classify(custom(endpoint, "auto", null), "s3_list_buckets", "{}").kind()).as(endpoint)
          .isEqualTo(Classification.Kind.DENY);
    }
    assertThat(s3).isEmpty();
  }

  // ── What is sent and what comes back ───────────────────────────────────────────────────────────────────────

  @Test
  void aListingIsVirtualHostedSignedAndPagesWithASealedCursor() throws Exception {
    on("GET", "acme-reports", null, r -> query(r, "continuation-token") == null
        ? xml(200, "<ListBucketResult " + NS + "><Name>acme-reports</Name><Prefix>reports%2F</Prefix>"
            + "<EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextContinuationToken>tok/2+=</"
            + "NextContinuationToken><Contents><Key>reports/q3+final%2B.csv</Key><LastModified>2026-11-10T14:02:11.000Z"
            + "</LastModified><ETag>&quot;9b2cf535f27731c974343645a3985328&quot;</ETag><Size>1204</Size>"
            + "<StorageClass>STANDARD</StorageClass></Contents><CommonPrefixes><Prefix>reports/2026/</Prefix>"
            + "</CommonPrefixes></ListBucketResult>")
        : xml(200, "<ListBucketResult " + NS + "><Name>acme-reports</Name><IsTruncated>false</IsTruncated><Contents>"
            + "<Key>reports/z.json</Key><Size>3</Size></Contents></ListBucketResult>"));
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"prefix\": \"reports/\", \"limit\": 2}";
    TestCtx ctx = TestCtx.of();
    ToolResult first = connector.execute(call("s3_list_objects", args), cfg, secrets, ctx);

    RecordedRequest list = sent(KEY_SECRET).getFirst();
    assertThat(list.getHeaders().get("Host")).isEqualTo("acme-reports.s3.mock.test:" + port);
    assertThat(list.getTarget()).startsWith("/?");
    assertThat(query(list, "list-type")).isEqualTo("2");
    assertThat(query(list, "max-keys")).isEqualTo("2");
    assertThat(query(list, "delimiter")).isEqualTo("/");
    assertThat(query(list, "encoding-type")).isEqualTo("url");
    assertThat(query(list, "prefix")).isEqualTo("reports/");
    assertThat(list.getHeaders().get("Authorization")).contains("Credential=AKIAIOSFODNN7EXAMPLE/",
        "/eu-central-1/s3/aws4_request", "x-amz-content-sha256");
    assertThat(list.getHeaders().get("x-amz-content-sha256")).isEqualTo(S3Request.EMPTY_SHA256);
    assertThat(list.getHeaders().get("x-amz-expected-bucket-owner")).as("a listed bucket").isNull();

    JsonNode out = first.structuredContent();
    assertThat(out.path("prefixes").toString()).isEqualTo("[\"reports/2026/\"]");
    assertThat(out.path("objects").get(0).path("key").asString()).as("decoded as S3 encoded it")
        .isEqualTo("reports/q3 final+.csv");
    assertThat(out.path("objects").get(0).path("size").asLong()).isEqualTo(1204);
    String cursor = out.path("nextCursor").asString();
    assertThat(cursor).startsWith("s31.").doesNotContain("tok/2");
    assertThat(first.content().getFirst().text()).contains("1 prefix, 1 object", "reports/2026/", "More: pass");

    ObjectNode more = (ObjectNode) JSON.readTree(args);
    more.put("cursor", cursor);
    ToolResult second = connector.execute(call("s3_list_objects", more.toString()), cfg, secrets, ctx.next());
    assertThat(query(sent(KEY_SECRET).getLast(), "continuation-token")).isEqualTo("tok/2+=");
    assertThat(second.structuredContent().has("nextCursor")).isFalse();

    // The cursor belongs to this request of this connection.
    ObjectNode other = (ObjectNode) JSON.readTree(args);
    other.put("prefix", "secrets/").put("cursor", cursor);
    assertThatThrownBy(() -> connector.execute(call("s3_list_objects", other.toString()), cfg, secrets, ctx.next()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
  }

  @Test
  void bucketListingsKeepToTheConnectionsBuckets() throws Exception {
    on("GET", "", null, r -> xml(200, "<ListAllMyBucketsResult " + NS + "><Buckets>"
        + "<Bucket><Name>payroll</Name><CreationDate>2025-01-01T00:00:00.000Z</CreationDate></Bucket>"
        + "<Bucket><Name>acme-reports</Name><CreationDate>2026-01-02T03:04:05.000Z</CreationDate><BucketRegion>"
        + "eu-central-1</BucketRegion></Bucket><Bucket><Name>acme-logs</Name></Bucket></Buckets>"
        + "</ListAllMyBucketsResult>"));
    ToolResult r = connector.execute(call("s3_list_buckets", "{\"limit\": 1}"), aws(Env.DEV, false, "acme-*"),
        secrets, TestCtx.of());
    RecordedRequest req = sent(KEY_SECRET).getFirst();
    assertThat(req.getHeaders().get("Host")).isEqualTo("s3.mock.test:" + port);
    assertThat(query(req, "bucket-region")).isEqualTo("eu-central-1");
    assertThat(query(req, "max-buckets")).isEqualTo("1000");
    assertThat(r.structuredContent().path("buckets").toString()).isEqualTo("[{\"name\":\"acme-logs\"}]");
    String cursor = r.structuredContent().path("nextCursor").asString();
    ToolResult rest = connector.execute(call("s3_list_buckets", "{\"limit\": 5, \"cursor\": \"" + cursor + "\"}"),
        aws(Env.DEV, false, "acme-*"), secrets, TestCtx.of());
    assertThat(rest.structuredContent().path("buckets").toString()).contains("acme-reports", "eu-central-1")
        .doesNotContain("payroll", "acme-logs");

    // Another provider gets ListBuckets without AWS's parameters.
    s3.clear();
    connector.execute(call("s3_list_buckets", "{}"), custom("http://minio.mock.test:" + port, "us-east-1", null),
        secrets, TestCtx.of());
    assertThat(sent(KEY_SECRET).getFirst().getTarget()).isEqualTo("/");
  }

  @Test
  void aTextReadTakesOneRangeAndStopsAtAWholeCharacter() throws Exception {
    byte[] object = "Prüfung,1\nok,2\n".getBytes(StandardCharsets.UTF_8);
    on("HEAD", "acme-reports", "reports/q3.csv", r -> new MockResponse.Builder().code(200)
        .setHeader("Content-Length", String.valueOf(object.length)).addHeader("Content-Type", "text/csv; charset=utf-8")
        .addHeader("ETag", "\"abc123\"").addHeader("Last-Modified", "Tue, 10 Nov 2026 14:02:11 GMT").build());
    on("GET", "acme-reports", "reports/q3.csv", r -> {
      String range = r.getHeaders().get("Range");
      int from = Integer.parseInt(range.substring(6, range.indexOf('-')));
      int to = Integer.parseInt(range.substring(range.indexOf('-') + 1));
      return new MockResponse.Builder().code(206).addHeader("Content-Type", "text/csv; charset=utf-8")
          .addHeader("Content-Range", "bytes " + from + "-" + to + "/" + object.length)
          .body(new Buffer().write(java.util.Arrays.copyOfRange(object, from, to + 1))).build();
    });
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-reports");
    // "Prü": the third byte cuts ü in half, so only "Pr" comes back and the next read starts at ü.
    ToolResult part = connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"reports/q3.csv\", \"maxBytes\": 3}"), cfg, secrets, TestCtx.of());
    RecordedRequest get = sent(KEY_SECRET).getLast();
    assertThat(get.getHeaders().get("Range")).isEqualTo("bytes=0-2");
    assertThat(get.getHeaders().get("If-Match")).isEqualTo("\"abc123\"");
    assertThat(part.structuredContent().path("text").asString()).isEqualTo("Pr");
    assertThat(part.structuredContent().path("nextOffset").asLong()).isEqualTo(2);
    assertThat(part.structuredContent().path("lastModified").asString()).isEqualTo("2026-11-10T14:02:11Z");
    ToolResult rest = connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"reports/q3.csv\", \"offset\": 2}"), cfg, secrets, TestCtx.of());
    assertThat(sent(KEY_SECRET).getLast().getHeaders().get("Range")).isEqualTo("bytes=2-" + (object.length - 1));
    assertThat(rest.structuredContent().path("text").asString()).isEqualTo("üfung,1\nok,2\n");
    assertThat(rest.structuredContent().path("truncated").asBoolean()).isFalse();
    assertThat(rest.content().getFirst().text()).startsWith("s3://acme-reports/reports/q3.csv · bytes 2–");

    // The endpoint's response size lowers maxBytes.
    TestCtx small = TestCtx.of().with(new com.gaterook.connector.api.Limits(100, 200, 8 * 1024, 64 * 1024,
        256 * 1024, 64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(3), java.time.Duration.ofSeconds(30),
        java.time.Duration.ofSeconds(5), null));
    ToolResult bounded = connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"reports/q3.csv\", \"maxBytes\": 262144}"), cfg, secrets, small);
    assertThat(bounded.structuredContent().path("notes").toString()).contains("maxBytes lowered to 1024");
  }

  @Test
  void binaryAndArchivedObjectsAreRefusedWithTheirMetadata() {
    on("HEAD", "acme-reports", "img/logo.png", r -> new MockResponse.Builder().code(200).setHeader("Content-Length",
        "5120").addHeader("Content-Type", "image/png").addHeader("ETag", "\"e1\"").build());
    on("HEAD", "acme-reports", "old/2019.csv", r -> new MockResponse.Builder().code(200).setHeader("Content-Length",
        "99").addHeader("Content-Type", "text/csv").addHeader("x-amz-storage-class", "DEEP_ARCHIVE").build());
    on("HEAD", "acme-reports", "logs/app.log.gz", r -> new MockResponse.Builder().code(200).setHeader(
        "Content-Length", "99").addHeader("Content-Type", "text/plain").addHeader("Content-Encoding", "gzip").build());
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-reports");
    assertThatThrownBy(() -> connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"img/logo.png\"}"), cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).contains("image/png", "5,120 bytes", "\"e1\"", "format base64");
        });
    assertThatThrownBy(() -> connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"old/2019.csv\"}"), cfg, secrets, TestCtx.of())).hasMessageContaining("DEEP_ARCHIVE");
    assertThatThrownBy(() -> connector.execute(call("s3_read_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"logs/app.log.gz\"}"), cfg, secrets, TestCtx.of())).hasMessageContaining("Content-Encoding gzip");
    assertThat(sent(KEY_SECRET)).extracting(RecordedRequest::getMethod).containsOnly("HEAD");
  }

  @Test
  void binaryReadsRequireACompleteStableObjectAndRespectStructuredMasking() {
    String body = "{\"password\":\"fixture-only\"}";
    on("HEAD", "acme-reports", "data.bin", r -> new MockResponse.Builder().code(200)
        .setHeader("Content-Length", Integer.toString(body.length())).setHeader("ETag", "\"v1\"").build());
    on("GET", "acme-reports", "data.bin", r -> {
      assertThat(r.getHeaders().get("If-Match")).isEqualTo("\"v1\"");
      return new MockResponse.Builder().code(200).body(body).build();
    });
    var cfg = aws(Env.DEV, false, "acme-reports");
    var ctx = org.mockito.Mockito.spy(TestCtx.of());
    org.mockito.Mockito.doAnswer(invocation -> {
      JsonNode node = invocation.getArgument(0);
      return node.isObject() && node.has("password") ? tools.jackson.databind.node.JsonNodeFactory.instance
          .objectNode().put("password", "[masked]") : node;
    }).when(ctx).masked(org.mockito.ArgumentMatchers.any());
    String args = "\"bucket\":\"acme-reports\",\"key\":\"data.bin\",\"format\":\"base64\"";
    assertThatThrownBy(() -> connector.execute(call("s3_read_object", "{" + args + ",\"offset\":1}"), cfg, secrets, ctx))
        .hasMessageContaining("one complete object");
    assertThatThrownBy(() -> connector.execute(call("s3_read_object", "{" + args + "}"), cfg, secrets, ctx))
        .hasMessageContaining("masked fields");
  }

  @Test
  void uploadingBinaryDataRequiresAPersonEvenWithAnExactPreparedRequest() {
    var cfg = aws(Env.DEV, false, "acme-reports");
    String args = "{\"bucket\":\"acme-reports\",\"key\":\"data.bin\",\"base64\":\"AA==\",\"overwrite\":false}";
    var upload = call("s3_put_object", args);
    assertThat(classify(cfg, upload.tool(), args).facts().path("requiresHumanApproval").asBoolean()).isTrue();
    var bypass = org.mockito.Mockito.spy(TestCtx.of().approved(connector.describeAction(upload, cfg).payload()));
    org.mockito.Mockito.doReturn(java.util.Optional.empty()).when(bypass).approvalId();
    assertThatThrownBy(() -> connector.execute(upload, cfg, secrets, bypass)).hasMessageContaining("person must approve");
    assertThat(s3).isEmpty();
  }

  @Test
  void binaryJsonInspectsUnicodeAndRejectsDuplicateProperties() {
    var cfg = aws(Env.DEV, false, "acme-reports");
    var ctx = org.mockito.Mockito.spy(TestCtx.of());
    org.mockito.Mockito.doAnswer(invocation -> {
      JsonNode node = invocation.getArgument(0);
      return node.isObject() && node.has("password") ? tools.jackson.databind.node.JsonNodeFactory.instance
          .stringNode("[masked]") : node;
    }).when(ctx).masked(org.mockito.ArgumentMatchers.any());
    var cases = List.of("\uFEFF{\"password\":\"fixture\"}".getBytes(StandardCharsets.UTF_8),
        "{\"password\":\"fixture\"}".getBytes(StandardCharsets.UTF_16),
        "{\"password\":\"fixture\"}".getBytes(StandardCharsets.UTF_32LE),
        "{\"row\":{\"password\":\"fixture\"},\"row\":{}}".getBytes(StandardCharsets.UTF_8));
    for (int i = 0; i < cases.size(); i++) {
      byte[] bytes = cases.get(i);
      String key = "object-" + i + ".bin";
      on("HEAD", "acme-reports", key, r -> new MockResponse.Builder().code(200).setHeader("Content-Length",
          Integer.toString(bytes.length)).setHeader("ETag", "\"test\"").build());
      on("GET", "acme-reports", key, r -> new MockResponse.Builder().code(200).body(new Buffer().write(bytes)).build());
      var call = call("s3_read_object", "{\"bucket\":\"acme-reports\",\"key\":\"" + key + "\",\"format\":\"base64\"}");
      assertThatThrownBy(() -> connector.execute(call, cfg, secrets, ctx)).isInstanceOfSatisfying(ConnectorException.class,
          failure -> assertThat(failure.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    }
  }

  @Test
  void metadataNamedLikeASecretIsMasked() throws Exception {
    on("HEAD", "acme-reports", "a.json", r -> new MockResponse.Builder().code(200).setHeader("Content-Length", "2")
        .addHeader("Content-Type", "application/json").addHeader("x-amz-meta-owner", "data-team")
        .addHeader("x-amz-meta-api-token", "tok-very-secret").addHeader("x-amz-meta-db-password", "hunter2")
        .addHeader("x-amz-version-id", "3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY").build());
    ToolResult r = connector.execute(call("s3_head_object", "{\"bucket\": \"acme-reports\", \"key\": \"a.json\"}"),
        aws(Env.DEV, false, "acme-reports"), secrets, TestCtx.of());
    JsonNode out = r.structuredContent();
    assertThat(out.path("metadata").path("owner").asString()).isEqualTo("data-team");
    assertThat(out.path("metadata").path("api-token").asString()).isEqualTo("‹masked›");
    assertThat(out.path("metadata").path("db-password").asString()).isEqualTo("‹masked›");
    assertThat(out.path("maskedMetadata").asInt()).isEqualTo(2);
    assertThat(out.path("versionId").asString()).isEqualTo("3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY");
    assertThat(out.path("readableAsText").asBoolean()).isTrue();
    assertThat(out.toString() + r.content().getFirst().text()).doesNotContain("tok-very-secret", "hunter2");
  }

  @Test
  void s3ErrorsSayWhatToDo() {
    on("HEAD", "acme-reports", "moved.csv", r -> new MockResponse.Builder().code(301)
        .addHeader("x-amz-bucket-region", "us-east-1").build());
    on("GET", "acme-reports", null, r -> xml(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message>"
        + "</Error>"));
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-reports");
    assertThatThrownBy(() -> connector.execute(call("s3_head_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"moved.csv\"}"), cfg, secrets, TestCtx.of()))
        .hasMessageContaining("is in us-east-1, not eu-central-1");
    assertThatThrownBy(() -> connector.execute(call("s3_list_objects", "{\"bucket\": \"acme-reports\"}"), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
          assertThat(e.getMessage()).contains("may not ListObjectsV2 on acme-reports", "Access Denied");
        });
    assertThatThrownBy(() -> connector.execute(call("s3_head_object", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"missing.csv\"}"), cfg, secrets, TestCtx.of())).hasMessageContaining("There is no object missing.csv");
  }

  @Test
  void anAnswerWithADoctypeIsNeverExpanded() {
    on("GET", "acme-reports", null, r -> xml(200, "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM "
        + "\"file:///etc/passwd\">]><ListBucketResult " + NS + "><Name>&x;</Name></ListBucketResult>"));
    assertThatThrownBy(() -> connector.execute(call("s3_list_objects", "{\"bucket\": \"acme-reports\"}"),
        aws(Env.DEV, false, "acme-reports"), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage()).contains("isn't S3's XML")
            .doesNotContain("root:"));
  }

  @Test
  void withoutABucketListAmazonS3KeepsToTheCredentialsOwnAccount() throws Exception {
    on("GET", "acme-reports", null, r -> xml(200, "<ListBucketResult " + NS + "><Name>acme-reports</Name>"
        + "<IsTruncated>false</IsTruncated></ListBucketResult>"));
    ConnectionConfig cfg = aws(Env.DEV, false);
    connector.execute(call("s3_list_objects", "{\"bucket\": \"acme-reports\"}"), cfg, secrets, TestCtx.of());
    connector.execute(call("s3_list_objects", "{\"bucket\": \"acme-reports\"}"), cfg, secrets, TestCtx.of());
    assertThat(sent(KEY_SECRET)).allSatisfy(r -> assertThat(r.getHeaders().get("x-amz-expected-bucket-owner"))
        .isEqualTo("412398765012"));
    assertThat(sts).as("one lookup of the account, kept for the connection version").hasSize(1);
  }

  // ── Changes ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aPutIsApprovedExactlyAndComparedBeforeItIsSent() throws Exception {
    on("PUT", "acme-reports", "reports/q3.csv", r -> new MockResponse.Builder().code(200)
        .addHeader("ETag", "\"d41d8cd98f00b204e9800998ecf8427e\"").addHeader("x-amz-version-id", "v2").build());
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"key\": \"reports/q3.csv\", \"content\": \"id,total\\n1,12.5\\n\", "
        + "\"contentType\": \"text/csv\", \"metadata\": {\"source\": \"agent\"}, \"overwrite\": false, \"note\": "
        + "\"weekly export\"}";
    Classification c = classify(cfg, "s3_put_object", args);
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.facts().path("bucket").asString()).isEqualTo("acme-reports");
    ActionPreview p = connector.describeAction(call("s3_put_object", args), cfg);
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(TestCtx.lines(p.text())).contains("PUT http://acme-reports.s3.mock.test:" + port + "/reports/q3.csv",
        "content-type: text/csv", "if-none-match: *", "x-amz-meta-source: agent", "content-length: 16",
        "authorization: AWS4-HMAC-SHA256 ‹masked› (" + ROLE + ")", "id,total");
    JsonNode payload = p.payload();
    assertThat(payload.path("url").asString()).isEqualTo("http://acme-reports.s3.mock.test:" + port
        + "/reports/q3.csv");
    assertThat(payload.path("bodySha256").asString()).isEqualTo(S3Request.sha256(
        "id,total\n1,12.5\n".getBytes(StandardCharsets.UTF_8)));
    assertThat(payload.path("headers").path("if-none-match").asString()).isEqualTo("*");
    assertThat(p.impact()).anySatisfy(f -> assertThat(f.value()).contains("Created; nothing changes"));

    assertThatThrownBy(() -> connector.execute(call("s3_put_object", args), cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    // An approval of another request: nothing is sent.
    ObjectNode otherPayload = (ObjectNode) payload.deepCopy();
    otherPayload.put("url", "http://acme-reports.s3.mock.test:" + port + "/reports/q4.csv");
    assertThatThrownBy(() -> connector.execute(call("s3_put_object", args), cfg, secrets,
        TestCtx.of().approved(otherPayload))).hasMessageContaining("doesn't match the request that was approved");
    assertThat(s3).isEmpty();

    ToolResult done = connector.execute(call("s3_put_object", args), cfg, secrets, TestCtx.of().approved(payload));
    RecordedRequest put = sent(SESSION_SECRET).getLast();
    assertThat(put.getBody().utf8()).isEqualTo("id,total\n1,12.5\n");
    assertThat(put.getHeaders().get("Content-Type")).isEqualTo("text/csv");
    assertThat(put.getHeaders().get("If-None-Match")).isEqualTo("*");
    assertThat(put.getHeaders().get("x-amz-meta-source")).isEqualTo("agent");
    assertThat(put.getHeaders().get("x-amz-security-token")).isEqualTo("session-token");
    assertThat(done.structuredContent().path("changed").asBoolean()).isTrue();
    assertThat(done.structuredContent().path("versionId").asString()).isEqualTo("v2");
    assertThat(done.content().getFirst().text()).isEqualTo("Wrote 16 bytes to acme-reports/reports/q3.csv.");
    String writePolicy = policyOf(assumeRoles().getLast());
    assertThat(writePolicy).contains("\"s3:PutObject\"", "arn:aws:s3:::acme-reports/reports/q3.csv",
        "kms:GenerateDataKey", "kms:ViaService", "s3.eu-central-1.amazonaws.com")
        .doesNotContain("s3:GetObject", "s3:DeleteObject", "acme-*");
  }

  @Test
  void prepareShowsWhatAPutReplaces() throws Exception {
    on("HEAD", "acme-reports", "reports/q3.csv", r -> new MockResponse.Builder().code(200)
        .setHeader("Content-Length", "1204").addHeader("Content-Type", "text/csv")
        .addHeader("Last-Modified", "Tue, 10 Nov 2026 14:02:11 GMT").build());
    String args = "{\"bucket\": \"acme-reports\", \"key\": \"reports/q3.csv\", \"content\": \"x\"}";
    PreparedAction prepared = connector.prepare(call("s3_put_object", args), aws(Env.DEV, true, "acme-*"), secrets,
        TestCtx.of());
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(prepared.preview().impact()).anySatisfy(f -> assertThat(f.value())
        .isEqualTo("Replaces 1,204 bytes of text/csv, modified 2026-11-10T14:02:11Z"));
    assertThat(prepared.preview().warnings()).contains("Replaces the object at acme-reports/reports/q3.csv.");
    String readPolicy = policyOf(assumeRoles().getLast());
    assertThat(readPolicy).contains("s3:GetObject", "arn:aws:s3:::acme-*/*").doesNotContain("PutObject");
    assertThat(connector.prepare(call("s3_put_object", "{\"bucket\": \"payroll\", \"key\": \"a\", \"content\": "
        + "\"x\"}"), aws(Env.DEV, true, "acme-*"), secrets, TestCtx.of()).outcome())
        .isEqualTo(PreparedAction.Outcome.REJECT);
  }

  @Test
  void aPutLargerThanTheEndpointsRequestSizeIsRefused() {
    String big = "x".repeat(64 * 1024 + 1);
    Classification c = connector.classify(call("s3_put_object", JSON.writeValueAsString(Map.of("bucket",
        "acme-reports", "key", "big.txt", "content", big))), aws(Env.PROD, false, "acme-reports"), policy(Env.PROD));
    assertThat(c.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(c.ruleId()).isEqualTo("prod.s3.too-large");
    assertThat(classify(aws(Env.DEV, false, "acme-reports"), "s3_put_object", "{\"bucket\": \"acme-reports\", "
        + "\"key\": \"a.bin\", \"content\": \"x\", \"contentType\": \"application/octet-stream\"}").reason())
        .contains("isn't a text content type");
  }

  @Test
  void aLostAnswerToAChangeIsUnknown() {
    on("DELETE", "acme-reports", "a.csv", r -> new MockResponse.Builder()
        .onResponseStart(new SocketEffect.CloseSocket()).build());
    on("PUT", "acme-reports", "b.csv", r -> xml(500, "<Error><Code>InternalError</Code><Message>We encountered an "
        + "internal error.</Message></Error>"));
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-reports");
    String delete = "{\"bucket\": \"acme-reports\", \"key\": \"a.csv\"}";
    JsonNode approvedDelete = connector.describeAction(call("s3_delete_object", delete), cfg).payload();
    assertThatThrownBy(() -> connector.execute(call("s3_delete_object", delete), cfg, secrets,
        TestCtx.of().approved(approvedDelete))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    String put = "{\"bucket\": \"acme-reports\", \"key\": \"b.csv\", \"content\": \"x\"}";
    JsonNode approvedPut = connector.describeAction(call("s3_put_object", put), cfg).payload();
    assertThatThrownBy(() -> connector.execute(call("s3_put_object", put), cfg, secrets,
        TestCtx.of().approved(approvedPut))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
  }

  @Test
  void copyAndDeleteSendTheirOwnHeadersUnderTheirOwnPolicies() throws Exception {
    on("PUT", "acme-archive", "2026/q3 final.csv", r -> xml(200, "<CopyObjectResult><LastModified>"
        + "2026-11-11T09:00:00.000Z</LastModified><ETag>\"c0ffee\"</ETag></CopyObjectResult>"));
    on("DELETE", "acme-reports", "reports/q3.csv", r -> new MockResponse.Builder().code(204)
        .addHeader("x-amz-delete-marker", "true").addHeader("x-amz-version-id", "dm1").build());
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String copy = "{\"sourceBucket\": \"acme-reports\", \"sourceKey\": \"reports/q3 final.csv\", \"sourceVersionId\": "
        + "\"v1\", \"bucket\": \"acme-archive\", \"key\": \"2026/q3 final.csv\"}";
    ActionPreview p = connector.describeAction(call("s3_copy_object", copy), cfg);
    assertThat(TestCtx.lines(p.text())).contains("x-amz-copy-source: acme-reports/reports/q3%20final.csv?versionId=v1");
    ToolResult copied = connector.execute(call("s3_copy_object", copy), cfg, secrets, TestCtx.of().approved(p.payload()));
    RecordedRequest sentCopy = sent(SESSION_SECRET).getLast();
    assertThat(sentCopy.getTarget()).isEqualTo("/2026/q3%20final.csv");
    assertThat(sentCopy.getHeaders().get("x-amz-copy-source")).isEqualTo("acme-reports/reports/q3%20final.csv"
        + "?versionId=v1");
    assertThat(sentCopy.getBodySize()).isZero();
    assertThat(copied.structuredContent().path("etag").asString()).isEqualTo("\"c0ffee\"");
    String copyPolicy = policyOf(assumeRoles().getLast());
    assertThat(copyPolicy).contains("s3:GetObjectVersion", "arn:aws:s3:::acme-reports/reports/q3 final.csv",
        "s3:PutObject", "arn:aws:s3:::acme-archive/2026/q3 final.csv").doesNotContain("acme-*");

    String delete = "{\"bucket\": \"acme-reports\", \"key\": \"reports/q3.csv\"}";
    ActionPreview d = connector.describeAction(call("s3_delete_object", delete), cfg);
    assertThat(d.warnings()).anySatisfy(w -> assertThat(w).contains("keeps its earlier versions"));
    ToolResult deleted = connector.execute(call("s3_delete_object", delete), cfg, secrets,
        TestCtx.of().approved(d.payload()));
    assertThat(sent(SESSION_SECRET).getLast().getMethod()).isEqualTo("DELETE");
    assertThat(deleted.content().getFirst().text()).isEqualTo("Added a delete marker to acme-reports/reports/q3.csv.");
    assertThat(policyOf(assumeRoles().getLast())).contains("s3:DeleteObject").doesNotContain("DeleteObjectVersion",
        "PutObject");

    // A key with IAM's wildcards stays one object in the session policy.
    assertThat(SessionPolicies.object(S3Settings.of(cfg), "acme-reports", "a*b?$c", true))
        .isEqualTo("arn:aws:s3:::acme-reports/a${*}b${?}${$}c");
  }

  @Test
  void aCopyThatFailsAfterItsStatusIsNotReportedAsDone() {
    on("PUT", "acme-archive", "x.csv", r -> xml(200, "<Error><Code>InternalError</Code><Message>We encountered an "
        + "internal error.</Message></Error>"));
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    String copy = "{\"sourceBucket\": \"acme-reports\", \"sourceKey\": \"x.csv\", \"bucket\": \"acme-archive\", "
        + "\"key\": \"x.csv\"}";
    JsonNode approved = connector.describeAction(call("s3_copy_object", copy), cfg).payload();
    assertThatThrownBy(() -> connector.execute(call("s3_copy_object", copy), cfg, secrets,
        TestCtx.of().approved(approved))).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    assertThat(classify(cfg, "s3_copy_object", "{\"sourceBucket\": \"acme-reports\", \"sourceKey\": \"x.csv\", "
        + "\"bucket\": \"acme-reports\", \"key\": \"x.csv\"}").reason()).contains("onto itself");
  }

  // ── Bucket settings, versions and tags ──────────────────────────────────────────────────────────────────────

  /** Amazon S3's answers to the seven sections of acme-reports: three set, one absent, one denied, one missing. */
  private void bucketSettings() {
    on("GET", "acme-reports", null, r -> {
      if (has(r, "location")) {
        return xml(200, "<LocationConstraint " + NS + ">eu-central-1</LocationConstraint>");
      }
      if (has(r, "versioning")) {
        return xml(200, "<VersioningConfiguration " + NS + "><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete>"
            + "</VersioningConfiguration>");
      }
      if (has(r, "encryption")) {
        return xml(200, "<ServerSideEncryptionConfiguration " + NS + "><Rule><ApplyServerSideEncryptionByDefault>"
            + "<SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>arn:aws:kms:eu-central-1:412398765012:key/1a2b"
            + "</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule>"
            + "</ServerSideEncryptionConfiguration>");
      }
      if (has(r, "lifecycle")) {
        return new MockResponse.Builder().code(200).addHeader("Content-Type", "application/xml")
            .addHeader("x-amz-transition-default-minimum-object-size", "all_storage_classes_128K")
            .body("<LifecycleConfiguration " + NS + "><Rule><ID>expire-tmp</ID><Filter><Prefix>tmp/</Prefix></Filter>"
                + "<Status>Enabled</Status><Expiration><Days>7</Days></Expiration><Transition><Days>1</Days>"
                + "<StorageClass>STANDARD_IA</StorageClass></Transition></Rule><Rule><ID>old-versions</ID><Filter>"
                + "</Filter><Status>Disabled</Status><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays>"
                + "</NoncurrentVersionExpiration><AbortIncompleteMultipartUpload><DaysAfterInitiation>2"
                + "</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>").build();
      }
      if (has(r, "cors")) {
        return xml(404, "<Error><Code>NoSuchCORSConfiguration</Code><Message>The CORS configuration does not exist"
            + "</Message></Error>");
      }
      if (has(r, "object-lock")) {
        return xml(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>");
      }
      if (has(r, "publicAccessBlock")) {
        return xml(501, "<Error><Code>NotImplemented</Code><Message>A header you provided implies functionality "
            + "that is not implemented</Message></Error>");
      }
      return xml(400, "<Error><Code>InvalidRequest</Code><Message>not a test route</Message></Error>");
    });
  }

  @Test
  void aBucketsSettingsAreReadOneSectionAtATimeUnderTheirOwnActions() throws Exception {
    bucketSettings();
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    assertThat(classify(cfg, "s3_get_bucket", "{\"bucket\": \"acme-reports\"}").kind())
        .isEqualTo(Classification.Kind.READ);
    ToolResult r = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-reports\"}"),
        cfg, secrets, TestCtx.of()));

    List<String> targets = new ArrayList<>();
    sent(SESSION_SECRET).forEach(x -> targets.add(x.getMethod() + " " + x.getTarget()));
    assertThat(targets).containsExactly("GET /?location=", "GET /?versioning=", "GET /?encryption=",
        "GET /?lifecycle=", "GET /?cors=", "GET /?object-lock=", "GET /?publicAccessBlock=");
    assertThat(s3.getFirst().getHeaders().get("Host")).isEqualTo("acme-reports.s3.mock.test:" + port);
    String policy = policyOf(assumeRoles().getLast());
    assertThat(JSON.readTree(policy).path("Statement")).hasSize(1);
    assertThat(JSON.readTree(policy).at("/Statement/0/Action").toString()).isEqualTo("[\"s3:GetBucketLocation\","
        + "\"s3:GetBucketVersioning\",\"s3:GetEncryptionConfiguration\",\"s3:GetLifecycleConfiguration\","
        + "\"s3:GetBucketCORS\",\"s3:GetBucketObjectLockConfiguration\",\"s3:GetBucketPublicAccessBlock\"]");
    assertThat(JSON.readTree(policy).at("/Statement/0/Resource").toString())
        .isEqualTo("[\"arn:aws:s3:::acme-reports\"]");

    JsonNode out = r.structuredContent();
    assertThat(out.at("/location/region").asString()).isEqualTo("eu-central-1");
    assertThat(out.at("/versioning/status").asString()).isEqualTo("Enabled");
    assertThat(out.at("/versioning/mfaDelete").asString()).isEqualTo("Disabled");
    assertThat(out.at("/encryption/rules/0/applyServerSideEncryptionByDefault/sseAlgorithm").asString())
        .isEqualTo("aws:kms");
    assertThat(out.at("/encryption/rules/0/applyServerSideEncryptionByDefault/kmsMasterKeyId").asString())
        .endsWith(":key/1a2b");
    assertThat(out.at("/encryption/rules/0/bucketKeyEnabled").isBoolean()).isTrue();
    JsonNode lifecycle = out.path("lifecycle");
    assertThat(lifecycle.path("rules")).hasSize(2);
    assertThat(lifecycle.at("/rules/0/id").asString()).isEqualTo("expire-tmp");
    assertThat(lifecycle.at("/rules/0/filter/prefix").asString()).isEqualTo("tmp/");
    assertThat(lifecycle.at("/rules/0/expiration/days").isIntegralNumber()).isTrue();
    assertThat(lifecycle.at("/rules/0/transitions/0/storageClass").asString()).isEqualTo("STANDARD_IA");
    assertThat(lifecycle.at("/rules/1/filter").isObject()).as("an empty filter: every object").isTrue();
    assertThat(lifecycle.at("/rules/1/noncurrentVersionExpiration/noncurrentDays").asInt()).isEqualTo(30);
    assertThat(lifecycle.at("/rules/1/abortIncompleteMultipartUpload/daysAfterInitiation").asInt()).isEqualTo(2);
    assertThat(lifecycle.path("transitionDefaultMinimumObjectSize").asString()).isEqualTo("all_storage_classes_128K");
    // A section S3 has nothing for, may not show or doesn't implement is reported, not a failed call.
    assertThat(out.at("/cors/state").asString()).isEqualTo("absent");
    assertThat(out.at("/cors/message").asString()).isEqualTo("The bucket has no CORS rules.");
    assertThat(out.at("/objectLock/state").asString()).isEqualTo("not readable");
    assertThat(out.at("/objectLock/message").asString()).contains("Access Denied");
    assertThat(out.at("/publicAccessBlock/state").asString()).isEqualTo("not supported");
    assertThat(out.has("notes")).isFalse();
    assertThat(TestCtx.lines(r.content().getFirst().text())).contains("versioning: Enabled, MFA delete Disabled",
        "lifecycle: 2 rules", "cors: absent: The bucket has no CORS rules.",
        "encryption: aws:kms with key arn:aws:kms:eu-central-1:412398765012:key/1a2b, bucket key on");

    // Two sections: two requests, and a session for exactly their two actions.
    s3.clear();
    ToolResult two = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-reports\", "
        + "\"sections\": [\"cors\", \"versioning\"]}"), cfg, secrets, TestCtx.of()));
    assertThat(sent(SESSION_SECRET)).extracting(RecordedRequest::getTarget)
        .containsExactly("/?versioning=", "/?cors=");
    assertThat(JSON.readTree(policyOf(assumeRoles().getLast())).at("/Statement/0/Action").toString())
        .isEqualTo("[\"s3:GetBucketVersioning\",\"s3:GetBucketCORS\"]");
    assertThat(two.structuredContent().has("location")).isFalse();
  }

  @Test
  void bucketSettingsKeepToTheBucketAndFailOnlyForTheWholeBucket() throws Exception {
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    for (String args : List.of("{\"bucket\": \"acme-reports\", \"sections\": []}",
        "{\"bucket\": \"acme-reports\", \"sections\": [\"policy\"]}",
        "{\"bucket\": \"acme-reports\", \"sections\": [\"acl\", \"versioning\"]}",
        "{\"bucket\": \"acme-reports\", \"sections\": \"versioning\"}")) {
      Classification c = classify(cfg, "s3_get_bucket", args);
      assertThat(c.kind()).as(args).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(args).isEqualTo("dev.s3.bad-argument");
    }
    assertThat(classify(cfg, "s3_get_bucket", "{\"bucket\": \"payroll\"}").ruleId())
        .isEqualTo("dev.s3.bucket-not-allowed");
    assertThat(s3).isEmpty();

    on("GET", "acme-gone", null, r -> xml(404, "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does "
        + "not exist</Message></Error>"));
    assertThatThrownBy(() -> connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-gone\"}"), cfg, secrets,
        TestCtx.of())).hasMessageContaining("There is no bucket acme-gone");
    assertThat(s3).as("the first section says it all").hasSize(1);
    on("GET", "acme-moved", null, r -> new MockResponse.Builder().code(301)
        .addHeader("x-amz-bucket-region", "us-west-2").build());
    assertThatThrownBy(() -> connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-moved\"}"), cfg, secrets,
        TestCtx.of())).hasMessageContaining("is in us-west-2, not eu-central-1");
    on("GET", "acme-keyless", null, r -> xml(403, "<Error><Code>SignatureDoesNotMatch</Code><Message>The request "
        + "signature we calculated does not match</Message></Error>"));
    assertThatThrownBy(() -> connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-keyless\"}"), cfg, secrets,
        TestCtx.of())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.RESOURCE_UNAVAILABLE));

    // Every section denied: each says so, and a note sums it up; a provider's other answers are no settings.
    on("GET", "acme-locked", null, r -> xml(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message>"
        + "</Error>"));
    JsonNode locked = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-locked\"}"),
        cfg, secrets, TestCtx.of())).structuredContent();
    assertThat(locked.at("/versioning/state").asString()).isEqualTo("not readable");
    assertThat(locked.path("notes").toString()).contains("may read none of these settings");
    on("GET", "acme-odd", null, r -> has(r, "versioning")
        ? xml(200, "<ListBucketResult " + NS + "><Name>acme-odd</Name></ListBucketResult>")
        : has(r, "encryption") ? xml(400, "<Error><Code>InvalidArgument</Code><Message>Invalid query parameter(s): "
            + "[encryption]</Message></Error>")
        : has(r, "cors") ? xml(200, "<GetBucketCorsResponse " + NS + "><CORSRule><AllowedMethod>GET</AllowedMethod>"
            + "</CORSRule></GetBucketCorsResponse>") : new MockResponse.Builder().code(405).build());
    JsonNode odd = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-odd\"}"), cfg,
        secrets, TestCtx.of())).structuredContent();
    assertThat(odd.at("/versioning/state").asString()).isEqualTo("not supported");
    assertThat(odd.at("/versioning/message").asString()).contains("ListBucketResult instead of S3's "
        + "VersioningConfiguration");
    assertThat(odd.at("/encryption/state").asString()).isEqualTo("not supported");
    assertThat(odd.at("/lifecycle/state").asString()).isEqualTo("not supported");
    assertThat(odd.at("/cors/rules/0/allowedMethods").toString()).as("a root named after the operation, as moto "
        + "writes it").isEqualTo("[\"GET\"]");
    assertThat(sent(KEY_SECRET)).extracting(RecordedRequest::getMethod).containsOnly("GET");
    assertThat(sent(KEY_SECRET)).allSatisfy(x -> assertThat(List.of("policy", "acl", "notification", "replication",
        "inventory", "logging", "website")).noneMatch(sub -> has(x, sub)));
  }

  @Test
  void rulesBeyondTheResponseSizeAreLeftOutWithTheirCount() throws Exception {
    StringBuilder rules = new StringBuilder();
    for (int i = 0; i < 300; i++) {
      rules.append("<Rule><ID>expire-").append(i).append("</ID><Filter><Prefix>tmp/").append(i).append("/</Prefix>"
          + "</Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration></Rule>");
    }
    on("GET", "acme-reports", null, r -> xml(200, "<LifecycleConfiguration " + NS + ">" + rules
        + "</LifecycleConfiguration>"));
    TestCtx small = TestCtx.of().with(new com.gaterook.connector.api.Limits(100, 200, 8 * 1024, 64 * 1024,
        256 * 1024, 64 * 1024, 8 * 1024, java.time.Duration.ofSeconds(3), java.time.Duration.ofSeconds(30),
        java.time.Duration.ofSeconds(5), null));
    ToolResult r = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-reports\", "
        + "\"sections\": [\"lifecycle\"]}"), aws(Env.DEV, false, "acme-*"), secrets, small));
    JsonNode lifecycle = r.structuredContent().path("lifecycle");
    assertThat(lifecycle.path("ruleCount").asInt()).isEqualTo(300);
    assertThat(lifecycle.path("truncated").asBoolean()).isTrue();
    assertThat(lifecycle.path("rules").size()).isBetween(1, 299);
    assertThat(lifecycle.at("/rules/0/id").asString()).as("the first rules stay").isEqualTo("expire-0");
    assertThat((long) r.structuredContent().toString().length()).isLessThanOrEqualTo(Reads.budget(small) + 64);
    assertThat(r.truncated()).isTrue();
    assertThat(r.content().getFirst().text()).contains("lifecycle: 300 rules (", " shown)", "Rules were left out");
  }

  @Test
  void versionsAndDeleteMarkersPageWithASealedCursorOnTheirOwnBucket() throws Exception {
    on("GET", "acme-reports", null, r -> query(r, "key-marker") == null
        ? xml(200, "<ListVersionsResult " + NS + "><Name>acme-reports</Name><Prefix>reports%2F</Prefix>"
            + "<EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextKeyMarker>reports%2Fold+copy.csv"
            + "</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker><Version><Key>reports%2Fq3+final%2B.csv"
            + "</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest><LastModified>2026-11-10T14:02:11.000Z"
            + "</LastModified><ETag>&quot;9b2c&quot;</ETag><Size>1204</Size><StorageClass>STANDARD</StorageClass>"
            + "<Owner><ID>75aa57f0</ID></Owner></Version><DeleteMarker><Key>reports%2Fold+copy.csv</Key><VersionId>"
            + "dm1</VersionId><IsLatest>true</IsLatest><LastModified>2026-11-11T09:00:00.000Z</LastModified>"
            + "</DeleteMarker><Version><Key>reports%2Fold+copy.csv</Key><VersionId>v1</VersionId><IsLatest>false"
            + "</IsLatest><LastModified>2026-11-01T09:00:00.000Z</LastModified><ETag>&quot;77aa&quot;</ETag><Size>3"
            + "</Size><StorageClass>STANDARD</StorageClass></Version></ListVersionsResult>")
        : xml(200, "<ListVersionsResult " + NS + "><Name>acme-reports</Name><IsTruncated>false</IsTruncated><Version>"
            + "<Key>reports/z.json</Key><VersionId>null</VersionId><IsLatest>true</IsLatest><Size>2</Size></Version>"
            + "</ListVersionsResult>"));
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"prefix\": \"reports/\", \"limit\": 3}";
    assertThat(classify(cfg, "s3_list_object_versions", args).kind()).isEqualTo(Classification.Kind.READ);
    TestCtx ctx = TestCtx.of();
    ToolResult first = valid("s3_list_object_versions", connector.execute(call("s3_list_object_versions", args), cfg,
        secrets, ctx));

    RecordedRequest list = sent(SESSION_SECRET).getFirst();
    assertThat(list.getTarget()).startsWith("/?");
    assertThat(has(list, "versions")).isTrue();
    assertThat(query(list, "encoding-type")).isEqualTo("url");
    assertThat(query(list, "max-keys")).isEqualTo("3");
    assertThat(query(list, "prefix")).isEqualTo("reports/");
    assertThat(JSON.readTree(policyOf(assumeRoles().getLast())).path("Statement").toString())
        .isEqualTo("[{\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucketVersions\"],\"Resource\":"
            + "[\"arn:aws:s3:::acme-reports\"]}]");

    JsonNode out = first.structuredContent();
    assertThat(out.path("versions")).hasSize(3);
    assertThat(out.at("/versions/0/key").asString()).as("decoded as S3 encoded it").isEqualTo("reports/q3 final+.csv");
    assertThat(out.at("/versions/0/size").asLong()).isEqualTo(1204);
    assertThat(out.at("/versions/0/isLatest").asBoolean()).isTrue();
    assertThat(out.at("/versions/1/deleteMarker").asBoolean()).isTrue();
    assertThat(out.at("/versions/1/versionId").asString()).isEqualTo("dm1");
    assertThat(out.at("/versions/1").has("size")).as("a delete marker has no size").isFalse();
    assertThat(out.at("/versions/2/isLatest").asBoolean()).isFalse();
    assertThat(out.toString()).as("owners aren't shown").doesNotContain("75aa57f0");
    String cursor = out.path("nextCursor").asString();
    assertThat(cursor).startsWith("s31.").doesNotContain("old copy");
    assertThat(first.content().getFirst().text()).contains("2 versions, 1 delete marker", "delete marker dm1 (latest)");

    ObjectNode more = (ObjectNode) JSON.readTree(args);
    more.put("cursor", cursor);
    ToolResult second = valid("s3_list_object_versions", connector.execute(call("s3_list_object_versions",
        more.toString()), cfg, secrets, ctx.next()));
    RecordedRequest page = sent(SESSION_SECRET).getLast();
    assertThat(query(page, "key-marker")).isEqualTo("reports/old copy.csv");
    assertThat(query(page, "version-id-marker")).isEqualTo("v1");
    assertThat(second.structuredContent().at("/versions/0/versionId").asString()).isEqualTo("null");
    assertThat(second.structuredContent().has("nextCursor")).isFalse();

    // A cursor of this request works on no other, nor on s3_list_objects.
    ObjectNode other = (ObjectNode) JSON.readTree(args);
    other.put("prefix", "secrets/").put("cursor", cursor);
    assertThatThrownBy(() -> connector.execute(call("s3_list_object_versions", other.toString()), cfg, secrets,
        ctx.next())).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThatThrownBy(() -> connector.execute(call("s3_list_objects", "{\"bucket\": \"acme-reports\", \"cursor\": \""
        + cursor + "\"}"), cfg, secrets, ctx.next())).hasMessageContaining("invalid or older than 24 hours");
    assertThat(classify(cfg, "s3_list_object_versions", "{\"bucket\": \"payroll\"}").ruleId())
        .isEqualTo("dev.s3.bucket-not-allowed");
    assertThat(classify(cfg, "s3_list_object_versions", "{\"bucket\": \"acme-reports\", \"prefix\": \"a\\u0001\"}")
        .ruleId()).isEqualTo("dev.s3.bad-argument");
  }

  @Test
  void tagsAreReadWithTheValuesOfSecretsMasked() throws Exception {
    on("GET", "acme-reports", "reports/q3.csv", r -> has(r, "tagging")
        ? new MockResponse.Builder().code(200).addHeader("Content-Type", "application/xml")
            .addHeader("x-amz-version-id", query(r, "versionId") == null ? "v3" : query(r, "versionId"))
            .body("<Tagging " + NS + "><TagSet><Tag><Key>env</Key><Value>test</Value></Tag><Tag><Key>api-token</Key>"
                + "<Value>tok-very-secret</Value></Tag><Tag><Key>note</Key><Value>a\u202eb</Value></Tag></TagSet>"
                + "</Tagging>").build()
        : xml(400, "<Error><Code>InvalidRequest</Code><Message>not a test route</Message></Error>"));
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"key\": \"reports/q3.csv\"}";
    assertThat(classify(cfg, "s3_get_object_tags", args).kind()).isEqualTo(Classification.Kind.READ);
    ToolResult r = valid("s3_get_object_tags", connector.execute(call("s3_get_object_tags", args), cfg, secrets,
        TestCtx.of()));
    RecordedRequest get = sent(SESSION_SECRET).getLast();
    assertThat(get.getMethod() + " " + get.getTarget()).isEqualTo("GET /reports/q3.csv?tagging=");
    String policy = policyOf(assumeRoles().getLast());
    assertThat(JSON.readTree(policy).path("Statement").toString()).isEqualTo("[{\"Effect\":\"Allow\",\"Action\":"
        + "[\"s3:GetObjectTagging\"],\"Resource\":[\"arn:aws:s3:::acme-reports/*\"]}]");
    JsonNode out = r.structuredContent();
    assertThat(out.at("/tags/env").asString()).isEqualTo("test");
    assertThat(out.at("/tags/api-token").asString()).isEqualTo("‹masked›");
    assertThat(out.at("/tags/note").asString()).as("invisible characters made visible").isEqualTo("a\\u202Eb");
    assertThat(out.path("count").asInt()).isEqualTo(3);
    assertThat(out.path("maskedTags").asInt()).isEqualTo(1);
    assertThat(out.path("versionId").asString()).isEqualTo("v3");
    assertThat(out.toString() + r.content().getFirst().text()).doesNotContain("tok-very-secret");

    ToolResult version = valid("s3_get_object_tags", connector.execute(call("s3_get_object_tags", "{\"bucket\": "
        + "\"acme-reports\", \"key\": \"reports/q3.csv\", \"versionId\": \"v1\"}"), cfg, secrets, TestCtx.of()));
    assertThat(query(sent(SESSION_SECRET).getLast(), "versionId")).isEqualTo("v1");
    assertThat(policyOf(assumeRoles().getLast())).contains("\"s3:GetObjectTagging\"", "\"s3:GetObjectVersionTagging\"");
    assertThat(version.structuredContent().path("versionId").asString()).isEqualTo("v1");
    assertThatThrownBy(() -> connector.execute(call("s3_get_object_tags", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"reports/none.csv\"}"), cfg, secrets, TestCtx.of())).hasMessageContaining("There is no object "
            + "reports/none.csv");
    for (String bad : List.of("{\"bucket\": \"payroll\", \"key\": \"a\"}", "{\"bucket\": \"acme-reports\", \"key\": "
        + "\"a/../b\"}", "{\"bucket\": \"acme-reports\", \"key\": \"a\", \"versionId\": \"v 1\"}")) {
      assertThat(classify(cfg, "s3_get_object_tags", bad).kind()).as(bad).isEqualTo(Classification.Kind.DENY);
    }
  }

  // ── Tag changes ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aTagChangeIsApprovedExactlyShowsBeforeAndAfterAndIsComparedBeforeItIsSent() throws Exception {
    on("GET", "acme-reports", "reports/q3.csv", r -> xml(200, "<Tagging " + NS + "><TagSet><Tag><Key>env</Key><Value>"
        + "old</Value></Tag><Tag><Key>team</Key><Value>data</Value></Tag><Tag><Key>api-token</Key><Value>"
        + "tok-current-secret</Value></Tag></TagSet></Tagging>"));
    on("PUT", "acme-reports", "reports/q3.csv", r -> new MockResponse.Builder().code(200)
        .addHeader("x-amz-version-id", "v3").build());
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"key\": \"reports/q3.csv\", \"tags\": {\"env\": \"test\", "
        + "\"api-token\": \"tok-new\", \"run\": \"42\"}, \"note\": \"label the test run\"}";
    Classification c = classify(cfg, "s3_put_object_tags", args);
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.reason()).isEqualTo("Replaces the tags of acme-reports/reports/q3.csv");
    assertThat(c.facts().path("tags").asInt()).isEqualTo(3);

    String body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging xmlns=\"http://s3.amazonaws.com/doc/"
        + "2006-03-01/\">\n  <TagSet>\n    <Tag><Key>api-token</Key><Value>tok-new</Value></Tag>\n    <Tag><Key>env"
        + "</Key><Value>test</Value></Tag>\n    <Tag><Key>run</Key><Value>42</Value></Tag>\n  </TagSet>\n</Tagging>\n";
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    ActionPreview p = connector.describeAction(call("s3_put_object_tags", args), cfg);
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(p.text()).isEqualTo("PUT http://acme-reports.s3.mock.test:" + port + "/reports/q3.csv?tagging=\n"
        + "content-md5: " + md5(bytes) + "\ncontent-type: application/xml\ncontent-length: " + bytes.length
        + "\nx-amz-content-sha256: " + S3Request.sha256(bytes) + "\nauthorization: AWS4-HMAC-SHA256 ‹masked› (" + ROLE
        + ")\n\n" + body);
    assertThat(p.payload().path("headers").path("content-md5").asString()).isEqualTo(md5(bytes));
    assertThat(p.payload().path("bodySha256").asString()).isEqualTo(S3Request.sha256(bytes));
    assertThat(p.warnings()).contains("Replaces every tag of acme-reports/reports/q3.csv: a tag that isn't listed is "
        + "removed.");
    assertThat(p.fields()).anySatisfy(f -> assertThat(f.value()).isEqualTo("api-token=tok-new, env=test, run=42"));

    // Before the approval: the tags now, the secret's value masked and never compared.
    PreparedAction prepared = connector.prepare(call("s3_put_object_tags", args), cfg, secrets, TestCtx.of());
    assertThat(prepared.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    Map<String, String> impact = new LinkedHashMap<>();
    prepared.preview().impact().forEach(f -> impact.put(f.label(), f.value()));
    assertThat(impact.get("Tags now")).isEqualTo("api-token=‹masked›, env=old, team=data");
    assertThat(impact.get("Tags after")).isEqualTo("api-token=tok-new, env=test, run=42");
    assertThat(impact.get("Changes")).isEqualTo("sets api-token (its current value is masked); env: old → test; adds "
        + "run; removes team");
    assertThat(prepared.preview().toString()).doesNotContain("tok-current-secret");
    assertThat(prepared.preview().payload()).isEqualTo(p.payload());
    RecordedRequest look = sent(SESSION_SECRET).getLast();
    assertThat(look.getMethod() + " " + look.getTarget()).isEqualTo("GET /reports/q3.csv?tagging=");
    assertThat(policyOf(assumeRoles().getLast())).contains("s3:GetObjectTagging").doesNotContain("PutObjectTagging");

    s3.clear();
    assertThatThrownBy(() -> connector.execute(call("s3_put_object_tags", args), cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    ObjectNode otherTags = (ObjectNode) JSON.readTree(args);
    ((ObjectNode) otherTags.get("tags")).put("env", "prod");
    assertThatThrownBy(() -> connector.execute(call("s3_put_object_tags", otherTags.toString()), cfg, secrets,
        TestCtx.of().approved(p.payload()))).hasMessageContaining("doesn't match the request that was approved");
    assertThat(s3).isEmpty();

    ToolResult done = connector.execute(call("s3_put_object_tags", args), cfg, secrets,
        TestCtx.of().approved(p.payload()));
    RecordedRequest put = sent(SESSION_SECRET).getLast();
    assertThat(put.getMethod() + " " + put.getTarget()).isEqualTo("PUT /reports/q3.csv?tagging=");
    assertThat(put.getBody().utf8()).isEqualTo(body);
    assertThat(put.getHeaders().get("Content-MD5")).isEqualTo(md5(put.getBody().toByteArray()));
    assertThat(put.getHeaders().get("Content-Type")).isEqualTo("application/xml");
    assertThat(done.structuredContent().path("changed").asBoolean()).isTrue();
    assertThat(done.structuredContent().path("operation").asString()).isEqualTo("tag");
    assertThat(done.structuredContent().path("versionId").asString()).isEqualTo("v3");
    assertThat(done.content().getFirst().text()).isEqualTo("Set 3 tags on acme-reports/reports/q3.csv.");
    assertThat(JSON.readTree(policyOf(assumeRoles().getLast())).path("Statement").toString())
        .isEqualTo("[{\"Effect\":\"Allow\",\"Action\":[\"s3:PutObjectTagging\"],\"Resource\":"
            + "[\"arn:aws:s3:::acme-reports/reports/q3.csv\"]}]");
  }

  @Test
  void anEmptyTagSetRemovesEveryTagAndAVersionNeedsItsOwnAction() throws Exception {
    on("PUT", "acme-reports", "a b.csv", r -> new MockResponse.Builder().code(200).build());
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"key\": \"a b.csv\", \"versionId\": \"v1\", \"tags\": {}}";
    assertThat(classify(cfg, "s3_put_object_tags", args).reason())
        .isEqualTo("Removes every tag of acme-reports/a b.csv (version v1)");
    ActionPreview p = connector.describeAction(call("s3_put_object_tags", args), cfg);
    assertThat(TestCtx.lines(p.text())).contains("PUT http://acme-reports.s3.mock.test:" + port
        + "/a%20b.csv?tagging=&versionId=v1", "  <TagSet>", "  </TagSet>");
    assertThat(p.warnings()).contains("Removes every tag of acme-reports/a b.csv.");
    assertThat(p.fields()).anySatisfy(f -> assertThat(f.value()).isEqualTo("None: every tag is removed"));
    ToolResult done = connector.execute(call("s3_put_object_tags", args), cfg, secrets,
        TestCtx.of().approved(p.payload()));
    assertThat(done.content().getFirst().text()).isEqualTo("Removed every tag of version v1 of acme-reports/a b.csv.");
    assertThat(query(sent(SESSION_SECRET).getLast(), "versionId")).isEqualTo("v1");
    assertThat(JSON.readTree(policyOf(assumeRoles().getLast())).at("/Statement/0/Action").toString())
        .isEqualTo("[\"s3:PutObjectTagging\",\"s3:PutObjectVersionTagging\"]");
  }

  @Test
  void tagsOutsideS3sRulesAreRefusedBeforeAnyRequest() {
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    Map<String, Object> eleven = new LinkedHashMap<>();
    for (int i = 0; i < 11; i++) {
      eleven.put("t" + i, "v");
    }
    List<Object> bad = List.of(eleven, Map.of("k".repeat(129), "v"), Map.of("k", "v".repeat(257)),
        Map.of("aws:created", "x"), Map.of("AWS:x", "y"), Map.of("a<b", "c"), Map.of("env", "a\nb"),
        Map.of(" env", "x"), Map.of("env", "x "), Map.of("env", 3), Map.of("", "x"), Map.of("en\u200bv", "x"),
        Map.of("env", "x\u00a0y"), List.of("env"), "env=test");
    for (Object tags : bad) {
      Map<String, Object> args = new LinkedHashMap<>();
      args.put("bucket", "acme-reports");
      args.put("key", "a.csv");
      args.put("tags", tags);
      Classification c = classify(cfg, "s3_put_object_tags", JSON.writeValueAsString(args));
      assertThat(c.kind()).as(String.valueOf(tags)).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(String.valueOf(tags)).isEqualTo("dev.s3.bad-argument");
    }
    assertThat(classify(cfg, "s3_put_object_tags", "{\"bucket\": \"acme-reports\", \"key\": \"a.csv\"}").reason())
        .contains("needs tags");
    assertThat(classify(cfg, "s3_put_object_tags", "{\"bucket\": \"payroll\", \"key\": \"a.csv\", \"tags\": {}}")
        .ruleId()).isEqualTo("dev.s3.bucket-not-allowed");
    // Letters of any script, digits and S3's punctuation are fine; ten tags of the longest names too.
    Map<String, Object> ten = new LinkedHashMap<>();
    for (int i = 0; i < 10; i++) {
      ten.put(i + "k".repeat(127), "Größe 1 + 2 = 3 @ a.b_c:d/é");
    }
    assertThat(classify(cfg, "s3_put_object_tags", JSON.writeValueAsString(Map.of("bucket", "acme-reports", "key",
        "a.csv", "tags", ten))).kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(s3).isEmpty();
  }

  // ── Deleting several objects ────────────────────────────────────────────────────────────────────────────────

  @Test
  void aDeleteOfSeveralObjectsIsOneExactRequestThatReportsEachKey() throws Exception {
    on("POST", "acme-reports", null, r -> xml(200, "<DeleteResult " + NS + "><Deleted><Key>tmp/run-42/a.csv</Key>"
        + "<DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>dm1</DeleteMarkerVersionId></Deleted><Deleted>"
        + "<Key>tmp/run-42/b&amp;c.csv</Key></Deleted><Error><Key>tmp/run-42/d.csv</Key><Code>AccessDenied</Code>"
        + "<Message>Access Denied</Message></Error></DeleteResult>"));
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = "{\"bucket\": \"acme-reports\", \"keys\": [\"tmp/run-42/a.csv\", \"tmp/run-42/b&c.csv\", "
        + "\"tmp/run-42/d.csv\"], \"note\": \"clean up after the test\"}";
    Classification c = classify(cfg, "s3_delete_objects", args);
    assertThat(c.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(c.reason()).isEqualTo("Deletes the objects at 3 keys of acme-reports");
    assertThat(c.facts().path("keys").asInt()).isEqualTo(3);

    String body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Delete xmlns=\"http://s3.amazonaws.com/doc/"
        + "2006-03-01/\">\n  <Object><Key>tmp/run-42/a.csv</Key></Object>\n  <Object><Key>tmp/run-42/b&amp;c.csv"
        + "</Key></Object>\n  <Object><Key>tmp/run-42/d.csv</Key></Object>\n</Delete>\n";
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    ActionPreview p = connector.describeAction(call("s3_delete_objects", args), cfg);
    assertThat(p.text()).isEqualTo("POST http://acme-reports.s3.mock.test:" + port + "/?delete=\ncontent-md5: "
        + md5(bytes) + "\ncontent-type: application/xml\ncontent-length: " + bytes.length + "\nx-amz-content-sha256: "
        + S3Request.sha256(bytes) + "\nauthorization: AWS4-HMAC-SHA256 ‹masked› (" + ROLE + ")\n\n" + body);
    assertThat(body).as("no version ids, and no Quiet: S3 answers for every key").doesNotContain("VersionId",
        "Quiet");
    Map<String, String> fields = new LinkedHashMap<>();
    p.fields().forEach(f -> fields.put(f.label(), f.value()));
    assertThat(fields.get("Objects")).isEqualTo("3 objects: tmp/run-42/a.csv, tmp/run-42/b&c.csv, tmp/run-42/d.csv");
    assertThat(fields.get("Session limited to")).isEqualTo("s3:DeleteObject on exactly these 3 objects");
    assertThat(p.warnings()).contains("Deletes the objects at 3 keys of acme-reports.");
    assertThat(p.payload().path("tool").asString()).isEqualTo("s3_delete_objects");
    assertThat(p.payload().path("url").asString()).isEqualTo("http://acme-reports.s3.mock.test:" + port
        + "/?delete=");

    assertThatThrownBy(() -> connector.execute(call("s3_delete_objects", args), cfg, secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
    String fewer = "{\"bucket\": \"acme-reports\", \"keys\": [\"tmp/run-42/a.csv\", \"tmp/run-42/b&c.csv\"]}";
    assertThatThrownBy(() -> connector.execute(call("s3_delete_objects", fewer), cfg, secrets,
        TestCtx.of().approved(p.payload()))).hasMessageContaining("doesn't match the request that was approved");
    assertThat(s3).isEmpty();

    ToolResult done = connector.execute(call("s3_delete_objects", args), cfg, secrets,
        TestCtx.of().approved(p.payload()));
    RecordedRequest post = sent(SESSION_SECRET).getLast();
    assertThat(s3).as("one request, never retried").hasSize(1);
    assertThat(post.getMethod() + " " + post.getTarget()).isEqualTo("POST /?delete=");
    assertThat(post.getBody().utf8()).isEqualTo(body);
    assertThat(post.getHeaders().get("Content-MD5")).isEqualTo(md5(post.getBody().toByteArray()));
    JsonNode policy = JSON.readTree(policyOf(assumeRoles().getLast()));
    assertThat(policy.path("Statement").toString()).isEqualTo("[{\"Effect\":\"Allow\",\"Action\":"
        + "[\"s3:DeleteObject\"],\"Resource\":[\"arn:aws:s3:::acme-reports/tmp/run-42/a.csv\","
        + "\"arn:aws:s3:::acme-reports/tmp/run-42/b&c.csv\",\"arn:aws:s3:::acme-reports/tmp/run-42/d.csv\"]}]");
    JsonNode out = done.structuredContent();
    assertThat(out.path("changed").asBoolean()).isTrue();
    assertThat(out.path("deletedCount").asInt()).isEqualTo(2);
    assertThat(out.path("errorCount").asInt()).isEqualTo(1);
    assertThat(out.at("/deleted/0/deleteMarker").asBoolean()).isTrue();
    assertThat(out.at("/deleted/0/deleteMarkerVersionId").asString()).isEqualTo("dm1");
    assertThat(out.at("/deleted/1/key").asString()).isEqualTo("tmp/run-42/b&c.csv");
    assertThat(out.at("/errors/0/code").asString()).isEqualTo("AccessDenied");
    assertThat(out.has("unreported")).isFalse();
    assertThat(TestCtx.lines(done.content().getFirst().text())).containsExactly("Deleted 2 of the 3 objects of "
        + "acme-reports. 1 got a delete marker: its versions stay. 1 failed:",
        "tmp/run-42/d.csv: AccessDenied (Access Denied)");
  }

  @Test
  void theSessionOfADeleteNamesTheObjectsOrTheirCommonPrefix() throws Exception {
    S3Settings s = S3Settings.of(aws(Env.DEV, true, "acme-*"));
    List<String> many = new ArrayList<>();
    for (int i = 0; i < 100; i++) {
      many.add(String.format("tmp/run*42/file-%03d.csv", i));
    }
    SessionPolicies.Batch prefix = SessionPolicies.deleteMany(s, "acme-reports", many);
    assertThat(JSON.readTree(prefix.policy()).at("/Statement/0/Resource").toString())
        .as("IAM's * in the prefix as a literal").isEqualTo("[\"arn:aws:s3:::acme-reports/tmp/run${*}42/file-0*\"]");
    assertThat(prefix.limitedTo()).isEqualTo("the objects of acme-reports whose keys start with tmp/run*42/file-0 "
        + "(the 100 objects' ARNs don't fit STS's 2,048 characters)");
    List<String> apart = new ArrayList<>();
    for (int i = 0; i < 100; i++) {
      apart.add((char) ('a' + i % 26) + "/" + "x".repeat(40) + i);
    }
    SessionPolicies.Batch bucket = SessionPolicies.deleteMany(s, "acme-reports", apart);
    assertThat(JSON.readTree(bucket.policy()).at("/Statement/0/Resource").toString())
        .isEqualTo("[\"arn:aws:s3:::acme-reports/*\"]");
    assertThat(bucket.limitedTo()).startsWith("every object of acme-reports");
    assertThat(SessionPolicies.deleteMany(s, "acme-reports", List.of("one.csv")).limitedTo())
        .isEqualTo("the one object");
    assertThat(SessionPolicies.commonPrefix(List.of("a😀x", "a😃y"))).as("never half a character").isEqualTo("a");
    assertThat(SessionPolicies.deleteMany(S3Settings.of(aws(Env.DEV, false, "acme-*")), "acme-reports", many))
        .isEqualTo(new SessionPolicies.Batch(null, null));

    // The approval says so, and the same session is what the delete runs under.
    on("POST", "acme-reports", null, r -> xml(200, "<DeleteResult " + NS + "></DeleteResult>"));
    ConnectionConfig cfg = aws(Env.DEV, true, "acme-*");
    String args = JSON.writeValueAsString(Map.of("bucket", "acme-reports", "keys", many));
    ActionPreview p = connector.describeAction(call("s3_delete_objects", args), cfg);
    assertThat(p.fields()).anySatisfy(f -> assertThat(f.value()).isEqualTo("s3:DeleteObject on " + prefix.limitedTo()));
    ToolResult done = connector.execute(call("s3_delete_objects", args), cfg, secrets,
        TestCtx.of().approved(p.payload()));
    assertThat(policyOf(assumeRoles().getLast())).isEqualTo(prefix.policy());
    assertThat(done.structuredContent().path("unreported")).as("S3 said nothing about them").hasSize(100);
    assertThat(done.content().getFirst().text()).contains("S3 didn't report 100 keys");
    ActionPreview keyOnly = connector.describeAction(call("s3_delete_objects", args), aws(Env.DEV, false, "acme-*"));
    assertThat(keyOnly.warnings()).contains("AWS doesn't limit this change to these objects: the credentials' own "
        + "permissions apply.");
  }

  @Test
  void prepareLooksAtTheKeysAndTheBucketsVersioning() throws Exception {
    on("GET", "acme-reports", null, r -> {
      if (has(r, "versioning")) {
        return xml(200, "<VersioningConfiguration " + NS + "><Status>Enabled</Status></VersioningConfiguration>");
      }
      return xml(200, "<ListBucketResult " + NS + "><Name>acme-reports</Name><EncodingType>url</EncodingType>"
          + "<IsTruncated>false</IsTruncated><Contents><Key>t%2Fk2</Key><Size>20</Size></Contents><Contents><Key>"
          + "t%2Fk2-other</Key><Size>5000</Size></Contents><Contents><Key>t%2Fk4</Key><Size>40</Size></Contents>"
          + "<Contents><Key>t%2Fk7</Key><Size>70</Size></Contents></ListBucketResult>");
    });
    on("HEAD", "acme-reports", "t/k1", r -> new MockResponse.Builder().code(200).setHeader("Content-Length", "10")
        .build());
    on("HEAD", "acme-reports", "a.csv", r -> new MockResponse.Builder().code(200).setHeader("Content-Length", "1204")
        .build());
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");

    // A few keys: one HeadObject each.
    PreparedAction few = connector.prepare(call("s3_delete_objects", "{\"bucket\": \"acme-reports\", \"keys\": "
        + "[\"a.csv\", \"gone.csv\"]}"), cfg, secrets, TestCtx.of());
    assertThat(few.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    Map<String, String> impact = new LinkedHashMap<>();
    few.preview().impact().forEach(f -> impact.put(f.label(), f.value()));
    assertThat(impact.get("Objects now")).isEqualTo("1 holds an object now, 1,204 bytes in all");
    assertThat(impact.get("Versioning")).isEqualTo("On: each object gets a delete marker and its versions stay");
    List<String> looks = new ArrayList<>();
    sent(KEY_SECRET).forEach(x -> looks.add(x.getMethod() + " " + x.getTarget()));
    assertThat(looks).containsExactly("GET /?versioning=", "HEAD /a.csv", "HEAD /gone.csv");

    // Many keys: the first one, then one listing from it under their common prefix covers the rest.
    s3.clear();
    List<String> keys = List.of("t/k7", "t/k1", "t/k2", "t/k3", "t/k4", "t/k5", "t/k6", "t/k8");
    PreparedAction many = connector.prepare(call("s3_delete_objects", JSON.writeValueAsString(Map.of("bucket",
        "acme-reports", "keys", keys))), cfg, secrets, TestCtx.of());
    impact.clear();
    many.preview().impact().forEach(f -> impact.put(f.label(), f.value()));
    assertThat(impact.get("Objects now")).as("another object under the prefix isn't counted")
        .isEqualTo("4 hold objects now, 140 bytes in all");
    looks.clear();
    sent(KEY_SECRET).forEach(x -> looks.add(x.getMethod() + " " + x.getTarget().replaceAll("\\?.*", "?…")));
    assertThat(looks).containsExactly("GET /?…", "HEAD /t/k1", "GET /?…");
    RecordedRequest listing = s3.getLast();
    assertThat(query(listing, "prefix")).isEqualTo("t/k");
    assertThat(query(listing, "start-after")).isEqualTo("t/k1");
    assertThat(many.preview().payload()).isEqualTo(connector.describeAction(call("s3_delete_objects",
        JSON.writeValueAsString(Map.of("bucket", "acme-reports", "keys", keys))), cfg).payload());

    // Without versioning the delete is permanent, and the approval says so; a look that fails says it isn't known.
    on("GET", "acme-plain", null, r -> xml(200, "<VersioningConfiguration " + NS + "/>"));
    PreparedAction plain = connector.prepare(call("s3_delete_objects", "{\"bucket\": \"acme-plain\", \"keys\": "
        + "[\"x\"]}"), cfg, secrets, TestCtx.of());
    assertThat(plain.preview().warnings()).contains("acme-plain keeps no versions: the objects are deleted "
        + "permanently.");
    on("GET", "acme-r2", null, r -> xml(501, "<Error><Code>NotImplemented</Code><Message>GetBucketVersioning not "
        + "implemented</Message></Error>"));
    on("HEAD", "acme-r2", "x", r -> new MockResponse.Builder().code(403).build());
    PreparedAction unknown = connector.prepare(call("s3_delete_objects", "{\"bucket\": \"acme-r2\", \"keys\": "
        + "[\"x\"]}"), cfg, secrets, TestCtx.of());
    impact.clear();
    unknown.preview().impact().forEach(f -> impact.put(f.label(), f.value()));
    assertThat(impact.get("Objects now")).isEqualTo("Not known: GateRook couldn't look at the keys");
    assertThat(unknown.preview().warnings()).anySatisfy(w -> assertThat(w).contains("isn't known: without "
        + "versioning the objects are deleted permanently"));
    assertThat(s3).extracting(RecordedRequest::getMethod).containsOnly("GET", "HEAD");
  }

  @Test
  void keysOfADeleteAreCheckedLikeOneObjectsKey() {
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    List<Object> bad = new ArrayList<>(List.of(List.of(), List.of("a.csv", "a.csv"), List.of("a/../b.csv"),
        List.of("ok", "back\\slash"), List.of("tab\there"), List.of("x\uffff"), List.of(3), "a.csv"));
    List<String> hundredOne = new ArrayList<>();
    for (int i = 0; i <= 100; i++) {
      hundredOne.add("k" + i);
    }
    bad.add(hundredOne);
    for (Object keys : bad) {
      Map<String, Object> args = new LinkedHashMap<>();
      args.put("bucket", "acme-reports");
      args.put("keys", keys);
      Classification c = classify(cfg, "s3_delete_objects", JSON.writeValueAsString(args));
      assertThat(c.kind()).as(String.valueOf(keys)).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(String.valueOf(keys)).isEqualTo("dev.s3.bad-argument");
    }
    assertThat(classify(cfg, "s3_delete_objects", "{\"bucket\": \"payroll\", \"keys\": [\"a\"]}").ruleId())
        .isEqualTo("dev.s3.bucket-not-allowed");
    // A request larger than the endpoint takes (prod: 64 KB).
    List<String> long100 = new ArrayList<>();
    for (int i = 0; i < 100; i++) {
      long100.add(i + "-" + "k".repeat(1000));
    }
    Classification big = connector.classify(call("s3_delete_objects", JSON.writeValueAsString(Map.of("bucket",
        "acme-reports", "keys", long100))), aws(Env.PROD, false, "acme-*"), policy(Env.PROD));
    assertThat(big.ruleId()).isEqualTo("prod.s3.too-large");
    assertThat(classify(cfg, "s3_delete_objects", "{\"bucket\": \"acme-reports\", \"keys\": [\"in\u200bvisible\", "
        + "\"ü\"]}").kind()).as("what s3_delete_object takes").isEqualTo(Classification.Kind.MUTATION);
    assertThat(s3).isEmpty();
  }

  @Test
  void aLostOrFailedAnswerToANewChangeIsUnknownAndNeverRetried() throws Exception {
    ConnectionConfig cfg = aws(Env.DEV, false, "acme-*");
    String delete = "{\"bucket\": \"acme-lost\", \"keys\": [\"a\", \"b\"]}";
    on("POST", "acme-lost", null, r -> new MockResponse.Builder().onResponseStart(new SocketEffect.CloseSocket())
        .build());
    assertThatThrownBy(() -> connector.execute(call("s3_delete_objects", delete), cfg, secrets,
        TestCtx.of().approved(connector.describeAction(call("s3_delete_objects", delete), cfg).payload())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
          assertThat(e.getMessage()).contains("List the keys with s3_list_objects before retrying");
        });
    assertThat(s3).hasSize(1);
    Map<String, MockResponse> answers = new LinkedHashMap<>();
    answers.put("acme-500", xml(500, "<Error><Code>InternalError</Code><Message>We encountered an internal error."
        + "</Message></Error>"));
    answers.put("acme-late", xml(200, "<Error><Code>InternalError</Code><Message>We encountered an internal error."
        + "</Message></Error>"));
    // Throttled after the 200 status: some keys may be gone already.
    answers.put("acme-slow", xml(200, "<Error><Code>SlowDown</Code><Message>Please reduce your request rate."
        + "</Message></Error>"));
    answers.put("acme-garbled", new MockResponse.Builder().code(200).body("<DeleteResult><Deleted>").build());
    for (Map.Entry<String, MockResponse> a : answers.entrySet()) {
      on("POST", a.getKey(), null, r -> a.getValue());
      String args = "{\"bucket\": \"" + a.getKey() + "\", \"keys\": [\"a\"]}";
      JsonNode approved = connector.describeAction(call("s3_delete_objects", args), cfg).payload();
      assertThatThrownBy(() -> connector.execute(call("s3_delete_objects", args), cfg, secrets,
          TestCtx.of().approved(approved))).as(a.getKey()).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN));
    }
    // A refusal said with a 200 status, or by a provider without DeleteObjects, changed nothing.
    on("POST", "acme-refused", null, r -> xml(200, "<Error><Code>MalformedXML</Code><Message>The XML you provided "
        + "was not well-formed</Message></Error>"));
    on("POST", "acme-without", null, r -> xml(501, "<Error><Code>NotImplemented</Code><Message>A header you provided "
        + "implies functionality that is not implemented</Message></Error>"));
    for (String bucket : List.of("acme-refused", "acme-without")) {
      String args = "{\"bucket\": \"" + bucket + "\", \"keys\": [\"a\"]}";
      JsonNode approved = connector.describeAction(call("s3_delete_objects", args), cfg).payload();
      assertThatThrownBy(() -> connector.execute(call("s3_delete_objects", args), cfg, secrets,
          TestCtx.of().approved(approved))).as(bucket).isInstanceOfSatisfying(ConnectorException.class,
              e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    }
    assertThatThrownBy(() -> {
      String args = "{\"bucket\": \"acme-without\", \"keys\": [\"a\"]}";
      connector.execute(call("s3_delete_objects", args), cfg, secrets, TestCtx.of().approved(
          connector.describeAction(call("s3_delete_objects", args), cfg).payload()));
    }).hasMessageContaining("doesn't implement DeleteObjects, so nothing changed")
        .hasMessageContaining("one at a time with s3_delete_object");

    on("PUT", "acme-lost", "a.csv", r -> new MockResponse.Builder().onResponseStart(new SocketEffect.CloseSocket())
        .build());
    on("PUT", "acme-500", "a.csv", r -> xml(503, "<Error><Code>InternalError</Code><Message>Please try again."
        + "</Message></Error>"));
    for (String bucket : List.of("acme-lost", "acme-500")) {
      String tags = "{\"bucket\": \"" + bucket + "\", \"key\": \"a.csv\", \"tags\": {\"env\": \"test\"}}";
      JsonNode approved = connector.describeAction(call("s3_put_object_tags", tags), cfg).payload();
      s3.clear();
      assertThatThrownBy(() -> connector.execute(call("s3_put_object_tags", tags), cfg, secrets,
          TestCtx.of().approved(approved))).as(bucket).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
            assertThat(e.getMessage()).contains("Check the tags with s3_get_object_tags before retrying");
          });
      assertThat(s3).as("never retried").hasSize(1);
    }
  }

  @Test
  void theNewToolsUseAnotherProvidersAddressingAndKey() throws Exception {
    on("GET", "media", null, r -> xml(200, "<VersioningConfiguration><Status>Suspended</Status>"
        + "</VersioningConfiguration>"));
    on("POST", "media", null, r -> xml(200, "<DeleteResult><Deleted><Key>a.txt</Key></Deleted></DeleteResult>"));
    ConnectionConfig cfg = custom("http://r2.mock.test:" + port, "auto", null, "media");
    JsonNode settings = valid("s3_get_bucket", connector.execute(call("s3_get_bucket", "{\"bucket\": \"media\", "
        + "\"sections\": [\"location\", \"versioning\"]}"), cfg, secrets, TestCtx.of())).structuredContent();
    assertThat(settings.at("/versioning/status").asString()).isEqualTo("Suspended");
    assertThat(settings.at("/location/state").asString()).as("a provider's answer of another shape")
        .isEqualTo("not supported");
    assertThat(sent(KEY_SECRET)).extracting(RecordedRequest::getTarget)
        .containsExactly("/media?location=", "/media?versioning=");
    String args = "{\"bucket\": \"media\", \"keys\": [\"a.txt\"]}";
    PreparedAction prepared = connector.prepare(call("s3_delete_objects", args), cfg, secrets, TestCtx.of());
    assertThat(prepared.preview().text()).startsWith("POST http://r2.mock.test:" + port + "/media?delete=\n");
    assertThat(prepared.preview().impact()).anySatisfy(f -> assertThat(f.value())
        .isEqualTo("The access key's own permissions on r2.mock.test:" + port));
    assertThat(prepared.preview().warnings()).anySatisfy(w -> assertThat(w).contains("null version is deleted "
        + "permanently"));
    assertThat(prepared.preview().fields()).noneSatisfy(f -> assertThat(f.label()).isEqualTo("Session limited to"));
    ToolResult done = connector.execute(call("s3_delete_objects", args), cfg, secrets,
        TestCtx.of().approved(prepared.preview().payload()));
    assertThat(done.content().getFirst().text()).isEqualTo("Deleted 1 object of media.");
    assertThat(sent(KEY_SECRET).getLast().getHeaders().get("Authorization"))
        .contains("Credential=r2-key-0123456789abcdef0123456789abcd/", "/auto/s3/aws4_request");
    assertThat(sts).as("no STS for another provider").isEmpty();
  }

  @Test
  void withoutABucketListTheNewRequestsCarryTheExpectedOwner() throws Exception {
    on("GET", "acme-reports", null, r -> xml(200, "<VersioningConfiguration " + NS + "/>"));
    on("POST", "acme-reports", null, r -> xml(200, "<DeleteResult " + NS + "><Deleted><Key>a</Key></Deleted>"
        + "</DeleteResult>"));
    ConnectionConfig cfg = aws(Env.DEV, false);
    connector.execute(call("s3_get_bucket", "{\"bucket\": \"acme-reports\", \"sections\": [\"versioning\"]}"), cfg,
        secrets, TestCtx.of());
    String args = "{\"bucket\": \"acme-reports\", \"keys\": [\"a\"]}";
    JsonNode approved = connector.prepare(call("s3_delete_objects", args), cfg, secrets, TestCtx.of()).preview()
        .payload();
    assertThat(connector.describeAction(call("s3_delete_objects", args), cfg).text())
        .contains("x-amz-expected-bucket-owner: 412398765012");
    connector.execute(call("s3_delete_objects", args), cfg, secrets, TestCtx.of().approved(approved));
    assertThat(sent(KEY_SECRET)).allSatisfy(r -> assertThat(r.getHeaders().get("x-amz-expected-bucket-owner"))
        .isEqualTo("412398765012"));
  }

  // ── Other providers ─────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void anotherProviderUsesPathStyleItsRegionAndItsKey() throws Exception {
    on("GET", "media", "docs/readme.md", r -> new MockResponse.Builder().code(206)
        .addHeader("Content-Type", "text/markdown").body("# Hi").build());
    on("HEAD", "media", "docs/readme.md", r -> new MockResponse.Builder().code(200).setHeader("Content-Length", "4")
        .addHeader("Content-Type", "text/markdown").build());
    on("GET", "", null, r -> xml(200, "<ListAllMyBucketsResult><Buckets><Bucket><Name>media</Name></Bucket></Buckets>"
        + "</ListAllMyBucketsResult>"));
    ConnectionConfig cfg = custom("http://r2.mock.test:" + port + "/", "auto", null, "media");
    ToolResult r = connector.execute(call("s3_read_object", "{\"bucket\": \"media\", \"key\": \"docs/readme.md\"}"),
        cfg, secrets, TestCtx.of());
    assertThat(r.structuredContent().path("text").asString()).isEqualTo("# Hi");
    RecordedRequest get = sent(KEY_SECRET).getLast();
    assertThat(get.getHeaders().get("Host")).isEqualTo("r2.mock.test:" + port);
    assertThat(get.getTarget()).isEqualTo("/media/docs/readme.md");
    assertThat(get.getHeaders().get("Authorization")).contains("Credential=r2-key-0123456789abcdef0123456789abcd/",
        "/auto/s3/aws4_request");
    assertThat(sts).as("no STS for another provider").isEmpty();
    TestResult t = connector.test(cfg, secrets, TestCtx.of());
    assertThat(t.hints()).anySatisfy(h -> assertThat(h.code()).isEqualTo("s3.key-permissions"));
    assertThat(t.hints()).anySatisfy(h -> assertThat(h.code()).isEqualTo("s3.plain-http"));
  }

  @Test
  void aPrivateEndpointNeedsItsRangeAllowed() {
    ConnectionConfig cfg = custom("http://127.0.0.1:" + port, "us-east-1", null, "media");
    assertThatThrownBy(() -> connector.execute(call("s3_list_objects", "{\"bucket\": \"media\"}"), cfg, secrets,
        TestCtx.of().publicOnly())).isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("127.0.0.1");
        });
    assertThat(s3).isEmpty();
  }

  // ── Test connection ─────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void testConnectionNamesTheIdentityAndTheBucketsAgentsMayUse() {
    on("GET", "", null, r -> xml(200, "<ListAllMyBucketsResult " + NS + "><Buckets><Bucket><Name>acme-reports</Name>"
        + "</Bucket><Bucket><Name>payroll</Name></Bucket></Buckets></ListAllMyBucketsResult>"));
    TestResult r = connector.test(aws(Env.PROD, false, "acme-*"), secrets, TestCtx.of().env(Env.PROD));
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.identity()).isEqualTo("arn:aws:iam::412398765012:user/reader");
    assertThat(r.checks()).extracting(TestResult.Check::name).containsExactly("identity", "buckets");
    assertThat(r.checks().get(1).detail()).isEqualTo("1 bucket agents may use: acme-reports");
    assertThat(r.hints()).anySatisfy(h -> {
      assertThat(h.code()).isEqualTo("s3.no-role");
      assertThat(h.severity()).isEqualTo(TestResult.Severity.WARNING);
    });
    assertThat(r.metadataUpdate().path("account").asString()).isEqualTo("412398765012");
    TestResult withRole = connector.test(aws(Env.PROD, true, "acme-*"), secrets, TestCtx.of().env(Env.PROD));
    assertThat(withRole.identity()).contains("assumed-role/gw-s3");
    assertThat(withRole.hints()).noneSatisfy(h -> assertThat(h.code()).isEqualTo("s3.no-role"));
  }

  @Test
  void credentialsThatMayNotListBucketsAreCheckedBucketByBucket() {
    on("GET", "", null, r -> xml(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"));
    on("HEAD", "acme-reports", null, r -> new MockResponse.Builder().code(200).build());
    TestResult r = connector.test(custom("http://r2.mock.test:" + port, "auto", null, "acme-reports", "acme-*"),
        secrets, TestCtx.of());
    assertThat(r.ok()).as(String.valueOf(r.error())).isTrue();
    assertThat(r.checks().getLast().detail()).contains("1 bucket agents may use: acme-reports",
        "may not list buckets");
    List<String> methods = new ArrayList<>();
    sent(KEY_SECRET).forEach(x -> methods.add(x.getMethod() + " " + x.getTarget()));
    assertThat(methods).containsExactly("GET /", "HEAD /acme-reports");
  }
}
