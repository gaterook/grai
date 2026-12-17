package com.gaterook.connectors.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.http.ContentStreamProvider;
import software.amazon.awssdk.http.SdkHttpMethod;
import software.amazon.awssdk.http.SdkHttpRequest;
import software.amazon.awssdk.http.auth.aws.signer.AwsV4FamilyHttpSigner;
import software.amazon.awssdk.http.auth.aws.signer.AwsV4HttpSigner;
import software.amazon.awssdk.http.auth.spi.signer.SignedRequest;
import tools.jackson.databind.JsonNode;

/**
 * {@code aws_lambda_invoke} against moto 5.2.4 (profile {@code -Pcloud-it}, or {@code -Pservices} with the Compose
 * moto): the connector assumes a role through moto's STS, reads a real function of moto's Lambda with
 * {@code GetFunctionConfiguration}, and invokes the version an approval pinned. moto runs functions in Docker by
 * default; this test switches its Lambda to the simple backend, which echoes the payload, and puts moto's setting back
 * afterwards. Each test makes its own function from a small zip, behind an IAM role moto needs to exist.
 */
@Tag("cloud-it")
class MotoLambdaInvokeIT {

  private static final String ACCOUNT = "123456789012";
  private static final String REGION = "eu-central-1";
  private static final String KEY = "AKIAIOSFODNN7EXAMPLE";
  private static final Set<String> RESTRICTED = Set.of("host", "content-length", "connection", "expect", "upgrade");
  private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

  private static Process moto;
  private static URI base;
  private static String lambdaConfig;
  private static String role;

  private CloudCredentials cloud;
  private AwsConnector connector;
  private String fn;

  @BeforeAll
  static void startMoto() throws Exception {
    int port;
    if (TestServices.enabled()) {
      port = TestServices.port("GW_MOTO_PORT");
    } else {
      Path binary = motoServer();
      if (!Files.isExecutable(binary)) {
        throw new IllegalStateException("moto_server not found at " + binary + ": python3 -m venv "
            + "~/.cache/mcp-gateway-test/moto-5.2.4 && ~/.cache/mcp-gateway-test/moto-5.2.4/bin/pip install "
            + "'moto[server]==5.2.4' (or set GW_MOTO_SERVER, or run with -Pservices)");
      }
      try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
        port = probe.getLocalPort();
      }
      Path log = Path.of("target", "moto-lambda.log").toAbsolutePath();
      moto = new ProcessBuilder(binary.toString(), "-H", "127.0.0.1", "-p", Integer.toString(port))
          .redirectErrorStream(true).redirectOutput(log.toFile()).start();
      waitFor(port, log);
    }
    base = URI.create("http://127.0.0.1:" + port);
    // The simple Lambda backend runs no container: it answers an invocation with its payload.
    lambdaConfig = TestCtx.JSON.readTree(send(HttpRequest.newBuilder(base.resolve("/moto-api/config")).GET()))
        .path("lambda").toString();
    send(HttpRequest.newBuilder(base.resolve("/moto-api/config")).header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString("{\"lambda\":{\"use_docker\":false}}")));
    String name = "gw-it-lambda-" + Long.toHexString(System.nanoTime());
    aws("POST", "/", "iam", "us-east-1", "application/x-www-form-urlencoded", "Action=CreateRole&Version=2010-05-08"
        + "&RoleName=" + name + "&AssumeRolePolicyDocument=" + URLEncoder.encode("{\"Version\":\"2012-10-17\","
        + "\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},"
        + "\"Action\":\"sts:AssumeRole\"}]}", StandardCharsets.UTF_8));
    role = "arn:aws:iam::" + ACCOUNT + ":role/" + name;
  }

  @AfterAll
  static void stopMoto() throws Exception {
    try {
      if (role != null) {
        aws("POST", "/", "iam", "us-east-1", "application/x-www-form-urlencoded", "Action=DeleteRole"
            + "&Version=2010-05-08&RoleName=" + role.substring(role.lastIndexOf('/') + 1));
      }
      if (base != null && lambdaConfig != null && !lambdaConfig.isEmpty() && !lambdaConfig.equals("\"\"")) {
        send(HttpRequest.newBuilder(base.resolve("/moto-api/config")).header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{\"lambda\":" + lambdaConfig + "}")));
      }
    } finally {
      if (moto != null) {
        moto.destroy();
      }
    }
  }

  @BeforeEach
  void start() throws Exception {
    cloud = new CloudCredentials(new CloudEndpoints(null, null, null, base, null, null, Map.of("aws.api", base)),
        Clock.systemUTC());
    connector = new AwsConnector(cloud, Clock.systemUTC());
    fn = "gw-it-orders-" + Long.toHexString(System.nanoTime());
    lambda("POST", "/2015-03-31/functions", "{\"FunctionName\":\"" + fn + "\",\"Runtime\":\"python3.12\",\"Role\":\""
        + role + "\",\"Handler\":\"app.handler\",\"Timeout\":10,\"MemorySize\":128,\"Code\":{\"ZipFile\":\""
        + zip("return event") + "\"}}");
    lambda("POST", "/2015-03-31/functions/" + fn + "/versions", "{}");
    lambda("POST", "/2015-03-31/functions/" + fn + "/aliases", "{\"Name\":\"live\",\"FunctionVersion\":\"1\"}");
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    cloud.close();
    lambda("DELETE", "/2015-03-31/functions/" + fn, null);
  }

  private static ConnectionConfig stage() {
    return Configs.of("aws-stage", Env.STAGE, """
        {"regions":["eu-central-1"],"credentials":{"source":"accessKey","accessKeyId":"%s",
         "roleArn":"arn:aws:iam::%s:role/gw-invoker","externalId":"gw-ext-3f9a1c2b7d4e"}}""".formatted(KEY, ACCOUNT));
  }

  private String arn() {
    return "arn:aws:lambda:" + REGION + ":" + ACCOUNT + ":function:" + fn;
  }

  /** {@code classify} and {@code prepare}, as the core does before it asks a person. */
  private PreparedAction prepare(ConnectionConfig cfg, ToolCall call) throws ConnectorException {
    Classification c = connector.classify(call, cfg, Configs.policy(Env.STAGE));
    assertThat(c.kind()).as(c.reason()).isEqualTo(Classification.Kind.MUTATION);
    return connector.prepare(call, cfg, Configs.secrets(), TestCtx.of());
  }

  /** What a person approved, run as the core runs it: classified again, the approval as stored. */
  private ToolResult approve(ConnectionConfig cfg, ToolCall call, PreparedAction p) throws ConnectorException {
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    connector.classify(call, cfg, Configs.policy(Env.STAGE));
    JsonNode payload = TestCtx.JSON.readTree(TestCtx.JSON.writeValueAsString(p.preview().payload()));
    JsonNode state = TestCtx.JSON.readTree(TestCtx.JSON.writeValueAsString(p.preparedState()));
    return connector.execute(call, cfg, Configs.secrets(), TestCtx.of().approved(payload, state));
  }

  @Test
  void anApprovedInvocationRunsTheVersionItsAliasPointedTo() throws Exception {
    ConnectionConfig cfg = stage();
    ToolCall call = Configs.call(LambdaInvokeRequest.TOOL, cfg.name(), "{\"function\":\"" + fn + "\",\"qualifier\":"
        + "\"live\",\"payload\":{\"orderId\":42,\"lines\":[\"a\",\"b\"]},\"logTail\":true,"
        + "\"note\":\"Check order 42\"}");
    String sha = configuration("1").path("CodeSha256").asString();

    PreparedAction p = prepare(cfg, call);

    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().fields()).extracting(f -> f.label() + ": " + f.value()).contains(
        "Function: " + arn(),
        "Version: 1 (alias live points to it now; the version is invoked, not the alias)",
        "Runtime: python3.12 · Zip package",
        "Handler: app.handler",
        "Code SHA-256: " + sha,
        "Timeout: 10 s",
        "Memory: 128 MB",
        "State: Active · last update Successful",
        "Session: Only lambda:InvokeFunction on " + arn() + ":1, enforced by AWS");
    assertThat(p.preview().text()).contains("/invocations?Qualifier=1\n");
    assertThat(p.preparedState().path("version").asString()).isEqualTo("1");

    ToolResult result = approve(cfg, call, p);

    JsonNode s = result.structuredContent();
    assertThat(result.isError()).isFalse();
    assertThat(s.path("statusCode").asInt()).isEqualTo(200);
    assertThat(s.path("function").asString()).isEqualTo(arn());
    assertThat(s.path("version").asString()).isEqualTo("1");
    assertThat(s.path("functionError").isNull()).isTrue();
    // moto's simple backend answers with the payload it was sent: the approved one, as JSON.
    assertThat(s.path("payloadType").asString()).isEqualTo("json");
    assertThat(s.path("payload").toString()).isEqualTo("{\"orderId\":42,\"lines\":[\"a\",\"b\"]}");
    assertThat(result.content().getFirst().text()).startsWith("lambda Invoke of " + fn + " version 1 in "
        + REGION + " · 200").contains("Log tail:\n(Lambda returned none)");
  }

  @Test
  void anEventInvocationIsQueuedAndAcceptedWith202() throws Exception {
    ConnectionConfig cfg = stage();
    ToolCall call = Configs.call(LambdaInvokeRequest.TOOL, cfg.name(), "{\"function\":\"" + arn() + ":1\","
        + "\"invocationType\":\"Event\",\"payload\":{\"orderId\":43},\"note\":\"Replay order 43\"}");

    ToolResult result = approve(cfg, call, prepare(cfg, call));

    assertThat(result.structuredContent().path("statusCode").asInt()).isEqualTo(202);
    assertThat(result.structuredContent().path("invocationType").asString()).isEqualTo("Event");
    assertThat(result.structuredContent().path("payloadType").asString()).isEqualTo("none");
    assertThat(result.content().getFirst().text()).contains("accepted: the function runs on its own");
  }

  @Test
  void aFunctionChangedAfterTheApprovalDoesntRun() throws Exception {
    ConnectionConfig cfg = stage();
    ToolCall latest = Configs.call(LambdaInvokeRequest.TOOL, cfg.name(), "{\"function\":\"" + fn + "\","
        + "\"payload\":{\"orderId\":44},\"note\":\"Try the fix\"}");
    PreparedAction onLatest = prepare(cfg, latest);
    assertThat(onLatest.preparedState().path("version").asString()).isEqualTo("$LATEST");
    ToolCall live = Configs.call(LambdaInvokeRequest.TOOL, cfg.name(), "{\"function\":\"" + fn + ":live\","
        + "\"payload\":{\"orderId\":45},\"note\":\"Try the fix\"}");
    PreparedAction onLive = prepare(cfg, live);
    assertThat(onLive.preparedState().path("version").asString()).isEqualTo("1");

    // New code is deployed to $LATEST, published as version 2, and the alias moves to it.
    lambda("PUT", "/2015-03-31/functions/" + fn + "/code", "{\"ZipFile\":\"" + zip("return {'fixed': True}")
        + "\"}");
    lambda("POST", "/2015-03-31/functions/" + fn + "/versions", "{}");
    lambda("PUT", "/2015-03-31/functions/" + fn + "/aliases/live", "{\"FunctionVersion\":\"2\"}");

    assertThatThrownBy(() -> approve(cfg, latest, onLatest)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
      assertThat(e.getMessage()).startsWith("The code of " + fn + " version $LATEST changed after the approval");
    });
    assertThatThrownBy(() -> approve(cfg, live, onLive)).isInstanceOfSatisfying(ConnectorException.class, e -> {
      assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
      assertThat(e.getMessage()).startsWith("Function " + fn + ":live resolves to version 2 now; version 1 was "
          + "approved. Not invoked");
    });
    // Approved again, the new version runs.
    ToolResult again = approve(cfg, live, prepare(cfg, live));
    assertThat(again.structuredContent().path("version").asString()).isEqualTo("2");
  }

  // ── moto ───────────────────────────────────────────────────────────────────────────────────────────────────

  /** The configuration of one version of the test's function, read past the connector. */
  private JsonNode configuration(String qualifier) throws Exception {
    return TestCtx.JSON.readTree(lambda("GET", "/2015-03-31/functions/" + fn + "/configuration?Qualifier="
        + qualifier, null));
  }

  private static String lambda(String method, String path, String body) throws Exception {
    return aws(method, path, "lambda", REGION, body == null ? null : "application/json", body);
  }

  /** One request to moto, signed with SigV4 as AWS would get it: moto reads the service and region from it. */
  private static String aws(String method, String path, String service, String region, String contentType,
      String body) throws Exception {
    URI uri = URI.create(base + path);
    byte[] bytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
    SdkHttpRequest.Builder unsigned = SdkHttpRequest.builder().method(SdkHttpMethod.fromValue(method)).uri(uri);
    if (contentType != null) {
      unsigned.putHeader("Content-Type", contentType);
    }
    SignedRequest signed = AwsV4HttpSigner.create().sign(s -> s
        .identity(AwsBasicCredentials.create(KEY, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))
        .request(unsigned.build())
        .payload(bytes.length == 0 ? null : ContentStreamProvider.fromByteArrayUnsafe(bytes))
        .putProperty(AwsV4FamilyHttpSigner.SERVICE_SIGNING_NAME, service)
        .putProperty(AwsV4HttpSigner.REGION_NAME, region));
    HttpRequest.Builder b = HttpRequest.newBuilder(uri).method(method, bytes.length == 0
        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(bytes));
    for (Map.Entry<String, List<String>> h : signed.request().headers().entrySet()) {
      if (!RESTRICTED.contains(h.getKey().toLowerCase(Locale.ROOT))) {
        h.getValue().forEach(v -> b.header(h.getKey(), v));
      }
    }
    return send(b);
  }

  private static String send(HttpRequest.Builder b) throws IOException, InterruptedException {
    HttpResponse<String> r = HTTP.send(b.timeout(Duration.ofSeconds(20)).build(),
        HttpResponse.BodyHandlers.ofString());
    if (r.statusCode() / 100 != 2) {
      throw new IllegalStateException(r.request().method() + " " + r.uri() + " answered " + r.statusCode() + ": "
          + r.body());
    }
    return r.body();
  }

  /** A function's code: {@code app.py} whose handler returns {@code result}, as a Base64 zip. */
  private static String zip(String result) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (ZipOutputStream z = new ZipOutputStream(out)) {
      z.putNextEntry(new ZipEntry("app.py"));
      z.write(("def handler(event, context):\n    " + result + "\n").getBytes(StandardCharsets.UTF_8));
      z.closeEntry();
    }
    return Base64.getEncoder().encodeToString(out.toByteArray());
  }

  private static void waitFor(int port, Path log) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (System.nanoTime() < deadline) {
      try (Socket ignored = new Socket("127.0.0.1", port)) {
        return;
      } catch (IOException notYet) {
        Thread.sleep(200);
      }
    }
    throw new IllegalStateException("moto didn't start on port " + port + "; see " + log);
  }

  private static Path motoServer() {
    String env = System.getenv("GW_MOTO_SERVER");
    if (env != null && !env.isBlank()) {
      return Path.of(env);
    }
    return Path.of(System.getProperty("user.home"), ".cache", "mcp-gateway-test", "moto-5.2.4", "bin", "moto_server");
  }
}
