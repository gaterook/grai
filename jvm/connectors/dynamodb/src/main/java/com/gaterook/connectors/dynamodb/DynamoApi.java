package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.support.OutputSanitizer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.http.ContentStreamProvider;
import software.amazon.awssdk.http.SdkHttpMethod;
import software.amazon.awssdk.http.SdkHttpRequest;
import software.amazon.awssdk.http.auth.aws.signer.AwsV4FamilyHttpSigner;
import software.amazon.awssdk.http.auth.aws.signer.AwsV4HttpSigner;
import software.amazon.awssdk.http.auth.spi.signer.SignedRequest;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * DynamoDB's JSON API (version 2012-08-10) on {@code java.net.http}: {@code POST /} to the region's endpoint with
 * {@code X-Amz-Target: DynamoDB_20120810.<Operation>}, signed with SigV4 for {@code dynamodb}, every header the
 * request carries included. The host is fixed by the region (a development build's test endpoint
 * {@code aws.dynamodb} replaces it, with the test credentials that go with it), or it is the dev connection's local
 * endpoint on this computer ({@link DynamoSettings#localEndpoint}), which may only name loopback addresses; redirects
 * are never followed and nothing is retried. Each request runs against the call's deadline, and an answer is read up
 * to {@link #MAX_BODY}.
 */
final class DynamoApi {

  static final String TARGET = "DynamoDB_20120810.";
  static final String CONTENT_TYPE = "application/x-amz-json-1.0";
  /** A Query or Scan page holds at most 1 MB of items; their JSON with types is a few times that. */
  static final long MAX_BODY = 16L * 1024 * 1024;
  static final Duration MARGIN = Duration.ofMillis(150);
  static final Duration MAX_REQUEST = Duration.ofSeconds(30);
  private static final Set<String> RESTRICTED = Set.of("host", "content-length", "connection", "expect", "upgrade");
  private static final JsonMapper JSON = JsonMapper.builder().build();

  private final CloudCredentials cloud;
  private final HttpClient http = HttpClient.newBuilder()
      .version(HttpClient.Version.HTTP_1_1)
      .followRedirects(HttpClient.Redirect.NEVER)
      .proxy(HttpClient.Builder.NO_PROXY)
      .connectTimeout(Duration.ofSeconds(5))
      .build();

  DynamoApi(CloudCredentials cloud) {
    this.cloud = cloud;
  }

  /** One call's way to DynamoDB: the connection, its settings and secrets, the call's context. */
  record Call(ConnectionConfig cfg, DynamoSettings settings, SecretResolver secrets, ExecContext ctx) {}

  /**
   * The connection's local endpoint; else the test endpoint of a development build; else the endpoint of the
   * connection's region.
   */
  URI endpoint(DynamoSettings s) {
    if (s.local()) {
      return s.localEndpoint();
    }
    URI test = cloud.endpoints().service("aws.dynamodb");
    return test != null ? test : URI.create(s.endpoint() + "/");
  }

  /**
   * Runs {@code operation} with {@code body} under {@code sessionPolicy} (with a role) and returns DynamoDB's answer.
   *
   * @param change whether the request changes data: a connection lost after sending it leaves the outcome unknown
   */
  JsonNode call(Call call, String operation, ObjectNode body, String sessionPolicy, boolean change)
      throws ConnectorException {
    return call(call, operation, JSON.writeValueAsString(body), sessionPolicy, change);
  }

  /**
   * Runs {@code operation} with exactly {@code json} as its body: the text a person approved is the bytes sent.
   *
   * @param change whether the request changes data: a connection lost after sending it leaves the outcome unknown
   */
  JsonNode call(Call call, String operation, String json, String sessionPolicy, boolean change)
      throws ConnectorException {
    return send(call, operation, json, sessionPolicy, change, endpoint(call.settings()), TARGET + operation);
  }

  JsonNode stream(Call call, String operation, ObjectNode body, String arn) throws ConnectorException {
    DynamoSettings s = call.settings();
    URI uri = s.local() ? s.localEndpoint() : cloud.endpoints().service("aws.dynamodbstreams");
    if (uri == null) {
      uri = URI.create(s.endpoint().replace("://dynamodb.", "://streams.dynamodb.") + "/");
    }
    return send(call, operation, JSON.writeValueAsString(body), s.streamPolicy(operation, arn), false, uri,
        "DynamoDBStreams_20120810." + operation);
  }

  private JsonNode send(Call call, String operation, String json, String sessionPolicy, boolean change, URI uri,
      String target) throws ConnectorException {
    if (call.settings().local()) {
      requireLoopback(call.settings());
    }
    Duration left = call.ctx().remaining().minus(MARGIN);
    if (left.isNegative() || left.isZero()) {
      throw change ? ConnectorException.timeout("No time was left to send the change, so nothing changed.")
          : ConnectorException.timeout("DynamoDB didn't answer " + operation + " in time.");
    }
    HttpRequest.Builder request = HttpRequest.newBuilder(uri)
        .timeout(left.compareTo(MAX_REQUEST) > 0 ? MAX_REQUEST : left)
        .header("Content-Type", CONTENT_TYPE)
        .header("X-Amz-Target", target)
        .POST(HttpRequest.BodyPublishers.ofString(json));
    sign(call, request, uri, target, json, sessionPolicy);
    HttpResponse<InputStream> response;
    byte[] answer;
    try {
      response = http.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
      try (InputStream in = response.body()) {
        answer = read(in);
      } catch (TooLarge e) {
        if (change) {
          throw ConnectorException.outcomeUnknown("DynamoDB's answer to the change is larger than "
              + (MAX_BODY >> 20) + " MiB, so what it did is not known. Check the items before retrying.", null);
        }
        throw ConnectorException.resourceError("DynamoDB's answer is larger than " + (MAX_BODY >> 20) + " MiB.",
            null);
      }
    } catch (HttpConnectTimeoutException e) {
      throw ConnectorException.unavailable("Can't connect to " + call.settings().where() + " (timed out)"
          + (change ? ", so nothing changed" : "") + ". " + reach(call.settings()), e);
    } catch (HttpTimeoutException e) {
      if (change) {
        throw ConnectorException.outcomeUnknown("DynamoDB didn't answer the change in time, so whether it ran is "
            + "not known. Check the items before retrying.", e);
      }
      throw ConnectorException.timeout("DynamoDB didn't answer " + operation + " in time.");
    } catch (ConnectException | SSLHandshakeException e) {
      // Refused or not trusted before anything was sent.
      throw ConnectorException.unavailable("Can't connect to " + call.settings().where() + ": " + reason(e)
          + (change ? ", so nothing changed" : "") + "." + (call.settings().local() ? " " + reach(call.settings())
          : ""), e);
    } catch (SSLException e) {
      if (change) {
        throw ConnectorException.outcomeUnknown("The connection to DynamoDB failed during the change, so whether "
            + "it ran is not known. Check the items before retrying.", e);
      }
      throw ConnectorException.unavailable("Can't connect to " + call.settings().where() + ": " + reason(e) + ".", e);
    } catch (IOException e) {
      if (change) {
        throw ConnectorException.outcomeUnknown("The connection to DynamoDB failed during the change, so whether "
            + "it ran is not known. Check the items before retrying.", e);
      }
      throw ConnectorException.unavailable("DynamoDB " + operation + " failed: " + reason(e) + ".", e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      if (change) {
        throw ConnectorException.outcomeUnknown("The change was cancelled while DynamoDB ran it, so whether it ran "
            + "is not known. Check the items before retrying.", e);
      }
      throw ConnectorException.timeout("DynamoDB " + operation + " was cancelled.");
    }
    int status = response.statusCode();
    JsonNode tree;
    try {
      tree = JSON.readTree(answer.length == 0 ? "{}" : new String(answer, StandardCharsets.UTF_8));
    } catch (JacksonException e) {
      tree = null;
    }
    if (tree == null || !tree.isObject()) {
      if (change && (status / 100 == 2 || status >= 500)) {
        throw ConnectorException.outcomeUnknown("DynamoDB answered " + status + " to the change with something that "
            + "isn't its JSON, so what it did is not known. Check the items before retrying.", null);
      }
      throw ConnectorException.resourceError("DynamoDB answered " + status + " to " + operation + " with something "
          + "that isn't JSON." + (change ? " Nothing changed." : ""), null);
    }
    if (status / 100 != 2) {
      throw error(status, tree, operation, call, change);
    }
    return tree;
  }

  /** What to check when {@link DynamoSettings#where} can't be reached. */
  private static String reach(DynamoSettings s) {
    return s.local() ? "Check that DynamoDB Local or LocalStack runs on " + s.shownEndpoint() + "."
        : "Check that this computer can reach AWS.";
  }

  /**
   * A local endpoint named {@code localhost} is sent to only while every address of that name is this computer's: a
   * hosts file that maps it elsewhere would carry the signed requests off it.
   */
  static void requireLoopback(DynamoSettings s) throws ConnectorException {
    String host = s.localEndpoint().getHost();
    if (!"localhost".equals(host)) {
      return;
    }
    try {
      for (InetAddress a : InetAddress.getAllByName(host)) {
        if (!a.isLoopbackAddress()) {
          throw ConnectorException.unavailable("localhost isn't only this computer here (it names "
              + a.getHostAddress() + "), so GateRook sends nothing to it. Use http://127.0.0.1:"
              + s.localEndpoint().getPort() + " as Local endpoint.", null);
        }
      }
    } catch (UnknownHostException e) {
      throw ConnectorException.unavailable("localhost doesn't resolve on this computer. Use http://127.0.0.1:"
          + s.localEndpoint().getPort() + " as Local endpoint.", e);
    }
  }

  /** SigV4 for {@code dynamodb}: the signer's headers onto the request {@code java.net.http} sends. */
  private void sign(Call call, HttpRequest.Builder b, URI uri, String target, String body, String sessionPolicy)
      throws ConnectorException {
    AwsCredentials credentials;
    try {
      credentials = CloudCredentials.tainting(cloud.aws(new CloudCredentials.Owner(call.cfg().id(),
          call.cfg().version(), call.cfg().name()), call.settings().credentials(), sessionPolicy, call.secrets()),
          call.ctx()::taint).resolveCredentials();
    } catch (SdkException e) {
      throw ConnectorException.unavailable("The AWS credentials of " + call.cfg().name() + " couldn't be loaded: "
          + firstLine(e.getMessage()), e);
    }
    SdkHttpRequest unsigned = SdkHttpRequest.builder().method(SdkHttpMethod.POST).uri(uri)
        .putHeader("Content-Type", CONTENT_TYPE)
        .putHeader("X-Amz-Target", target)
        .build();
    SignedRequest signed = AwsV4HttpSigner.create().sign(r -> r.identity(credentials).request(unsigned)
        .payload(ContentStreamProvider.fromUtf8String(body))
        .putProperty(AwsV4FamilyHttpSigner.SERVICE_SIGNING_NAME, "dynamodb")
        .putProperty(AwsV4HttpSigner.REGION_NAME, call.settings().region()));
    for (Map.Entry<String, List<String>> h : signed.request().headers().entrySet()) {
      String name = h.getKey().toLowerCase(Locale.ROOT);
      if (RESTRICTED.contains(name) || name.equals("content-type") || name.equals("x-amz-target")) {
        continue;
      }
      for (String v : h.getValue()) {
        b.header(h.getKey(), v);
      }
    }
  }

  /**
   * DynamoDB's {@code __type} and message as what the agent can do about it. DynamoDB refuses a request with a 4xx as
   * a whole, so a refused change says that nothing changed; one that failed with a 5xx may have run.
   */
  static ConnectorException error(int status, JsonNode tree, String operation, Call call, boolean change) {
    String type = tree.path("__type").asString("");
    type = type.substring(type.lastIndexOf('#') + 1);
    String message = OutputSanitizer.sanitize(firstLine(tree.path("message").asString(
        tree.path("Message").asString(""))));
    String said = message.isBlank() ? type : message;
    ConnectorException e = switch (type) {
      case "ResourceNotFoundException" -> ConnectorException.badInput(said + ". Call dynamodb_list_tables to see the "
          + "tables.");
      case "ValidationException", "SerializationException" -> ConnectorException.badInput("DynamoDB refused "
          + operation + ": " + said + ".");
      case "ConditionalCheckFailedException" -> ConnectorException.resourceError("The statement's condition "
          + "failed, so nothing changed: " + said + ".", null);
      case "DuplicateItemException" -> ConnectorException.resourceError("An item with this key already exists, so "
          + "nothing changed.", null);
      case "TransactionCanceledException" -> ConnectorException.resourceError(cancelled(tree), null);
      case "AccessDeniedException" -> ConnectorException.resourceError("The AWS credentials of " + call.cfg().name()
          + " may not do this: " + said + ".", null);
      case "UnrecognizedClientException", "InvalidSignatureException", "ExpiredTokenException",
          "IncompleteSignatureException", "MissingAuthenticationTokenException" ->
          ConnectorException.unavailable("AWS refused the credentials of " + call.cfg().name() + ": " + said + ".",
              null);
      case "ProvisionedThroughputExceededException", "ThrottlingException", "RequestLimitExceeded",
          "LimitExceededException" -> ConnectorException.resourceError("DynamoDB throttled the request: " + said
          + ". Try again in a moment, or " + (change ? "write" : "read") + " fewer items.", null);
      case "TransactionConflictException" -> ConnectorException.resourceError("Another transaction changes this item "
          + "now, so nothing changed. Try again.", null);
      default -> status >= 500
          ? (change ? ConnectorException.outcomeUnknown("DynamoDB failed with " + status + " during the change, so "
              + "whether it ran is not known. Check the items before retrying.", null)
              : ConnectorException.unavailable("DynamoDB failed with " + status + ": " + said + ".", null))
          : ConnectorException.resourceError("DynamoDB refused " + operation + " (" + status + "): " + said + ".",
              null);
    };
    if (change && status < 500 && e.kind() != ConnectorException.Kind.OUTCOME_UNKNOWN
        && !e.getMessage().toLowerCase(Locale.ROOT).contains("nothing changed")
        && !e.getMessage().contains("nothing was written")) {
      return new ConnectorException(e.kind(), e.getMessage() + " Nothing changed.", e.getCause());
    }
    return e;
  }

  /**
   * A cancelled {@code TransactWriteItems}: nothing of it was written, and DynamoDB gives one reason per action, in
   * the order of the request ({@code None} for an action without a problem of its own). Each reason is named with its
   * entry; the entries without one are listed together.
   */
  static String cancelled(JsonNode tree) {
    StringBuilder out = new StringBuilder("DynamoDB cancelled the transaction, so nothing was written.");
    JsonNode reasons = tree.path("CancellationReasons");
    if (!reasons.isArray() || reasons.isEmpty()) {
      String message = OutputSanitizer.sanitize(firstLine(tree.path("message").asString(
          tree.path("Message").asString(""))));
      return out.append(message.isBlank() ? "" : " " + message + ".").toString();
    }
    List<String> clean = new ArrayList<>();
    for (int i = 0; i < reasons.size(); i++) {
      JsonNode r = reasons.get(i);
      String code = OutputSanitizer.sanitize(r.path("Code").asString("None"));
      if (code.isBlank() || code.equals("None")) {
        clean.add(String.valueOf(i + 1));
        continue;
      }
      String message = OutputSanitizer.sanitize(firstLine(r.path("Message").asString("")));
      out.append(" Entry ").append(i + 1).append(": ").append(code).append(message.isBlank() ? "" : " (" + message
          + ")").append('.');
    }
    if (!clean.isEmpty()) {
      out.append(clean.size() == 1 ? " Entry " : " Entries ").append(String.join(", ", clean))
          .append(": None, no problem of ").append(clean.size() == 1 ? "its" : "their").append(" own.");
    }
    return out.toString();
  }

  /** Thrown by {@link #read} past {@link #MAX_BODY}. */
  static final class TooLarge extends IOException {
    private static final long serialVersionUID = 1L;

    TooLarge() {
      super(null, null);
    }
  }

  private static byte[] read(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
    byte[] buf = new byte[16384];
    long total = 0;
    int n;
    while ((n = in.read(buf)) > 0) {
      total += n;
      if (total > MAX_BODY) {
        throw new TooLarge();
      }
      out.write(buf, 0, n);
    }
    return out.toByteArray();
  }

  private static String reason(Throwable e) {
    String m = e.getMessage();
    return m == null || m.isBlank() ? e.getClass().getSimpleName() : firstLine(m);
  }

  static String firstLine(String s) {
    if (s == null) {
      return "";
    }
    int nl = s.indexOf('\n');
    String line = (nl < 0 ? s : s.substring(0, nl)).strip();
    return line.endsWith(".") ? line.substring(0, line.length() - 1) : line;
  }
}
