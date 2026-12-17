package com.gaterook.connectors.http;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connectors.cloudauth.AwsSigV4;
import com.gaterook.connectors.support.egress.GuardedEgress;
import com.gaterook.connectors.support.egress.UrlRules;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import okhttp3.HttpUrl;
import okhttp3.Request;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import tools.jackson.databind.JsonNode;

/** Credential destinations are bound to a person-configured HTTPS origin, including when an import supplies base URLs. */
record HttpCredentials(HttpUrl origin, HttpUrl tokenUrl, String clientId, String scope, AwsSigV4.Target target) {
  static final String CLIENT_SECRET = "/auth/clientSecret";
  static final String SECRET_KEY = "/auth/secretAccessKey";
  static final String SESSION_TOKEN = "/auth/sessionToken";
  static final Set<String> SIGNATURE_HEADERS = Set.of("x-amz-security-token", "x-amz-date", "x-amz-content-sha256",
      "x-amz-region-set", "x-amz-credential", "x-amz-signature");

  static HttpCredentials of(JsonNode config, List<HttpUrl> bases, boolean aws) throws ConnectorException {
    HttpUrl origin = https(config, "resourceOrigin");
    if (!origin.encodedPath().equals("/") || bases.stream().anyMatch(base -> !sameOrigin(origin, base))) {
      throw ConnectorException.badInput("Every base URL must use the credential's configured HTTPS resource origin.");
    }
    if (aws) {
      String key = config.path("accessKeyId").asString("");
      if (!key.matches("[A-Za-z0-9]{16,128}")) throw ConnectorException.badInput("Invalid AWS access key ID.");
      var target = AwsSigV4.target(config.path("service").asString(null), config.path("region").asString(null),
          origin.host()).orElseThrow(() -> ConnectorException.badInput("Supply an AWS signing service and region."));
      return new HttpCredentials(origin, null, key, null, target);
    }
    String clientId = config.path("clientId").asString("");
    String scope = config.path("scope").asString("");
    if (!clientId.matches("[ -~]{1,256}") || !scope.matches("(?:[!#-\\[\\]-~]+(?: [!#-\\[\\]-~]+)*)?")
        || scope.length() > 1024) throw ConnectorException.badInput("Invalid OAuth client ID or scope.");
    return new HttpCredentials(origin, https(config, "tokenUrl"), clientId, scope, null);
  }

  private static HttpUrl https(JsonNode config, String key) throws ConnectorException {
    try {
      HttpUrl url = UrlRules.parse(config.path(key).asString(""));
      if (url.isHttps() && url.encodedQuery() == null && url.fragment() == null) return url;
    } catch (UrlRules.UrlRejectedException ignored) {
      // The field name is enough. Invalid input could include credentials.
    }
    throw ConnectorException.badInput(key + " must be an HTTPS URL without embedded credentials, parameters or fragment.");
  }

  private static boolean sameOrigin(HttpUrl first, HttpUrl next) {
    return next.isHttps() && first.host().equals(next.host()) && first.port() == next.port();
  }

  void validateAwsRequest(PlannedRequest request) throws Refusal {
    AwsOperationGuard.validate(target.service(), request);
    for (String name : request.url().queryParameterNames()) {
      if (Set.of("x-amz-credential", "x-amz-signature", "x-amz-security-token", "x-amz-algorithm",
          "x-amz-signedheaders", "x-amz-date", "x-amz-expires").contains(name.toLowerCase(Locale.ROOT))) {
        throw Refusal.of("invalid-request", "The connection supplies AWS authentication.");
      }
    }
    if (target.service().equals("dynamodb") && request.headers().stream().anyMatch(header ->
        header.name().equalsIgnoreCase("X-Amz-Target")
            && header.value().strip().toLowerCase(Locale.ROOT).endsWith(".deletetable"))) {
      throw Refusal.of("invalid-request", "Use dynamodb_delete_table on the dev connection containing the selected test table.");
    }
    if (!target.service().startsWith("s3") || request.readMethod()) return;
    // Named object routes distinguish object writes from bucket and access-point administration. A custom host
    // with a single segment is ambiguous and must not sign a bucket-level request.
    List<String> segments = request.url().pathSegments();
    boolean virtualHost = request.url().host().matches(".+\\.s3(?:[.-][a-z0-9-]+)*\\.amazonaws\\.com(?:\\.cn)?");
    boolean object = !segments.getFirst().isEmpty() && (virtualHost || segments.size() >= 2
        && segments.subList(1, segments.size()).stream().anyMatch(segment -> !segment.isEmpty()));
    if (!target.service().equals("s3") || !object) {
      throw Refusal.of("invalid-request", "Bucket administration is unavailable through GateRook.");
    }
  }

  void apply(Request.Builder builder, PlannedRequest request, GuardedEgress guard, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    if (!sameOrigin(origin, request.url())) throw ConnectorException.denied("Credential resource origin changed.");
    if (target == null) {
      builder.header("Authorization", "Bearer " + token(guard, secrets, ctx));
      return;
    }
    try {
      validateAwsRequest(request);
    } catch (Refusal e) {
      throw ConnectorException.denied(e.getMessage());
    }
    try (var key = secrets.secret(SECRET_KEY)) {
      String session = null;
      if (secrets.isSet(SESSION_TOKEN)) {
        try (var temporary = secrets.secret(SESSION_TOKEN)) { session = temporary.unsafeString(); }
      }
      var credentials = session == null ? AwsBasicCredentials.create(clientId, key.unsafeString())
          : AwsSessionCredentials.create(clientId, key.unsafeString(), session);
      var headers = new java.util.LinkedHashMap<String, List<String>>();
      for (var h : request.headers()) {
        if (h.name().toLowerCase(Locale.ROOT).startsWith("x-amz-")) {
          headers.computeIfAbsent(h.name().toLowerCase(Locale.ROOT), ignored -> new java.util.ArrayList<>()).add(h.value());
        }
      }
      if (request.contentType() != null) headers.put("Content-Type", List.of(request.contentType()));
      Map<String, String> signed = AwsSigV4.sign(credentials, target, request.method(), request.url().uri(),
          request.body(), ctx.clock(), headers);
      for (var h : signed.entrySet()) {
        String name = h.getKey();
        if (name.equalsIgnoreCase("Authorization") || name.equalsIgnoreCase("x-amz-security-token")) {
          ctx.taint(h.getValue());
          if (name.equalsIgnoreCase("Authorization")) ctx.taint(h.getValue().substring(h.getValue().lastIndexOf('=') + 1));
        }
        if (name.equalsIgnoreCase("Authorization") || SIGNATURE_HEADERS.contains(name.toLowerCase(Locale.ROOT))) {
          builder.header(name, h.getValue());
        }
      }
    } catch (IllegalArgumentException e) {
      throw ConnectorException.badInput("AWS could not sign this request with the configured credentials.");
    }
  }

  private String token(GuardedEgress guard, SecretResolver secrets, ExecContext ctx) throws ConnectorException {
    String basic;
    try (var secret = secrets.secret(CLIENT_SECRET)) {
      basic = Base64.getEncoder().encodeToString((encode(clientId) + ":" + encode(secret.unsafeString())).getBytes(StandardCharsets.US_ASCII));
    }
    ctx.taint(basic);
    String form = "grant_type=client_credentials" + (scope.isEmpty() ? "" : "&scope=" + encode(scope));
    var r = guard.send(new ExecContext.EgressRequest("POST", tokenUrl.uri(), Map.of("Authorization",
        List.of("Basic " + basic), "Content-Type", List.of("application/x-www-form-urlencoded"),
        "Accept", List.of("application/json")), form.getBytes(StandardCharsets.US_ASCII), ctx.remaining()), 32 * 1024);
    if (r.status() != 200 || r.truncated()) {
      throw ConnectorException.denied("The OAuth token endpoint did not issue a usable token (HTTP " + r.status() + ").");
    }
    try {
      var json = JsonText.read(r.body());
      String value = json.path("access_token").asString("");
      if (!"Bearer".equalsIgnoreCase(json.path("token_type").asString("")) || !value.matches("[a-zA-Z0-9._~+/-]{1,8192}={0,2}")) {
        throw ConnectorException.denied("The OAuth token endpoint did not return a valid bearer token.");
      }
      ctx.taint(value);
      return value;
    } catch (RuntimeException e) {
      throw ConnectorException.denied("The OAuth token endpoint returned an invalid token response.");
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
