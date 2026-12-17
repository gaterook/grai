package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ConnectorException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Alertmanager's API v2 over the connector's HTTP client ({@link PrometheusApi#exchange}): GETs of fixed read paths
 * under the connection's URL with every parameter encoded, and the two changes, a silence's POST and its DELETE, each
 * sent once on a connection of its own. Nothing else is ever built: no alert is posted, no silence updated, and the
 * configuration is neither read on its own nor reloaded.
 */
final class AlertmanagerApi implements AutoCloseable {

  static final String ALERTS = "api/v2/alerts";
  static final String GROUPS = "api/v2/alerts/groups";
  static final String SILENCES = "api/v2/silences";
  /** One silence: its id follows ({@code api/v2/silence/<uuid>}). */
  static final String SILENCE = "api/v2/silence/";
  static final String STATUS = "api/v2/status";
  static final String RECEIVERS = "api/v2/receivers";
  static final String WHOSE = "Alertmanager's";
  private static final JsonMapper JSON = JsonMapper.builder().build();

  private final PrometheusApi http = new PrometheusApi();

  /** A GET of {@code path} with {@code params}; a refusal of the server is an exception with what to do. */
  PrometheusApi.Answer get(PrometheusApi.Call call, String path, List<Map.Entry<String, String>> params, String what)
      throws ConnectorException {
    PrometheusApi.Answer a = fetch(call, path, params, what);
    if (!a.ok()) {
      throw error(a, path, what, call.settings(), null);
    }
    return a;
  }

  /** A GET of {@code path} with {@code params}, whatever the answer's status. */
  PrometheusApi.Answer fetch(PrometheusApi.Call call, String path, List<Map.Entry<String, String>> params,
      String what) throws ConnectorException {
    URI uri = uri(call.settings(), path, params);
    return http.exchange(call, PrometheusApi.Exchange.read(uri, what, ""), PrometheusApi.left(call, what));
  }

  /**
   * The POST or DELETE of an approved change, sent once: any answer comes back as it is, and one that is lost after
   * the request may have arrived is {@code OUTCOME_UNKNOWN} with {@code unknown}.
   */
  PrometheusApi.Answer change(PrometheusApi.Call call, String method, URI uri, byte[] json, String what,
      String unknown) throws ConnectorException {
    return http.exchange(call, new PrometheusApi.Exchange(method, uri, json, what, "", unknown),
        PrometheusApi.left(call, what));
  }

  /**
   * The URI of {@code path} with {@code params}: the server's URL, a fixed path, nothing an agent wrote outside the
   * encoded parameters and a silence's id, which is a UUID. Checked once more against the URL, so no path can leave it.
   */
  static URI uri(PrometheusSettings s, String path, List<Map.Entry<String, String>> params) {
    StringBuilder query = new StringBuilder();
    for (Map.Entry<String, String> p : params) {
      query.append(query.isEmpty() ? '?' : '&').append(URLEncoder.encode(p.getKey(), StandardCharsets.UTF_8))
          .append('=').append(URLEncoder.encode(p.getValue(), StandardCharsets.UTF_8));
    }
    URI uri = s.base().resolve(path + query);
    if (!uri.toString().startsWith(s.base() + path) || uri.getRawFragment() != null
        || !path.startsWith("api/v2/") || path.contains("..")) {
      throw new IllegalStateException("A request left the server's URL");
    }
    return uri;
  }

  @Override
  public void close() {
    http.close();
  }

  void evict(String connectionId) {
    http.evict(connectionId);
  }

  // ── Errors ────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The server's refusal with what to do. Alertmanager words its refusals as a JSON string ({@code "invalid silence:
   * …"}) or as {@code {"code", "message"}} of its API layer; a proxy may answer with text or a page.
   *
   * @param unknown for a change, what the agent does when its outcome is unknown (a proxy's 502 or 504 leaves it so),
   *                else {@code null}
   */
  static ConnectorException error(PrometheusApi.Answer a, String path, String what, PrometheusSettings s,
      String unknown) {
    boolean change = unknown != null;
    String text = new String(a.body(), StandardCharsets.UTF_8);
    boolean html = a.contentType().toLowerCase(Locale.ROOT).contains("html") || text.stripLeading().startsWith("<");
    String message = "";
    if (!html) {
      try {
        JsonNode tree = JSON.readTree(a.body());
        message = tree == null ? "" : tree.isString() ? tree.asString() : tree.path("message").asString(
            tree.path("error").asString(""));
      } catch (JacksonException e) {
        message = text;
      }
    }
    String said = PrometheusApi.excerpt(message);
    String words = said.isEmpty() ? (html ? " with an HTML page" : "") : ": " + said;
    String nothing = change ? " Nothing was changed." : "";
    int status = a.status();
    if (status / 100 == 3) {
      return ConnectorException.unavailable("The server answered with a redirect (" + status + "). GateRook doesn't "
          + "follow redirects: put the address it redirects to in the connection's URL." + nothing, null);
    }
    return switch (status) {
      case 400, 422 -> ConnectorException.badInput("Alertmanager refused " + what + words + "." + nothing);
      case 401 -> said.toLowerCase(Locale.ROOT).contains("no org id")
          ? ConnectorException.resourceError("The server needs a tenant: set Tenant (X-Scope-OrgID) in the "
              + "connection." + nothing, null)
          : ConnectorException.resourceError("The server refused the credentials (401)" + words + ". Check "
              + (s.auth() == PrometheusSettings.Auth.NONE ? "whether it needs a sign-in, and set one" : "the "
              + (s.auth() == PrometheusSettings.Auth.BASIC ? "username and password" : "token")) + " under "
              + "Credentials." + nothing, null);
      case 403 -> ConnectorException.resourceError("The server denied " + what + " (403)" + words + ". The "
          + "credentials may not " + (change ? "change silences" : "read /" + path) + "." + nothing, null);
      case 404 -> ConnectorException.resourceError("Nothing answers at /" + (path.startsWith(SILENCE) ? SILENCE
          + "…" : path) + " of " + s.target() + " (404). Check the server URL: Grafana Mimir's Alertmanager answers "
          + "under /alertmanager." + nothing, null);
      case 405 -> ConnectorException.resourceError("The server doesn't take this request at /" + path + " (405)."
          + nothing, null);
      case 429 -> ConnectorException.resourceError("The server is limiting requests (429)" + words + ". Try again in "
          + "a few seconds." + nothing, null);
      case 502, 504 -> change
          ? ConnectorException.outcomeUnknown("A proxy in front of Alertmanager answered " + status + words + ". "
              + unknown, null)
          : ConnectorException.unavailable("A proxy in front of Alertmanager answered " + status + words + ".", null);
      default -> status >= 500
          ? ConnectorException.unavailable("The server failed (" + status + ")" + words + "." + nothing, null)
          : ConnectorException.resourceError("The server answered " + status + words + "." + nothing, null);
    };
  }
}
