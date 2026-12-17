package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.Suggestions.Option;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.IntPredicate;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Help for the Alertmanager form ({@link AlertmanagerConnector#suggest}). On this computer: {@code
 * http://localhost:9093} for an empty URL when something answers there, offered and never filled in. Asked as Test
 * connection asks, with the draft's credentials: the server's version, the sign-in a server without one asks for
 * ({@code WWW-Authenticate} of a 401) filled into Authentication, a Mimir that needs a tenant, and for a URL without a
 * path that finds nothing, {@code /alertmanager}, where Grafana Mimir answers.
 */
final class AlertmanagerSuggestions {

  static final int PORT = 9093;
  /** The path before {@code /api/v2} that Grafana Mimir's and Cortex's Alertmanager answer under. */
  static final String PREFIX = "alertmanager";
  private static final JsonMapper JSON = JsonMapper.builder().build();

  private AlertmanagerSuggestions() {}

  /** @param listening whether something accepts a TCP connection on a loopback port ({@code LocalPorts::listening}) */
  static Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope,
      AlertmanagerApi api, IntPredicate listening) {
    Suggestions.Builder out = Suggestions.builder();
    String url = cfg.config().path("url").asString("");
    if (url.isBlank() && listening.test(PORT)) {
      out.options("/url", "this computer", List.of(new Option("http://localhost:" + PORT, null,
          "Something answers on port " + PORT + ", Alertmanager's own")));
    }
    if (scope == Suggestions.Scope.SERVICE) {
      service(cfg, secrets, ctx, api, out);
    }
    return out.build();
  }

  private static void service(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, AlertmanagerApi api,
      Suggestions.Builder out) {
    PrometheusSettings s;
    try {
      s = AlertmanagerConnector.settings(cfg);
    } catch (ConnectorException e) {
      out.note(e.getMessage());
      return;
    }
    try {
      PrometheusApi.Answer a = api.fetch(new PrometheusApi.Call(cfg, s, secrets, ctx), AlertmanagerApi.STATUS,
          List.of(), "the status");
      if (a.status() == 401) {
        refused(a, s, out);
        return;
      }
      if (a.status() == 404 && s.base().getRawPath().equals("/")) {
        elsewhere(cfg, s, secrets, ctx, api, out);
        return;
      }
      if (!a.ok()) {
        out.note(AlertmanagerApi.error(a, AlertmanagerApi.STATUS, "the status", s, null).getMessage());
        return;
      }
      out.note((s.auth() == PrometheusSettings.Auth.NONE ? "Connected to " : "Signed in to ") + server(a) + " at "
          + s.target() + ".");
    } catch (ConnectorException e) {
      out.note(e.getMessage());
    }
  }

  /** A 401: the tenant a Mimir needs, or the sign-in the server asks for. */
  private static void refused(PrometheusApi.Answer a, PrometheusSettings s, Suggestions.Builder out) {
    if (new String(a.body(), StandardCharsets.UTF_8).toLowerCase(Locale.ROOT).contains("no org id")) {
      out.note("The server needs a tenant: set Tenant (X-Scope-OrgID).");
      return;
    }
    String scheme = a.authenticate().strip().toLowerCase(Locale.ROOT);
    String mode = scheme.startsWith("basic") ? "basic" : scheme.startsWith("bearer") ? "bearer" : null;
    if (s.auth() == PrometheusSettings.Auth.NONE && mode != null) {
      out.value("/auth/mode", "the server", mode, List.of(Option.of(mode)));
      out.note("The server asks for " + (mode.equals("basic") ? "a username and password" : "a bearer token")
          + ": enter " + (mode.equals("basic") ? "them" : "it") + " under Credentials.");
      return;
    }
    out.note(AlertmanagerApi.error(a, AlertmanagerApi.STATUS, "the status", s, null).getMessage());
  }

  /** A URL without a path that finds nothing: {@code /alertmanager}, tried with the same credentials. */
  private static void elsewhere(ConnectionConfig cfg, PrometheusSettings s, SecretResolver secrets, ExecContext ctx,
      AlertmanagerApi api, Suggestions.Builder out) throws ConnectorException {
    String origin = s.base().toString().substring(0, s.base().toString().length() - 1);
    PrometheusSettings under = new PrometheusSettings(URI.create(origin + "/" + PREFIX + "/"), s.tenant(), s.auth(),
        s.username(), s.caCertificate(), s.maxSeries(), s.maxPoints(), s.maxResponseBytes());
    PrometheusApi.Answer a = api.fetch(new PrometheusApi.Call(cfg, under, secrets, ctx), AlertmanagerApi.STATUS,
        List.of(), "the status");
    if (a.ok() && !server(a).equals("The server")) {
      String url = origin + "/" + PREFIX;
      out.options("/url", "the server", List.of(Option.of(url, server(a))));
      out.note(server(a) + " answers under /" + PREFIX + ": use " + url + ".");
      return;
    }
    out.note("Nothing answers at /" + AlertmanagerApi.STATUS + " of " + s.target() + ". Check the server URL: "
        + "Grafana Mimir's Alertmanager answers under /alertmanager.");
  }

  /** {@code Alertmanager 0.35.0} from the status' version, or {@code The server} when it has none. */
  static String server(PrometheusApi.Answer a) {
    try {
      JsonNode v = JSON.readTree(a.body()).path("versionInfo");
      if (!v.isObject()) {
        return "The server";
      }
      String version = v.path("version").asString("");
      return QueryReader.cell("Alertmanager" + (version.isEmpty() ? "" : " " + version), 80);
    } catch (JacksonException e) {
      return "The server";
    }
  }
}
