package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ConnectorException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;

/**
 * The Realtime Database's REST API: {@code https://<database host>/<path>.json}, read with {@code GET}, written with
 * one {@code PUT}, {@code PATCH} or {@code DELETE} and {@code print=silent}, or one {@code POST} whose small answer
 * names the key it created; the Google access token in {@code Authorization} and nothing else of google-auth's
 * headers. Its scopes are {@code firebase.database} and {@code userinfo.email} for a key or an impersonated service
 * account; a person's own sign-in keeps the scopes it was given. A development build's test endpoint
 * {@code gcp.firebase-rtdb} replaces the database's origin, with the test credentials that go with it; a token goes
 * only where {@code CloudCredentials.sendsGoogleTokensToRealtimeDatabase} allows. A dev connection's Realtime Database
 * emulator ({@link Emulator}) replaces the origin before both: {@code http://<emulator>/<path>.json?ns=<namespace>},
 * the database's {@link RtdbSettings#namespace} first in the query, with the emulators' admin token and no Google
 * token.
 */
final class RtdbApi {

  static final String FIREBASE_DATABASE = "https://www.googleapis.com/auth/firebase.database";
  static final String USERINFO_EMAIL = "https://www.googleapis.com/auth/userinfo.email";
  static final List<String> SCOPES = List.of(FIREBASE_DATABASE, USERINFO_EMAIL);
  static final String WHAT = "The Realtime Database";
  /** The answer to a push is its key, {@code {"name": "-N…"}}: more than this is no such answer. */
  static final long PUSH_ANSWER = 4 * 1024;

  private final GoogleHttp http;

  RtdbApi(GoogleHttp http) {
    this.http = http;
  }

  /**
   * The database's origin: the connection's emulator; else the test endpoint of a development build; else the
   * connection's database.
   */
  URI base(RtdbSettings s) {
    if (s.emulator() != null) {
      return s.emulator().base();
    }
    URI test = http.cloud().endpoints().service("gcp.firebase-rtdb");
    return test != null ? test : s.database();
  }

  /** {@code <origin>/<path>.json[?<query>]}; with an emulator {@code ?ns=<namespace>[&<query>]}. */
  URI uri(RtdbSettings s, RtdbPath path, String query) {
    return URI.create(url(base(s).toString(), s, path, query));
  }

  /**
   * {@code <origin>/<path>.json[?<query>]}, the namespace first with an emulator, which serves every database on one
   * port and tells them apart by it: the URL a request goes to and an approval shows alike.
   */
  static String url(String origin, RtdbSettings s, RtdbPath path, String query) {
    List<String> parameters = new ArrayList<>();
    if (s.emulator() != null) {
      parameters.add("ns=" + Names.encode(s.namespace()));
    }
    if (query != null && !query.isEmpty()) {
      parameters.add(query);
    }
    return origin.replaceAll("/$", "") + path.url() + (parameters.isEmpty() ? "" : "?" + String.join("&",
        parameters));
  }

  /**
   * {@code Authorization} alone, refused before any token exists for a host that isn't a database's; for an emulator
   * its admin token alone, refused for any other URL ({@link Emulator#headers}).
   */
  Map<String, List<String>> headers(GoogleHttp.Caller c, URI uri) throws ConnectorException {
    if (c.emulator() != null) {
      return c.emulator().headers(uri);
    }
    return http.token(c, uri, http.cloud()::sendsGoogleTokensToRealtimeDatabase, false);
  }

  /** Who answers, at the start of a sentence: the database, or {@code The Realtime Database emulator at …}. */
  static String what(GoogleHttp.Caller c) {
    return c.emulator() == null ? WHAT : c.emulator().subject();
  }

  private GoogleHttp.Answer send(GoogleHttp.Caller c, String method, URI uri, byte[] body, boolean change)
      throws ConnectorException {
    Map<String, List<String>> headers = headers(c, uri);
    return http.send(c.ctx(), method, uri, headers, body, what(c), change, c.emulator());
  }

  /**
   * Reads one answer token by token, strings cut to {@code maxChars}, at most {@code maxOutput} bytes as the agent
   * would get them.
   */
  JsonNode get(GoogleHttp.Caller c, URI uri, long maxOutput, int maxChars, boolean personal)
      throws ConnectorException, BoundedJson.TooLarge {
    try (GoogleHttp.Answer a = send(c, "GET", uri, null, false)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, false, personal);
      }
      return BoundedJson.read(a.body, GoogleHttp.MAX_BODY, maxOutput, maxChars, what(c));
    }
  }

  JsonNode rules(GoogleHttp.Caller c, RtdbSettings s) throws ConnectorException {
    URI uri = uri(s, new RtdbPath(List.of(".settings", "rules")), null);
    try (GoogleHttp.Answer a = send(c, "GET", uri, null, false)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, false, false);
      }
      return a.json(FirestoreConnector.budget(c.ctx()));
    }
  }

  /** One approved write; a lost answer leaves its outcome unknown and is never retried. */
  void write(GoogleHttp.Caller c, String method, URI uri, byte[] body, boolean personal) throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, method, uri, body, true)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, true, personal);
      }
    }
  }

  /**
   * One approved push ({@code POST}), never retried: the key of the child it created, from the answer
   * ({@code {"name": "-N…"}}) read up to {@link #PUSH_ANSWER} bytes, or {@code null} when the answer holds no key. The
   * push applied once the database answered 2xx, so a key it doesn't name is no failure; a lost answer before that
   * leaves the outcome unknown.
   */
  String push(GoogleHttp.Caller c, URI uri, byte[] body, boolean personal) throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, "POST", uri, body, true)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, true, personal);
      }
      JsonNode answer;
      try {
        answer = a.json(PUSH_ANSWER);
      } catch (ConnectorException e) {
        return null;
      }
      String key = answer.path("name").isString() ? answer.get("name").asString() : null;
      return key != null && RtdbPath.problem(key) == null ? key : null;
    }
  }

  /**
   * What a refusal of the database means, and what to do about it. An emulator's refusal names the emulator and gives
   * no advice of Google's (IAM roles, scopes, the console), which it has none of.
   */
  static ConnectorException error(int status, JsonNode tree, GoogleHttp.Caller c, boolean change, boolean personal) {
    String said = tree == null ? "" : GoogleHttp.sentence(GoogleHttp.excerpt(tree.path("error").asString("")));
    if (said.isBlank()) {
      said = "no reason given";
    }
    String who = what(c);
    Emulator emulator = c.emulator();
    if (change && status >= 500) {
      return ConnectorException.outcomeUnknown(who + " failed with " + status + " during the change, so whether it "
          + "ran is not known. Check the data before retrying.", null);
    }
    if (emulator != null && (status == 401 || status == 403 || status == 404)) {
      URI database = RtdbSettings.database(String.valueOf(c.cfg().string("/databaseUrl")));
      return ConnectorException.resourceError(who + " refused the request (" + status + "): " + said + ". GateRook "
          + "asks it for namespace " + (database == null ? "?" : RtdbSettings.namespace(database)) + ", the first "
          + "label of Database URL, with the emulators' admin token, to which security rules don't apply: check that "
          + "what listens on " + emulator.address() + " is the " + emulator.kind().title + ".", null);
    }
    String identity = c.spec().identity();
    return switch (status) {
      case 400 -> said.contains("Index not defined")
          ? ConnectorException.badInput(who + " has no index for this orderBy: " + said + ". Order by $key, or add "
              + "\".indexOn\" for that child to the database's rules.")
          : said.contains("exceeds the maximum size")
              ? ConnectorException.resourceError(who + " won't send that much at once: " + said + ". Use "
                  + "shallow=true, or orderBy with limitToFirst, or a path further down.", null)
              : ConnectorException.badInput(who + " refused the request: " + said + ".");
      case 401 -> ConnectorException.unavailable(WHAT + " refused the token of " + c.cfg().name() + ": " + said + ". "
          + (personal ? "Your own Google sign-in keeps the scopes it was given: impersonate a service account, or "
              + "sign in with the scopes " + FIREBASE_DATABASE + " and " + USERINFO_EMAIL + " added (gcloud auth "
              + "application-default login --scopes=openid," + USERINFO_EMAIL + ","
              + "https://www.googleapis.com/auth/cloud-platform," + FIREBASE_DATABASE + ")."
              : "Grant " + identity + " roles/firebasedatabase.viewer to read, roles/firebasedatabase.admin to "
                  + "change data, then test again."), null);
      case 403 -> ConnectorException.resourceError(WHAT + " denied " + identity + ": " + said + ". Grant "
          + "roles/firebasedatabase.viewer to read, roles/firebasedatabase.admin to change data.", null);
      case 404 -> ConnectorException.resourceError("There is no database at " + c.cfg().string("/databaseUrl")
          + ": " + said + ". Check the database URL in the Firebase console.", null);
      case 412 -> ConnectorException.resourceError(who + " refused the change's condition, so nothing changed: "
          + said + ".", null);
      case 423 -> ConnectorException.unavailable(who + " is locked or disabled: " + said + ".", null);
      case 429 -> ConnectorException.resourceError(who + " has too many requests now: " + said + ". Try again in a "
          + "minute.", null);
      default -> status >= 500
          ? ConnectorException.unavailable(who + " failed (" + status + "): " + said + ".", null)
          : ConnectorException.resourceError(who + " answered " + status + ": " + said + ".", null);
    };
  }
}
