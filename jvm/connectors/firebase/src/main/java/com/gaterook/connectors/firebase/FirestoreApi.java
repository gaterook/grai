package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ConnectorException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Firestore's REST API v1: {@code POST https://firestore.googleapis.com/v1/<name>:<method>} with
 * {@code listCollectionIds}, {@code batchGet}, {@code runQuery}, {@code runAggregationQuery} and {@code commit}, and
 * for the form's suggestions {@code GET} of the project's databases; nothing else. {@code <name>} is the connection's
 * database or one of its document paths, each ID checked and percent-encoded ({@link FirestorePath}). A development
 * build's test endpoint {@code gcp.firestore} replaces the base, with the test credentials that go with it; a token
 * goes only where {@code CloudCredentials.sendsGoogleTokensTo} allows. A dev connection's Firestore emulator
 * ({@link Emulator}) replaces the base before both, with the same paths, the emulators' admin token and no Google
 * token. The streaming answers of {@code runQuery}, {@code runAggregationQuery} and {@code batchGet}, a JSON array,
 * are read one element at a time within a cap.
 */
final class FirestoreApi {

  static final URI API = URI.create("https://firestore.googleapis.com");
  /** Datastore and Firestore only: a key's or an impersonated token reaches no other Google API. */
  static final String SCOPE = "https://www.googleapis.com/auth/datastore";
  static final String WHAT = "Firestore";

  private final GoogleHttp http;

  FirestoreApi(GoogleHttp http) {
    this.http = http;
  }

  GoogleHttp http() {
    return http;
  }

  /** The API's base: the connection's emulator; else the test endpoint of a development build; else Google's. */
  URI base(FirestoreSettings s) {
    if (s.emulator() != null) {
      return s.emulator().base();
    }
    URI test = http.cloud().endpoints().service("gcp.firestore");
    return test != null ? test : API;
  }

  /** {@code <base>/v1/projects/p/databases/d/documents[/<path>]:<method>}. */
  URI uri(FirestoreSettings s, FirestorePath path, String method) {
    String base = base(s).toString().replaceAll("/$", "");
    return URI.create(base + "/v1/" + s.documents() + (path.root() ? "" : "/" + path.encoded()) + ":" + method);
  }

  /** {@code <base>/v1/projects/p/databases/d/documents:<method>}: the database's own methods. */
  URI uri(FirestoreSettings s, String method) {
    return uri(s, FirestorePath.ROOT, method);
  }

  /** {@code <base>/v1/projects/p/databases}: the project's databases ({@code databases.list}). */
  URI databases(FirestoreSettings s) {
    return URI.create(base(s).toString().replaceAll("/$", "") + "/v1/projects/" + s.project() + "/databases");
  }

  /**
   * The headers of a request to {@code uri}: google-auth's, refused before a token exists where none may go; for an
   * emulator its admin token alone, refused for any other URL ({@link Emulator#headers}).
   */
  Map<String, List<String>> headers(GoogleHttp.Caller c, URI uri) throws ConnectorException {
    if (c.emulator() != null) {
      return c.emulator().headers(uri);
    }
    return http.token(c, uri, http.cloud()::sendsGoogleTokensTo, true);
  }

  /** Who answers, starting a sentence: {@code Firestore}, or {@code The Firestore emulator at 127.0.0.1:8080}. */
  static String what(GoogleHttp.Caller c) {
    return c.emulator() == null ? WHAT : c.emulator().subject();
  }

  private GoogleHttp.Answer send(GoogleHttp.Caller c, String method, URI uri, byte[] body, boolean change)
      throws ConnectorException {
    Map<String, List<String>> headers = headers(c, uri);
    return http.send(c.ctx(), method, uri, headers, body, what(c), change, c.emulator());
  }

  void delete(GoogleHttp.Caller c, URI uri) throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, "DELETE", uri, null, true)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, true);
      }
    }
  }

  /** A listing ({@code GET}) whose answer is read whole, up to {@link GoogleHttp#MAX_BODY}. */
  JsonNode get(GoogleHttp.Caller c, URI uri) throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, "GET", uri, null, false)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, false);
      }
      return a.json(GoogleHttp.MAX_BODY);
    }
  }

  /** A request whose answer is read whole, up to {@link GoogleHttp#MAX_BODY}. */
  JsonNode post(GoogleHttp.Caller c, URI uri, ObjectNode body, boolean change) throws ConnectorException {
    return post(c, uri, body.toString().getBytes(StandardCharsets.UTF_8), change);
  }

  /** As {@link #post(GoogleHttp.Caller, URI, ObjectNode, boolean)} with the exact bytes to send. */
  JsonNode post(GoogleHttp.Caller c, URI uri, byte[] body, boolean change) throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, "POST", uri, body, change)) {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, change);
      }
      if (change) {
        // Committed: an answer cut short now changes nothing about that.
        try {
          return a.json(GoogleHttp.MAX_BODY);
        } catch (ConnectorException e) {
          return null;
        }
      }
      return a.json(GoogleHttp.MAX_BODY);
    }
  }

  /**
   * One approved commit of a batch, as {@link #post(GoogleHttp.Caller, URI, byte[], boolean)} for a change and never
   * retried; a refusal names the write it is about as far as Firestore's message names its document
   * ({@link #batchError}).
   *
   * @param names     the documents' full names, in the order of the writes
   * @param described each write for a message, such as {@code the update of users/bob}, in the same order
   */
  JsonNode commit(GoogleHttp.Caller c, URI uri, byte[] body, List<String> names, List<String> described)
      throws ConnectorException {
    try (GoogleHttp.Answer a = send(c, "POST", uri, body, true)) {
      if (!a.ok()) {
        throw batchError(a.status, a.error(), c, names, described);
      }
      // Committed: an answer cut short now changes nothing about that.
      try {
        return a.json(GoogleHttp.MAX_BODY);
      } catch (ConnectorException e) {
        return null;
      }
    }
  }

  /** The elements of a streaming answer, read one at a time; the raw answer read at most {@code maxRaw} bytes. */
  Elements stream(GoogleHttp.Caller c, URI uri, ObjectNode body, long maxRaw) throws ConnectorException {
    GoogleHttp.Answer a = send(c, "POST", uri, body.toString().getBytes(StandardCharsets.UTF_8), false);
    try {
      if (!a.ok()) {
        throw error(a.status, a.error(), c, false);
      }
      a.body.cap(maxRaw);
      JsonParser p = GoogleHttp.JSON.createParser(a.body);
      if (p.nextToken() != JsonToken.START_ARRAY) {
        throw ConnectorException.resourceError(what(c) + " answered with something that isn't a list.", null);
      }
      Elements elements = new Elements(a, p, c);
      a = null;
      return elements;
    } catch (JacksonException e) {
      throw ConnectorException.resourceError(what(c) + " answered with something that isn't JSON.", null);
    } finally {
      if (a != null) {
        a.close();
      }
    }
  }

  /** The elements of one streaming answer. */
  final class Elements implements AutoCloseable {
    private final GoogleHttp.Answer answer;
    private final JsonParser parser;
    private final GoogleHttp.Caller caller;
    private boolean exceeded;

    Elements(GoogleHttp.Answer answer, JsonParser parser, GoogleHttp.Caller caller) {
      this.answer = answer;
      this.parser = parser;
      this.caller = caller;
    }

    /** The next element, or {@code null}: the end of the answer, or its cap ({@link #exceeded}). */
    JsonNode next() throws ConnectorException {
      if (exceeded) {
        return null;
      }
      try {
        JsonToken t = parser.nextToken();
        if (t == null || t == JsonToken.END_ARRAY) {
          return null;
        }
        if (t != JsonToken.START_OBJECT) {
          throw ConnectorException.resourceError(what(caller) + " answered with a list of something else than "
              + "results.", null);
        }
        JsonNode e = parser.readValueAsTree();
        if (e.has("error")) {
          throw error(e.path("error").path("code").asInt(500), e, caller, false);
        }
        return e;
      } catch (JacksonException e) {
        if (answer.body.exceeded) {
          exceeded = true;
          return null;
        }
        throw ConnectorException.unavailable(what(caller) + " broke off its answer: " + GoogleHttp.reason(e) + ".",
            null);
      }
    }

    boolean exceeded() {
      return exceeded;
    }

    @Override
    public void close() {
      try {
        parser.close();
      } catch (JacksonException e) {
        // The answer is abandoned either way.
      }
      answer.close();
    }
  }

  /** The {@code error} of an error answer, an object or the first element of a list; {@code null} when it has none. */
  private static JsonNode errorOf(JsonNode tree) {
    JsonNode body = tree == null ? null : tree.isArray() ? tree.path(0) : tree;
    return body == null ? null : body.path("error");
  }

  /** What Firestore said, to go on inside a sentence: its message, else its status, else that it gave no reason. */
  private static String said(JsonNode error) {
    String message = error == null ? "" : GoogleHttp.excerpt(error.path("message").asString(""));
    String code = error == null ? "" : error.path("status").asString("");
    return message.isBlank() ? (code.isBlank() ? "no reason given" : code) : GoogleHttp.sentence(message);
  }

  /**
   * What a refusal of a batch's commit means. Firestore applies all of a commit's writes or none, so a refusal leaves
   * every document as it was; it is about the write whose document Firestore's message names ({@link #named}), as
   * far as it names one. A failure of the service leaves the outcome unknown, as for one write.
   */
  static ConnectorException batchError(int status, JsonNode tree, GoogleHttp.Caller c, List<String> names,
      List<String> described) {
    String who = what(c);
    ConnectorException e = error(status, tree, c, true);
    if (e.kind() == ConnectorException.Kind.OUTCOME_UNKNOWN) {
      return ConnectorException.outcomeUnknown(who + " failed with " + status + " during the batch, so whether "
          + "its writes ran is not known: Firestore applies all of them or none. Check the documents before "
          + "retrying.", null);
    }
    JsonNode error = errorOf(tree);
    String code = error == null ? "" : error.path("status").asString("");
    int i = named(error == null ? "" : error.path("message").asString(""), names);
    String where = i < 0 ? "" : " at writes[" + i + "], " + described.get(i);
    String none = " No write of the batch was applied.";
    if (status == 404) {
      return ConnectorException.resourceError(who + " refused the batch" + where + ": " + (i < 0
          ? "a document it updates or deletes doesn't exist (" + said(error) + ")" : "the document doesn't exist")
          + "." + none, null);
    }
    if (status == 409 && code.equals("ALREADY_EXISTS")) {
      return ConnectorException.resourceError(who + " refused the batch" + where + ": " + (i < 0
          ? "a document it creates already exists (" + said(error) + ")" : "the document already exists") + "."
          + none, null);
    }
    return new ConnectorException(e.kind(), (i < 0 ? "" : who + " refused the batch" + where + ". ")
        + e.getMessage() + none, null);
  }

  /**
   * The index of the write whose document {@code message} names, or -1: of the full names that occur in it whole,
   * not followed by a further segment, the longest, so that {@code users/alice} is not taken for
   * {@code users/alice2}.
   */
  static int named(String message, List<String> names) {
    int best = -1;
    for (int i = 0; i < names.size(); i++) {
      String n = names.get(i);
      if (best >= 0 && n.length() <= names.get(best).length()) {
        continue;
      }
      for (int at = message.indexOf(n); at >= 0; at = message.indexOf(n, at + 1)) {
        int end = at + n.length();
        if (end == message.length() || message.charAt(end) != '/') {
          best = i;
          break;
        }
      }
    }
    return best;
  }

  /**
   * What a refusal of Firestore means, and what to do about it. An emulator's refusal names the emulator and gives no
   * advice of Google's (IAM roles, sign-in, quotas, turning on the API), which it has none of.
   */
  static ConnectorException error(int status, JsonNode tree, GoogleHttp.Caller c, boolean change) {
    JsonNode error = errorOf(tree);
    String code = error == null ? "" : error.path("status").asString("");
    String reason = "";
    String consumer = "";
    if (error != null) {
      for (JsonNode d : error.path("details")) {
        if (d.path("@type").asString("").endsWith("google.rpc.ErrorInfo")) {
          reason = d.path("reason").asString("");
          consumer = d.at("/metadata/consumer").asString("");
        }
      }
    }
    String said = said(error);
    String who = what(c);
    Emulator emulator = c.emulator();
    if (emulator == null && status == 403 && (reason.equals("SERVICE_DISABLED") || reason.equals("API_DISABLED"))) {
      String project = consumer.startsWith("projects/") ? consumer.substring("projects/".length())
          : c.cfg().string("/project");
      return ConnectorException.resourceError("The Cloud Firestore API is turned off for project " + project
          + ". Run: gcloud services enable firestore.googleapis.com --project=" + project, null);
    }
    if (change && (status >= 500 || status == 499)) {
      return ConnectorException.outcomeUnknown(who + " failed with " + status + " during the change, so whether "
          + "it ran is not known. Check the document before retrying.", null);
    }
    if (emulator != null && (status == 401 || status == 403)) {
      return ConnectorException.resourceError(who + " refused the request (" + status + "): " + said + ". GateRook "
          + "sends it the emulators' admin token, to which security rules don't apply: check that what listens on "
          + emulator.address() + " is the " + emulator.kind().title + ".", null);
    }
    return switch (status) {
      case 400 -> code.equals("FAILED_PRECONDITION")
          ? ConnectorException.resourceError(who + " can't run this: " + said + ".", null)
          : ConnectorException.badInput(who + " refused the request: " + said + ".");
      case 401 -> ConnectorException.unavailable("Google refused the token of " + c.cfg().name() + ": " + said
          + ". Sign in again (gcloud auth application-default login) or check the key, then test again.", null);
      case 403 -> ConnectorException.resourceError("Firestore denied " + c.spec().identity() + ": " + said + ". Grant "
          + "roles/datastore.viewer to read, roles/datastore.user to change documents.", null);
      case 404 -> change
          ? ConnectorException.resourceError("The document doesn't exist, so nothing changed: " + said + ".", null)
          : ConnectorException.resourceError(who + " found nothing there: " + said + ".", null);
      case 409 -> code.equals("ALREADY_EXISTS")
          ? ConnectorException.resourceError("The document already exists, so nothing changed.", null)
          : ConnectorException.resourceError("Another change of this document came first, so nothing changed: "
              + said + ". Try again.", null);
      case 429 -> emulator != null
          ? ConnectorException.resourceError(who + " answered 429: " + said + ". Try again in a moment.", null)
          : ConnectorException.resourceError("Firestore is out of quota (" + (code.isBlank() ? "429" : code)
              + "): " + said + ". Try again in a minute.", null);
      case 504 -> ConnectorException.timeout(who + " didn't answer in time: " + said + ".");
      default -> status >= 500
          ? ConnectorException.unavailable(who + " failed (" + status + "): " + said + ".", null)
          : ConnectorException.resourceError(who + " answered " + status + ": " + said + ".", null);
    };
  }
}
