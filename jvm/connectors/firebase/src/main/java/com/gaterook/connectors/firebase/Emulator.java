package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * An emulator of the Firebase Local Emulator Suite on this computer, which a dev connection names instead of Google
 * (docs/firestore.md, docs/firebase-rtdb.md). Requests go to it on Google's own paths with the emulators' admin token
 * ({@link #ADMIN_TOKEN}) and no Google token, and nothing goes to Google: no sign-in, no token, no token information,
 * no management API. The setting is read as strictly as DynamoDB's local endpoint: {@code http} or {@code https}, one
 * of the {@link #LOOPBACK} names with its port, nothing else, and only on a dev connection. Only the person sets it
 * ({@code x-person-only}): which program listens on a loopback port is a fact of this computer.
 *
 * @param kind which emulator
 * @param base {@code http://127.0.0.1:8080}: the scheme, the loopback name and the port, without a path
 */
record Emulator(Kind kind, URI base) {

  /** The setting, in both connection types. */
  static final String POINTER = "/advanced/emulator";
  /** The names of this computer an emulator may use: they never leave it. */
  static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]");
  /**
   * The emulators' admin token, which Firebase's Admin SDKs send to an emulator: a documented constant, not a secret.
   * An emulator applies no security rules to a request that carries it, as Google applies none to a request of the
   * connection's IAM identity. Never tainted: the word would be masked wherever an answer holds it.
   */
  static final String ADMIN_TOKEN = "owner";

  /** The two emulators: the setting's title, the port they listen on by default, what {@code --only} starts. */
  enum Kind {
    FIRESTORE("Firestore emulator", 8080, "firestore"),
    REALTIME_DATABASE("Realtime Database emulator", 9000, "database");

    final String title;
    final int port;
    final String only;

    Kind(String title, int port, String only) {
      this.title = title;
      this.port = port;
      this.only = only;
    }
  }

  /** The emulator the connection names, or {@code null} for none: requests go to Google. */
  static Emulator of(ConnectionConfig cfg, Kind kind) throws ConnectorException {
    return parse(cfg.string(POINTER), cfg.env(), kind);
  }

  /**
   * The emulator {@code cfg} names, or {@code null} when it names none or one it may not use: for the texts of a call
   * that {@code classify} already let through, which refuses a connection with such a setting.
   */
  static Emulator orNull(ConnectionConfig cfg, Kind kind) {
    try {
      return of(cfg, kind);
    } catch (ConnectorException e) {
      return null;
    }
  }

  /**
   * The emulator a person entered, read strictly: {@code http} or {@code https}, one of the {@link #LOOPBACK} names
   * with its port, nothing else (no user, path, query or fragment), and only on a dev connection.
   *
   * @return {@code null} for none
   */
  static Emulator parse(String text, Env env, Kind kind) throws ConnectorException {
    if (text == null || text.isBlank()) {
      return null;
    }
    String title = kind.title;
    if (env != Env.DEV) {
      throw ConnectorException.badInput(title + " is for dev connections only: on "
          + (env == null ? "this environment" : env.id()) + " requests go to Google. Remove it, or make this a dev "
          + "connection.");
    }
    String t = text.strip();
    String example = " Enter it as http://localhost:" + kind.port + ", where the " + title + " listens by default.";
    URI uri;
    try {
      uri = new URI(t);
    } catch (URISyntaxException e) {
      throw ConnectorException.badInput(title + " isn't a URL." + example);
    }
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
    if (!scheme.equals("http") && !scheme.equals("https")) {
      throw ConnectorException.badInput(title + " starts with http:// or https://." + example);
    }
    if (!LOOPBACK.contains(host)) {
      throw ConnectorException.badInput(title + " is an address of this computer: localhost, 127.0.0.1 or [::1]. "
          + "GateRook sends requests nowhere else instead of Google." + example);
    }
    if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
        || (uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !uri.getRawPath().equals("/"))) {
      throw ConnectorException.badInput("Enter " + title + " without a path, query or user." + example);
    }
    if (uri.getPort() < 1 || uri.getPort() > 65_535) {
      throw ConnectorException.badInput(title + " names its port." + example);
    }
    return new Emulator(kind, URI.create(scheme + "://" + host + ":" + uri.getPort()));
  }

  /** {@code 127.0.0.1:8080}: the name and the port, for texts. */
  String address() {
    return base.getHost() + ":" + base.getPort();
  }

  /** {@code http://127.0.0.1:8080}, as people write it. */
  String shown() {
    return base.toString();
  }

  /** {@code the Firestore emulator at 127.0.0.1:8080}, inside a sentence. */
  String what() {
    return "the " + kind.title + " at " + address();
  }

  /** {@code The Firestore emulator at 127.0.0.1:8080}, at the start of one. */
  String subject() {
    return "The " + kind.title + " at " + address();
  }

  /** {@code Firestore emulator at 127.0.0.1:8080}: an approval's target. */
  String label() {
    return kind.title + " at " + address();
  }

  /** What to check when it doesn't answer. */
  String reach() {
    return "Check that the " + kind.title + " runs on " + address() + " (firebase emulators:start --only " + kind.only
        + ").";
  }

  /**
   * The headers of a request to {@code uri}: the emulators' admin token alone. Refused, before anything is sent, for a
   * URL that isn't this emulator's, or while {@code localhost} names more than this computer.
   */
  Map<String, List<String>> headers(URI uri) throws ConnectorException {
    if (!serves(uri)) {
      throw ConnectorException.denied("GateRook sends this connection's requests only to " + what() + ", not to "
          + GoogleHttp.host(uri) + ".");
    }
    requireLoopback();
    return Map.of("Authorization", List.of("Bearer " + ADMIN_TOKEN));
  }

  /** Whether {@code uri} goes to this emulator: its scheme, name and port, without user info. */
  boolean serves(URI uri) {
    return uri != null && uri.getRawUserInfo() == null && base.getScheme().equalsIgnoreCase(
        String.valueOf(uri.getScheme())) && base.getHost().equalsIgnoreCase(String.valueOf(uri.getHost()))
        && base.getPort() == uri.getPort();
  }

  /**
   * An emulator named {@code localhost} is sent to only while every address of that name is this computer's: a hosts
   * file that maps it elsewhere would carry the requests, and the admin token that skips the rules, off it.
   */
  void requireLoopback() throws ConnectorException {
    if (!"localhost".equals(base.getHost())) {
      return;
    }
    String instead = base.getScheme() + "://127.0.0.1:" + base.getPort();
    try {
      for (InetAddress a : InetAddress.getAllByName("localhost")) {
        if (!a.isLoopbackAddress()) {
          throw ConnectorException.unavailable("localhost isn't only this computer here (it names "
              + a.getHostAddress() + "), so GateRook sends nothing to it. Use " + instead + " as " + kind.title + ".",
              null);
        }
      }
    } catch (UnknownHostException e) {
      throw ConnectorException.unavailable("localhost doesn't resolve on this computer. Use " + instead + " as "
          + kind.title + ".", e);
    }
  }
}
