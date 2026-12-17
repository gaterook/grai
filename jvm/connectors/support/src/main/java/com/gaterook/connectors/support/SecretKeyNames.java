package com.gaterook.connectors.support;

import java.util.List;
import java.util.Locale;

/**
 * Key names that say their value is a secret ({@code dbPassword}, {@code webhook_secret}, {@code githubToken},
 * {@code smtp_credentials}, {@code DB_PASS}): one list for the core's masker and the cloud connectors' redactors, so a
 * word one of them knows reaches every answer. A key matches when, in lower case and without {@code - _ .} or spaces,
 * it is or ends with one of the words; keys of cursors ({@code nextPageToken}) don't. The redactors add words of their
 * clouds on top.
 */
public final class SecretKeyNames {

  /** Words that end the name of a secret, or of an object or list that holds secrets only. */
  private static final List<String> WORDS = List.of("password", "passwd", "passphrase", "pwd", "secret", "token",
      "privatekey", "clientkey", "secretkey", "apikey", "accesskey", "accountkey", "signingkey", "authkey",
      "connectionstring", "authstring", "secretstring", "authorization", "cookie");
  /**
   * Words that end the name of a secret, or of a group that holds settings too ({@code "credentials": {"user": …}}),
   * whose members are judged by their own names.
   */
  private static final List<String> GROUPS = List.of("credential", "credentials");
  /** Cursors, not credentials: pagination of GCP, AWS and others must keep working. */
  private static final List<String> CURSORS = List.of("pagetoken", "nexttoken", "continuationtoken", "synctoken",
      "resumetoken", "cursortoken");

  private SecretKeyNames() {}

  /** Whether a text or a number under {@code key} is a secret. */
  public static boolean matches(String key) {
    return matches(key, true);
  }

  /** Whether everything in an object or a list under {@code key} is: not so in a group of credentials. */
  public static boolean matchesAll(String key) {
    return matches(key, false);
  }

  private static boolean matches(String key, boolean groups) {
    // DB_PASS, smtp-pass: "pass" as a separate last word, as the kv-password text rule reads it ("compass" isn't one).
    String lower = key.toLowerCase(Locale.ROOT);
    if (lower.endsWith("_pass") || lower.endsWith("-pass")) {
      return true;
    }
    StringBuilder k = new StringBuilder(key.length());
    for (int i = 0; i < key.length(); i++) {
      char c = Character.toLowerCase(key.charAt(i));
      if (c != '-' && c != '_' && c != ' ' && c != '.') {
        k.append(c);
      }
    }
    String name = k.toString();
    for (String cursor : CURSORS) {
      if (name.endsWith(cursor)) {
        return false;
      }
    }
    for (String word : WORDS) {
      if (name.endsWith(word)) {
        return true;
      }
    }
    return groups && GROUPS.stream().anyMatch(name::endsWith);
  }
}
