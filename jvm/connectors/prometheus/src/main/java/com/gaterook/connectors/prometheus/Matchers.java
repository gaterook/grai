package com.gaterook.connectors.prometheus;

import com.gaterook.connectors.support.OutputSanitizer;
import com.gaterook.connectors.support.RegexBudget;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Alertmanager's label matchers: the filters of the reads ({@code alertname="HighLatency"}, the API's text form) and
 * the matchers of a silence ({@code {name, value, isRegex, isEqual}}), checked without I/O.
 *
 * <p>Regular expressions are read with RE2J, a port of Go's {@code regexp}: the syntax Alertmanager accepts, anchored
 * as it anchors them ({@code ^(?:…)$}), and matched in linear time, so no pattern an agent writes can stall a call.
 *
 * <p>A silence must not hide every alert. Every {@code =} or {@code =~} matcher has to name what it silences: no empty
 * value ({@code name=""} matches each alert without the label), no regular expression that matches the empty value
 * ({@code .*}) or any of {@link #SAMPLE}, values no selective pattern names ({@code .+}, {@code \S+}, {@code [a-z]+}).
 * And at least one matcher is such a positive one: negative matchers alone ({@code !=}, {@code !~}) match every alert
 * but the ones they exclude.
 */
final class Matchers {

  /** A label name, as Alertmanager's classic grammar has it. */
  static final java.util.regex.Pattern LABEL = java.util.regex.Pattern.compile("[a-zA-Z_][a-zA-Z0-9_]*");
  /** A filter: a label name, an operator, a value in double quotes in which a backslash escapes the next character. */
  static final java.util.regex.Pattern FILTER = java.util.regex.Pattern.compile(
      "([a-zA-Z_][a-zA-Z0-9_]*)(=~|!~|!=|=)\"((?:[^\"\\\\]|\\\\.)*)\"");
  static final int MAX_NAME = 256;
  static final int MAX_VALUE = 1_024;
  /** The longest filter text: a name, an operator and a value with its quotes and escapes. */
  static final int MAX_FILTER = 2 * MAX_VALUE + MAX_NAME + 4;
  static final int MAX_FILTERS = 20;
  static final int MAX_MATCHERS = 20;
  static final String EVERYTHING = "silence-matches-everything";
  /**
   * Values no selective pattern names: odd letters, digits, punctuation, words with a space, other scripts and a long
   * value. A positive regular expression that matches the empty value or any of them is refused.
   */
  static final List<String> SAMPLE = List.of("qzjx", "Q9zX", "kv_8T", "x.y/z:w", "two words", "ÆØÅéü", "日本語",
      "8675309", "!#%&*", "{}[]()", "a-long-value-that-no-alert-carries-0123456789-abcdefghijklmnopqrstuvwxyz");
  private static final Set<String> KEYS = Set.of("name", "value", "isRegex", "isEqual");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private Matchers() {}

  /**
   * One matcher of a silence, as Alertmanager's API has it.
   *
   * @param regex whether {@code value} is a regular expression
   * @param equal whether the label must match ({@code =}, {@code =~}) or must not ({@code !=}, {@code !~})
   */
  record Matcher(String name, String value, boolean regex, boolean equal) {

    String op() {
      return equal ? (regex ? "=~" : "=") : (regex ? "!~" : "!=");
    }

    /** The API's text form: {@code alertname="HighLatency"}, the value quoted with {@code \} and {@code "} escaped. */
    String text() {
      return name + op() + quote(value);
    }

    /** {@code {"name", "value", "isRegex", "isEqual"}}: what a silence's body holds. */
    ObjectNode node() {
      return F.objectNode().put("name", name).put("value", value).put("isRegex", regex).put("isEqual", equal);
    }
  }

  static String quote(String value) {
    return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
  }

  /** Matchers in their text form, joined: {@code alertname="HighLatency", env="dev"}. */
  static String text(List<Matcher> matchers) {
    List<String> out = new ArrayList<>();
    matchers.forEach(m -> out.add(m.text()));
    return String.join(", ", out);
  }

  // ── Filters of the reads ──────────────────────────────────────────────────────────────────────────────────

  /**
   * {@code field}: a list of at most {@link #MAX_FILTERS} matchers in the API's text form, each checked: a label
   * name, one of {@code = != =~ !~}, a value in double quotes, and for {@code =~} and {@code !~} a regular expression
   * Alertmanager reads. They go to the server as they were written.
   */
  static List<String> filters(JsonNode args, String field) throws Plan.Refusal {
    JsonNode f = args.get(field);
    List<String> out = new ArrayList<>();
    if (f == null || f.isNull()) {
      return out;
    }
    if (!f.isArray() || f.size() > MAX_FILTERS) {
      throw bad(field + " is a list of at most " + MAX_FILTERS + " matchers, such as alertname=\"HighLatency\".");
    }
    for (JsonNode n : f) {
      if (!n.isString()) {
        throw bad("Each of " + field + " is a matcher written as text, such as severity=~\"critical|page\".");
      }
      out.add(filter(n.asString(), field));
    }
    return out;
  }

  /** One filter, checked; returned as written. */
  static String filter(String text, String field) throws Plan.Refusal {
    if (text.length() > MAX_FILTER || !clean(text)) {
      throw bad("\"" + abbreviate(text) + "\" in " + field + " is longer than " + MAX_FILTER + " characters or "
          + "holds control or invisible characters.");
    }
    java.util.regex.Matcher m = FILTER.matcher(text);
    if (!m.matches()) {
      throw bad("\"" + abbreviate(text) + "\" in " + field + " isn't a matcher Alertmanager reads: a label name "
          + "([a-zA-Z_][a-zA-Z0-9_]*), one of = != =~ !~, and the value in double quotes, such as "
          + "severity=~\"critical|page\".");
    }
    if (m.group(1).length() > MAX_NAME || m.group(3).length() > 2 * MAX_VALUE) {
      throw bad("\"" + abbreviate(text) + "\" in " + field + " has a label name or value that is too long.");
    }
    if (m.group(2).endsWith("~")) {
      regex(unescape(m.group(3)), "\"" + abbreviate(text) + "\" in " + field);
    }
    return text;
  }

  /**
   * A matcher in the API's text form, as the policy lists them ({@code env="dev"}), or {@code null} when it isn't
   * one: in its value {@code \"} is a quote and {@code \\} a backslash, as Alertmanager reads it.
   */
  static Matcher parse(String text) {
    if (text == null || !clean(text)) {
      return null;
    }
    java.util.regex.Matcher m = FILTER.matcher(text);
    if (!m.matches()) {
      return null;
    }
    String op = m.group(2);
    return new Matcher(m.group(1), unescape(m.group(3)), op.endsWith("~"), !op.startsWith("!"));
  }

  /** A quoted value's text: {@code \"} and {@code \\} are the characters they escape, another escape stays as it is. */
  private static String unescape(String quoted) {
    StringBuilder out = new StringBuilder(quoted.length());
    for (int i = 0; i < quoted.length(); i++) {
      char c = quoted.charAt(i);
      if (c == '\\' && i + 1 < quoted.length()) {
        char next = quoted.charAt(++i);
        if (next != '"' && next != '\\') {
          out.append('\\');
        }
        out.append(next);
      } else {
        out.append(c);
      }
    }
    return out.toString();
  }

  // ── The matchers of a silence ─────────────────────────────────────────────────────────────────────────────

  /** {@code matchers}: 1 to {@link #MAX_MATCHERS} objects {@code {name, value, isRegex, isEqual}}, each checked. */
  static List<Matcher> silence(JsonNode args) throws Plan.Refusal {
    JsonNode ms = args.get("matchers");
    if (ms == null || !ms.isArray() || ms.isEmpty() || ms.size() > MAX_MATCHERS) {
      throw bad("matchers is a list of 1 to " + MAX_MATCHERS + " matchers {name, value, isRegex, isEqual}, such as "
          + "{\"name\": \"alertname\", \"value\": \"HighLatency\"}.");
    }
    List<Matcher> out = new ArrayList<>();
    int i = 0;
    for (JsonNode n : ms) {
      out.add(matcher(n, i++));
    }
    return out;
  }

  private static Matcher matcher(JsonNode n, int i) throws Plan.Refusal {
    String at = "matchers[" + i + "]";
    if (!n.isObject()) {
      throw bad(at + " is an object {name, value, isRegex, isEqual}.");
    }
    for (String key : n.propertyNames()) {
      if (!KEYS.contains(key)) {
        throw bad(at + " has no field " + abbreviate(key) + ": a matcher has name, value, isRegex and isEqual.");
      }
    }
    JsonNode name = n.get("name");
    if (name == null || !name.isString() || name.asString().length() > MAX_NAME
        || !LABEL.matcher(name.asString()).matches()) {
      throw bad(at + ".name is a label name: a letter or _, then letters, digits and _ ([a-zA-Z_][a-zA-Z0-9_]*).");
    }
    JsonNode value = n.get("value");
    if (value == null || !value.isString()) {
      throw bad(at + ".value is the label's value as text (a regular expression when isRegex is true).");
    }
    if (value.asString().length() > MAX_VALUE || !clean(value.asString())) {
      throw bad(at + ".value is at most " + MAX_VALUE + " characters, without control or invisible characters.");
    }
    boolean regex = flag(n, "isRegex", false, at);
    boolean equal = flag(n, "isEqual", true, at);
    if (regex) {
      regex(value.asString(), at);
    }
    return new Matcher(name.asString(), value.asString(), regex, equal);
  }

  private static boolean flag(JsonNode n, String field, boolean dflt, String at) throws Plan.Refusal {
    JsonNode v = n.get(field);
    if (v == null || v.isNull()) {
      return dflt;
    }
    if (!v.isBoolean()) {
      throw bad(at + "." + field + " is true or false.");
    }
    return v.asBoolean();
  }

  /**
   * Refuses a silence that could hide every alert: a positive matcher with an empty value, a positive regular
   * expression that matches the empty value or almost any value, or no positive matcher at all.
   */
  static void selective(List<Matcher> matchers) throws Plan.Refusal {
    boolean positive = false;
    for (Matcher m : matchers) {
      if (!m.equal()) {
        continue;
      }
      positive = true;
      if (!m.regex() && m.value().isEmpty()) {
        throw new Plan.Refusal(EVERYTHING, m.text() + " matches every alert without the label " + m.name() + ", so the "
            + "silence could hide nearly every alert.", "Give the value to silence, such as "
            + "alertname=\"HighLatency\".");
      }
      if (m.regex()) {
        String hit = wildcard(m.value());
        if (hit != null) {
          throw new Plan.Refusal(EVERYTHING, m.text() + " matches " + (hit.isEmpty() ? "the empty value, which every "
              + "alert without the label has" : "almost any value (it matches \"" + hit + "\")") + ", so the silence "
              + "could hide nearly every alert.", "Name the values to silence, such as alertname=~\"HighLatency|"
              + "HighErrorRate\" or job=~\"api-.*\".");
        }
      }
    }
    if (!positive) {
      throw new Plan.Refusal(EVERYTHING, "Only negative matchers (!= and !~): the silence would hide every alert but "
          + "the ones they exclude.", "Add a matcher with isEqual true that names what to silence, such as "
          + "alertname=\"HighLatency\".");
    }
  }

  /**
   * The value of {@link #SAMPLE}, or {@code ""} for the empty value, that {@code regex} matches as Alertmanager anchors
   * it; {@code null} when it matches none of them.
   */
  static String wildcard(String regex) {
    Pattern p = Pattern.compile("^(?:" + regex + ")$");
    if (p.matcher("").matches()) {
      return "";
    }
    for (String v : SAMPLE) {
      if (p.matcher(v).matches()) {
        return v;
      }
    }
    return null;
  }

  /**
   * Refuses a regular expression that Alertmanager wouldn't read, anchored as it anchors it, or that would compile to
   * more than {@link RegexBudget#MAX_INSTRUCTIONS}: its size is estimated before RE2/J expands anything.
   */
  static void regex(String value, String where) throws Plan.Refusal {
    String anchored = "^(?:" + value + ")$";
    if (!RegexBudget.fits(anchored)) {
      throw bad(where + " is too large a regular expression once its repetitions are expanded (over "
          + RegexBudget.MAX_INSTRUCTIONS + " steps): use smaller counts in {n,m}, especially inside other "
          + "repetitions.");
    }
    try {
      Pattern.compile(anchored);
    } catch (PatternSyntaxException e) {
      throw bad(where + " isn't a regular expression Alertmanager reads (Go's RE2 syntax): "
          + OutputSanitizer.sanitize(abbreviate(e.getDescription() == null ? e.getMessage() : e.getDescription()))
          + ".");
    }
  }

  /** No control or invisible character: what an approver reads must be what is sent. */
  static boolean clean(String s) {
    return OutputSanitizer.isClean(s) && s.indexOf('\n') < 0 && s.indexOf('\t') < 0;
  }

  private static Plan.Refusal bad(String message) {
    return new Plan.Refusal("bad-argument", message, null);
  }

  static String abbreviate(String s) {
    String clean = OutputSanitizer.sanitize(s);
    return clean.length() <= 60 ? clean : clean.substring(0, 60) + "…";
  }
}
