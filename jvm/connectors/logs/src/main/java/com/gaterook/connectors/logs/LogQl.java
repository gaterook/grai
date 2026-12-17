package com.gaterook.connectors.logs;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * How far behind each point of its window a LogQL query reads: a metric query such as
 * {@code count_over_time({app="api"} | json [30d])} reads 30 days before {@code from}, whatever the window the gateway
 * asked for, and {@code label_format} can carry whole lines of those 30 days into its labels. The range vectors are
 * read outside string literals ({@code "…"} with escapes, {@code `…`} raw) and comments; an {@code offset} only moves
 * a range back, like an earlier window would, and doesn't widen it.
 */
final class LogQl {

  /** One range of the query: as written and how long it is. */
  record Range(String text, Duration length) {}

  /** {@code 1h30m}, {@code 500ms}, {@code 7d}, {@code 1.5h}: Prometheus' units and Go's. */
  private static final Pattern PART = Pattern.compile("(\\d+(?:\\.\\d+)?)(ns|us|µs|ms|s|m|h|d|w|y)");
  private static final Pattern DURATION = Pattern.compile("(?:" + PART.pattern() + ")+");
  /** A label name: Prometheus' grammar, which leaves nothing to escape in a URL path segment. */
  private static final Pattern LABEL = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,127}");
  /** Longest stream selector of the label APIs' {@code query} parameter. */
  static final int MAX_SELECTOR = 2_000;

  private LogQl() {}

  /**
   * {@code name} when it is a Loki label name, which then goes into the path of {@code /label/<name>/values} as it
   * is; anything else, a slash or a dot included, is refused rather than escaped.
   *
   * @throws IllegalArgumentException with what a label name may hold
   */
  static String label(String name) {
    if (name == null || !LABEL.matcher(name).matches()) {
      throw new IllegalArgumentException("A Loki label name has letters, digits and underscores and doesn't start "
          + "with a digit, like app or service_name.");
    }
    return name;
  }

  /**
   * A stream selector for the {@code query} parameter of Loki's label APIs, like {@code {app="api"}}: braces at both
   * ends, on one line. Loki parses the rest itself, as it does a search's query; the parameter only narrows which of
   * the tenant's streams the names and values come from.
   *
   * @throws IllegalArgumentException when it isn't one
   */
  static String selector(String selector) {
    String s = selector == null ? "" : selector.strip();
    if (s.length() < 2 || s.length() > MAX_SELECTOR || !s.startsWith("{") || !s.endsWith("}")
        || s.chars().anyMatch(c -> c == '\n' || c == '\r')) {
      throw new IllegalArgumentException("query takes a Loki stream selector on one line, like {app=\"api\"} or "
          + "{namespace=~\"prod-.*\"}, of at most " + MAX_SELECTOR + " characters.");
    }
    return s;
  }

  /**
   * The longest range vector of {@code query}, or empty for a log query. Loki skips {@code #} comments to the end of
   * the line, and the Go scanner its lexer is built on skips Go's {@code //} and block comments as well: a bracket or
   * a quote inside a comment pairs with nothing. Of the readings with and without Go's comments, the longer range
   * counts.
   */
  static Optional<Range> longestRange(String query) {
    Optional<Range> plain = longestRange(query, false);
    Optional<Range> go = longestRange(query, true);
    if (plain.isEmpty() || go.isPresent() && go.get().length().compareTo(plain.get().length()) > 0) {
      return go;
    }
    return plain;
  }

  private static Optional<Range> longestRange(String query, boolean goComments) {
    Range longest = null;
    for (int i = 0; i < query.length(); i++) {
      char c = query.charAt(i);
      char next = i + 1 < query.length() ? query.charAt(i + 1) : 0;
      if (c == '#' || goComments && c == '/' && next == '/') {
        int end = query.indexOf('\n', i + 1);
        i = end < 0 ? query.length() : end;
      } else if (goComments && c == '/' && next == '*') {
        int end = query.indexOf("*/", i + 2);
        i = end < 0 ? query.length() : end + 1;
      } else if (c == '"') {
        for (i++; i < query.length() && query.charAt(i) != '"'; i++) {
          if (query.charAt(i) == '\\') {
            i++;
          }
        }
      } else if (c == '`') {
        int end = query.indexOf('`', i + 1);
        i = end < 0 ? query.length() : end;
      } else if (c == '[') {
        int end = query.indexOf(']', i + 1);
        if (end < 0) {
          break;
        }
        String inside = query.substring(i + 1, end).strip();
        // A subquery's step ([1h:5m]) doesn't widen what is read; its range does.
        int colon = inside.indexOf(':');
        Optional<Duration> d = duration(colon < 0 ? inside : inside.substring(0, colon).strip());
        if (d.isPresent() && (longest == null || d.get().compareTo(longest.length()) > 0)) {
          longest = new Range(inside, d.get());
        }
        i = end;
      }
    }
    return Optional.ofNullable(longest);
  }

  static Optional<Duration> duration(String text) {
    if (!DURATION.matcher(text).matches()) {
      return Optional.empty();
    }
    BigDecimal nanos = BigDecimal.ZERO;
    Matcher m = PART.matcher(text);
    while (m.find()) {
      long unit = switch (m.group(2)) {
        case "ns" -> 1L;
        case "us", "µs" -> 1_000L;
        case "ms" -> 1_000_000L;
        case "s" -> 1_000_000_000L;
        case "m" -> 60_000_000_000L;
        case "h" -> 3_600_000_000_000L;
        case "d" -> 86_400_000_000_000L;
        case "w" -> 7 * 86_400_000_000_000L;
        default -> 365 * 86_400_000_000_000L;
      };
      nanos = nanos.add(new BigDecimal(m.group(1)).multiply(BigDecimal.valueOf(unit)));
    }
    BigDecimal max = BigDecimal.valueOf(Long.MAX_VALUE);
    return Optional.of(Duration.ofNanos(nanos.min(max).longValue()));
  }
}
