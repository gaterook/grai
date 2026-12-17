package com.gaterook.connectors.logs;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/** Keeps a native Logging expression inside the scope and timestamp clauses the gateway adds around it. */
final class GcpLoggingFilter {

  /** The fields of a log entry a path may start with (the {@code LogEntry} resource of the Logging API). */
  static final Set<String> ROOTS = Set.of("logName", "resource", "timestamp", "receiveTimestamp", "severity",
      "insertId", "httpRequest", "labels", "operation", "trace", "spanId", "traceSampled", "sourceLocation", "split",
      "textPayload", "jsonPayload", "protoPayload", "errorGroups", "apphub", "apphubDestination");
  /** A segment of a field path that needs no quotes in the Logging query language. */
  private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
  private static final int MAX_SEGMENTS = 8;
  private static final int MAX_SEGMENT = 256;

  private GcpLoggingFilter() {}

  /** Removes line comments, preserving quoted values and escapes, and checks only expression boundaries. */
  static String expression(String input) {
    StringBuilder out = new StringBuilder(input.length());
    boolean quoted = false;
    boolean escaped = false;
    int depth = 0;
    for (int i = 0; i < input.length(); i++) {
      char c = input.charAt(i);
      if (quoted) {
        out.append(c);
        if (escaped) escaped = false;
        else if (c == '\\') escaped = true;
        else if (c == '"') quoted = false;
        continue;
      }
      if (c == '-' && i + 1 < input.length() && input.charAt(i + 1) == '-') {
        while (i < input.length() && input.charAt(i) != '\n' && input.charAt(i) != '\r') i++;
        if (i < input.length()) out.append(input.charAt(i));
        continue;
      }
      if (c == '"') quoted = true;
      else if (c == '(') depth++;
      else if (c == ')' && --depth < 0) throw invalid("parentheses");
      out.append(c);
    }
    if (quoted) throw invalid("quoted string");
    if (depth != 0) throw invalid("parentheses");
    return out.toString().strip();
  }

  /**
   * A field of a log entry as the Logging query language names it, {@code resource.labels.namespace_name} or
   * {@code labels."k8s-pod/app"}, split into its segments as the entry's JSON holds them.
   */
  record FieldPath(List<String> segments) {

    FieldPath {
      segments = List.copyOf(segments);
    }

    /** The path as the gateway writes it into a filter: a segment that isn't a plain name in double quotes. */
    String filter() {
      StringBuilder out = new StringBuilder();
      for (String segment : segments) {
        if (!out.isEmpty()) {
          out.append('.');
        }
        out.append(IDENTIFIER.matcher(segment).matches() ? segment : quote(segment));
      }
      return out.toString();
    }

    /** The value at this path in an entry's JSON, or a missing node. */
    JsonNode in(JsonNode entry) {
      JsonNode n = entry;
      for (String segment : segments) {
        n = n.path(segment);
      }
      return n;
    }
  }

  /**
   * Reads a field path an agent wrote: segments separated by dots, each a plain name or a double-quoted string with
   * backslash escapes. The first segment is a field of a log entry ({@link #ROOTS}).
   *
   * @throws IllegalArgumentException with what a path may hold
   */
  static FieldPath path(String text) {
    List<String> segments = new ArrayList<>();
    String t = text == null ? "" : text.strip();
    int i = 0;
    while (i <= t.length()) {
      StringBuilder segment = new StringBuilder();
      if (i < t.length() && t.charAt(i) == '"') {
        i++;
        boolean closed = false;
        while (i < t.length()) {
          char c = t.charAt(i++);
          if (c == '\\' && i < t.length()) {
            segment.append(t.charAt(i++));
          } else if (c == '"') {
            closed = true;
            break;
          } else {
            segment.append(c);
          }
        }
        if (!closed || (i < t.length() && t.charAt(i) != '.')) {
          throw badPath();
        }
      } else {
        while (i < t.length() && t.charAt(i) != '.') {
          segment.append(t.charAt(i++));
        }
        if (!IDENTIFIER.matcher(segment).matches()) {
          throw badPath();
        }
      }
      String s = segment.toString();
      if (s.isEmpty() || s.length() > MAX_SEGMENT || s.chars().anyMatch(Character::isISOControl)) {
        throw badPath();
      }
      segments.add(s);
      if (segments.size() > MAX_SEGMENTS) {
        throw badPath();
      }
      if (i >= t.length()) {
        break;
      }
      i++;
    }
    if (segments.isEmpty() || !ROOTS.contains(segments.getFirst())) {
      throw new IllegalArgumentException("A Cloud Logging field starts with a field of a log entry, like severity, "
          + "resource.type, resource.labels.namespace_name, labels.\"k8s-pod/app\" or jsonPayload.level.");
    }
    return new FieldPath(segments);
  }

  private static String quote(String segment) {
    return "\"" + segment.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
  }

  private static IllegalArgumentException badPath() {
    return new IllegalArgumentException("Write a Cloud Logging field as names separated by dots, quoting a name that "
        + "isn't letters, digits and underscores: resource.labels.namespace_name, labels.\"k8s-pod/app\", at most "
        + MAX_SEGMENTS + " names.");
  }

  private static IllegalArgumentException invalid(String what) {
    return new IllegalArgumentException("The Cloud Logging filter has an unclosed or unmatched " + what + ".");
  }
}
