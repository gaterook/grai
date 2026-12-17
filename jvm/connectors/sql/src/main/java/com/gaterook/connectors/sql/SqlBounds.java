package com.gaterook.connectors.sql;

import java.io.IOException;
import java.io.Reader;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import tools.jackson.core.util.DefaultIndenter;
import tools.jackson.core.util.DefaultPrettyPrinter;
import tools.jackson.core.util.Separators;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;

/**
 * Text that the database wrote, a plan or the source of an object, cut to the call's limits as a query's rows are:
 * every line to {@code maxCellChars} ({@link ResultReader#text}), and all lines together to a share of
 * {@code maxResponseBytes}, counted as the agent gets them (UTF-8 inside JSON strings). A long value is read from the
 * driver only as far as it can be shown.
 */
final class SqlBounds {

  static final JsonMapper JSON = JsonMapper.builder().build();
  /** The most characters of one plan or definition taken from the driver, whatever the limits say. */
  static final int MAX_READ_CHARS = 4 * 1024 * 1024;

  private SqlBounds() {}

  /** Text and whether it was cut. */
  record Text(String text, boolean cut) {}

  /** Lines and whether some were left out or cut. */
  record Lines(List<String> lines, boolean truncated) {

    String joined() {
      return String.join("\n", lines);
    }
  }

  /** At most {@code maxChars} characters of a column, read through its stream where the driver has one. */
  static Text read(ResultSet rs, int column, int maxChars) throws SQLException {
    Reader stream;
    try {
      stream = rs.getCharacterStream(column);
    } catch (SQLException | RuntimeException e) {
      stream = null;
    }
    if (stream == null) {
      String s = rs.getString(column);
      if (s == null) {
        return null;
      }
      return s.length() <= maxChars ? new Text(s, false) : new Text(cutAt(s, maxChars), true);
    }
    try (Reader reader = stream) {
      StringBuilder out = new StringBuilder();
      char[] buffer = new char[8_192];
      while (out.length() <= maxChars) {
        int n = reader.read(buffer, 0, Math.min(buffer.length, maxChars + 1 - out.length()));
        if (n < 0) {
          break;
        }
        out.append(buffer, 0, n);
      }
      if (out.length() > maxChars) {
        return new Text(cutAt(out.toString(), maxChars), true);
      }
      return new Text(out.toString(), false);
    } catch (IOException e) {
      throw new SQLException(e);
    }
  }

  /** The first {@code max} characters, never inside a surrogate pair. */
  static String cutAt(String s, int max) {
    if (s.length() <= max) {
      return s;
    }
    int end = max;
    if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) {
      end--;
    }
    return s.substring(0, end);
  }

  /** Lines of a text, whatever its line ends; a trailing line end adds no empty line. */
  static List<String> lines(String text) {
    List<String> out = new ArrayList<>();
    if (text == null || text.isEmpty()) {
      return out;
    }
    int start = 0;
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '\n' || c == '\r') {
        out.add(text.substring(start, i));
        if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
          i++;
        }
        start = i + 1;
      }
    }
    if (start < text.length()) {
      out.add(text.substring(start));
    }
    return out;
  }

  /**
   * The lines that fit: each cut to {@code maxCellChars} with how much was left out, and no more of them than
   * {@code budgetBytes} hold as JSON strings of an array.
   */
  static Lines bound(List<String> lines, int maxCellChars, long budgetBytes) {
    List<String> out = new ArrayList<>();
    boolean truncated = false;
    long used = 2;
    for (String line : lines) {
      String cell = cell(line, maxCellChars);
      truncated |= !cell.equals(line);
      long cost = jsonBytes(cell) + 1;
      if (used + cost > budgetBytes) {
        truncated = true;
        break;
      }
      used += cost;
      out.add(cell);
    }
    return new Lines(List.copyOf(out), truncated);
  }

  /** A value cut as a query's cell is ({@link ResultReader#text}). */
  static String cell(String value, int maxCellChars) {
    return ResultReader.text(value, Math.max(1, maxCellChars)).asString();
  }

  /** The bytes of {@code s} as a JSON string: UTF-8, quotes and escapes. */
  static long jsonBytes(String s) {
    long n = 2;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '"' || c == '\\') {
        n += 2;
      } else if (c < 0x20) {
        n += 6;
      } else if (c < 0x80) {
        n += 1;
      } else if (c < 0x800) {
        n += 2;
      } else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        n += 4;
        i++;
      } else {
        n += 3;
      }
    }
    return n;
  }

  /** The bytes of a JSON tree as the agent gets it. */
  static long jsonBytes(JsonNode node) {
    return JSON.writeValueAsBytes(node).length;
  }

  /** JSON as PostgreSQL writes its plans: an entry or an element a line, two spaces a level. */
  static String pretty(JsonNode node) {
    DefaultIndenter lines = new DefaultIndenter("  ", "\n");
    DefaultPrettyPrinter printer = new DefaultPrettyPrinter(Separators.createDefaultInstance()
        .withObjectNameValueSpacing(Separators.Spacing.AFTER)).withArrayIndenter(lines).withObjectIndenter(lines);
    return JSON.writer().with(printer).writeValueAsString(node);
  }

  /**
   * What {@code limits} leave for one text the answer carries twice, in its structured content and in its text:
   * half of the response limit after what else the answer holds, and never less than a few lines.
   */
  static long share(long maxResponseBytes, long otherBytes) {
    return Math.max(2_048, (Math.max(8_192, maxResponseBytes) - otherBytes - 2_048) / 2);
  }

  /** A number as JSON: an integer where it is whole and exact, else a decimal; {@code null} stays null. */
  static JsonNode number(Double value) {
    JsonNodeFactory f = JsonNodeFactory.instance;
    if (value == null || value.isNaN() || value.isInfinite()) {
      return f.nullNode();
    }
    double v = value;
    if (v == Math.rint(v) && Math.abs(v) <= ResultReader.MAX_SAFE_INTEGER) {
      return f.numberNode((long) v);
    }
    return f.numberNode(v);
  }

  /** A number for the text an agent reads: {@code 1,204}, {@code 0.55}. */
  static String format(Double value) {
    if (value == null) {
      return "?";
    }
    double v = value;
    if (v == Math.rint(v) && Math.abs(v) < 1e15) {
      return String.format(java.util.Locale.US, "%,d", (long) v);
    }
    return String.format(java.util.Locale.US, "%,.2f", v);
  }
}
