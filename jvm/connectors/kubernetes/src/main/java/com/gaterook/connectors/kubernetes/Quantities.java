package com.gaterook.connectors.kubernetes;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resource quantities as the API writes them ({@code 250m}, {@code 1.5}, {@code 128Mi}, {@code 2e3},
 * {@code 1500000n}): a decimal number with a binary suffix ({@code Ki} … {@code Ei}), a decimal one ({@code n},
 * {@code u}, {@code m}, {@code k}, {@code M} … {@code E}) or an exponent. CPU is read in millicores and memory in
 * bytes, both rounded up, as {@code Quantity.MilliValue()} and {@code Value()} round them for kubectl.
 */
final class Quantities {

  private static final Pattern QUANTITY = Pattern.compile(
      "([+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+))(Ki|Mi|Gi|Ti|Pi|Ei|[numkMGTPE]|[eE][+-]?[0-9]{1,3})?");

  private Quantities() {}

  /** The value of a quantity, or {@code null} when the text isn't one. */
  static BigDecimal parse(String text) {
    if (text == null) {
      return null;
    }
    Matcher m = QUANTITY.matcher(text.strip());
    if (!m.matches()) {
      return null;
    }
    BigDecimal n = new BigDecimal(m.group(1));
    String suffix = m.group(2);
    if (suffix == null) {
      return n;
    }
    return switch (suffix) {
      case "Ki" -> n.multiply(BigDecimal.valueOf(1L << 10));
      case "Mi" -> n.multiply(BigDecimal.valueOf(1L << 20));
      case "Gi" -> n.multiply(BigDecimal.valueOf(1L << 30));
      case "Ti" -> n.multiply(BigDecimal.valueOf(1L << 40));
      case "Pi" -> n.multiply(BigDecimal.valueOf(1L << 50));
      case "Ei" -> n.multiply(BigDecimal.valueOf(1L << 60));
      case "n" -> n.movePointLeft(9);
      case "u" -> n.movePointLeft(6);
      case "m" -> n.movePointLeft(3);
      case "k" -> n.movePointRight(3);
      case "M" -> n.movePointRight(6);
      case "G" -> n.movePointRight(9);
      case "T" -> n.movePointRight(12);
      case "P" -> n.movePointRight(15);
      case "E" -> n.movePointRight(18);
      default -> n.scaleByPowerOfTen(Integer.parseInt(suffix.substring(1)));
    };
  }

  /** Millicores of a CPU quantity, rounded up; {@code null} when it isn't one or doesn't fit. */
  static Long millicores(String text) {
    BigDecimal q = parse(text);
    return q == null ? null : ceil(q.movePointRight(3));
  }

  /** Bytes of a memory quantity, rounded up; {@code null} when it isn't one or doesn't fit. */
  static Long bytes(String text) {
    BigDecimal q = parse(text);
    return q == null ? null : ceil(q);
  }

  private static Long ceil(BigDecimal v) {
    try {
      return v.setScale(0, RoundingMode.CEILING).longValueExact();
    } catch (ArithmeticException e) {
      return null;
    }
  }

  /** {@code 250m}, as kubectl top writes CPU. */
  static String cpu(Long millicores) {
    return millicores == null ? "<unknown>" : millicores + "m";
  }

  /** {@code 128Mi}, as kubectl top writes memory: whole mebibytes, rounded down. */
  static String memory(Long bytes) {
    return bytes == null ? "<unknown>" : (bytes >> 20) + "Mi";
  }
}
