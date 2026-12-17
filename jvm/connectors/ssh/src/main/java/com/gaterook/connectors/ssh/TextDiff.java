package com.gaterook.connectors.ssh;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The unified diff of a file write ({@code ssh_write_file}): GNU {@code diff -u}'s hunks, three lines of context,
 * changes closer than seven lines in one hunk, a range of one line written without its count, an empty range by the
 * line before it, and {@code \ No newline at end of file} after a last line without one. A new file is a diff against
 * {@code /dev/null}.
 *
 * <p>Lines are compared with Myers' algorithm after the common head and tail are set aside. Its trace grows with the
 * square of the edits, so past {@link #MAX_EDITS} the middle that differs is shown as removed and added in one block:
 * still the exact change, only not the shortest one.
 */
final class TextDiff {

  static final int CONTEXT = 3;

  /** Edits Myers' search tries before it shows the rest as one block (a trace of about 4 MB). */
  static final int MAX_EDITS = 1000;

  /**
   * @param lines   the diff with its {@code ---}/{@code +++} header, empty when nothing changes
   * @param added   lines added
   * @param removed lines removed
   */
  record Result(List<String> lines, int added, int removed) {

    boolean changed() {
      return !lines.isEmpty();
    }

    String text() {
      return lines.isEmpty() ? "" : String.join("\n", lines) + "\n";
    }
  }

  /** One line of a file; {@code last} without a newline after it. */
  private record Line(String text, boolean noNewline) {}

  private TextDiff() {}

  /**
   * @param before the file now, or {@code null} when it doesn't exist
   * @param after  the file after the write
   * @param path   the file's path for the header
   */
  static Result of(String path, String before, String after) {
    List<Line> a = before == null ? List.of() : lines(before);
    List<Line> b = lines(after);
    List<int[]> deltas = deltas(a, b);
    if (deltas.isEmpty()) {
      return new Result(List.of(), 0, 0);
    }
    List<String> out = new ArrayList<>();
    out.add("--- " + (before == null ? "/dev/null" : path + " (now)"));
    out.add("+++ " + path + " (after the write)");
    int added = 0;
    int removed = 0;
    int i = 0;
    while (i < deltas.size()) {
      int j = i;
      while (j + 1 < deltas.size() && deltas.get(j + 1)[0] - end(deltas.get(j)) < 2 * CONTEXT + 1) {
        j++;
      }
      int[] first = deltas.get(i);
      int[] last = deltas.get(j);
      int srcStart = Math.max(0, first[0] - CONTEXT);
      int srcEnd = Math.min(a.size(), end(last) + CONTEXT);
      int tgtStart = first[2] - (first[0] - srcStart);
      int tgtEnd = last[2] + last[3] + (srcEnd - end(last));
      out.add("@@ -" + range(srcStart, srcEnd - srcStart) + " +" + range(tgtStart, tgtEnd - tgtStart) + " @@");
      int cursor = srcStart;
      for (int k = i; k <= j; k++) {
        int[] d = deltas.get(k);
        for (; cursor < d[0]; cursor++) {
          emit(out, ' ', a.get(cursor));
        }
        for (int x = d[0]; x < d[0] + d[1]; x++) {
          emit(out, '-', a.get(x));
          removed++;
        }
        for (int y = d[2]; y < d[2] + d[3]; y++) {
          emit(out, '+', b.get(y));
          added++;
        }
        cursor = end(d);
      }
      for (; cursor < srcEnd; cursor++) {
        emit(out, ' ', a.get(cursor));
      }
      i = j + 1;
    }
    return new Result(List.copyOf(out), added, removed);
  }

  private static void emit(List<String> out, char mark, Line line) {
    out.add(mark + line.text());
    if (line.noNewline()) {
      out.add("\\ No newline at end of file");
    }
  }

  /** The lines of {@code text}; the last one is marked when the text doesn't end with a newline. */
  private static List<Line> lines(String text) {
    if (text.isEmpty()) {
      return List.of();
    }
    String[] parts = text.split("\n", -1);
    boolean newlineAtEnd = text.endsWith("\n");
    int n = newlineAtEnd ? parts.length - 1 : parts.length;
    List<Line> out = new ArrayList<>(n);
    for (int k = 0; k < n; k++) {
      out.add(new Line(parts[k], k == n - 1 && !newlineAtEnd));
    }
    return out;
  }

  private static int end(int[] d) {
    return d[0] + d[1];
  }

  /** GNU's range: {@code start,count}, {@code start} alone for one line, the line before for none. */
  private static String range(int start0, int count) {
    if (count == 0) {
      return start0 + ",0";
    }
    return count == 1 ? String.valueOf(start0 + 1) : (start0 + 1) + "," + count;
  }

  /**
   * The changes from {@code a} to {@code b} as {@code [source position, source count, target position, target
   * count]}, in order and apart from each other.
   */
  private static List<int[]> deltas(List<Line> a, List<Line> b) {
    int head = 0;
    while (head < a.size() && head < b.size() && a.get(head).equals(b.get(head))) {
      head++;
    }
    int tail = 0;
    while (tail < a.size() - head && tail < b.size() - head
        && a.get(a.size() - 1 - tail).equals(b.get(b.size() - 1 - tail))) {
      tail++;
    }
    List<Line> x = a.subList(head, a.size() - tail);
    List<Line> y = b.subList(head, b.size() - tail);
    if (x.isEmpty() && y.isEmpty()) {
      return List.of();
    }
    boolean[] removed = new boolean[x.size()];
    boolean[] added = new boolean[y.size()];
    if (x.isEmpty() || y.isEmpty() || !myers(x, y, removed, added)) {
      Arrays.fill(removed, true);
      Arrays.fill(added, true);
    }
    List<int[]> deltas = new ArrayList<>();
    int i = 0;
    int j = 0;
    while (i < x.size() || j < y.size()) {
      if (i < x.size() && j < y.size() && !removed[i] && !added[j]) {
        i++;
        j++;
        continue;
      }
      int si = i;
      int sj = j;
      while (i < x.size() && removed[i]) {
        i++;
      }
      while (j < y.size() && added[j]) {
        j++;
      }
      deltas.add(new int[] {head + si, i - si, head + sj, j - sj});
    }
    return deltas;
  }

  /**
   * Myers' greedy search for the shortest edit script, marking the lines of {@code x} it removes and of {@code y} it
   * adds; {@code false} when it needs more than {@link #MAX_EDITS} edits.
   */
  private static boolean myers(List<Line> x, List<Line> y, boolean[] removed, boolean[] added) {
    int n = x.size();
    int m = y.size();
    int max = Math.min(n + m, MAX_EDITS);
    int offset = max + 1;
    int[] v = new int[2 * max + 3];
    List<int[]> trace = new ArrayList<>();
    int found = -1;
    search:
    for (int d = 0; d <= max; d++) {
      trace.add(Arrays.copyOfRange(v, offset - d - 1, offset + d + 2));
      for (int k = -d; k <= d; k += 2) {
        int px;
        if (k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1])) {
          px = v[offset + k + 1];
        } else {
          px = v[offset + k - 1] + 1;
        }
        int py = px - k;
        while (px < n && py < m && x.get(px).equals(y.get(py))) {
          px++;
          py++;
        }
        v[offset + k] = px;
        if (px >= n && py >= m) {
          found = d;
          break search;
        }
      }
    }
    if (found < 0) {
      return false;
    }
    int px = n;
    int py = m;
    for (int d = found; d > 0; d--) {
      int[] prev = trace.get(d);
      int base = d + 1; // index of k = 0 in the copy taken before step d
      int k = px - py;
      int prevK;
      if (k == -d || (k != d && prev[base + k - 1] < prev[base + k + 1])) {
        prevK = k + 1;
      } else {
        prevK = k - 1;
      }
      int prevX = prev[base + prevK];
      int prevY = prevX - prevK;
      while (px > prevX && py > prevY) {
        px--;
        py--;
      }
      if (prevK == k + 1) {
        added[prevY] = true; // down: a line of y
      } else {
        removed[prevX] = true; // right: a line of x
      }
      px = prevX;
      py = prevY;
    }
    return true;
  }
}
