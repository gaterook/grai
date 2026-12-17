package com.gaterook.connectors.logs;

import java.util.ArrayList;
import java.util.List;

/**
 * What a backend found for {@code logs_fields} or {@code logs_field_values}, before the answer cuts it to the call's
 * limits ({@link DiscoveryResults}): names or values as the backend wrote them, untrusted until the answer sanitizes
 * them.
 *
 * @param items       names (or values) in the backend's order of relevance: most frequent first where it counts them
 * @param more        the backend holds more than it returned: its own page or limit stopped the listing
 * @param partial     {@code "partial"} (the backend stopped before it finished) or {@code "timeout"} (the deadline cut
 *                    the requests), or {@code null}
 * @param unsupported why this backend can't answer the call (the answer says "not supported by"), or {@code null}
 * @param timed       whether the call's range decided what was read; the answer shows it only then
 * @param sampled     the entries a sample read (Cloud Logging), or 0 when the backend answered from all of the range
 * @param notes       what the agent should know about where the items come from
 */
record Discovered(List<Item> items, boolean more, String partial, String unsupported, boolean timed, int sampled,
    Page.Stats stats, List<String> notes) {

  Discovered {
    items = List.copyOf(items);
    notes = List.copyOf(notes);
  }

  /**
   * One name or value.
   *
   * @param kind         {@code label}, {@code logGroup}, {@code field}, {@code log}, {@code resourceType},
   *                     {@code table}, {@code column} or {@code value}
   * @param type         the field's or column's type where the backend says it, else {@code null}
   * @param percent      the share of events that have the field (CloudWatch Logs), else {@code null}
   * @param count        events, rows, documents or sampled entries with the name or value, else {@code null}
   * @param aggregatable whether a search engine can count the field's values, else {@code null}
   */
  record Item(String name, String kind, String type, Double percent, Long count, Boolean aggregatable) {

    static Item of(String name, String kind) {
      return new Item(name, kind, null, null, null, null);
    }

    static Item counted(String name, String kind, long count) {
      return new Item(name, kind, null, null, count, null);
    }

    static Item typed(String name, String kind, String type) {
      return new Item(name, kind, type, null, null, null);
    }
  }

  /** An answer from the whole of what the backend holds. */
  static Discovered of(List<Item> items, boolean more, boolean timed, Page.Stats stats, List<String> notes) {
    return new Discovered(items, more, null, null, timed, 0, stats, notes);
  }

  /** This backend can't answer the call: the answer says so instead of guessing. */
  static Discovered unsupported(String reason) {
    return new Discovered(List.of(), false, null, reason, false, 0, Page.Stats.NONE, List.of());
  }

  Discovered withPartial(String reason) {
    return new Discovered(items, more, reason, unsupported, timed, sampled, stats, notes);
  }

  Discovered withSample(int entries) {
    return new Discovered(items, more, partial, unsupported, timed, entries, stats, notes);
  }

  /** {@code notes} with one more. */
  static List<String> plus(List<String> notes, String note) {
    List<String> out = new ArrayList<>(notes);
    out.add(note);
    return out;
  }
}
