package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connectors.support.OutputSanitizer;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code alertmanager_create_silence} as the silence it becomes, checked without I/O: its matchers
 * ({@link Matchers}), its window and its comment, and the exact body GateRook posts. {@code createdBy} is GateRook's:
 * it names the connection, and no argument sets it. The agent's {@code note} is for the approver and never enters the
 * body.
 *
 * <p>The window: {@code startsAt} (now when left out) and {@code duration} or {@code endsAt}; at least a minute, at
 * most {@link #HARD_MAX} whatever the policy says, and at most the policy's {@code maxSilenceHours} (24 h by default).
 * A start may be up to {@link #MAX_LEAD} ahead and is never in the past when the request is prepared; once approved, a
 * start that has passed is Alertmanager's to move to the moment it receives the silence, which only shortens it.
 */
final class SilenceRequest {

  /** The shortest silence. */
  static final Duration MIN = Duration.ofMinutes(1);
  /** The longest silence whatever the policy says: the policy's own maximum. */
  static final Duration HARD_MAX = Duration.ofDays(7);
  /** The policy's longest silence when it says nothing. */
  static final int DEFAULT_MAX_HOURS = 24;
  /** How far ahead a silence may start. */
  static final Duration MAX_LEAD = Duration.ofDays(7);
  static final int MAX_COMMENT = 1_000;
  static final String TOO_LONG = "silence-too-long";
  static final String REQUIRED = "silence-required-matchers";
  static final Set<String> ARGS = Set.of("connection", "matchers", "duration", "endsAt", "startsAt", "comment",
      "note");
  private static final Pattern SECONDS = Pattern.compile("\\d+(\\.\\d+)?");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  final List<Matchers.Matcher> matchers;
  /** {@code startsAt} as given, or {@code null}: now. */
  final String startsAt;
  /** {@code endsAt} as given, or {@code null}: the start plus {@link #duration}. */
  final String endsAt;
  /** {@code duration}, or {@code null} when {@link #endsAt} is given. */
  final Duration duration;
  final String comment;

  private SilenceRequest(List<Matchers.Matcher> matchers, String startsAt, String endsAt, Duration duration,
      String comment) {
    this.matchers = List.copyOf(matchers);
    this.startsAt = startsAt;
    this.endsAt = endsAt;
    this.duration = duration;
    this.comment = comment;
  }

  /** When the silence starts and ends. */
  record Window(Instant start, Instant end) {

    Duration length() {
      return Duration.between(start, end);
    }
  }

  /**
   * The call's arguments, checked: known arguments only, the matchers (and that they can't hide every alert), one of
   * {@code duration} and {@code endsAt}, a comment.
   */
  static SilenceRequest parse(JsonNode args) throws Plan.Refusal {
    if (args == null || !args.isObject()) {
      throw bad("The call has no arguments: matchers, duration or endsAt, and comment.");
    }
    for (String name : args.propertyNames()) {
      if (!ARGS.contains(name)) {
        throw bad(AlertmanagerTools.CREATE_SILENCE + " takes no argument " + Matchers.abbreviate(name) + ".");
      }
    }
    note(args);
    List<Matchers.Matcher> matchers = Matchers.silence(args);
    Matchers.selective(matchers);
    String startsAt = text(args, "startsAt");
    String endsAt = text(args, "endsAt");
    String asked = text(args, "duration");
    if ((endsAt == null) == (asked == null)) {
      throw new Plan.Refusal("time", endsAt == null ? "Give duration, such as 2h, or endsAt." : "Give duration or "
          + "endsAt, not both.", null);
    }
    Duration duration = null;
    if (asked != null) {
      duration = SECONDS.matcher(asked).matches() ? null : Durations.parse(asked);
      if (duration == null) {
        throw new Plan.Refusal("time", "Can't read the duration \"" + Matchers.abbreviate(asked) + "\".", "Give a "
            + "duration with its unit, such as 30m, 2h or 1h30m.");
      }
    }
    JsonNode c = args.get("comment");
    if (c == null || !c.isString() || c.asString().isBlank()) {
      throw bad("Give comment: why alerts are silenced, which Alertmanager shows with the silence.");
    }
    if (c.asString().length() > MAX_COMMENT || !OutputSanitizer.isClean(c.asString())) {
      throw bad("comment is at most " + MAX_COMMENT + " characters, without control or invisible characters.");
    }
    return new SilenceRequest(matchers, startsAt, endsAt, duration, c.asString());
  }

  /** The agent's note to the approver: text of at most 500 characters. The core shows it; nothing else reads it. */
  static void note(JsonNode args) throws Plan.Refusal {
    JsonNode n = args.get("note");
    if (n != null && !n.isNull() && (!n.isString() || n.asString().length() > 500
        || !OutputSanitizer.isClean(n.asString()))) {
      throw bad("note is text of at most 500 characters, without control or invisible characters.");
    }
  }

  /**
   * The window against {@code now}: it ends after now, starts before it ends, lasts between a minute and
   * {@link #HARD_MAX}, and starts at most {@link #MAX_LEAD} ahead.
   */
  Window window(Instant now) throws Plan.Refusal {
    Instant start = startsAt == null ? now : instant("startsAt", startsAt, now);
    Instant end = endsAt == null ? start.plus(duration) : instant("endsAt", endsAt, now);
    if (!end.isAfter(now)) {
      throw new Plan.Refusal("time", "The silence would end at " + end + ", which isn't after now (" + now + ").",
          "Give a later endsAt, or a duration.");
    }
    if (!start.isBefore(end)) {
      throw new Plan.Refusal("time", "startsAt (" + start + ") must be before endsAt (" + end + ").", null);
    }
    Duration length = Duration.between(start, end);
    if (length.compareTo(MIN) < 0) {
      throw new Plan.Refusal("time", "A silence lasts at least a minute; this one lasts " + Durations.human(length)
          + ".", null);
    }
    if (length.compareTo(HARD_MAX) > 0) {
      throw new Plan.Refusal(TOO_LONG, "The silence would last " + Durations.human(length) + "; GateRook makes "
          + "silences of at most 7 days.", "Ask for a shorter silence.");
    }
    if (start.isAfter(now.plus(MAX_LEAD))) {
      throw new Plan.Refusal("time", "startsAt (" + start + ") is more than 7 days ahead.", "Ask for the silence "
          + "closer to when it is needed.");
    }
    return new Window(start, end);
  }

  /**
   * The environment's policy ({@code policy.schema.json}): the silence lasts at most {@code maxSilenceHours} and
   * holds every matcher of {@code requiredMatchers} exactly as it is written there.
   */
  void policy(PolicyView policy, Window w) throws Plan.Refusal {
    int hours = maxHours(policy);
    if (w.length().compareTo(Duration.ofHours(hours)) > 0) {
      throw new Plan.Refusal(TOO_LONG, "The silence would last " + Durations.human(w.length()) + "; this "
          + "environment's policy allows silences of at most " + hours + " h.", "Ask for " + hours + " h or less, "
          + "and for another silence later if it is still needed.");
    }
    for (String required : policy == null ? List.<String>of() : policy.strings("requiredMatchers")) {
      Matchers.Matcher r = Matchers.parse(required);
      if (r == null) {
        throw new Plan.Refusal("bad-policy", "The policy's required matcher " + Matchers.abbreviate(required)
            + " can't be read, so no silence can be checked against it.", "Ask the person to fix the Alertmanager "
            + "policy in GateRook.");
      }
      if (!matchers.contains(r)) {
        throw new Plan.Refusal(REQUIRED, "This environment's policy requires every silence to include " + r.text()
            + ".", "Add " + r.node() + " to matchers.");
      }
    }
  }

  /** The policy's longest silence in hours: 1 to 168, 24 when it says nothing. */
  static int maxHours(PolicyView policy) {
    int hours = policy == null ? DEFAULT_MAX_HOURS : policy.integer("maxSilenceHours", DEFAULT_MAX_HOURS);
    return (int) Math.max(1, Math.min(HARD_MAX.toHours(), hours));
  }

  /** The exact body of {@code POST /api/v2/silences}: matchers, the window, GateRook's createdBy and the comment. */
  ObjectNode body(Window w, String createdBy) {
    ObjectNode b = F.objectNode();
    ArrayNode ms = b.putArray("matchers");
    matchers.forEach(m -> ms.add(m.node()));
    b.put("startsAt", w.start().toString());
    b.put("endsAt", w.end().toString());
    b.put("createdBy", createdBy);
    b.put("comment", comment);
    return b;
  }

  /** {@code GateRook (<connection>)}: who made the silence, as Alertmanager shows it. No argument changes it. */
  static String createdBy(ConnectionConfig cfg) {
    String name = OutputSanitizer.sanitize(cfg.name() == null || cfg.name().isBlank() ? cfg.id() : cfg.name());
    return "GateRook (" + (name.length() <= 100 ? name : name.substring(0, 99) + "…") + ")";
  }

  /** {@code now}, or ISO 8601 with an offset, to the millisecond. */
  private static Instant instant(String field, String text, Instant now) throws Plan.Refusal {
    if (text.equals("now")) {
      return now;
    }
    try {
      return OffsetDateTime.parse(text).toInstant().truncatedTo(ChronoUnit.MILLIS);
    } catch (DateTimeParseException e) {
      throw new Plan.Refusal("time", "Can't read " + field + " \"" + Matchers.abbreviate(text) + "\".", "Give ISO "
          + "8601 with an offset, such as 2026-11-22T18:00:00Z" + (field.equals("startsAt") ? ", or leave startsAt "
          + "out to start now." : ", or give a duration instead."));
    }
  }

  private static String text(JsonNode args, String field) throws Plan.Refusal {
    JsonNode n = args.get(field);
    if (n == null || n.isNull()) {
      return null;
    }
    if (!n.isString() || n.asString().isBlank() || n.asString().length() > 64) {
      throw bad(field + " is text of at most 64 characters.");
    }
    return n.asString().strip();
  }

  private static Plan.Refusal bad(String message) {
    return new Plan.Refusal("bad-argument", message, null);
  }
}
