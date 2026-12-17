package com.gaterook.connectors.prometheus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** A new silence as GateRook checks it: its window, the policy's bounds and required matchers, and its exact body. */
class SilenceRequestTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final Instant NOW = Instant.parse("2026-11-22T10:00:00Z");
  private static final String MATCHERS = "\"matchers\": [{\"name\": \"alertname\", \"value\": \"HighLatency\"}]";

  private static SilenceRequest parse(String rest) throws Plan.Refusal {
    return SilenceRequest.parse(JSON.readTree("{" + MATCHERS + ", \"comment\": \"Deploying the fix\"" + (rest.isEmpty()
        ? "" : ", " + rest) + "}"));
  }

  private static PolicyView policy(String section) {
    return new PolicyView(Env.DEV, "dev.alertmanager", (ObjectNode) JSON.readTree(section), TestCtx.dev());
  }

  private static ConnectionConfig cfg(String name) {
    return new ConnectionConfig("conn-am", name, "alertmanager", Env.DEV, 1, JSON.readTree(
        "{\"url\": \"https://alertmanager.example.com\"}"), Set.of(), null);
  }

  private static Plan.Refusal refusal(ThrowingRunnable r) {
    try {
      r.run();
    } catch (Plan.Refusal e) {
      return e;
    } catch (Exception e) {
      throw new AssertionError(e);
    }
    throw new AssertionError("not refused");
  }

  @FunctionalInterface
  private interface ThrowingRunnable {
    void run() throws Exception;
  }

  // ── The window ────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aDurationStartsNowAndAnEndOrAStartIsTakenAsGiven() throws Exception {
    SilenceRequest.Window w = parse("\"duration\": \"2h\"").window(NOW);
    assertThat(w.start()).isEqualTo(NOW);
    assertThat(w.end()).isEqualTo(NOW.plus(Duration.ofHours(2)));
    assertThat(parse("\"duration\": \"1h30m\"").window(NOW).length()).isEqualTo(Duration.ofMinutes(90));
    SilenceRequest.Window ends = parse("\"endsAt\": \"2026-11-22T13:30:00+02:00\"").window(NOW);
    assertThat(ends.start()).isEqualTo(NOW);
    assertThat(ends.end()).isEqualTo(Instant.parse("2026-11-22T11:30:00Z"));
    SilenceRequest.Window later = parse("\"startsAt\": \"2026-11-23T08:00:00Z\", \"duration\": \"30m\"").window(NOW);
    assertThat(later.start()).isEqualTo(Instant.parse("2026-11-23T08:00:00Z"));
    assertThat(later.end()).isEqualTo(Instant.parse("2026-11-23T08:30:00Z"));
    assertThat(parse("\"startsAt\": \"now\", \"duration\": \"1m\"").window(NOW).start()).isEqualTo(NOW);
  }

  @Test
  void aWindowThatIsntOneIsRefused() {
    record Case(String args, String rule, String says) {}
    for (Case c : List.of(
        new Case("", "time", "Give duration"),
        new Case("\"duration\": \"2h\", \"endsAt\": \"2026-11-22T12:00:00Z\"", "time", "not both"),
        new Case("\"duration\": \"7200\"", "time", "Can't read the duration"),
        new Case("\"duration\": \"two hours\"", "time", "Can't read the duration"),
        new Case("\"duration\": \"0s\"", "time", "Can't read the duration"),
        new Case("\"duration\": \"30s\"", "time", "at least a minute"),
        new Case("\"duration\": \"8d\"", SilenceRequest.TOO_LONG, "at most 7 days"),
        new Case("\"duration\": \"1w1m\"", SilenceRequest.TOO_LONG, "at most 7 days"),
        new Case("\"endsAt\": \"2026-11-22T09:00:00Z\"", "time", "isn't after now"),
        new Case("\"endsAt\": \"2026-11-22T12:00:00\"", "time", "Can't read endsAt"),
        new Case("\"endsAt\": \"-1h\"", "time", "Can't read endsAt"),
        new Case("\"startsAt\": \"2026-11-22T12:00:00Z\", \"endsAt\": \"2026-11-22T11:00:00Z\"", "time",
            "must be before endsAt"),
        new Case("\"startsAt\": \"2026-12-01T00:00:00Z\", \"duration\": \"1h\"", "time", "more than 7 days ahead"),
        new Case("\"startsAt\": \"tomorrow\", \"duration\": \"1h\"", "time", "Can't read startsAt"))) {
      Plan.Refusal r = refusal(() -> parse(c.args()).window(NOW));
      assertThat(r.rule).as(c.args()).isEqualTo(c.rule());
      assertThat(r.getMessage() + " " + r.hint).as(c.args()).contains(c.says());
    }
  }

  @Test
  void theCallHasOnlyItsOwnArgumentsACommentAndAShortNote() {
    for (String bad : List.of(
        "{" + MATCHERS + ", \"duration\": \"1h\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"  \"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"a\\u001b[2Jb\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"" + "x".repeat(SilenceRequest.MAX_COMMENT + 1) + "\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"c\", \"createdBy\": \"the agent\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"c\", \"id\": "
            + "\"5f3c7a1e-2b4d-4c6e-8f10-9a2b3c4d5e6f\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"c\", \"note\": \"" + "n".repeat(501) + "\"}",
        "{" + MATCHERS + ", \"duration\": \"1h\", \"comment\": \"c\", \"note\": 5}",
        "{" + MATCHERS + ", \"duration\": 3600, \"comment\": \"c\"}")) {
      assertThat(refusal(() -> SilenceRequest.parse(JSON.readTree(bad))).rule).as(bad).isIn("bad-argument", "time");
    }
  }

  // ── The policy ────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theLongestSilenceIs24HoursUnlessThePolicySaysLessOrMoreUpToAWeek() throws Exception {
    SilenceRequest day = parse("\"duration\": \"24h\"");
    day.policy(policy("{}"), day.window(NOW));
    day.policy(null, day.window(NOW));
    SilenceRequest more = parse("\"duration\": \"24h1m\"");
    Plan.Refusal r = refusal(() -> more.policy(policy("{}"), more.window(NOW)));
    assertThat(r.rule).isEqualTo(SilenceRequest.TOO_LONG);
    assertThat(r.getMessage()).contains("at most 24 h");
    assertThat(r.hint).contains("Ask for 24 h or less");

    SilenceRequest five = parse("\"duration\": \"5h\"");
    assertThat(refusal(() -> five.policy(policy("{\"maxSilenceHours\": 4}"), five.window(NOW))).rule)
        .isEqualTo(SilenceRequest.TOO_LONG);
    SilenceRequest four = parse("\"duration\": \"4h\"");
    four.policy(policy("{\"maxSilenceHours\": 4}"), four.window(NOW));
    SilenceRequest week = parse("\"duration\": \"168h\"");
    week.policy(policy("{\"maxSilenceHours\": 168}"), week.window(NOW));
    // A policy can't raise the bound past a week, nor lower it below an hour.
    assertThat(SilenceRequest.maxHours(policy("{\"maxSilenceHours\": 100000}"))).isEqualTo(168);
    assertThat(SilenceRequest.maxHours(policy("{\"maxSilenceHours\": 0}"))).isEqualTo(1);
    assertThat(SilenceRequest.maxHours(null)).isEqualTo(24);
    // The length counts from the start, wherever it is.
    SilenceRequest later = parse("\"startsAt\": \"2026-11-23T00:00:00Z\", \"endsAt\": \"2026-11-23T06:00:00Z\"");
    assertThat(refusal(() -> later.policy(policy("{\"maxSilenceHours\": 5}"), later.window(NOW))).rule)
        .isEqualTo(SilenceRequest.TOO_LONG);
  }

  @Test
  void aSilenceHoldsEveryRequiredMatcherExactlyAsThePolicyWritesIt() throws Exception {
    PolicyView dev = policy("{\"requiredMatchers\": [\"env=\\\"dev\\\"\", \"team=~\\\"a|b\\\"\"]}");
    SilenceRequest without = parse("\"duration\": \"1h\"");
    Plan.Refusal r = refusal(() -> without.policy(dev, without.window(NOW)));
    assertThat(r.rule).isEqualTo(SilenceRequest.REQUIRED);
    assertThat(r.getMessage()).contains("env=\"dev\"");
    assertThat(r.hint).contains("{\"name\":\"env\",\"value\":\"dev\",\"isRegex\":false,\"isEqual\":true}");

    String both = "\"matchers\": [{\"name\": \"alertname\", \"value\": \"HighLatency\"}, {\"name\": \"env\", "
        + "\"value\": \"dev\"}, {\"name\": \"team\", \"value\": \"a|b\", \"isRegex\": true}]";
    SilenceRequest ok = SilenceRequest.parse(JSON.readTree("{" + both + ", \"duration\": \"1h\", \"comment\": "
        + "\"c\"}"));
    ok.policy(dev, ok.window(NOW));
    // Not exactly as written: a regex where an equality is required, or another value.
    String near = "\"matchers\": [{\"name\": \"alertname\", \"value\": \"HighLatency\"}, {\"name\": \"env\", "
        + "\"value\": \"dev\", \"isRegex\": true}, {\"name\": \"team\", \"value\": \"a|b\", \"isRegex\": true}]";
    SilenceRequest regex = SilenceRequest.parse(JSON.readTree("{" + near + ", \"duration\": \"1h\", \"comment\": "
        + "\"c\"}"));
    assertThat(refusal(() -> regex.policy(dev, regex.window(NOW))).rule).isEqualTo(SilenceRequest.REQUIRED);
    // A policy entry nobody can read fails closed.
    SilenceRequest any = parse("\"duration\": \"1h\"");
    assertThat(refusal(() -> any.policy(policy("{\"requiredMatchers\": [\"env=dev\"]}"), any.window(NOW))).rule)
        .isEqualTo("bad-policy");
  }

  // ── The body ──────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theBodyIsTheMatchersTheWindowGateRooksCreatorAndTheCommentNothingElse() throws Exception {
    SilenceRequest req = SilenceRequest.parse(JSON.readTree("{\"matchers\": [{\"name\": \"alertname\", \"value\": "
        + "\"HighLatency\"}, {\"name\": \"env\", \"value\": \"prod\", \"isEqual\": false}], \"duration\": \"2h\", "
        + "\"comment\": \"Deploying the fix\", \"note\": \"Please approve, the pager is loud\"}"));
    JsonNode body = req.body(req.window(NOW), SilenceRequest.createdBy(cfg("dev-am")));
    assertThat(body).hasToString("{\"matchers\":[{\"name\":\"alertname\",\"value\":\"HighLatency\",\"isRegex\":false,"
        + "\"isEqual\":true},{\"name\":\"env\",\"value\":\"prod\",\"isRegex\":false,\"isEqual\":false}],"
        + "\"startsAt\":\"2026-11-22T10:00:00Z\",\"endsAt\":\"2026-11-22T12:00:00Z\",\"createdBy\":\"GateRook "
        + "(dev-am)\",\"comment\":\"Deploying the fix\"}");
    assertThat(body.toString()).doesNotContain("pager is loud");
  }

  @Test
  void createdByNamesTheConnectionAndNothingTheAgentWrote() {
    assertThat(SilenceRequest.createdBy(cfg("prod-alertmanager"))).isEqualTo("GateRook (prod-alertmanager)");
    assertThat(SilenceRequest.createdBy(cfg("a\u001b[31mb"))).isEqualTo("GateRook (a\\e[31mb)");
    assertThat(SilenceRequest.createdBy(cfg("x".repeat(300)))).hasSize("GateRook ()".length() + 100);
    assertThat(SilenceRequest.createdBy(cfg(" "))).isEqualTo("GateRook (conn-am)");
  }
}
