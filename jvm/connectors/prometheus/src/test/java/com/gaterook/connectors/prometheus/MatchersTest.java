package com.gaterook.connectors.prometheus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Alertmanager's matchers as GateRook checks them: filters, a silence's matchers, and silences of everything. */
class MatchersTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();

  private static JsonNode args(String json) {
    return JSON.readTree(json);
  }

  private static List<Matchers.Matcher> silence(String matchersJson) throws Plan.Refusal {
    return Matchers.silence(args("{\"matchers\": " + matchersJson + "}"));
  }

  private static Matchers.Matcher eq(String name, String value) {
    return new Matchers.Matcher(name, value, false, true);
  }

  private static Matchers.Matcher re(String name, String value) {
    return new Matchers.Matcher(name, value, true, true);
  }

  // ── Filters of the reads ──────────────────────────────────────────────────────────────────────────────────

  @Test
  void filtersAreANameAnOperatorAndAQuotedValueAndGoAsWritten() throws Exception {
    List<String> ok = List.of("alertname=\"HighLatency\"", "severity=~\"critical|page\"", "env!=\"prod\"",
        "job!~\"api-.*\"", "summary=\"say \\\"hi\\\"\"", "path=\"C:\\\\temp\"", "team=\"\"", "_x=~\"\\\\d+\"",
        "instance=~\"db-[0-9]+:9100\"", "region=\"ÆØÅ 日本\"");
    ObjectNode a = JsonNodeFactory.instance.objectNode();
    ok.forEach(a.putArray("filter")::add);
    assertThat(Matchers.filters(a, "filter")).containsExactlyElementsOf(ok);
    assertThat(Matchers.filters(args("{}"), "filter")).isEmpty();
    assertThat(Matchers.filters(args("{\"filter\": null}"), "filter")).isEmpty();
  }

  @Test
  void aFilterThatIsntOneMatcherIsRefusedWithTheGrammar() {
    for (String bad : List.of("alertname=HighLatency", "=\"x\"", "1abc=\"x\"", "alertname==\"x\"",
        "alertname=\"x", "alertname=\"x\" y", "alertname=\"x\"\"", "service.name=\"x\"", "{alertname=\"x\"}",
        "alertname =\"x\"", "alertname=\"x\ny\"", "alertname=\"\u001b[31mx\"", "alertname=\"x\u202Ey\"",
        "alertname=~\"(\"", "job=~\"(a)\\\\1\"", "job!~\"(?=x)\"", "x=\"" + "a".repeat(Matchers.MAX_FILTER) + "\"")) {
      ObjectNode a = JsonNodeFactory.instance.objectNode();
      a.putArray("filter").add(bad);
      assertThatThrownBy(() -> Matchers.filters(a, "filter")).as(bad).isInstanceOfSatisfying(Plan.Refusal.class,
          r -> assertThat(r.rule).isEqualTo("bad-argument"));
    }
    ObjectNode many = JsonNodeFactory.instance.objectNode();
    var list = many.putArray("filter");
    for (int i = 0; i <= Matchers.MAX_FILTERS; i++) {
      list.add("a=\"" + i + "\"");
    }
    assertThatThrownBy(() -> Matchers.filters(many, "filter")).isInstanceOf(Plan.Refusal.class)
        .hasMessageContaining("at most 20");
    assertThatThrownBy(() -> Matchers.filters(args("{\"filter\": \"a=\\\"b\\\"\"}"), "filter"))
        .isInstanceOf(Plan.Refusal.class);
    assertThatThrownBy(() -> Matchers.filters(args("{\"filter\": [1]}"), "filter")).isInstanceOf(Plan.Refusal.class);
  }

  @Test
  void aMatcherInTextFormParsesAsAlertmanagerReadsItAndQuotesBack() {
    assertThat(Matchers.parse("env=\"dev\"")).isEqualTo(eq("env", "dev"));
    assertThat(Matchers.parse("job=~\"api|web\"")).isEqualTo(re("job", "api|web"));
    assertThat(Matchers.parse("env!=\"prod\"")).isEqualTo(new Matchers.Matcher("env", "prod", false, false));
    assertThat(Matchers.parse("env!~\"prod.*\"")).isEqualTo(new Matchers.Matcher("env", "prod.*", true, false));
    assertThat(Matchers.parse("msg=\"a \\\"b\\\" c\\\\d\"")).isEqualTo(eq("msg", "a \"b\" c\\d"));
    assertThat(Matchers.parse("x=~\"\\d+\"")).isEqualTo(re("x", "\\d+"));
    assertThat(Matchers.parse("env=dev")).isNull();
    assertThat(Matchers.parse(null)).isNull();
    Matchers.Matcher odd = eq("msg", "a\"b\\c");
    assertThat(odd.text()).isEqualTo("msg=\"a\\\"b\\\\c\"");
    assertThat(Matchers.parse(odd.text())).isEqualTo(odd);
    assertThat(new Matchers.Matcher("job", "api.*", true, false).text()).isEqualTo("job!~\"api.*\"");
    assertThat(eq("env", "dev").node()).hasToString("{\"name\":\"env\",\"value\":\"dev\",\"isRegex\":false,"
        + "\"isEqual\":true}");
  }

  // ── A silence's matchers ──────────────────────────────────────────────────────────────────────────────────

  @Test
  void aSilencesMatchersAreObjectsWithTheirDefaultsMadeExplicit() throws Exception {
    assertThat(silence("[{\"name\": \"alertname\", \"value\": \"HighLatency\"}, {\"name\": \"job\", \"value\": "
        + "\"api|web\", \"isRegex\": true}, {\"name\": \"env\", \"value\": \"prod\", \"isEqual\": false}]"))
        .containsExactly(eq("alertname", "HighLatency"), re("job", "api|web"),
            new Matchers.Matcher("env", "prod", false, false));
  }

  @Test
  void aMatcherThatIsntOneIsRefused() {
    for (String bad : List.of("[]", "null", "{}", "[\"alertname=\\\"x\\\"\"]",
        "[{\"value\": \"x\"}]", "[{\"name\": \"\", \"value\": \"x\"}]", "[{\"name\": \"service.name\", \"value\": "
            + "\"x\"}]", "[{\"name\": \"a\"}]", "[{\"name\": \"a\", \"value\": 1}]",
        "[{\"name\": \"a\", \"value\": \"x\", \"isRegex\": \"yes\"}]",
        "[{\"name\": \"a\", \"value\": \"x\", \"isEqual\": 0}]",
        "[{\"name\": \"a\", \"value\": \"x\", \"createdBy\": \"me\"}]",
        "[{\"name\": \"a\", \"value\": \"x\\ny\"}]", "[{\"name\": \"a\", \"value\": \"x\\u200By\"}]",
        "[{\"name\": \"a\", \"value\": \"" + "x".repeat(Matchers.MAX_VALUE + 1) + "\"}]",
        "[{\"name\": \"a\", \"value\": \"(\", \"isRegex\": true}]",
        // Go's RE2, not Java's: no back-references, no look-ahead.
        "[{\"name\": \"a\", \"value\": \"(x)\\\\1\", \"isRegex\": true}]",
        "[{\"name\": \"a\", \"value\": \"x(?=y)\", \"isRegex\": true}]")) {
      assertThatThrownBy(() -> silence(bad)).as(bad).isInstanceOfSatisfying(Plan.Refusal.class,
          r -> assertThat(r.rule).isEqualTo("bad-argument"));
    }
    StringBuilder many = new StringBuilder("[");
    for (int i = 0; i <= Matchers.MAX_MATCHERS; i++) {
      many.append(i == 0 ? "" : ",").append("{\"name\": \"a").append(i).append("\", \"value\": \"x\"}");
    }
    assertThatThrownBy(() -> silence(many + "]")).isInstanceOf(Plan.Refusal.class).hasMessageContaining("1 to 20");
  }

  // ── Silences of everything ────────────────────────────────────────────────────────────────────────────────

  @Test
  void onlyNegativeMatchersAreRefused() {
    assertThatThrownBy(() -> Matchers.selective(List.of(new Matchers.Matcher("alertname", "Watchdog", false,
        false), new Matchers.Matcher("env", "prod.*", true, false)))).isInstanceOfSatisfying(Plan.Refusal.class,
            r -> {
              assertThat(r.rule).isEqualTo(Matchers.EVERYTHING);
              assertThat(r.getMessage()).contains("Only negative matchers");
              assertThat(r.hint).contains("isEqual true");
            });
  }

  @Test
  void anEmptyValueEqualityIsRefusedWhereverItIs() {
    for (List<Matchers.Matcher> ms : List.of(List.of(eq("alertname", "")),
        List.of(eq("alertname", "HighLatency"), eq("team", "")))) {
      assertThatThrownBy(() -> Matchers.selective(ms)).as(ms.toString())
          .isInstanceOfSatisfying(Plan.Refusal.class, r -> {
            assertThat(r.rule).isEqualTo(Matchers.EVERYTHING);
            assertThat(r.getMessage()).contains("=\"\" matches every alert without the label");
          });
    }
  }

  @Test
  void aRegexThatMatchesTheEmptyValueOrAlmostAnythingIsRefused() {
    for (String wildcard : List.of(".*", ".+", "..*", ".{1,}", "(?s).+", "\\S+", "\\w+", "[a-z]+", "[^/]+",
        "(.*)", "x|", "(foo)?", ".*a.*", "[0-9]+", "[A-Za-z0-9]+", ".{4}", "(?i)[a-z]+", "\\PN+",
        // An unbalanced pattern that closes Alertmanager's anchoring group: ^(?:a)|(.*)$ matches everything.
        "a)|(.*")) {
      assertThatThrownBy(() -> Matchers.selective(List.of(re("alertname", wildcard)))).as(wildcard)
          .isInstanceOfSatisfying(Plan.Refusal.class, r -> {
            assertThat(r.rule).isEqualTo(Matchers.EVERYTHING);
            assertThat(r.getMessage()).contains("could hide nearly every alert");
            assertThat(r.hint).contains("Name the values");
          });
    }
    assertThat(Matchers.wildcard(".*")).isEmpty();
    assertThat(Matchers.wildcard(".+")).isEqualTo("qzjx");
    // A wildcard beside a selective matcher is refused too: it adds nothing but doubt.
    assertThatThrownBy(() -> Matchers.selective(List.of(eq("alertname", "HighLatency"), re("env", ".+"))))
        .isInstanceOf(Plan.Refusal.class);
  }

  @Test
  void selectiveMatchersPassAndNegativesMayNarrowThem() throws Exception {
    for (String selective : List.of("HighLatency|HighErrorRate", "Kube.*", "api-.*", "5..", "(?i)watchdog",
        ".*-canary-.*", "db-[0-9]+:9100", "team-a", ".*:9100", "eu-(west|central)-1")) {
      Matchers.selective(List.of(re("alertname", selective)));
      assertThat(Matchers.wildcard(selective)).as(selective).isNull();
    }
    Matchers.selective(List.of(eq("alertname", "HighLatency")));
    Matchers.selective(List.of(re("alertname", "Kube.*"), new Matchers.Matcher("namespace", "kube-system", false,
        false), new Matchers.Matcher("team", ".+", true, false), new Matchers.Matcher("x", "", false, false)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"(a{1000}){1000}", "((a{1000}){1000}){1000}", "(((a{100}){100}){100}){100}",
      "(?:(?:(?:(?:a{10}){10}){10}){10}){10}", "(\\pL{1000}){1000}", "(x{1000}y{1000}){1000}",
      // An empty group still costs an instruction per copy in RE2/J.
      "(?:(?:(?:){1000}){1000}){1000}", "(?:(?:(?i){1000}){1000}){1000}", "(?:(?:\\Q\\E{1000}){1000}){1000}"})
  void countsInsideCountsAreRefusedBeforeRe2SeesThem(String value) throws Exception {
    ObjectNode matcher = JsonNodeFactory.instance.objectNode().put("name", "alertname").put("value", value)
        .put("isRegex", true);
    ObjectNode silence = JsonNodeFactory.instance.objectNode();
    silence.putArray("matchers").add(matcher);
    assertThatThrownBy(() -> Matchers.silence(silence)).as(value).isInstanceOfSatisfying(Plan.Refusal.class,
        r -> assertThat(r.getMessage()).contains("too large a regular expression"));
    ObjectNode filter = JsonNodeFactory.instance.objectNode();
    filter.putArray("filter").add("alertname=~" + Matchers.quote(value));
    assertThatThrownBy(() -> Matchers.filters(filter, "filter")).as(value).isInstanceOf(Plan.Refusal.class);
    for (String tool : List.of(AlertmanagerTools.ALERTS, AlertmanagerTools.GROUPS)) {
      assertThatThrownBy(() -> AlertmanagerRead.of(tool, JSON.readTree("{\"receiver\": " + JSON.writeValueAsString(
          value) + "}"))).as(tool + " " + value).isInstanceOf(Plan.Refusal.class);
    }
  }
}
