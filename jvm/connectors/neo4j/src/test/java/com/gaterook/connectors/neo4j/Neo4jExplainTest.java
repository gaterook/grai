package com.gaterook.connectors.neo4j;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.neo4j.FakeBolt.Answer;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.neo4j.driver.AccessMode;
import org.neo4j.driver.Values;
import org.neo4j.driver.exceptions.ClientException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** neo4j_explain against a fake server behind the Bolt seam: what it refuses, what reaches the server, what it says. */
class Neo4jExplainTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String PASSWORD = "graph-reader-pw-0001";

  private final FakeBolt server = new FakeBolt();
  private final Neo4jConnector neo4j = new Neo4jConnector(server);
  private final TestSecrets secrets = new TestSecrets().with(Neo4jSettings.PASSWORD, PASSWORD);

  private static ToolCall call(String tool, Map<String, Object> args) {
    return new ToolCall("tc_" + Long.toHexString(System.nanoTime()), tool, "dev-graph",
        (ObjectNode) JSON.valueToTree(args), null);
  }

  private static ToolCall explain(String cypher, boolean profile) {
    return call(Neo4jTools.EXPLAIN, profile ? Map.of("cypher", cypher, "profile", true) : Map.of("cypher", cypher));
  }

  private Classification classify(ToolCall c) {
    return neo4j.classify(c, Neo4jConnectorTest.config(Env.DEV), new PolicyView(Env.DEV, "dev.neo4j",
        JsonNodeFactory.instance.objectNode(), TestCtx.dev()));
  }

  private ToolResult execute(ToolCall c) throws ConnectorException {
    return neo4j.execute(c, Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of());
  }

  /** A profile's answer: the rows the statement returned, which neo4j_explain must never pass on. */
  private static Answer profiled(Bolt.Plan plan) {
    return Answer.rows(List.of("name"), List.of(List.of(Values.value("secret-row-value-0001")))).withSummary(
        new Bolt.Summary("r", Map.of(), plan, List.of(), FakeBolt.AGENT, "5.8"));
  }

  // ── Refusals, before any I/O ────────────────────────────────────────────────────────────────────────────────

  @Test
  void everyRefusalOfNeo4jQueryAppliesWithAndWithoutProfile() {
    Map<String, String> refused = Map.ofEntries(
        Map.entry("SHOW USERS", "admin"), Map.entry("CREATE USER x SET PASSWORD 'y-0000000'", "admin"),
        Map.entry("GRANT ROLE admin TO bob", "admin"), Map.entry("SHOW INDEXES", "admin"),
        Map.entry("LOAD CSV FROM 'file:///etc/passwd' AS r RETURN r", "load-csv"),
        Map.entry("CALL dbms.listConfig()", "procedure"), Map.entry("CALL apoc.load.json('x')", "procedure"),
        Map.entry("CALL db.index.fulltext.queryNodes('i', 'x')", "procedure"),
        Map.entry("USE system SHOW USERS", "use"), Map.entry("RETURN 1; RETURN 2", "multiple-statements"),
        Map.entry("CALL { CREATE (n) } IN TRANSACTIONS", "in-transactions"),
        Map.entry("EXPLAIN MATCH (n) RETURN n", "query-options"),
        Map.entry("PROFILE MATCH (n) RETURN n", "query-options"),
        Map.entry("CYPHER runtime=slotted MATCH (n) RETURN n", "query-options"),
        Map.entry("RETURN apoc.cypher.runFirstColumnSingle('x', {})", "function"),
        Map.entry("RETURN 'open", "unparsed"), Map.entry("RETURN '\\u0027'", "unparsed"),
        Map.entry("MATCH (load) RETURN load", "load-csv"));
    for (boolean profile : List.of(false, true)) {
      refused.forEach((text, rule) -> {
        Classification c = classify(explain(text, profile));
        assertThat(c.kind()).as(text + " profile " + profile).isEqualTo(Classification.Kind.DENY);
        assertThat(c.ruleId()).as(text + " profile " + profile).isEqualTo("dev.neo4j." + rule);
        // neo4j_query refuses each of them under the same rule.
        assertThat(classify(call(Neo4jTools.QUERY, Map.of("cypher", text))).ruleId()).isEqualTo(c.ruleId());
      });
    }
    assertThat(classify(explain("RETURN 'open", false)).reason())
        .endsWith("GateRook doesn't plan what it can't read with certainty.");
    assertThat(server.transactions).isEmpty();
    assertThat(server.leases).isZero();
  }

  @Test
  void aPlanTakesAWriteButAProfileOnlyAReadPointingToNeo4jExecute() {
    for (String write : List.of("MATCH (n:Person) SET n.flag = true", "CREATE (n:Person {name: $name})",
        "MERGE (n:Person {id: 1})", "MATCH (n) DETACH DELETE n", "CREATE INDEX i FOR (n:Person) ON (n.name)",
        "DROP CONSTRAINT person_id", "FOREACH (x IN [1] | CREATE (:A))")) {
      assertThat(classify(explain(write, false)).kind()).as(write).isEqualTo(Classification.Kind.READ);
      Classification profile = classify(explain(write, true));
      assertThat(profile.kind()).as(write).isEqualTo(Classification.Kind.DENY);
      assertThat(profile.ruleId()).as(write).isEqualTo("dev.neo4j.profile-writes");
      assertThat(profile.reason()).startsWith("profile runs the statement, so it takes only reads; this changes ");
      assertThat(profile.hint()).contains("Leave profile out", "neo4j_execute");
    }
    assertThat(classify(explain("MATCH (n:Person) SET n.flag = true", true)).reason()).endsWith("this changes SET.");
    assertThat(classify(explain("MATCH (n) RETURN n", true)).kind()).isEqualTo(Classification.Kind.READ);
    // Even past classify, execute refuses a profile of a write before anything reaches the server.
    assertThatThrownBy(() -> execute(explain("MATCH (n) SET n.x = 1", true)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("only reads", "neo4j_execute");
        });
    assertThatThrownBy(() -> execute(explain("LOAD CSV FROM 'x' AS r RETURN r", false)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED));
    assertThat(server.transactions).isEmpty();
  }

  @Test
  void parametersAndProfileAreCheckedAsArguments() {
    ToolCall big = call(Neo4jTools.EXPLAIN, Map.of("cypher", "RETURN $x", "parameters", Map.of("x",
        new java.math.BigInteger("18446744073709551616"))));
    assertThat(classify(big).ruleId()).isEqualTo("dev.neo4j.bad-argument");
    ToolCall named = call(Neo4jTools.EXPLAIN, Map.of("cypher", "RETURN $x", "parameters", Map.of("bad name", 1)));
    assertThat(classify(named).ruleId()).isEqualTo("dev.neo4j.bad-argument");
    ToolCall profile = call(Neo4jTools.EXPLAIN, Map.of("cypher", "RETURN 1", "profile", "yes"));
    assertThat(classify(profile).ruleId()).isEqualTo("dev.neo4j.bad-argument");
    assertThatThrownBy(() -> execute(profile)).isInstanceOfSatisfying(ConnectorException.class,
        e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT));
    assertThat(classify(call(Neo4jTools.EXPLAIN, Map.of("cypher", "RETURN $x", "parameters", Map.of("x",
        Map.of("a", List.of(1, "b")))))).kind()).isEqualTo(Classification.Kind.READ);
    assertThat(server.transactions).isEmpty();
  }

  @Test
  void neo4jQueryAndNeo4jExecuteSendExplainAndProfileToNeo4jExplain() {
    for (String tool : List.of(Neo4jTools.QUERY, Neo4jTools.EXECUTE, Neo4jTools.EXPLAIN)) {
      Classification explained = classify(call(tool, Map.of("cypher", "EXPLAIN MATCH (n) RETURN n")));
      assertThat(explained.ruleId()).isEqualTo("dev.neo4j.query-options");
      assertThat(explained.reason()).isEqualTo("EXPLAIN doesn't go in the statement: GateRook adds EXPLAIN or "
          + "PROFILE itself.");
      assertThat(explained.hint()).isEqualTo("Send the statement without EXPLAIN: neo4j_explain shows Neo4j's plan "
          + "of it.");
      Classification profiled = classify(call(tool, Map.of("cypher", "PROFILE MATCH (n) RETURN n")));
      assertThat(profiled.ruleId()).isEqualTo("dev.neo4j.query-options");
      assertThat(profiled.reason()).startsWith("PROFILE doesn't go in the statement");
      assertThat(profiled.hint()).isEqualTo("Send the statement without PROFILE: neo4j_explain with profile set to "
          + "true runs a read and shows what each operator cost.");
      assertThat(classify(call(tool, Map.of("cypher", "CYPHER 5 MATCH (n) RETURN n"))).hint())
          .isEqualTo("Send the statement without CYPHER.");
    }
  }

  // ── What reaches the server ─────────────────────────────────────────────────────────────────────────────────

  @Test
  void aPlanIsOneExplainInAReadTransactionWithItsParametersApart() throws Exception {
    server.on("EXPLAIN ", Answer.plan("r").withSummary(new Bolt.Summary("r", Map.of(),
        Neo4jPlansTest.indexSeek(false), List.of(new Bolt.Note("01N50", "x", "warn: label does not exist.",
        "WARNING", "UNRECOGNIZED", 1, 18)), FakeBolt.AGENT, "5.8")));
    TestCtx ctx = TestCtx.of();
    ToolResult r = neo4j.execute(call(Neo4jTools.EXPLAIN, Map.of("cypher", "MATCH (p:Person {name: $name})-[:KNOWS]"
        + "->(f) RETURN f.name", "parameters", Map.of("name", "Ada' OR 1=1 //"))), Neo4jConnectorTest.config(Env.DEV),
        secrets, ctx);
    FakeBolt.Tx tx = server.last();
    assertThat(server.transactions).hasSize(1);
    assertThat(tx.mode).isEqualTo(AccessMode.READ);
    assertThat(tx.database).isEqualTo("movies");
    assertThat(tx.statements).containsExactly("EXPLAIN MATCH (p:Person {name: $name})-[:KNOWS]->(f) RETURN f.name");
    assertThat(tx.parameters).containsExactly(Map.of("name", "Ada' OR 1=1 //"));
    assertThat(tx.metadata).containsEntry("app", "GateRook").containsEntry("purpose", "plan")
        .containsEntry("call", "tc_neo4j_test");
    assertThat(tx.timeout).isEqualTo(TestCtx.dev().statementTimeout());
    assertThat(tx.committed).isFalse();
    assertThat(tx.closed).isTrue();
    assertThat(server.released).isEqualTo(server.leases).isEqualTo(1);
    assertThat(ctx.taints).contains(PASSWORD);
    JsonNode s = r.structuredContent();
    assertThat(s.path("profiled").asBoolean(true)).isFalse();
    assertThat(s.path("database").asString()).isEqualTo("movies");
    assertThat(s.at("/indexes/0/index").asString()).isEqualTo("RANGE INDEX p:Person(name)");
    assertThat(s.at("/notifications/0/code").asString()).isEqualTo("01N50");
    assertThat(r.content().getFirst().text()).startsWith("Plan of the statement on movies: read only (r). Nothing "
        + "ran.");
  }

  @Test
  void aWritesPlanRunsNothingButItsExplain() throws Exception {
    server.on("EXPLAIN ", Answer.plan("rw"));
    ToolResult r = execute(explain("CREATE (n:Person {name: 'Mallory'}) RETURN n", false));
    assertThat(server.statements()).containsExactly("EXPLAIN CREATE (n:Person {name: 'Mallory'}) RETURN n");
    assertThat(server.transactions).allSatisfy(t -> {
      assertThat(t.mode).isEqualTo(AccessMode.READ);
      assertThat(t.committed).isFalse();
    });
    assertThat(server.events).doesNotContain("commit");
    assertThat(r.structuredContent().path("queryType").asString()).isEqualTo("rw");
    assertThat(r.structuredContent().path("statementType").asString()).isEqualTo("read and write");
    assertThat(r.structuredContent().at("/operators/1/operator").asString()).isEqualTo("Create");
    assertThat(r.structuredContent().path("labels").toString()).isEqualTo("[\"Person\"]");
  }

  @Test
  void aProfileRunsTheReadAfterNeo4jCallsItReadOnlyAndDiscardsItsRows() throws Exception {
    server.on("EXPLAIN ", Answer.plan("r"));
    server.on("PROFILE ", profiled(Neo4jPlansTest.indexSeek(true)));
    ToolResult r = execute(call(Neo4jTools.EXPLAIN, Map.of("cypher", "MATCH (p:Person {name: $name})-[:KNOWS]->(f) "
        + "RETURN f.name", "parameters", Map.of("name", "Ada"), "profile", true)));
    FakeBolt.Tx tx = server.last();
    assertThat(server.transactions).hasSize(1);
    assertThat(tx.mode).isEqualTo(AccessMode.READ);
    assertThat(tx.statements).containsExactly(
        "EXPLAIN MATCH (p:Person {name: $name})-[:KNOWS]->(f) RETURN f.name",
        "PROFILE MATCH (p:Person {name: $name})-[:KNOWS]->(f) RETURN f.name");
    assertThat(tx.parameters).allSatisfy(p -> assertThat(p).isEqualTo(Map.of("name", "Ada")));
    assertThat(tx.metadata).containsEntry("purpose", "profile");
    assertThat(tx.fetchSize).isEqualTo(1);
    assertThat(tx.committed).isFalse();
    assertThat(tx.closed).isTrue();
    JsonNode s = r.structuredContent();
    assertThat(s.path("profiled").asBoolean()).isTrue();
    assertThat(s.at("/totals/dbHits").asLong()).isEqualTo(5);
    assertThat(s.at("/totals/rows").asLong()).isEqualTo(1);
    assertThat(s.at("/operators/3/dbHits").asLong()).isEqualTo(2);
    // The rows themselves never come back.
    assertThat(s.toString()).doesNotContain("secret-row-value-0001");
    assertThat(r.content().getFirst().text()).doesNotContain("secret-row-value-0001")
        .contains("returned 1 row, not shown");
    assertThat(r.table()).isNull();
  }

  @Test
  void aProfileNeo4jDoesntCallReadOnlyNeverRuns() {
    for (String type : new String[] {"rw", "w", "s", null}) {
      FakeBolt fake = new FakeBolt();
      fake.on("EXPLAIN ", Answer.plan(type));
      // The reader sees a read; Neo4j's plan says otherwise: only the EXPLAIN reaches the server.
      assertThatThrownBy(() -> new Neo4jConnector(fake).execute(explain("MATCH (n) WITH n RETURN n", true),
          Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of()))
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).contains("not read only: profile doesn't run it", "neo4j_execute");
          });
      assertThat(fake.statements()).as(String.valueOf(type)).containsExactly("EXPLAIN MATCH (n) WITH n RETURN n");
    }
  }

  @Test
  void changesReportedForAPlanOrAProfileEndTheCallUncommitted() {
    server.on("EXPLAIN MATCH (a)", Answer.plan("r").withSummary(FakeBolt.counters("r", Map.of("propertiesSet", 1))));
    assertThatThrownBy(() -> execute(explain("MATCH (a) RETURN a", false))).hasMessageContaining("rolled it back");
    server.on("EXPLAIN ", Answer.plan("r"));
    server.on("PROFILE MATCH (b)", profiled(Neo4jPlansTest.indexSeek(true)).withSummary(
        FakeBolt.counters("r", Map.of("nodesCreated", 1))));
    assertThatThrownBy(() -> execute(explain("MATCH (b) RETURN b", true)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("rolled it back");
        });
    server.on("PROFILE MATCH (c)", profiled(Neo4jPlansTest.indexSeek(true)).withSummary(FakeBolt.summary("rw")));
    assertThatThrownBy(() -> execute(explain("MATCH (c) RETURN c", true))).hasMessageContaining("read and write, "
        + "not read only");
    assertThat(server.transactions).noneMatch(t -> t.committed).allSatisfy(t -> assertThat(t.closed).isTrue());
  }

  @Test
  void aProfileStopsAtTheTransactionTimeoutAndSaysSo() {
    server.on("EXPLAIN ", Answer.plan("r"));
    server.on("PROFILE ", Answer.fails(new ClientException("Neo.ClientError.Transaction.TransactionTimedOutClient"
        + "Configuration", "The transaction has not completed within the timeout specified at its start by the "
        + "client.")));
    assertThatThrownBy(() -> neo4j.execute(explain("UNWIND range(1, 100000000) AS x RETURN count(x)", true),
        Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of().timeout(Duration.ofSeconds(3))))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT);
          assertThat(e.getMessage()).startsWith("The profiled read ran longer than ").contains("leave profile out");
        });
    assertThat(server.last().timeout).isLessThanOrEqualTo(Duration.ofSeconds(2));
    // A statement Neo4j refuses to plan is the agent's to fix.
    FakeBolt strict = new FakeBolt().on("EXPLAIN ", Answer.fails(new ClientException(
        "Neo.ClientError.Statement.SyntaxError", "Invalid input '}': expected an expression")));
    assertThatThrownBy(() -> new Neo4jConnector(strict).execute(explain("MATCH (n {a: }) RETURN n", false),
        Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).startsWith("Neo4j refused the statement: Invalid input");
        });
  }

  // ── Approval, when an endpoint asks for it ──────────────────────────────────────────────────────────────────

  @Test
  void anApproverSeesWhatRunsAndAPlanAloneIsPutWithoutIo() throws Exception {
    ToolCall plan = call(Neo4jTools.EXPLAIN, Map.of("cypher", "MATCH (n) SET n.x = $x", "parameters", Map.of("x",
        1)));
    ActionPreview p = neo4j.describeAction(plan, Neo4jConnectorTest.config(Env.PROD));
    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.COMMAND);
    assertThat(p.text()).isEqualTo("EXPLAIN MATCH (n) SET n.x = $x");
    assertThat(p.summary()).isEqualTo("neo4j_explain on prod-graph");
    assertThat(p.payload().path("arguments").path("cypher").asString()).isEqualTo("MATCH (n) SET n.x = $x");
    assertThat(p.fields()).extracting(ActionPreview.Field::label).containsExactly("Parameters");
    assertThat(p.auditFacets()).containsEntry("tool", "neo4j_explain").containsEntry("profile", "false");
    assertThat(p.impact().getFirst().value()).contains("nothing runs");
    PreparedAction put = neo4j.prepare(plan, Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of());
    assertThat(put.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(server.transactions).isEmpty();

    ToolCall profile = explain("MATCH (n) RETURN n", true);
    ActionPreview pp = neo4j.describeAction(profile, Neo4jConnectorTest.config(Env.PROD));
    assertThat(pp.text()).isEqualTo("PROFILE MATCH (n) RETURN n");
    assertThat(pp.summary()).isEqualTo("neo4j_explain on prod-graph, profiled");
    assertThat(pp.impact().getFirst().value()).contains("rows are discarded");
    server.on("EXPLAIN ", Answer.plan("r"));
    PreparedAction checked = neo4j.prepare(profile, Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of());
    assertThat(checked.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(server.statements()).containsExactly("EXPLAIN MATCH (n) RETURN n");
    Map<String, String> impact = new LinkedHashMap<>();
    checked.preview().impact().forEach(f -> impact.put(f.label(), f.value()));
    assertThat(impact.get("Query type")).isEqualTo("read only (r)");
    FakeBolt other = new FakeBolt();
    other.on("EXPLAIN ", Answer.plan("w"));
    PreparedAction sneaky = new Neo4jConnector(other).prepare(explain("MATCH (n) WITH n RETURN n", true),
        Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of());
    assertThat(sneaky.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(sneaky.message()).isEqualTo("Neo4j plans this as write only: profile only runs what Neo4j calls read "
        + "only.");
    assertThat(neo4j.prepare(explain("MATCH (n) SET n.x = 1", true), Neo4jConnectorTest.config(Env.DEV), secrets,
        TestCtx.of()).outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
  }

  @Test
  void whatRunsAfterAnApprovalIsTheApprovedStatement() throws Exception {
    server.on("EXPLAIN ", Answer.plan("r"));
    ObjectNode approved = JsonNodeFactory.instance.objectNode();
    approved.putObject("arguments").put("cypher", "MATCH (m:Movie) RETURN m");
    execute(explain("MATCH (n) RETURN n", false));
    neo4j.execute(explain("MATCH (n) RETURN n", false), Neo4jConnectorTest.config(Env.DEV), secrets,
        TestCtx.of().approved(approved));
    assertThat(server.statements()).containsExactly("EXPLAIN MATCH (n) RETURN n", "EXPLAIN MATCH (m:Movie) RETURN m");
  }

  @Test
  void describeConnectionNamesThePlans() {
    JsonNode d = neo4j.describe(Neo4jConnectorTest.config(Env.DEV), secrets, TestCtx.of(), null).orElseThrow();
    assertThat(d.path("plans").asString()).startsWith("neo4j_explain shows Neo4j's plan of one statement")
        .contains("PROFILE", "READ transaction");
  }
}
