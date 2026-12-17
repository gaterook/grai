package com.gaterook.connectors.neo4j;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.neo4j.driver.Value;
import org.neo4j.driver.Values;
import tools.jackson.databind.JsonNode;

/** The answer of neo4j_explain built from fixture plans: the summary, its cuts, and what it reads from the details. */
class Neo4jPlansTest {

  private static final Schema OUTPUT = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
      .getSchema(SchemaResources.of(Neo4jConnector.class, "neo4j").load("neo4j_explain.output"));

  private static Map<String, Value> args(Object... keyValues) {
    Map<String, Value> out = new LinkedHashMap<>();
    for (int i = 0; i < keyValues.length; i += 2) {
      out.put((String) keyValues[i], Values.value(keyValues[i + 1]));
    }
    return out;
  }

  private static Bolt.Plan op(String operator, long id, Double estimate, String details, List<String> ids,
      Bolt.Profile profile, Bolt.Plan... children) {
    Map<String, Value> a = args("Id", id);
    if (estimate != null) {
      a.put("EstimatedRows", Values.value(estimate));
    }
    if (details != null) {
      a.put("Details", Values.value(details));
    }
    return new Bolt.Plan(operator, estimate, details, ids, a, profile, List.of(children));
  }

  private static Bolt.Plan root(Bolt.Plan p, Object... extra) {
    Map<String, Value> a = new LinkedHashMap<>(p.arguments());
    a.putAll(args("planner", "COST", "runtime", "SLOTTED", "version", "5", "runtime-version", "5.26.31",
        "string-representation", "Cypher 5\n\nPlanner COST\n"));
    a.putAll(args(extra));
    return new Bolt.Plan(p.operator(), p.estimatedRows(), p.details(), p.identifiers(), a, p.profile(),
        p.children());
  }

  /** {@code MATCH (p:Person {name: $name})-[:KNOWS]->(f) RETURN f.name} as Neo4j 5.26 plans it. */
  static Bolt.Plan indexSeek(boolean profiled) {
    Bolt.Profile seek = profiled ? new Bolt.Profile(1L, 2L, 4L, 0L, Duration.ofNanos(1_500_000)) : null;
    Bolt.Profile expand = profiled ? new Bolt.Profile(1L, 2L, 0L, 1L, null) : null;
    Bolt.Profile projection = profiled ? new Bolt.Profile(1L, 1L, 0L, 0L, null) : null;
    Bolt.Profile produce = profiled ? new Bolt.Profile(1L, 0L, 3L, 0L, null) : null;
    Bolt.Plan plan = op("ProduceResults", 0, 0.15000000000000002, "`f.name`", List.of("p", "anon_0", "f",
        "`f.name`"), produce,
        op("Projection", 1, 0.15000000000000002, "f.name AS `f.name`", List.of("p", "anon_0", "f", "`f.name`"),
            projection,
            op("Expand(All)", 2, 0.15000000000000002, "(p)-[anon_0:KNOWS]->(f)", List.of("p", "anon_0", "f"),
                expand,
                op("NodeIndexSeek", 3, 0.5, "RANGE INDEX p:Person(name) WHERE name = $name", List.of("p"),
                    seek))));
    return profiled ? root(plan, "GlobalMemory", 64L, "Memory", 0L) : root(plan);
  }

  private static final List<Bolt.Note> NOTES = List.of(
      new Bolt.Note("03N90", "info: cartesian product.", "info: cartesian product. The disconnected pattern "
          + "'(a:Person), (b:Item)' builds a cartesian product.", "INFORMATION", "PERFORMANCE", 1, 9),
      new Bolt.Note("01N50", "warn: label does not exist.", "warn: label does not exist. The label `Persn` does "
          + "not exist.", "WARNING", "UNRECOGNIZED", 1, 18));

  private static ToolResult result(Bolt.Plan plan, String type, boolean profiled, List<Bolt.Note> notes,
      Limits limits) {
    return Neo4jPlans.result(new Bolt.Summary(type, Map.of(), plan, notes, FakeBolt.AGENT, "5.8"), profiled,
        "movies", limits);
  }

  private static ToolResult result(Bolt.Plan plan, boolean profiled) {
    return result(plan, "r", profiled, List.of(), TestCtx.dev());
  }

  private static JsonNode valid(ToolResult r) {
    assertThat(OUTPUT.validate(r.structuredContent())).as(r.structuredContent().toString()).isEmpty();
    return r.structuredContent();
  }

  private static Limits responseOf(long bytes) {
    Limits d = TestCtx.dev();
    return new Limits(d.maxRows(), d.maxLines(), bytes, d.maxRequestBytes(), d.maxOutputBytes(), d.maxStderrBytes(),
        d.maxCellChars(), d.statementTimeout(), d.commandTimeout(), d.toolTimeout(), d.maxRange());
  }

  // ── A plan and a profile ────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aPlanShowsItsOperatorsIndexesNamesNotificationsAndTotals() {
    ToolResult r = result(indexSeek(false), "r", false, NOTES, TestCtx.dev());
    JsonNode s = valid(r);
    assertThat(s.path("database").asString()).isEqualTo("movies");
    assertThat(s.path("profiled").asBoolean(true)).isFalse();
    assertThat(s.path("queryType").asString()).isEqualTo("r");
    assertThat(s.path("statementType").asString()).isEqualTo("read only");
    assertThat(s.path("cypherVersion").asString()).isEqualTo("5");
    assertThat(s.path("planner").asString()).isEqualTo("COST");
    assertThat(s.path("runtime").asString()).isEqualTo("SLOTTED");
    assertThat(s.path("runtimeVersion").asString()).isEqualTo("5.26.31");
    JsonNode ops = s.path("operators");
    assertThat(ops).hasSize(4);
    assertThat(ops.get(0).toString()).isEqualTo("{\"id\":0,\"depth\":0,\"operator\":\"ProduceResults\",\"details\":"
        + "\"`f.name`\",\"identifiers\":[\"p\",\"anon_0\",\"f\",\"`f.name`\"],\"estimatedRows\":0.15000000000000002}");
    assertThat(ops.get(3).path("operator").asString()).isEqualTo("NodeIndexSeek");
    assertThat(ops.get(3).path("depth").asInt()).isEqualTo(3);
    assertThat(ops.get(3).path("id").asInt()).isEqualTo(3);
    assertThat(ops.get(3).has("rows") || ops.get(3).has("dbHits")).as("a plan alone has no run").isFalse();
    assertThat(s.path("operatorCounts").toString()).isEqualTo("{\"ProduceResults\":1,\"Projection\":1,"
        + "\"Expand(All)\":1,\"NodeIndexSeek\":1}");
    assertThat(s.path("indexes").toString()).isEqualTo("[{\"operator\":\"NodeIndexSeek\",\"index\":\"RANGE INDEX "
        + "p:Person(name)\",\"type\":\"RANGE\",\"entityType\":\"NODE\",\"labelOrType\":\"Person\",\"properties\":"
        + "[\"name\"]}]");
    assertThat(s.path("scans")).isEmpty();
    assertThat(s.path("labels").toString()).isEqualTo("[\"Person\"]");
    assertThat(s.path("relationshipTypes").toString()).isEqualTo("[\"KNOWS\"]");
    assertThat(s.path("notifications").toString()).isEqualTo("[{\"code\":\"03N90\",\"description\":\"info: "
        + "cartesian product. The disconnected pattern '(a:Person), (b:Item)' builds a cartesian product.\","
        + "\"severity\":\"INFORMATION\",\"category\":\"PERFORMANCE\",\"position\":{\"line\":1,\"column\":9}},"
        + "{\"code\":\"01N50\",\"description\":\"warn: label does not exist. The label `Persn` does not exist.\","
        + "\"severity\":\"WARNING\",\"category\":\"UNRECOGNIZED\",\"position\":{\"line\":1,\"column\":18}}]");
    assertThat(s.path("totals").toString()).isEqualTo("{\"operators\":4,\"estimatedRows\":0.15000000000000002}");
    // The plan as Neo4j sent it fits: every operator with its arguments.
    assertThat(s.at("/plan/operatorType").asString()).isEqualTo("ProduceResults");
    assertThat(s.at("/plan/arguments/planner").asString()).isEqualTo("COST");
    assertThat(s.at("/plan/arguments/string-representation").asString()).startsWith("Cypher 5");
    assertThat(s.at("/plan/children/0/children/0/children/0/arguments/Details").asString())
        .isEqualTo("RANGE INDEX p:Person(name) WHERE name = $name");
    assertThat(s.path("truncated").asBoolean(true)).isFalse();
    assertThat(r.truncated()).isFalse();
    assertThat(r.content().getFirst().text()).isEqualTo("""
        Plan of the statement on movies: read only (r). Nothing ran. Cypher 5 · planner COST · runtime SLOTTED \
        5.26.31.
        ProduceResults: `f.name` (est. 0.15)
          Projection: f.name AS `f.name` (est. 0.15)
            Expand(All): (p)-[anon_0:KNOWS]->(f) (est. 0.15)
              NodeIndexSeek: RANGE INDEX p:Person(name) WHERE name = $name (est. 0.5)
        Indexes: RANGE INDEX p:Person(name) (NodeIndexSeek).
        Labels: Person. Relationship types: KNOWS.
        Notifications:
        - 03N90 info: cartesian product. The disconnected pattern '(a:Person), (b:Item)' builds a cartesian \
        product. (PERFORMANCE, INFORMATION, line 1, column 9)
        - 01N50 warn: label does not exist. The label `Persn` does not exist. (UNRECOGNIZED, WARNING, line 1, \
        column 18)
        Totals: 4 operators, est. 0.15 rows.""");
  }

  @Test
  void aProfileAddsRowsDbHitsPageCacheAndTimeWithTotalsOverEveryOperator() {
    ToolResult r = result(indexSeek(true), true);
    JsonNode s = valid(r);
    assertThat(s.path("profiled").asBoolean()).isTrue();
    JsonNode seek = s.at("/operators/3");
    assertThat(seek.path("rows").asLong()).isEqualTo(1);
    assertThat(seek.path("dbHits").asLong()).isEqualTo(2);
    assertThat(seek.path("pageCacheHits").asLong()).isEqualTo(4);
    assertThat(seek.path("pageCacheMisses").asLong()).isZero();
    assertThat(seek.path("timeMs").asDouble()).isEqualTo(1.5);
    assertThat(s.at("/operators/2").has("timeMs")).as("time only where Neo4j reports it").isFalse();
    assertThat(s.at("/operators/0/memoryBytes").asLong()).isZero();
    assertThat(s.path("totals").toString()).isEqualTo("{\"operators\":4,\"estimatedRows\":0.15000000000000002,"
        + "\"rows\":1,\"dbHits\":5,\"pageCacheHits\":7,\"pageCacheMisses\":1,\"timeMs\":1.5,\"memoryBytes\":64}");
    String text = r.content().getFirst().text();
    assertThat(text).startsWith("Profile of the statement on movies: read only (r). It ran in a READ transaction "
        + "and returned 1 row, not shown.");
    assertThat(text).contains("\n      NodeIndexSeek: RANGE INDEX p:Person(name) WHERE name = $name (est. 0.5; 1 row, "
        + "2 db hits, page cache 4/0, 1.5 ms)\n");
    assertThat(text).contains("\n  Projection: f.name AS `f.name` (est. 0.15; 1 row, 1 db hit, page cache 0/0)\n");
    assertThat(text).endsWith("Totals: 4 operators, est. 0.15 rows, 5 db hits, page cache 7 hits and 1 misses, "
        + "1.5 ms, 64 bytes of memory.");
  }

  @Test
  void aWritesPlanNamesWhatItWouldChangeAndTheScansWithoutAnIndex() {
    Bolt.Plan plan = root(op("ProduceResults", 0, 10.0, null, List.of("n"), null,
        op("EmptyResult", 1, 10.0, null, List.of("n"), null,
            op("SetLabels", 2, 10.0, "n:Seen:Checked", List.of("n"), null,
                op("Create", 3, 10.0, "(m:Probe {x: $autoint_0, note: 'a:b'})", List.of("n", "m"), null,
                    op("NodeByLabelScan", 4, 10.0, "n:Person", List.of("n"), null))))));
    JsonNode s = valid(result(plan, "w", false, List.of(), TestCtx.dev()));
    assertThat(s.path("statementType").asString()).isEqualTo("write only");
    assertThat(s.path("labels").toString()).isEqualTo("[\"Seen\",\"Checked\",\"Probe\",\"Person\"]");
    assertThat(s.path("scans").toString()).isEqualTo("[{\"operator\":\"NodeByLabelScan\",\"details\":"
        + "\"n:Person\"}]");
    assertThat(s.path("indexes")).isEmpty();
    assertThat(result(plan, "w", false, List.of(), TestCtx.dev()).content().getFirst().text())
        .contains("\nScans without an index: NodeByLabelScan n:Person.\n");
  }

  @Test
  void neo4jsQueryTypeAndAPlanItDoesntSendAreSaid() {
    JsonNode none = valid(result(null, null, false, List.of(), TestCtx.dev()));
    assertThat(none.path("queryType").isNull()).isTrue();
    assertThat(none.path("statementType").asString()).isEqualTo("unknown");
    assertThat(none.path("operators")).isEmpty();
    assertThat(none.path("plan").isNull()).isTrue();
    assertThat(none.at("/totals/operators").asInt()).isZero();
    assertThat(result(null, null, false, List.of(), TestCtx.dev()).content().getFirst().text())
        .contains("\nNeo4j sent no plan.\n");
    assertThat(valid(result(indexSeek(false), "s", false, List.of(), TestCtx.dev())).path("statementType")
        .asString()).isEqualTo("a schema change");
  }

  // ── Cuts ────────────────────────────────────────────────────────────────────────────────────────────────────

  private static Bolt.Plan chain(int length, String details) {
    Bolt.Plan p = op("AllNodesScan", length - 1, 32.0, "n", List.of("n"), null);
    for (int i = length - 2; i > 0; i--) {
      p = op("Filter", i, 1.0, details, List.of("n"), null, p);
    }
    return length == 1 ? p : root(op("ProduceResults", 0, 1.0, "n", List.of("n"), null, p));
  }

  @Test
  void aDeepPlanIsCutBelowItsListedLevelsWithAMarkerThatCountsTheRest() {
    ToolResult r = result(chain(50, "n.x = $autoint_0"), false);
    JsonNode s = valid(r);
    JsonNode ops = s.path("operators");
    assertThat(ops).hasSize(Neo4jPlans.MAX_DEPTH + 2);
    assertThat(ops.get(Neo4jPlans.MAX_DEPTH).path("depth").asInt()).isEqualTo(Neo4jPlans.MAX_DEPTH);
    JsonNode marker = ops.get(Neo4jPlans.MAX_DEPTH + 1);
    assertThat(marker.toString()).isEqualTo("{\"depth\":33,\"operator\":\"…\",\"cut\":\"depth\",\"operatorsCut\":17}");
    assertThat(s.at("/totals/operators").asInt()).isEqualTo(50);
    assertThat(s.at("/operatorCounts/Filter").asInt()).isEqualTo(48);
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(r.truncated()).isTrue();
    assertThat(r.content().getFirst().text()).contains("\n" + "  ".repeat(33) + "… 17 operators deeper than 32 "
        + "levels, cut\n").contains("Totals: 50 operators (17 cut)");
  }

  @Test
  void aWidePlanIsCutPastItsListedBranchesWithAMarkerThatCountsTheRest() {
    Bolt.Plan[] branches = new Bolt.Plan[30];
    for (int i = 0; i < branches.length; i++) {
      branches[i] = op("NodeByLabelScan", i + 1, 2.0, "n" + i + ":Label" + i, List.of("n" + i), null);
    }
    ToolResult r = result(root(op("Union", 0, 60.0, null, List.of(), null, branches)), false);
    JsonNode s = valid(r);
    JsonNode ops = s.path("operators");
    assertThat(ops).hasSize(1 + Neo4jPlans.MAX_CHILDREN + 1);
    assertThat(ops.get(Neo4jPlans.MAX_CHILDREN).path("details").asString()).isEqualTo("n15:Label15");
    assertThat(ops.get(Neo4jPlans.MAX_CHILDREN + 1).toString()).isEqualTo("{\"depth\":1,\"operator\":\"…\",\"cut\":"
        + "\"width\",\"operatorsCut\":14}");
    // What the whole plan names is read from every operator, the cut ones too.
    assertThat(s.path("labels")).hasSize(30);
    assertThat(s.path("scans")).hasSize(30);
    assertThat(s.at("/totals/operators").asInt()).isEqualTo(31);
    assertThat(r.content().getFirst().text()).contains("\n  … 14 operators in more branches than 16, cut\n");
  }

  private static Bolt.Plan binary(int depth, long[] id) {
    long mine = id[0]++;
    if (depth == 0) {
      return op("Argument", mine, 1.0, null, List.of(), null);
    }
    return op("CartesianProduct", mine, 1.0, null, List.of(), null, binary(depth - 1, id), binary(depth - 1, id));
  }

  @Test
  void aLargePlanStopsAtTheOperatorLimitAndTheMarkerCountsEverythingLeft() {
    ToolResult r = result(root(binary(9, new long[1])), false);
    JsonNode s = valid(r);
    JsonNode ops = s.path("operators");
    assertThat(ops).hasSize(Neo4jPlans.MAX_OPERATORS + 1);
    JsonNode marker = ops.get(Neo4jPlans.MAX_OPERATORS);
    assertThat(marker.path("cut").asString()).isEqualTo("size");
    assertThat(marker.path("operatorsCut").asInt()).isEqualTo(1023 - Neo4jPlans.MAX_OPERATORS);
    assertThat(s.at("/totals/operators").asInt()).isEqualTo(1023);
    assertThat(r.content().getFirst().text()).contains("… 723 operators past what the answer holds, cut");
  }

  @Test
  void aSizeCutCountsTheBranchesItsPendingMarkersStoodFor() {
    // A root with 20 branches: 16 are listed, the size cut comes inside them, and the 4 others are counted in it.
    Bolt.Plan[] branches = new Bolt.Plan[20];
    for (int i = 0; i < branches.length; i++) {
      branches[i] = chain(30, "n.x = $autoint_0");
    }
    JsonNode s = valid(result(root(op("Union", 0, 1.0, null, List.of(), null, branches)), false));
    int listed = 0;
    int cut = 0;
    for (JsonNode o : s.path("operators")) {
      if (o.has("cut")) {
        cut += o.path("operatorsCut").asInt();
      } else {
        listed++;
      }
    }
    assertThat(listed).isEqualTo(Neo4jPlans.MAX_OPERATORS);
    assertThat(listed + cut).isEqualTo(s.at("/totals/operators").asInt()).isEqualTo(1 + 20 * 30);
  }

  @Test
  void theOperatorsTakeAQuarterOfTheResponseSizeAtMost() {
    String details = "n.text = $p AND " + "n.x > 1 AND ".repeat(40);
    ToolResult r = result(chain(20, details), "r", false, List.of(), responseOf(16 * 1024));
    JsonNode s = valid(r);
    JsonNode ops = s.path("operators");
    JsonNode marker = ops.get(ops.size() - 1);
    assertThat(marker.path("cut").asString()).isEqualTo("size");
    assertThat(ops.size() - 1 + marker.path("operatorsCut").asInt()).isEqualTo(20);
    assertThat(ops.size()).isLessThan(12);
    assertThat(s.path("plan").isNull()).as("the plan as sent doesn't fit half of 16 KB").isTrue();
    assertThat(r.content().getFirst().text()).contains("The plan as Neo4j sent it is left out: larger than half "
        + "the response size.");
  }

  @Test
  void theRawPlanComesOnlyWhenItFitsHalfTheResponseSizeAndIsntTooDeep() {
    Bolt.Plan big = root(indexSeek(false), "string-representation", "x".repeat(6_000));
    assertThat(valid(result(big, "r", false, List.of(), responseOf(64 * 1024))).path("plan").isObject()).isTrue();
    JsonNode small = valid(result(big, "r", false, List.of(), responseOf(12 * 1024)));
    assertThat(small.path("plan").isNull()).isTrue();
    assertThat(small.path("truncated").asBoolean()).isTrue();
    assertThat(small.path("operators")).hasSize(4);
    // A long value is cut to the cell size like any value of a result.
    JsonNode cell = valid(result(root(indexSeek(false), "string-representation", "y".repeat(20_000)), true));
    assertThat(cell.at("/plan/arguments/string-representation").asString()).endsWith("…‹20000 characters›")
        .hasSize(8 * 1024 + "…‹20000 characters›".length());
    ToolResult deep = result(chain(Neo4jPlans.MAX_RAW_DEPTH + 5, "n.x = 1"), false);
    assertThat(valid(deep).path("plan").isNull()).isTrue();
    assertThat(deep.content().getFirst().text()).contains("left out: deeper than 100 levels");
  }

  @Test
  void aPlanDeeperThanAStackStaysBounded() {
    Bolt.Plan p = chain(20_000, null);
    ToolResult r = result(p, false);
    JsonNode s = valid(r);
    assertThat(s.at("/totals/operators").asInt()).isEqualTo(20_000);
    assertThat(s.path("operators")).hasSize(Neo4jPlans.MAX_DEPTH + 2);
    assertThat(s.path("plan").isNull()).isTrue();
  }

  // ── What the details name ───────────────────────────────────────────────────────────────────────────────────

  private static List<Set<String>> names(String details) {
    Set<String> labels = new LinkedHashSet<>();
    Set<String> types = new LinkedHashSet<>();
    Neo4jPlans.names(details, labels, types);
    return List.of(labels, types);
  }

  @Test
  void labelsAndTypesAreReadFromTheDetailsWhereNeo4jWritesThem() {
    assertThat(names("n:Person")).containsExactly(Set.of("Person"), Set.of());
    assertThat(names("count( (:Person) ) AS `count(n)`")).containsExactly(Set.of("Person"), Set.of());
    assertThat(names("p:Person&Item")).containsExactly(Set.of("Person", "Item"), Set.of());
    assertThat(names("p:Person|Item")).containsExactly(Set.of("Person", "Item"), Set.of());
    assertThat(names("n:!Old AND n:(A|B)&C")).containsExactly(Set.of("Old", "A", "B", "C"), Set.of());
    assertThat(names("n:%")).containsExactly(Set.of(), Set.of());
    assertThat(names("n:Foo:Bar")).containsExactly(Set.of("Foo", "Bar"), Set.of());
    assertThat(names("n:`Person Name`")).containsExactly(Set.of("Person Name"), Set.of());
    assertThat(names("(a)-[anon_0:KNOWS]->(b)")).containsExactly(Set.of(), Set.of("KNOWS"));
    assertThat(names("(a)-[r:KNOWS|LIKES*1..3]->(b:City)")).containsExactly(Set.of("City"),
        Set.of("KNOWS", "LIKES"));
    assertThat(names("(a)-[r:KNOWS|:LIKES]-(b)")).containsExactly(Set.of(), Set.of("KNOWS", "LIKES"));
    assertThat(names("count( ()-[:KNOWS]->() ) AS `count(r)`")).containsExactly(Set.of(), Set.of("KNOWS"));
    assertThat(names("RANGE INDEX p:Person(name) WHERE name = $name, cache[p.name]"))
        .containsExactly(Set.of("Person"), Set.of());
    assertThat(names("RANGE INDEX (anon_0)-[k:KNOWS(since)]->(anon_1) WHERE since > $autoint_0"))
        .containsExactly(Set.of(), Set.of("KNOWS"));
    // Map keys, type predicates, quoted strings, backticked names, times and parameters name nothing.
    assertThat(names("(m {x: $autoint_0, name: 'a:Fake', other: \"b:Fake\"})")).containsExactly(Set.of(), Set.of());
    assertThat(names("x IS :: INTEGER AND y :: STRING")).containsExactly(Set.of(), Set.of());
    assertThat(names("`a:Fake` AS c, time('07:30:00') AS t, $p:x")).containsExactly(Set.of(), Set.of());
    assertThat(names("SET n:$($label)")).containsExactly(Set.of(), Set.of());
  }

  @Test
  void anIndexIsReadFromTheDetailsOfTheOperatorsThatSeekOrScanOne() {
    assertThat(Neo4jPlans.index("NodeUniqueIndexSeek", "UNIQUE p:Person(id) WHERE id = $autoint_0, cache[p.id]")
        .toString()).isEqualTo("{\"operator\":\"NodeUniqueIndexSeek\",\"index\":\"UNIQUE p:Person(id)\",\"type\":"
        + "\"UNIQUE\",\"entityType\":\"NODE\",\"labelOrType\":\"Person\",\"properties\":[\"id\"]}");
    assertThat(Neo4jPlans.index("DirectedRelationshipIndexSeekByRange", "RANGE INDEX (anon_0)-[k:KNOWS(since)]->"
        + "(anon_1) WHERE since > $autoint_0, cache[k.since]").toString()).isEqualTo("{\"operator\":"
        + "\"DirectedRelationshipIndexSeekByRange\",\"index\":\"RANGE INDEX (anon_0)-[k:KNOWS(since)]->(anon_1)\","
        + "\"type\":\"RANGE\",\"entityType\":\"RELATIONSHIP\",\"labelOrType\":\"KNOWS\",\"properties\":[\"since\"]}");
    assertThat(Neo4jPlans.index("NodeIndexSeek", "RANGE INDEX i:Item(i, j) WHERE i = $autoint_0 AND j = "
        + "$autoint_1").path("properties").toString()).isEqualTo("[\"i\",\"j\"]");
    assertThat(Neo4jPlans.index("NodeIndexContainsScan", "TEXT INDEX p:Person(bio) WHERE bio CONTAINS "
        + "$autostring_0").path("type").asString()).isEqualTo("TEXT");
    assertThat(Neo4jPlans.index("NodeIndexScan", "POINT INDEX p:`My Label`(`full name`) WHERE `full name` IS NOT "
        + "NULL").toString()).isEqualTo("{\"operator\":\"NodeIndexScan\",\"index\":\"POINT INDEX p:`My Label`(`full "
        + "name`)\",\"type\":\"POINT\",\"entityType\":\"NODE\",\"labelOrType\":\"My Label\",\"properties\":[\"full "
        + "name\"]}");
    // Details the summary can't read plainly keep what the operator says, without a guess.
    assertThat(Neo4jPlans.index("NodeIndexSeek", "p:Person(name) WHERE name = $name").toString())
        .isEqualTo("{\"operator\":\"NodeIndexSeek\",\"index\":\"p:Person(name)\"}");
    assertThat(Neo4jPlans.index("NodeIndexSeek", "RANGE INDEX p:Person(name").toString())
        .isEqualTo("{\"operator\":\"NodeIndexSeek\",\"index\":\"RANGE INDEX p:Person(name\",\"type\":\"RANGE\"}");
    // A schema command creates or drops an index; a label scan uses none.
    assertThat(Neo4jPlans.index("CreateIndex", "RANGE INDEX x FOR (:Probe) ON (x)")).isNull();
    assertThat(Neo4jPlans.index("DropIndex", "INDEX it_person_name")).isNull();
    assertThat(Neo4jPlans.index("NodeByLabelScan", "n:Person")).isNull();
  }

  @Test
  void whatTheServerWritesIsMadeVisibleAndCut() {
    String evil = "n.x = $p ‮\u001b[31m" + "z".repeat(2_000);
    Bolt.Plan plan = root(op("ProduceResults", 0, 1.0, "n", List.of("n​"), null,
        op("Filter", 1, 1.0, evil, List.of("n"), null)));
    List<Bolt.Note> notes = List.of(new Bolt.Note("01N00", null, "warn ‮" + "w".repeat(900), "WARNING",
        "DEPRECATION", null, null));
    JsonNode s = valid(result(plan, "r", false, notes, TestCtx.dev()));
    String details = s.at("/operators/1/details").asString();
    assertThat(details).startsWith("n.x = $p \\u202E\\e[31m").contains("…‹").hasSizeLessThan(1_100);
    assertThat(s.at("/operators/0/identifiers/0").asString()).isEqualTo("n\\u200B");
    assertThat(s.at("/notifications/0/description").asString()).startsWith("warn \\u202E").contains("…‹");
    assertThat(s.at("/notifications/0").has("position")).isFalse();
  }

  @Test
  void numbersReadAsPeopleWriteThem() {
    assertThat(Neo4jPlans.number(Neo4jJson.real(0.15000000000000002))).isEqualTo("0.15");
    assertThat(Neo4jPlans.number(Neo4jJson.real(32.0))).isEqualTo("32");
    assertThat(Neo4jPlans.number(Neo4jJson.real(9.375))).isEqualTo("9.38");
    assertThat(Neo4jPlans.number(Neo4jJson.real(0.003))).isEqualTo("0.003");
    assertThat(Neo4jPlans.number(Neo4jJson.real(123_456.7))).isEqualTo("123,457");
    assertThat(Neo4jPlans.number(Neo4jJson.real(Double.NaN))).isEqualTo("NaN");
  }

  @Test
  void identifiersOfAWideOperatorAreCut() {
    List<String> ids = new ArrayList<>();
    for (int i = 0; i < 50; i++) {
      ids.add("v" + i);
    }
    JsonNode s = valid(result(root(op("Projection", 0, 1.0, "x", ids, null)), false));
    assertThat(s.at("/operators/0/identifiers")).hasSize(Neo4jPlans.MAX_IDENTIFIERS + 1);
    assertThat(s.at("/operators/0/identifiers/" + Neo4jPlans.MAX_IDENTIFIERS).asString()).isEqualTo("…‹18 more›");
  }
}
