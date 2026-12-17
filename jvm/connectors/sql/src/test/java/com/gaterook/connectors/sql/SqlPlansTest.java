package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.sql.SqlPlans.Op;
import com.gaterook.connectors.sql.SqlPlans.Plan;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * The plans of sql_explain read without a server: each dialect's EXPLAIN output, in the shapes the servers write
 * (PostgreSQL 16, CockroachDB 26.3, MySQL 8.4, MariaDB 11.4, SQLite, SQL Server 2022, Oracle 23), into one summary,
 * and the answer cut to the call's limits.
 */
class SqlPlansTest {

  static final JsonNode OUTPUT = new JdbcSqlConnector(new PostgresDialect()).manifest().tools().stream()
      .filter(t -> t.name().equals(SqlTools.EXPLAIN)).findFirst().orElseThrow().outputSchema();

  private static SqlBounds.Text text(String s) {
    return new SqlBounds.Text(s, false);
  }

  // ── PostgreSQL ──────────────────────────────────────────────────────────────────────────────────────────────

  static final String POSTGRES_ANALYZED = """
      [{"Plan": {"Node Type": "Hash Join", "Join Type": "Left", "Startup Cost": 1.07, "Total Cost": 2.18,
         "Plan Rows": 3, "Actual Total Time": 0.05, "Actual Rows": 3, "Actual Loops": 1,
         "Plans": [
           {"Node Type": "Seq Scan", "Relation Name": "orders", "Alias": "o", "Total Cost": 1.03, "Plan Rows": 3,
            "Actual Total Time": 0.01, "Actual Rows": 3, "Actual Loops": 1},
           {"Node Type": "Hash", "Total Cost": 1.02, "Plan Rows": 2, "Plans": [
             {"Node Type": "Index Scan", "Index Name": "customers_pkey", "Relation Name": "customers",
              "Total Cost": 1.02, "Plan Rows": 2, "Actual Rows": 2, "Actual Loops": 1}]}]},
        "Planning Time": 0.2, "Execution Time": 0.08}]
      """;

  @Test
  void postgresJsonBecomesOperatorsFullScansAndIndexes() {
    Plan p = SqlPlans.postgres(PostgresDialect.EXPLAIN_ANALYZE, text(POSTGRES_ANALYZED), true);

    assertThat(p.format()).isEqualTo("json");
    assertThat(p.ops()).extracting(Op::depth, Op::operator).containsExactly(
        org.assertj.core.groups.Tuple.tuple(0, "Hash Join (Left)"), org.assertj.core.groups.Tuple.tuple(1, "Seq Scan"),
        org.assertj.core.groups.Tuple.tuple(1, "Hash"), org.assertj.core.groups.Tuple.tuple(2, "Index Scan"));
    assertThat(p.ops().get(1).fullScan()).isTrue();
    assertThat(p.ops().get(1).object()).isEqualTo("orders");
    assertThat(p.ops().get(3).index()).isEqualTo("customers_pkey");
    assertThat(p.estimatedRows()).isEqualTo(3);
    assertThat(p.estimatedCost()).isEqualTo(2.18);
    assertThat(p.actualRows()).isEqualTo(3);
    assertThat(p.actualTimeMs()).isEqualTo(0.08);
    assertThat(p.planningTimeMs()).isEqualTo(0.2);
    // The raw plan, pretty-printed as PostgreSQL prints it: a line each, for the cell limit.
    assertThat(p.raw()).hasSizeGreaterThan(20);
    assertThat(p.raw().subList(0, 4)).containsExactly("[", "  {", "    \"Plan\": {",
        "      \"Node Type\": \"Hash Join\",");

    ToolResult r = SqlPlans.result(p, "PostgreSQL 16", true, Fixtures.limits(Env.DEV));
    JsonNode s = r.structuredContent();
    assertThat(PostgresIT.validate(OUTPUT, s)).isEmpty();
    assertThat(s.at("/summary/fullScans").toString()).isEqualTo("[\"orders\"]");
    assertThat(s.at("/summary/indexes").toString()).isEqualTo("[\"customers_pkey\"]");
    assertThat(s.at("/summary/actualTimeMs").asDouble()).isEqualTo(0.08);
    assertThat(s.at("/summary/operators/1/fullScan").asBoolean()).isTrue();
    assertThat(s.path("truncated").asBoolean()).isFalse();
    String t = r.content().getFirst().text();
    assertThat(t).startsWith("PostgreSQL 16 plan · EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON): ~3 rows, cost 2.18 · "
        + "actual 3 rows in 0.08 ms");
    assertThat(t).contains("\n  Seq Scan on orders (~3 rows, cost 1.03; actual 3 rows, 0.01 ms) · full scan")
        .contains("Full scans: orders. Indexes used: customers_pkey.").contains("Plan (json):\n[");
  }

  @Test
  void aPlanThatIsntJsonKeepsItsLinesWithANote() {
    Plan p = SqlPlans.postgres(PostgresDialect.EXPLAIN, text("not json {"), false);

    assertThat(p.ops()).isEmpty();
    assertThat(p.raw()).containsExactly("not json {");
    assertThat(p.notes()).containsExactly("The plan couldn't be read as JSON.");
    Plan cut = SqlPlans.postgres(PostgresDialect.EXPLAIN, new SqlBounds.Text("[{\"Plan\": {", true), false);
    assertThat(cut.rawCut()).isTrue();
    assertThat(cut.notes()).singleElement().satisfies(n -> assertThat(n).contains("larger than GateRook reads"));
  }

  // ── CockroachDB ─────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void cockroachTextPlansAreReadNodeByNode() {
    List<String> lines = List.of("planning time: 1ms", "execution time: 2ms", "distribution: local",
        "vectorized: true", "", "• hash join", "│ estimated row count: 2", "│ equality: (id) = (order_id)", "│",
        "├── • scan", "│     actual row count: 2", "│     estimated row count: 2 (100% of the table; stats "
            + "collected 2 minutes ago)", "│     table: orders@orders_pkey", "│     spans: FULL SCAN", "│",
        "└── • scan", "      estimated row count: 1", "      table: items@items_order_idx",
        "      spans: [/1 - /1]", "", "index recommendations: 1", "1. type: index creation",
        "   SQL command: CREATE INDEX ON app.public.orders (customer) STORING (amount);");

    Plan p = SqlPlans.cockroach("EXPLAIN ANALYZE", lines, false, true);

    assertThat(p.ops()).extracting(Op::depth, Op::operator).containsExactly(
        org.assertj.core.groups.Tuple.tuple(0, "hash join"), org.assertj.core.groups.Tuple.tuple(1, "scan"),
        org.assertj.core.groups.Tuple.tuple(1, "scan"));
    Op orders = p.ops().get(1);
    assertThat(orders.object()).isEqualTo("orders");
    assertThat(orders.fullScan()).isTrue();
    assertThat(orders.index()).as("the primary index of a full scan is the table").isNull();
    assertThat(orders.actualRows()).isEqualTo(2);
    assertThat(p.ops().get(2).index()).isEqualTo("items_order_idx");
    assertThat(p.estimatedRows()).isEqualTo(2);
    assertThat(p.actualTimeMs()).isEqualTo(2);
    assertThat(p.planningTimeMs()).isEqualTo(1);
    assertThat(p.notes()).containsExactly("CockroachDB recommends: CREATE INDEX ON app.public.orders (customer) "
        + "STORING (amount);");
    assertThat(SqlPlans.duration("1m2.5s")).isEqualTo(62_500);
    assertThat(SqlPlans.duration("120µs")).isEqualTo(0.12);
  }

  // ── MySQL and MariaDB ───────────────────────────────────────────────────────────────────────────────────────

  static final String MYSQL_JSON = """
      {"query_block": {"select_id": 1, "cost_info": {"query_cost": "0.90"},
        "ordering_operation": {"using_filesort": true, "nested_loop": [
          {"table": {"table_name": "o", "access_type": "index", "key": "PRIMARY", "rows_examined_per_scan": 3,
                     "cost_info": {"prefix_cost": "0.55"}}},
          {"table": {"table_name": "c", "access_type": "eq_ref", "key": "PRIMARY", "rows_examined_per_scan": 1,
                     "cost_info": {"prefix_cost": "0.90"}}},
          {"table": {"table_name": "i", "access_type": "ALL", "rows_examined_per_scan": 7,
                     "cost_info": {"prefix_cost": "1.20"}}}]}}}
      """;

  @Test
  void mysqlJsonNamesAccessTypesAndKeys() {
    Plan p = SqlPlans.mysqlJson("EXPLAIN FORMAT=JSON", text(MYSQL_JSON), false);

    assertThat(p.ops()).extracting(Op::operator).containsExactly("Ordering (filesort)", "Nested loop",
        "Full index scan", "Unique index lookup", "Table scan");
    assertThat(p.ops()).extracting(Op::depth).containsExactly(0, 1, 2, 2, 2);
    Op o = p.ops().get(2);
    assertThat(o.fullScan()).isTrue();
    assertThat(o.index()).as("InnoDB's PRIMARY is the table").isNull();
    assertThat(p.ops().get(3).index()).isEqualTo("PRIMARY");
    assertThat(p.ops().get(4).estimatedRows()).isEqualTo(7);
    assertThat(p.estimatedCost()).isEqualTo(0.9);
  }

  @Test
  void mariaDbAnalyzeAddsActualRowsAndTimes() {
    String json = """
        {"query_optimization": {"r_total_time_ms": 0.06},
         "query_block": {"select_id": 1, "cost": 0.0167, "r_loops": 1, "r_total_time_ms": 0.02,
           "nested_loop": [{"table": {"table_name": "o", "access_type": "ref", "key": "c_idx", "loops": 1,
             "r_loops": 1, "rows": 3, "r_rows": 2, "cost": 0.011, "r_table_time_ms": 0.008}}]}}
        """;

    Plan p = SqlPlans.mysqlJson("ANALYZE FORMAT=JSON", text(json), true);

    Op o = p.ops().get(1);
    assertThat(o.operator()).isEqualTo("Index lookup");
    assertThat(o.index()).isEqualTo("c_idx");
    assertThat(o.estimatedRows()).isEqualTo(3);
    assertThat(o.actualRows()).isEqualTo(2);
    assertThat(o.actualTimeMs()).isEqualTo(0.008);
    assertThat(o.loops()).isEqualTo(1);
    assertThat(p.actualTimeMs()).isEqualTo(0.02);
    assertThat(p.planningTimeMs()).isEqualTo(0.06);
    assertThat(p.estimatedCost()).isEqualTo(0.0167);
  }

  @Test
  void mysqlAnalyzeTreeIsReadLineByLine() {
    String tree = """
        -> Nested loop inner join  (cost=0.25..0.9 rows=1) (actual time=0.0528..0.0735 rows=1 loops=1)
            -> Filter: ((probe.o.s = 'a') and (probe.o.c is not null))  (cost=0.55 rows=1) \
        (actual time=0.0273..0.0479 rows=1 loops=1)
                -> Index scan on o using PRIMARY  (cost=0.55 rows=3) (actual time=0.00754..0.00854 rows=3 loops=1)
            -> Single-row index lookup on c using PRIMARY (id=probe.o.c)  (cost=0.35 rows=1) \
        (actual time=0.00225..0.00229 rows=1 loops=1)
            -> Table scan on i  (cost=0.25 rows=2) (never executed)
        """;

    Plan p = SqlPlans.mysqlTree("EXPLAIN ANALYZE", text(tree));

    assertThat(p.ops()).extracting(Op::depth).containsExactly(0, 1, 2, 1, 1);
    assertThat(p.ops().get(2).fullScan()).isTrue();
    assertThat(p.ops().get(2).object()).isEqualTo("o");
    assertThat(p.ops().get(2).index()).isNull();
    assertThat(p.ops().get(3).index()).isEqualTo("PRIMARY");
    assertThat(p.ops().get(3).object()).isEqualTo("c");
    assertThat(p.ops().get(4).actualRows()).isNull();
    assertThat(p.estimatedCost()).isEqualTo(0.9);
    assertThat(p.actualRows()).isEqualTo(1);
    assertThat(p.actualTimeMs()).isEqualTo(0.0735);
    assertThat(p.format()).isEqualTo("text");
  }

  // ── SQLite ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void sqliteRowsAreDrawnAsTheShellDrawsThem() {
    Plan p = SqlPlans.sqlite("EXPLAIN QUERY PLAN", List.of(new SqlPlans.SqliteRow(2, 0, "SCAN o"),
        new SqlPlans.SqliteRow(4, 0, "SEARCH c USING INTEGER PRIMARY KEY (rowid=?)"),
        new SqlPlans.SqliteRow(7, 0, "USE TEMP B-TREE FOR ORDER BY"),
        new SqlPlans.SqliteRow(9, 4, "SCAN x USING COVERING INDEX x_by_y")), false);

    assertThat(p.raw()).containsExactly("QUERY PLAN", "|--SCAN o", "|--SEARCH c USING INTEGER PRIMARY KEY (rowid=?)",
        "|  `--SCAN x USING COVERING INDEX x_by_y", "`--USE TEMP B-TREE FOR ORDER BY");
    assertThat(p.ops()).filteredOn(Op::fullScan).extracting(Op::object).containsExactly("o", "x");
    assertThat(p.ops()).extracting(Op::index).containsExactly(null, "INTEGER PRIMARY KEY", "x_by_y", null);
    assertThat(p.estimatedRows()).isNull();
  }

  // ── SQL Server ──────────────────────────────────────────────────────────────────────────────────────────────

  static final String SHOWPLAN = "<?xml version=\"1.0\" encoding=\"utf-16\"?><ShowPlanXML "
      + "xmlns=\"http://schemas.microsoft.com/sqlserver/2004/07/showplan\" Version=\"1.564\"><BatchSequence><Batch>"
      + "<Statements><StmtSimple StatementText=\"SELECT name FROM dbo.orders WHERE amount &gt; 10\" "
      + "StatementEstRows=\"2\" StatementSubTreeCost=\"0.0032875\" StatementType=\"SELECT\"><QueryPlan>"
      + "<MissingIndexes><MissingIndexGroup Impact=\"87.5\"><MissingIndex Database=\"[app]\" Schema=\"[dbo]\" "
      + "Table=\"[orders]\"><ColumnGroup Usage=\"INEQUALITY\"><Column Name=\"[amount]\" ColumnId=\"3\"/>"
      + "</ColumnGroup><ColumnGroup Usage=\"INCLUDE\"><Column Name=\"[name]\" ColumnId=\"2\"/></ColumnGroup>"
      + "</MissingIndex></MissingIndexGroup></MissingIndexes>"
      + "<RelOp NodeId=\"0\" PhysicalOp=\"Nested Loops\" LogicalOp=\"Inner Join\" EstimateRows=\"2\" "
      + "EstimatedTotalSubtreeCost=\"0.0032875\"><RunTimeInformation><RunTimeCountersPerThread Thread=\"0\" "
      + "ActualRows=\"2\" ActualExecutions=\"1\" ActualElapsedms=\"1\"/></RunTimeInformation><NestedLoops>"
      + "<RelOp NodeId=\"1\" PhysicalOp=\"Clustered Index Scan\" LogicalOp=\"Clustered Index Scan\" "
      + "EstimateRows=\"2\" EstimatedTotalSubtreeCost=\"0.0032831\"><IndexScan><Object Database=\"[app]\" "
      + "Schema=\"[dbo]\" Table=\"[orders]\" Index=\"[PK__orders]\" IndexKind=\"Clustered\"/></IndexScan></RelOp>"
      + "<RelOp NodeId=\"2\" PhysicalOp=\"Index Seek\" LogicalOp=\"Index Seek\" EstimateRows=\"1\" "
      + "EstimatedTotalSubtreeCost=\"0.0001\"><IndexScan><Object Database=\"[app]\" Schema=\"[dbo]\" "
      + "Table=\"[items]\" Index=\"[items_by_order]\"/></IndexScan></RelOp></NestedLoops></RelOp>"
      + "<QueryTimeStats CpuTime=\"1\" ElapsedTime=\"3\"/></QueryPlan></StmtSimple></Statements></Batch>"
      + "</BatchSequence></ShowPlanXML>";

  @Test
  void sqlServerShowplanNamesOperatorsObjectsAndMissingIndexes() {
    Plan p = SqlPlans.sqlServer("SET STATISTICS XML ON", text(SHOWPLAN), true);

    assertThat(p.ops()).extracting(Op::depth, Op::operator).containsExactly(
        org.assertj.core.groups.Tuple.tuple(0, "Nested Loops (Inner Join)"),
        org.assertj.core.groups.Tuple.tuple(1, "Clustered Index Scan"),
        org.assertj.core.groups.Tuple.tuple(1, "Index Seek"));
    assertThat(p.ops().get(1).fullScan()).isTrue();
    assertThat(p.ops().get(1).object()).isEqualTo("dbo.orders");
    assertThat(p.ops().get(1).index()).as("the clustered index is the table").isNull();
    assertThat(p.ops().get(2).index()).isEqualTo("items_by_order");
    assertThat(p.estimatedRows()).isEqualTo(2);
    assertThat(p.estimatedCost()).isEqualTo(0.0032875);
    assertThat(p.actualRows()).isEqualTo(2);
    assertThat(p.actualTimeMs()).isEqualTo(3);
    assertThat(p.ops().getFirst().actualTimeMs()).isEqualTo(1);
    assertThat(p.missingIndexes()).singleElement().satisfies(m -> {
      assertThat(m.table()).isEqualTo("dbo.orders");
      assertThat(m.impact()).isEqualTo(87.5);
      assertThat(m.inequality()).containsExactly("amount");
      assertThat(m.include()).containsExactly("name");
    });
    // One line a tag, and a ">" inside a quoted attribute value doesn't end the tag.
    assertThat(p.raw()).contains("      <Statements>", "          <QueryPlan>")
        .anySatisfy(l -> assertThat(l).contains("amount &gt; 10"));
    assertThat(SqlPlans.xmlLines("<a b=\"x>y\" c='<'><d/>text</a>")).containsExactly("<a b=\"x>y\" c='<'>",
        "  <d/>", "  text", "</a>");
    ToolResult r = SqlPlans.result(p, "SQL Server 16.0", true, Fixtures.limits(Env.DEV));
    assertThat(PostgresIT.validate(OUTPUT, r.structuredContent())).isEmpty();
    assertThat(r.content().getFirst().text()).contains("Missing index on dbo.orders: (amount) INCLUDE (name), "
        + "impact 87.50%");
  }

  @Test
  void xmlWithAnEntityOrADoctypeIsNotRead() {
    String evil = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>"
        + "<ShowPlanXML xmlns=\"http://schemas.microsoft.com/sqlserver/2004/07/showplan\">&e;</ShowPlanXML>";

    Plan p = SqlPlans.sqlServer("SET SHOWPLAN_XML ON", text(evil), false);

    assertThat(p.ops()).isEmpty();
    assertThat(p.notes()).containsExactly("The plan couldn't be read as XML.");
    assertThat(String.join("\n", p.raw())).doesNotContain("root:");
  }

  // ── Oracle ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void oraclePlanTableRowsAndTheDisplay() {
    Plan p = SqlPlans.oracle("EXPLAIN PLAN INTO SYS.PLAN_TABLE$", List.of(
        new SqlPlans.OracleRow(0, 0, "SELECT STATEMENT", null, null, null, null, 2.0, 3.0),
        new SqlPlans.OracleRow(1, 1, "TABLE ACCESS", "FULL", "APP", "ORDERS", "TABLE", 2.0, 3.0),
        new SqlPlans.OracleRow(2, 1, "INDEX", "UNIQUE SCAN", "APP", "CUSTOMERS_PK", "INDEX (UNIQUE)", 1.0, 0.0)),
        List.of("Plan hash value: 1", "| Id | Operation |"), false);

    assertThat(p.ops()).extracting(Op::operator).containsExactly("SELECT STATEMENT", "TABLE ACCESS FULL",
        "INDEX UNIQUE SCAN");
    assertThat(p.ops().get(1).fullScan()).isTrue();
    assertThat(p.ops().get(1).object()).isEqualTo("APP.ORDERS");
    assertThat(p.ops().get(2).index()).isEqualTo("APP.CUSTOMERS_PK");
    assertThat(p.estimatedRows()).isEqualTo(2);
    assertThat(p.estimatedCost()).isEqualTo(3);
    assertThat(p.raw()).containsExactly("Plan hash value: 1", "| Id | Operation |");
  }

  // ── Limits ──────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void theRawPlanIsCutToTheCellAndResponseLimits() {
    List<String> lines = new ArrayList<>();
    for (int i = 0; i < 5_000; i++) {
      lines.add("line " + i + " " + "x".repeat(100));
    }
    lines.add("y".repeat(20_000));
    Plan p = new SqlPlans.Builder("EXPLAIN", "text").raw(lines, false).build();
    Limits small = new Limits(100, 100, 64 * 1024, 1024 * 1024, 64 * 1024, 64 * 1024, 50, Duration.ofSeconds(5),
        Duration.ofSeconds(5), Duration.ofSeconds(5), null);

    ToolResult r = SqlPlans.result(p, "PostgreSQL 16", false, small);

    JsonNode plan = r.structuredContent().path("plan");
    assertThat(plan.size()).isGreaterThan(10).isLessThan(5_000);
    for (JsonNode line : plan) {
      assertThat(line.asString()).hasSizeLessThanOrEqualTo(50 + 40);
    }
    assertThat(r.structuredContent().path("truncated").asBoolean()).isTrue();
    assertThat(r.truncated()).isTrue();
    long bytes = SqlBounds.jsonBytes(r.structuredContent()) + r.content().getFirst().text().getBytes(
        java.nio.charset.StandardCharsets.UTF_8).length;
    assertThat(bytes).as("structured content and text together").isLessThanOrEqualTo(64 * 1024);
    assertThat(r.content().getFirst().text()).endsWith("… the plan was cut to the call's limits.");
    assertThat(PostgresIT.validate(OUTPUT, r.structuredContent())).isEmpty();
  }

  @Test
  void aPlanOfManyOperatorsShowsTheFirstOnesAndSaysHowManyMore() {
    SqlPlans.Builder b = new SqlPlans.Builder("EXPLAIN (FORMAT JSON)", "json");
    for (int i = 0; i < SqlPlans.MAX_NODES + 10; i++) {
      b.add(new Op(1, "Seq Scan", "t" + i, null, 1.0, 1.0, null, null, null, true));
    }

    ToolResult r = SqlPlans.result(b.build(), "PostgreSQL 16", false, Fixtures.limits(Env.DEV));

    assertThat(r.structuredContent().at("/summary/operators").size()).isEqualTo(SqlPlans.MAX_NODES);
    assertThat(r.structuredContent().at("/summary/operatorsTruncated").asBoolean()).isTrue();
    assertThat(r.content().getFirst().text()).contains("… 10 more operators");
  }
}
