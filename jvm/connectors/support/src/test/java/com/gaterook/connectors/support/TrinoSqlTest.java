package com.gaterook.connectors.support;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connectors.support.TrinoSql.Kind;
import com.gaterook.connectors.support.TrinoSql.Role;
import com.gaterook.connectors.support.TrinoSql.Statement;
import java.util.List;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** Trino's and Athena's statements as the gateway reads them: one reader, each engine's own statements and rules. */
class TrinoSqlTest {

  @Test
  void eachEngineKeepsItsOwnReading() {
    // A backslash is a character to Trino; Athena refuses it in a name, as Hive could read it as an escape.
    assertThat(TrinoSql.TRINO.read("SELECT * FROM \"sa\\les\".orders").kind()).isEqualTo(Kind.READ);
    assertThat(TrinoSql.ATHENA.read("SELECT * FROM \"sa\\les\".orders").kind()).isEqualTo(Kind.UNREADABLE);
    // Trino plans ALTER TABLE … EXECUTE by its read; on Athena it is Hive's DDL, with no read to plan.
    assertThat(TrinoSql.TRINO.read("ALTER TABLE s.t EXECUTE optimize").planned()).isEqualTo("SELECT 1 FROM s.t");
    Statement athena = TrinoSql.ATHENA.read("ALTER TABLE s.t EXECUTE optimize");
    assertThat(athena.planned()).isNull();
    assertThat(athena.hive()).isTrue();
  }

  /** Trino's statements: by Trino's tokens, refusing what the gateway can't read with certainty. */
  @Nested
  class Trino {

    private static Statement read(String sql) {
      return TrinoSql.TRINO.read(sql);
    }

    @Test
    void readsAreQueriesShowsDescribesAndExplains() {
      for (String sql : List.of("SELECT * FROM tpch.tiny.nation", "select 1", "WITH t AS (SELECT 1 x) SELECT x FROM t",
          "VALUES 1, 2", "((SELECT 1))", "SHOW TABLES FROM tpch.tiny", "SHOW SCHEMAS", "DESCRIBE tpch.tiny.nation",
          "EXPLAIN SELECT 1", "EXPLAIN (TYPE IO, FORMAT JSON) SELECT * FROM nation", "SHOW CREATE TABLE nation",
          "SHOW STATS FOR nation", "SHOW STATS FOR (SELECT * FROM nation)", "SHOW COLUMNS FROM nation",
          "SHOW FUNCTIONS LIKE 'abs'", "SHOW GRANTS ON TABLE nation",
          "WITH RECURSIVE t(n) AS (VALUES 1) SELECT * FROM t", "SELECT * FROM TABLE(sequence(start => 1, stop => 3))",
          "SELECT * FROM TABLE(system.builtin.exclude_columns(input => TABLE(nation), "
              + "columns => DESCRIPTOR(comment)))")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.READ);
        assertThat(st.planned()).as(sql).isNotNull();
      }
      // The plan of EXPLAIN is the plan of the query it explains.
      assertThat(read("EXPLAIN (TYPE DISTRIBUTED) SELECT * FROM nation").planned()).isEqualTo("SELECT * FROM nation");
      assertThat(read("SHOW STATS FOR (SELECT * FROM nation)").planned()).isEqualTo("SELECT * FROM nation");
    }

    @Test
    void stringsNamesAndCommentsHideNothing() {
      // A semicolon or a keyword inside a string, a name or a comment is neither.
      assertThat(read("SELECT 'a; DROP TABLE x' AS s").kind()).isEqualTo(Kind.READ);
      assertThat(read("SELECT 'it''s', \"na\"\"me\" FROM t").kind()).isEqualTo(Kind.READ);
      assertThat(read("SELECT 1 -- ; DELETE FROM t\n").kind()).isEqualTo(Kind.READ);
      assertThat(read("SELECT 1 /* ; DROP */").kind()).isEqualTo(Kind.READ);
      assertThat(read("SELECT U&'\\0041' UESCAPE '\\'").kind()).isEqualTo(Kind.READ);
      // A final semicolon is cut off: Trino refuses it; what runs is the statement without it.
      Statement st = read("SELECT 1;  -- done");
      assertThat(st.kind()).isEqualTo(Kind.READ);
      assertThat(st.sql()).isEqualTo("SELECT 1");
      // A comment ends at a line break, and a line break ends it whatever follows.
      assertThat(read("SELECT 1 -- x\rDELETE FROM t").kind()).isEqualTo(Kind.READ);
    }

    @Test
    void whatCantBeReadWithCertaintyIsRefused() {
      for (String sql : List.of("SELECT 'open", "SELECT \"open", "SELECT 1 /* open", "SELECT 1 /* a /* b */ */",
          "SELECT 1 */", "SELECT `x` FROM t", "SELECT 1 FROM t\u0000", "SELECT \"\" FROM t", "", "   ",
          "SELECT naïve FROM t", "SELECT 1 --   DELETE", "FROBNICATE t", "(SHOW TABLES)", "TABLE nation")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isIn(Kind.UNREADABLE, Kind.FORBIDDEN);
        assertThat(st.problem()).as(sql).isNotBlank();
      }
      for (String sql : List.of("SELECT 1; SELECT 2", "SELECT 1; DELETE FROM t", "SELECT 1;;")) {
        assertThat(read(sql).kind()).as(sql).isEqualTo(Kind.FORBIDDEN);
      }
    }

    @Test
    void sessionsAccessTransactionsAndProceduresStayWithPeople() {
      for (String sql : List.of("SET SESSION query_max_run_time = '1h'", "RESET SESSION query_max_run_time",
          "SET ROLE admin", "SET SESSION AUTHORIZATION alice", "RESET SESSION AUTHORIZATION", "SET PATH hive.sales",
          "SET TIME ZONE 'UTC'", "USE hive.sales", "GRANT SELECT ON t TO alice", "REVOKE SELECT ON t FROM alice",
          "DENY SELECT ON t TO alice", "CREATE ROLE admin", "DROP ROLE admin", "START TRANSACTION", "COMMIT",
          "ROLLBACK", "PREPARE q FROM SELECT 1", "EXECUTE q", "EXECUTE IMMEDIATE 'DELETE FROM t'",
          "DEALLOCATE PREPARE q", "CALL system.runtime.kill_query(query_id => 'x')",
          "CREATE CATALOG pg USING postgresql", "DROP CATALOG pg", "WITH SESSION query_max_run_time = '1h' SELECT 1",
          "EXPLAIN ANALYZE SELECT 1",
          "EXPLAIN ANALYZE INSERT INTO t VALUES 1", "EXPLAIN INSERT INTO t VALUES 1", "SHOW SESSION",
          "ALTER SCHEMA s SET AUTHORIZATION alice", "ALTER TABLE t SET AUTHORIZATION ROLE r",
          "CREATE SCHEMA s AUTHORIZATION alice", "DESCRIBE INPUT q", "DESCRIBE OUTPUT q")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.FORBIDDEN);
        assertThat(st.problem()).as(sql).isNotBlank();
      }
    }

    @Test
    void tableFunctionsThatReachOutsideAndAiFunctionsAreRefused() {
      for (String sql : List.of("SELECT * FROM TABLE(postgresql.system.query(query => 'DELETE FROM users'))",
          "SELECT * FROM TABLE(system.query(query => 'SELECT 1'))", "SELECT * FROM TABLE(query(query => 'x'))",
          "SELECT * FROM TABLE ( \"pg\".\"system\".\"query\" (query => 'x'))",
          "SELECT * FROM TABLE(elastic.system.raw_query(schema => 'a', index => 'b', query => '{}'))",
          "SELECT llm.ai.ai_gen('hello')", "SELECT ai_classify(comment, ARRAY['a', 'b']) FROM nation",
          "INSERT INTO memory.default.t SELECT * FROM TABLE(pg.system.query(query => 'x'))")) {
        assertThat(read(sql).kind()).as(sql).isEqualTo(Kind.FORBIDDEN);
      }
      // A name that only looks like one, in a string or a comment, isn't a call.
      assertThat(read("SELECT 'TABLE(pg.system.query(x))' -- ai_gen(").kind()).isEqualTo(Kind.READ);
      // A table argument of a built-in function is a table, not a call.
      assertThat(read("SELECT * FROM TABLE(exclude_columns(input => TABLE(tpch.tiny.nation), "
          + "columns => DESCRIPTOR(comment)))").kind()).isEqualTo(Kind.READ);
    }

    @Test
    void qualifiedFunctionsBecomeCatalogRefs() {
      Statement st = read("SELECT other.lib.f(x), abs(x), system.builtin.abs(x), s.g(x) FROM t");
      assertThat(st.kind()).isEqualTo(Kind.READ);
      assertThat(st.refs()).extracting(r -> r.name().text()).containsExactly("other.lib.f");
      assertThat(st.refs().getFirst().role()).isEqualTo(Role.FUNCTION);
      assertThat(read("SELECT a.b.c.d(1)").kind()).isEqualTo(Kind.FORBIDDEN);
    }

    @Test
    void changesNameTheirTarget() {
      record Case(String sql, String type, String target, Role role) {}
      for (Case c : List.of(
          new Case("INSERT INTO memory.default.t (id) VALUES (1)", "INSERT", "memory.default.t", Role.TABLE),
          new Case("insert into t select * from u", "INSERT", "t", Role.TABLE),
          new Case("UPDATE hive.s.t SET a = 1 WHERE id = 2", "UPDATE", "hive.s.t", Role.TABLE),
          new Case("DELETE FROM \"Hive\".s.t WHERE true", "DELETE", "hive.s.t", Role.TABLE),
          new Case("MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE", "MERGE", "t", Role.TABLE),
          new Case("TRUNCATE TABLE memory.default.t", "TRUNCATE TABLE", "memory.default.t", Role.TABLE),
          new Case("CREATE TABLE memory.default.t (id bigint)", "CREATE TABLE", "memory.default.t", Role.TABLE),
          new Case("CREATE TABLE IF NOT EXISTS memory.default.t AS SELECT 1 x", "CREATE TABLE AS", "memory.default.t",
              Role.TABLE),
          new Case("CREATE OR REPLACE VIEW v AS SELECT 1 x", "CREATE VIEW", "v", Role.TABLE),
          new Case("CREATE MATERIALIZED VIEW IF NOT EXISTS mv AS SELECT 1 x", "CREATE MATERIALIZED VIEW", "mv",
              Role.TABLE),
          new Case("CREATE SCHEMA IF NOT EXISTS memory.reports", "CREATE SCHEMA", "memory.reports", Role.SCHEMA),
          new Case("ALTER TABLE IF EXISTS memory.default.t ADD COLUMN c varchar", "ALTER TABLE", "memory.default.t",
              Role.TABLE),
          new Case("ALTER TABLE hive.s.t EXECUTE optimize(file_size_threshold => '10MB')", "ALTER TABLE", "hive.s.t",
              Role.TABLE),
          new Case("DROP TABLE IF EXISTS memory.default.t", "DROP TABLE", "memory.default.t", Role.TABLE),
          new Case("DROP SCHEMA memory.reports CASCADE", "DROP SCHEMA", "memory.reports", Role.SCHEMA),
          new Case("COMMENT ON COLUMN memory.default.t.id IS 'key'", "COMMENT ON COLUMN", "memory.default.t.id",
              Role.COLUMN),
          new Case("REFRESH MATERIALIZED VIEW hive.s.mv", "REFRESH MATERIALIZED VIEW", "hive.s.mv", Role.TABLE),
          new Case("ANALYZE hive.s.t", "ANALYZE", "hive.s.t", Role.TABLE),
          new Case("CREATE FUNCTION memory.default.twice(x bigint) RETURNS bigint RETURN x * 2", "CREATE FUNCTION",
              "memory.default.twice", Role.FUNCTION))) {
        Statement st = read(c.sql());
        assertThat(st.kind()).as(c.sql()).isEqualTo(Kind.CHANGE);
        assertThat(st.type()).as(c.sql()).isEqualTo(c.type());
        assertThat(st.target().name().text()).as(c.sql()).isEqualTo(c.target());
        assertThat(st.target().role()).as(c.sql()).isEqualTo(c.role());
      }
      // A renamed table and a LIKE source are names the connection checks too.
      assertThat(read("ALTER TABLE a.s.t RENAME TO b.s.t").refs()).extracting(r -> r.name().text())
          .containsExactly("b.s.t");
      assertThat(read("CREATE TABLE a.s.t (LIKE b.s.u INCLUDING PROPERTIES)").refs()).extracting(r -> r.name().text())
          .containsExactly("b.s.u");
    }

    @Test
    void aWriteIsPlannedByAReadOfWhatItReads() {
      record Case(String sql, String read) {}
      for (Case c : List.of(
          // INSERT: its query, after the target, a branch and a column list.
          new Case("INSERT INTO memory.default.t SELECT * FROM tpch.tiny.nation", "SELECT * FROM tpch.tiny.nation"),
          new Case("INSERT INTO t (id, \"Name, Full\") VALUES (1, 'x, y')", "VALUES (1, 'x, y')"),
          new Case("insert into t (select 1)", "select 1"),
          new Case("INSERT INTO t (a) ((SELECT 1) UNION ALL (SELECT 2))", "(SELECT 1) UNION ALL (SELECT 2)"),
          new Case("INSERT INTO t WITH x AS (SELECT 1 a) SELECT a FROM x;", "WITH x AS (SELECT 1 a) SELECT a FROM x"),
          new Case("INSERT INTO iceberg.s.t @ audit (id) SELECT id FROM u -- copy\n", "SELECT id FROM u"),
          new Case("  INSERT INTO t /* the query */ SELECT 'INSERT INTO x' AS s", "SELECT 'INSERT INTO x' AS s"),
          // CREATE TABLE AS: its query, without WITH [NO] DATA and the parentheses around it.
          new Case("CREATE TABLE IF NOT EXISTS memory.default.t (a, b) COMMENT 'AS SELECT' WITH (x = 'AS') AS "
              + "SELECT 1, 2 WITH NO DATA", "SELECT 1, 2"),
          new Case("CREATE OR REPLACE TABLE t AS (WITH x AS (SELECT 1 a) SELECT a FROM x) WITH DATA",
              "WITH x AS (SELECT 1 a) SELECT a FROM x"),
          new Case("CREATE TABLE \"AS\" AS SELECT * FROM (SELECT 1 AS \"WITH\") WHERE true", "SELECT * FROM (SELECT 1 "
              + "AS \"WITH\") WHERE true"),
          // DELETE: the rows it reads.
          new Case("DELETE FROM memory.default.t WHERE id IN (SELECT id FROM hive.s.u) -- old",
              "SELECT 1 FROM memory.default.t WHERE id IN (SELECT id FROM hive.s.u)"),
          new Case("DELETE FROM \"My Table\"", "SELECT 1 FROM \"My Table\""),
          new Case("DELETE FROM t -- all old rows\nWHERE ts < DATE '2020-01-01'",
              "SELECT 1 FROM t WHERE ts < DATE '2020-01-01'"),
          new Case("DELETE FROM t @ b WHERE id = 1", "SELECT 1 FROM t WHERE id = 1"),
          // UPDATE: the new values, from the rows it reads.
          new Case("UPDATE t SET a = 'x, y = z', b = coalesce(b, ARRAY[1, 2]), \"c\" = CASE WHEN a = 1 THEN 2 ELSE 3 "
              + "END WHERE id = (SELECT max(id) FROM u)", "SELECT 'x, y = z', coalesce(b, ARRAY[1, 2]), CASE WHEN "
              + "a = 1 THEN 2 ELSE 3 END FROM t WHERE id = (SELECT max(id) FROM u)"),
          new Case("UPDATE hive.s.t SET paid = true", "SELECT true FROM hive.s.t"),
          // MERGE: every condition and value, over the target joined with the source.
          new Case("MERGE INTO memory.default.t AS a USING (SELECT * FROM tpch.tiny.nation) n ON a.id = n.nationkey "
              + "WHEN MATCHED AND n.name = 'WHEN MATCHED' THEN UPDATE SET name = n.name, note = 'x' "
              + "WHEN MATCHED THEN DELETE "
              + "WHEN NOT MATCHED THEN INSERT (id, name) VALUES (n.nationkey, upper(n.name))",
              "SELECT n.name = 'WHEN MATCHED', n.name, 'x', n.nationkey, upper(n.name) FROM memory.default.t a FULL "
                  + "JOIN (SELECT * FROM tpch.tiny.nation) n ON a.id = n.nationkey"),
          new Case("MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE",
              "SELECT 1 FROM t FULL JOIN u ON t.id = u.id"),
          new Case("MERGE INTO t \"T\" USING s.u AS \"U\" ON CASE WHEN \"U\".k = 1 THEN \"T\".id ELSE 0 END = \"U\".id "
              + "WHEN NOT MATCHED AND (SELECT count(*) FROM v) > 0 THEN INSERT VALUES (\"U\".id, ROW(1, 2))",
              "SELECT (SELECT count(*) FROM v) > 0, \"U\".id, ROW(1, 2) FROM t \"T\" FULL JOIN s.u AS \"U\" ON CASE "
                  + "WHEN \"U\".k = 1 THEN \"T\".id ELSE 0 END = \"U\".id"),
          // Statements that read and write one table: the table.
          new Case("ANALYZE hive.s.t WITH (partitions = ARRAY[ARRAY['1']])", "SELECT 1 FROM hive.s.t"),
          new Case("REFRESH MATERIALIZED VIEW hive.s.mv", "SELECT 1 FROM hive.s.mv"),
          new Case("ALTER TABLE hive.s.t EXECUTE optimize(file_size_threshold => '10MB') WHERE part = 1",
              "SELECT 1 FROM hive.s.t WHERE part = 1"),
          new Case("ALTER TABLE iceberg.s.t EXECUTE expire_snapshots", "SELECT 1 FROM iceberg.s.t"),
          new Case("ALTER MATERIALIZED VIEW iceberg.s.mv EXECUTE optimize", "SELECT 1 FROM iceberg.s.mv"))) {
        Statement st = read(c.sql());
        assertThat(st.kind()).as(c.sql()).isEqualTo(Kind.CHANGE);
        assertThat(st.planned()).as(c.sql()).isEqualTo(c.read());
        // The read is one query the gateway reads as a read: never the write itself.
        assertThat(read(st.planned()).kind()).as(c.sql()).isEqualTo(Kind.READ);
      }
      // What is sent is still the statement itself.
      assertThat(read("INSERT INTO t SELECT 1;").sql()).isEqualTo("INSERT INTO t SELECT 1");
    }

    @Test
    void aDataDefinitionStatementHasNoRead() {
      for (String sql : List.of("CREATE TABLE t (id bigint)", "CREATE TABLE a.s.t (LIKE b.s.u)", "DROP TABLE t",
          "ALTER TABLE t ADD COLUMN c varchar", "ALTER TABLE t RENAME TO u",
          "ALTER MATERIALIZED VIEW mv SET PROPERTIES x = 1", "TRUNCATE TABLE t", "COMMENT ON TABLE t IS 'x'",
          "CREATE VIEW v AS SELECT * FROM t",
          "CREATE MATERIALIZED VIEW mv AS SELECT 1 x", "CREATE SCHEMA memory.s", "ALTER VIEW v REFRESH",
          "CREATE FUNCTION memory.default.twice(x bigint) RETURNS bigint RETURN x * 2")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.CHANGE);
        assertThat(st.planned()).as(sql).isNull();
      }
    }

    @Test
    void aWriteWhoseReadCantBeBuiltWithCertaintyIsRefused() {
      for (String sql : List.of("INSERT INTO t", "INSERT INTO t (a, b)", "INSERT INTO t (a b) SELECT 1, 2",
          "INSERT INTO t (a,) SELECT 1", "INSERT INTO t TABLE u", "INSERT INTO t @ SELECT 1",
          "INSERT INTO t x SELECT 1", "INSERT INTO t VALUES (1", "INSERT INTO t SELECT ARRAY[1, 2) FROM u",
          "CREATE TABLE t AS", "CREATE TABLE t AS WITH NO DATA", "CREATE TABLE t AS TABLE u",
          "DELETE FROM t x WHERE true", "DELETE FROM t WHERE", "DELETE FROM t USING u",
          "UPDATE t SET (a, b) = (1, 2)", "UPDATE t SET a = WHERE id = 1", "UPDATE t SET a = 1, WHERE id = 1",
          "UPDATE t SET a = 1 WHERE", "UPDATE t a SET a = 1", "UPDATE t SET a = CASE WHEN b THEN 1 WHERE c",
          "UPDATE t SET a.b = 1",
          "MERGE INTO t USING a JOIN b ON a.id = b.id ON t.id = a.id WHEN MATCHED THEN DELETE",
          "MERGE INTO t USING u ON t.id = u.id", "MERGE INTO t USING u WHEN MATCHED THEN DELETE",
          "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN UPSERT",
          "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED AND THEN DELETE",
          "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE x",
          "MERGE INTO t USING u ON t.id = u.id WHEN NOT MATCHED BY SOURCE THEN DELETE",
          "MERGE INTO t USING u ON t.id = u.id WHEN NOT MATCHED THEN INSERT VALUES ()",
          "MERGE INTO t USING u ON t.id = u.id WHEN NOT MATCHED THEN INSERT VALUES (1) x",
          "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN UPDATE SET",
          "ANALYZE t x", "REFRESH MATERIALIZED VIEW mv x", "ALTER TABLE t EXECUTE", "ALTER TABLE t EXECUTE x y",
          "ALTER TABLE t EXECUTE optimize(a => 1 WHERE p = 1")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isIn(Kind.UNREADABLE, Kind.FORBIDDEN);
        assertThat(st.problem()).as(sql).isNotBlank();
        assertThat(st.planned()).as(sql).isNull();
      }
      // A CREATE TABLE AS whose query sets session properties is refused as the read would be.
      Statement session = read("CREATE TABLE t AS WITH SESSION query_max_run_time = '1h' SELECT 1");
      assertThat(session.kind()).isEqualTo(Kind.FORBIDDEN);
      assertThat(session.problem()).contains("WITH SESSION");
      assertThat(read("INSERT INTO t TABLE u").problem()).contains("SELECT * FROM table");
      assertThat(read("MERGE INTO t USING a JOIN b ON a.id = b.id ON t.id = a.id WHEN MATCHED THEN DELETE").problem())
          .contains("subquery");
    }

    @Test
    void theTextOfAnExplainedQueryIsWhereItsTokensAre() {
      // Leading white space before the statement doesn't move where the explained query starts.
      assertThat(read("  \n EXPLAIN SELECT 1").planned()).isEqualTo("SELECT 1");
      assertThat(read("\tSHOW STATS FOR (SELECT * FROM nation)").planned()).isEqualTo("SELECT * FROM nation");
    }

    @Test
    void showAndDescribeNameWhatTheyShow() {
      assertThat(read("SHOW CATALOGS").catalogs()).isTrue();
      assertThat(read("SHOW SCHEMAS FROM hive").refs()).extracting(r -> r.name().catalog(r.role()))
          .containsExactly("hive");
      assertThat(read("SHOW TABLES IN hive.sales").refs()).extracting(r -> r.name().catalog(r.role()))
          .containsExactly("hive");
      assertThat(read("DESCRIBE hive.sales.orders").refs()).extracting(r -> r.name().catalog(r.role()))
          .containsExactly("hive");
      assertThat(read("DESCRIBE orders").refs().getFirst().name().catalog(Role.TABLE)).isNull();
      Statement create = read("SHOW CREATE TABLE secret.s.t");
      assertThat(create.planless()).isTrue();
      assertThat(create.refs().getFirst().name().catalog(create.refs().getFirst().role())).isEqualTo("secret");
      assertThat(read("SHOW STATS FOR secret.s.t").planless()).isTrue();
      assertThat(read("SHOW BRANCHES FROM TABLE iceberg.s.t").refs()).hasSize(1);
      assertThat(read("SHOW ROLES FROM hive").refs()).hasSize(1);
    }

    @Test
    void anArgumentNameIsOneDottedName() {
      assertThat(TrinoSql.TRINO.qualified("tpch.tiny.nation").parts()).containsExactly("tpch", "tiny", "nation");
      assertThat(TrinoSql.TRINO.qualified("\"Sales\".\"Order Lines\"").parts()).containsExactly("Sales", "Order Lines");
      assertThat(TrinoSql.TRINO.qualified("ORDERS").parts()).containsExactly("orders");
      for (String bad : List.of("a.b.c.d", "a; DROP TABLE b", "a b", "a.", "'a'", "a -- x", "a;", "")) {
        assertThat(TrinoSql.TRINO.qualified(bad)).as(bad).isNull();
      }
    }
  }

  /** Athena's statements: Trino's queries and Hive's DDL, refusing where the two could part. */
  @Nested
  class Athena {

    private static Statement read(String sql) {
      return TrinoSql.ATHENA.read(sql);
    }

    @Test
    void queriesArePlannedAndHiveReadsAreNot() {
      for (String sql : List.of("SELECT * FROM sales.orders", "WITH t AS (SELECT 1 x) SELECT x FROM t", "VALUES 1",
          "EXPLAIN SELECT * FROM sales.orders", "SELECT regexp_like(note, '\\d+') FROM sales.orders")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.READ);
        assertThat(st.hive()).as(sql).isFalse();
        assertThat(st.planned()).as(sql).isNotNull();
      }
      for (String sql : List.of("SHOW TABLES IN sales", "SHOW DATABASES", "SHOW COLUMNS IN sales.orders",
          "SHOW PARTITIONS sales.orders", "SHOW TBLPROPERTIES sales.orders", "SHOW CREATE TABLE `sales`.`orders`",
          "DESCRIBE FORMATTED sales.orders", "DESC sales.orders", "SHOW VIEWS IN sales", "DESCRIBE VIEW sales.v")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.READ);
        assertThat(st.hive()).as(sql).isTrue();
        assertThat(st.planned()).as(sql).isNull();
      }
      assertThat(read("SHOW COLUMNS IN orders IN sales").refs().getFirst().name().text()).isEqualTo("sales.orders");
    }

    @Test
    void hiveStatementsCarryNoBackslashOrBlockComment() {
      // To Hive a backslash escapes the next character; to Trino it is one. Where they could part, nothing is guessed.
      assertThat(read("SHOW TABLES IN sales 'x\\' ; DROP TABLE t; --'").kind()).isIn(Kind.UNREADABLE, Kind.FORBIDDEN);
      assertThat(read("CREATE EXTERNAL TABLE sales.t (a string) COMMENT 'it\\'s' LOCATION 's3://acme/t/'").kind())
          .isEqualTo(Kind.UNREADABLE);
      assertThat(read("DESCRIBE /* x */ sales.orders").kind()).isEqualTo(Kind.UNREADABLE);
      assertThat(read("DESCRIBE sales.orders -- the table").kind()).isEqualTo(Kind.READ);
      // Backquoted names are Hive's; a query keeps its backslashes in strings.
      Statement ddl = read("CREATE EXTERNAL TABLE `sales`.`clicks` (`id` string) LOCATION 's3://acme-data/clicks/'");
      assertThat(ddl.kind()).isEqualTo(Kind.CHANGE);
      assertThat(ddl.target().name().text()).isEqualTo("sales.clicks");
      assertThat(read("SELECT * FROM \"sa\\les\".orders").kind()).isEqualTo(Kind.UNREADABLE);
    }

    @Test
    void dataExportsExternalFunctionsAndSessionsAreRefused() {
      for (String sql : List.of("UNLOAD (SELECT * FROM sales.orders) TO 's3://acme-exports/' WITH (format = 'PARQUET')",
          "USING EXTERNAL FUNCTION f(x bigint) RETURNS bigint LAMBDA 'acme-fn' SELECT f(1)",
          "PREPARE q FROM SELECT * FROM sales.orders WHERE id = ?", "EXECUTE q USING 1", "DEALLOCATE PREPARE q",
          "EXPLAIN ANALYZE SELECT * FROM sales.orders", "GRANT SELECT ON sales.orders TO alice", "USE sales",
          "SET SESSION x = 1", "START TRANSACTION", "WITH SESSION x = 1 SELECT 1",
          "SELECT * FROM TABLE(system.query(query => 'DELETE FROM users'))", "SELECT 1; SELECT 2",
          "EXPLAIN INSERT INTO sales.t SELECT 1")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.FORBIDDEN);
        assertThat(st.problem()).as(sql).isNotBlank();
      }
    }

    @Test
    void changesNameTheirTargetAndEngine() {
      record Case(String sql, String type, String target, Role role, boolean hive) {}
      for (Case c : List.of(
          new Case("INSERT INTO sales.orders SELECT * FROM staging.orders", "INSERT", "sales.orders", Role.TABLE,
              false),
          new Case("UPDATE sales.orders SET paid = true WHERE id = 1", "UPDATE", "sales.orders", Role.TABLE, false),
          new Case("DELETE FROM sales.orders WHERE id = 1", "DELETE", "sales.orders", Role.TABLE, false),
          new Case("MERGE INTO sales.orders t USING staging.orders s ON t.id = s.id WHEN MATCHED THEN DELETE", "MERGE",
              "sales.orders", Role.TABLE, false),
          new Case("CREATE TABLE sales.daily WITH (format = 'PARQUET') AS SELECT 1 x", "CREATE TABLE AS", "sales.daily",
              Role.TABLE, false),
          new Case("CREATE OR REPLACE VIEW sales.v AS SELECT 1 x", "CREATE OR REPLACE VIEW", "sales.v", Role.TABLE,
              false),
          new Case("CREATE DATABASE IF NOT EXISTS reports", "CREATE DATABASE", "reports", Role.SCHEMA, true),
          new Case("ALTER TABLE sales.orders ADD PARTITION (dt = '2026-11-11') LOCATION 's3://acme/o/dt=2026-11-11/'",
              "ALTER TABLE", "sales.orders", Role.TABLE, true),
          new Case("MSCK REPAIR TABLE sales.orders", "MSCK REPAIR TABLE", "sales.orders", Role.TABLE, true),
          new Case("DROP TABLE IF EXISTS sales.daily", "DROP TABLE", "sales.daily", Role.TABLE, true),
          new Case("OPTIMIZE sales.orders REWRITE DATA USING BIN_PACK", "OPTIMIZE", "sales.orders", Role.TABLE, false),
          new Case("VACUUM sales.orders", "VACUUM", "sales.orders", Role.TABLE, false))) {
        Statement st = read(c.sql());
        assertThat(st.kind()).as(c.sql()).isEqualTo(Kind.CHANGE);
        assertThat(st.type()).as(c.sql()).isEqualTo(c.type());
        assertThat(st.target().name().text()).as(c.sql()).isEqualTo(c.target());
        assertThat(st.target().role()).as(c.sql()).isEqualTo(c.role());
        assertThat(st.hive()).as(c.sql()).isEqualTo(c.hive());
      }
    }

    @Test
    void aWriteIsPlannedByAReadOfWhatItReads() {
      record Case(String sql, String read) {}
      for (Case c : List.of(
          new Case("INSERT INTO sales.orders SELECT * FROM staging.orders", "SELECT * FROM staging.orders"),
          new Case("INSERT INTO sales.orders (id, \"Note, long\") VALUES (1, 'x, y'), (2, 'INSERT INTO')",
              "VALUES (1, 'x, y'), (2, 'INSERT INTO')"),
          new Case("INSERT INTO sales.orders (SELECT 1) -- one", "SELECT 1"),
          new Case(" INSERT INTO sales.orders WITH s AS (SELECT * FROM staging.orders) SELECT * FROM s;",
              "WITH s AS (SELECT * FROM staging.orders) SELECT * FROM s"),
          new Case("CREATE TABLE sales.daily WITH (format = 'PARQUET', external_location = 's3://acme/AS/') AS "
              + "SELECT dt, count(*) AS n FROM sales.orders GROUP BY dt WITH NO DATA",
              "SELECT dt, count(*) AS n FROM sales.orders GROUP BY dt"),
          new Case("CREATE TABLE stored AS (WITH x AS (SELECT 1 a) SELECT a FROM x) WITH DATA",
              "WITH x AS (SELECT 1 a) SELECT a FROM x"),
          new Case("DELETE FROM sales.orders WHERE id IN (SELECT id FROM hr.salaries) -- old",
              "SELECT 1 FROM sales.orders WHERE id IN (SELECT id FROM hr.salaries)"),
          new Case("DELETE FROM \"sales\".\"Order Lines\"", "SELECT 1 FROM \"sales\".\"Order Lines\""),
          new Case("DELETE FROM sales.orders -- old rows\nWHERE dt < '2020-01-01'",
              "SELECT 1 FROM sales.orders WHERE dt < '2020-01-01'"),
          new Case("UPDATE sales.orders SET paid = true, note = 'x, y = z', total = CASE WHEN total > 0 THEN total "
              + "ELSE 0 END WHERE id = (SELECT max(id) FROM staging.orders)", "SELECT true, 'x, y = z', CASE WHEN "
              + "total > 0 THEN total ELSE 0 END FROM sales.orders WHERE id = (SELECT max(id) FROM staging.orders)"),
          new Case("MERGE INTO accounts t USING monthly_accounts_update s\n    ON (t.customer = s.customer)\n"
              + "    WHEN MATCHED AND s.address = 'Centreville'\n        THEN DELETE\n    WHEN MATCHED\n"
              + "        THEN UPDATE\n"
              + "            SET purchases = s.purchases + t.purchases, address = s.address\n    WHEN NOT MATCHED\n"
              + "        THEN INSERT (customer, purchases, address)\n              VALUES(s.customer, s.purchases, "
              + "s.address)", "SELECT s.address = 'Centreville', s.purchases + t.purchases, s.address, s.customer, "
              + "s.purchases, s.address FROM accounts t FULL JOIN monthly_accounts_update s ON (t.customer = "
              + "s.customer)"),
          new Case("MERGE INTO sales.orders AS o USING (SELECT * FROM staging.orders) AS s ON o.id = s.id WHEN MATCHED "
              + "THEN DELETE", "SELECT 1 FROM sales.orders o FULL JOIN (SELECT * FROM staging.orders) AS s ON o.id = "
              + "s.id"))) {
        Statement st = read(c.sql());
        assertThat(st.kind()).as(c.sql()).isEqualTo(Kind.CHANGE);
        assertThat(st.hive()).as(c.sql()).isFalse();
        assertThat(st.planned()).as(c.sql()).isEqualTo(c.read());
        Statement query = read(st.planned());
        assertThat(query.kind()).as(c.sql()).isEqualTo(Kind.READ);
        assertThat(query.hive()).as(c.sql()).isFalse();
      }
    }

    @Test
    void otherChangesHaveNoRead() {
      for (String sql : List.of("CREATE EXTERNAL TABLE sales.t (a string) STORED AS PARQUET LOCATION 's3://acme/t/'",
          "CREATE TABLE sales.t (id int) STORED AS ORC LOCATION 's3://acme/t/' TBLPROPERTIES ('table_type' = "
              + "'ICEBERG')", "CREATE OR REPLACE VIEW sales.v AS SELECT * FROM sales.orders", "DROP TABLE sales.t",
          "ALTER TABLE sales.orders ADD COLUMNS (note string)", "MSCK REPAIR TABLE sales.orders",
          "OPTIMIZE sales.orders REWRITE DATA USING BIN_PACK", "VACUUM sales.orders", "CREATE DATABASE reports")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isEqualTo(Kind.CHANGE);
        assertThat(st.planned()).as(sql).isNull();
      }
      // Hive's STORED AS names a file format: such a table is Hive's, with Hive's rules.
      Statement hive = read("CREATE EXTERNAL TABLE sales.t (a string) STORED AS PARQUET LOCATION 's3://acme/t/'");
      assertThat(hive.type()).isEqualTo("CREATE TABLE");
      assertThat(hive.hive()).isTrue();
      assertThat(read("CREATE TABLE sales.t (a int) STORED AS PARQUET LOCATION 's3://acme/t\\/'").kind())
          .isEqualTo(Kind.UNREADABLE);
    }

    @Test
    void aWriteWhoseReadCantBeBuiltWithCertaintyIsRefused() {
      for (String sql : List.of("INSERT INTO sales.t", "INSERT INTO sales.t (a b) SELECT 1, 2", "INSERT INTO sales.t "
              + "TABLE staging.t", "INSERT INTO sales.t VALUES (1", "INSERT INTO sales.t @ b SELECT 1",
          "CREATE TABLE sales.t AS", "CREATE TABLE sales.t AS WITH DATA", "DELETE FROM sales.t x WHERE true",
          "DELETE FROM sales.t WHERE", "UPDATE sales.t SET (a) = (1)", "UPDATE sales.t SET a = WHERE id = 1",
          "UPDATE sales.t SET a = CASE WHEN b THEN 1 WHERE c",
          "MERGE INTO sales.t USING a JOIN b ON a.id = b.id ON t.id = a.id WHEN MATCHED THEN DELETE",
          "MERGE INTO sales.t USING staging.t s ON t.id = s.id", "MERGE INTO sales.t USING staging.t s ON t.id = s.id "
              + "WHEN MATCHED THEN UPDATE SET (a = 1)",
          "CREATE TABLE sales.t AS WITH SESSION x = 1 SELECT 1")) {
        Statement st = read(sql);
        assertThat(st.kind()).as(sql).isIn(Kind.UNREADABLE, Kind.FORBIDDEN);
        assertThat(st.problem()).as(sql).isNotBlank();
        assertThat(st.planned()).as(sql).isNull();
      }
    }

    @Test
    void theTextOfAnExplainedQueryIsWhereItsTokensAre() {
      assertThat(read("   EXPLAIN SELECT * FROM sales.orders").planned()).isEqualTo("SELECT * FROM sales.orders");
    }

    @Test
    void namesKnowTheirCatalogAndDatabase() {
      TrinoSql.Name table = TrinoSql.ATHENA.qualified("awsdatacatalog.sales.orders");
      assertThat(table.catalog(Role.TABLE)).isEqualTo("awsdatacatalog");
      assertThat(table.schema(Role.TABLE)).isEqualTo("sales");
      TrinoSql.Name two = TrinoSql.ATHENA.qualified("sales.orders");
      assertThat(two.catalog(Role.TABLE)).isNull();
      assertThat(two.schema(Role.TABLE)).isEqualTo("sales");
      assertThat(TrinoSql.ATHENA.qualified("orders").schema(Role.TABLE)).isNull();
      assertThat(TrinoSql.ATHENA.qualified("reports").schema(Role.SCHEMA)).isEqualTo("reports");
      assertThat(TrinoSql.ATHENA.qualified("`sales`.`Order Lines`").parts()).containsExactly("sales", "Order Lines");
      for (String bad : List.of("a.b.c.d", "a; DROP TABLE b", "a b", "a -- x", "\"a\\b\"")) {
        assertThat(TrinoSql.ATHENA.qualified(bad)).as(bad).isNull();
      }
    }
  }
}
