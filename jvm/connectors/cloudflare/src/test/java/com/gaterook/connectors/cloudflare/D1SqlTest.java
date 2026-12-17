package com.gaterook.connectors.cloudflare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** {@link D1Sql}: what a read is, what a change is, and what can't be read with certainty, in SQLite's dialect. */
class D1SqlTest {

  static Stream<Arguments> reads() {
    return Stream.of(
        arguments("SELECT 1", "SELECT", 0),
        arguments("select * from users where id = ?", "SELECT", 1),
        arguments("SELECT * FROM users WHERE email = ? AND id > ?2", "SELECT", 2),
        arguments("SELECT ?3, ?", "SELECT", 4),
        arguments("SELECT * FROM users;", "SELECT", 0),
        arguments("SELECT * FROM users ;\n  -- the end\n", "SELECT", 0),
        arguments("WITH recent AS (SELECT * FROM orders WHERE created_at > ?) SELECT count(*) FROM recent", "WITH", 1),
        arguments("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 10) SELECT x FROM n",
            "WITH", 0),
        arguments("VALUES (1, 'a'), (2, 'b')", "VALUES", 0),
        arguments("EXPLAIN SELECT * FROM users", "EXPLAIN", 0),
        arguments("EXPLAIN QUERY PLAN SELECT * FROM users WHERE email = ?", "EXPLAIN", 1),
        arguments("PRAGMA table_info(users)", "PRAGMA", 0),
        arguments("pragma TABLE_XINFO(\"order items\")", "PRAGMA", 0),
        arguments("PRAGMA index_list('users');", "PRAGMA", 0),
        arguments("PRAGMA foreign_key_list([orders])", "PRAGMA", 0),
        arguments("PRAGMA table_list(users)", "PRAGMA", 0),
        arguments("PRAGMA index_info(users_email)", "PRAGMA", 0),
        arguments("PRAGMA index_xinfo(`users_email`)", "PRAGMA", 0),
        arguments("SELECT 'DELETE FROM users; DROP TABLE x' AS text", "SELECT", 0),
        arguments("SELECT 'it''s; DROP TABLE x' AS text", "SELECT", 0),
        arguments("SELECT \"delete\", [drop], `update`, \"a\"\"; DROP\" FROM t", "SELECT", 0),
        arguments("SELECT 1 -- DROP TABLE users", "SELECT", 0),
        arguments("SELECT /* DELETE FROM users; */ 1", "SELECT", 0),
        arguments("SELECT * FROM t WHERE note = '--' AND x = '/*' AND y = '*/'", "SELECT", 0),
        arguments("SELECT replace(email, '@', ' at ') FROM users", "SELECT", 0),
        arguments("SELECT REPLACE (email, '@', ' at ') FROM users", "SELECT", 0),
        arguments("SELECT x'00ff' AS b, X'' AS empty", "SELECT", 0),
        arguments("SELECT * FROM pragma_table_info('users')", "SELECT", 0),
        arguments("SELECT 1e5, .5, 0x1F, 1.5e-3, 10", "SELECT", 0),
        arguments("select\n\tid,\n\tupdated_at, deleted, created_by, dropped_at\nfrom users", "SELECT", 0),
        arguments("SELECT 'naïve', \"café\" FROM t -- ünïcode in a comment", "SELECT", 0),
        arguments("SELECT * FROM t WHERE a IN (SELECT b FROM u WHERE c = ?) ORDER BY a LIMIT ? OFFSET ?", "SELECT", 3),
        arguments("SELECT CASE WHEN a THEN 'begin' ELSE 'end' END FROM t", "SELECT", 0));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("reads")
  void readsAreRead(String sql, String kind, int parameters) throws Exception {
    D1Sql.Read read = D1Sql.read(sql);
    assertThat(read.kind()).isEqualTo(kind);
    assertThat(read.parameters()).isEqualTo(parameters);
  }

  static Stream<Arguments> refusedReads() {
    return Stream.of(
        arguments("DELETE FROM users", D1Sql.NOT_A_READ),
        arguments("INSERT INTO t VALUES (1)", D1Sql.NOT_A_READ),
        arguments("REPLACE INTO t VALUES (1)", D1Sql.NOT_A_READ),
        arguments("UPDATE t SET a = 1", D1Sql.NOT_A_READ),
        arguments("CREATE TABLE t (a)", D1Sql.NOT_A_READ),
        arguments("DROP TABLE t", D1Sql.NOT_A_READ),
        arguments("ALTER TABLE t ADD COLUMN b", D1Sql.NOT_A_READ),
        arguments("WITH x AS (SELECT 1) DELETE FROM users", D1Sql.NOT_A_READ),
        arguments("WITH x AS (SELECT id FROM users) UPDATE users SET a = 1 WHERE id IN x", D1Sql.NOT_A_READ),
        arguments("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x", D1Sql.NOT_A_READ),
        arguments("WITH x AS (SELECT 1) REPLACE INTO t SELECT * FROM x", D1Sql.NOT_A_READ),
        arguments("with x as (select 1) DeLeTe from users", D1Sql.NOT_A_READ),
        arguments("EXPLAIN DELETE FROM t", D1Sql.NOT_A_READ),
        arguments("EXPLAIN PRAGMA table_info(t)", D1Sql.NOT_A_READ),
        arguments("SELECT 1delete FROM t", D1Sql.NOT_A_READ),
        arguments("SHOW TABLES", D1Sql.NOT_A_READ),
        arguments("SELECT 1; DROP TABLE users", "d1_one_statement"),
        arguments("SELECT 1; SELECT 2", "d1_one_statement"),
        arguments("SELECT ';'; DELETE FROM t", "d1_one_statement"),
        arguments("ATTACH DATABASE 'other.db' AS other", D1Sql.REFUSED),
        arguments("DETACH other", D1Sql.REFUSED),
        arguments("VACUUM", D1Sql.REFUSED),
        arguments("REINDEX users", D1Sql.REFUSED),
        arguments("ANALYZE", D1Sql.REFUSED),
        arguments("BEGIN", D1Sql.REFUSED),
        arguments("COMMIT", D1Sql.REFUSED),
        arguments("END", D1Sql.REFUSED),
        arguments("ROLLBACK", D1Sql.REFUSED),
        arguments("SAVEPOINT a", D1Sql.REFUSED),
        arguments("RELEASE a", D1Sql.REFUSED),
        arguments("SELECT 1 FROM t WHERE begin = 1", D1Sql.REFUSED),
        arguments("SELECT release FROM versions", D1Sql.REFUSED),
        arguments("SELECT * FROM t UNION SELECT * FROM u WHERE vacuum = 1", D1Sql.REFUSED),
        arguments("PRAGMA writable_schema = 1", D1Sql.REFUSED),
        arguments("PRAGMA foreign_keys = OFF", D1Sql.REFUSED),
        arguments("PRAGMA table_info", D1Sql.REFUSED),
        arguments("PRAGMA main.table_info(users)", D1Sql.REFUSED),
        arguments("PRAGMA table_info(users) = 1", D1Sql.REFUSED),
        arguments("PRAGMA journal_mode(WAL)", D1Sql.REFUSED),
        arguments("SELECT * FROM t WHERE id IN (SELECT 1) AND x = pragma", D1Sql.REFUSED),
        arguments("SELECT load_extension('evil')", D1Sql.REFUSED),
        arguments("SELECT \"LOAD_EXTENSION\" ('evil')", D1Sql.REFUSED),
        arguments("SELECT [readfile]('/etc/passwd')", D1Sql.REFUSED),
        arguments("SELECT writefile('a', 'b')", D1Sql.REFUSED),
        arguments("SELECT edit('x') FROM t", D1Sql.REFUSED),
        arguments("SELECT fts3_tokenizer /* a gap */ ('simple')", D1Sql.REFUSED),
        arguments("SELECT * FROM t WHERE a = 'unclosed", D1Sql.UNREADABLE),
        arguments("SELECT \"unclosed FROM t", D1Sql.UNREADABLE),
        arguments("SELECT `unclosed FROM t", D1Sql.UNREADABLE),
        arguments("SELECT [unclosed FROM t", D1Sql.UNREADABLE),
        arguments("SELECT 1 /* an open comment", D1Sql.UNREADABLE),
        arguments("SELECT /* a /* b */ 1", D1Sql.UNREADABLE),
        arguments("SELECT 1 AS naïve", D1Sql.UNREADABLE),
        arguments("SELECT * FROM t WHERE a = :name", D1Sql.UNREADABLE),
        arguments("SELECT * FROM t WHERE a = @name", D1Sql.UNREADABLE),
        arguments("SELECT * FROM t WHERE a = $name", D1Sql.UNREADABLE),
        arguments("SELECT * FROM t WHERE a = #1", D1Sql.UNREADABLE),
        arguments("SELECT a$b FROM t", D1Sql.UNREADABLE),
        arguments("SELECT x'0g'", D1Sql.UNREADABLE),
        arguments("SELECT x'abc'", D1Sql.UNREADABLE),
        arguments("SELECT x'ab", D1Sql.UNREADABLE),
        arguments("SELECT 1\u0007", D1Sql.UNREADABLE),
        arguments("SELECT 1\r\nFROM t", D1Sql.UNREADABLE),
        arguments("SELECT '‮evil'", D1Sql.UNREADABLE),
        arguments("SELECT 1 -- ​", D1Sql.UNREADABLE),
        arguments("", D1Sql.UNREADABLE),
        arguments("   ", D1Sql.UNREADABLE),
        arguments(";", D1Sql.UNREADABLE),
        arguments("-- only a comment", D1Sql.UNREADABLE),
        arguments("\"SELECT\" 1", D1Sql.UNREADABLE),
        arguments("(SELECT 1)", D1Sql.UNREADABLE),
        arguments("SELECT " + "1, ".repeat(40_000) + "1", D1Sql.UNREADABLE));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("refusedReads")
  void everythingElseIsRefusedAsARead(String sql, String rule) {
    assertThatThrownBy(() -> D1Sql.read(sql))
        .isInstanceOfSatisfying(Refusal.class, r -> assertThat(r.rule).as(r.getMessage()).isEqualTo(rule));
  }

  static Stream<Arguments> changes() {
    return Stream.of(
        arguments("INSERT INTO users (email) VALUES (?)", "INSERT INTO users", 1),
        arguments("INSERT OR REPLACE INTO \"main\".\"users\" VALUES (1)", "INSERT INTO main.users", 0),
        arguments("REPLACE INTO kv VALUES ('a', 'b')", "REPLACE INTO kv", 0),
        arguments("INSERT INTO log VALUES ('UPDATE users SET x = 1; DROP TABLE users')", "INSERT INTO log", 0),
        arguments("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = excluded.a", "INSERT INTO t", 0),
        arguments("UPDATE users SET plan = 'pro' WHERE id = ?", "UPDATE users", 1),
        arguments("UPDATE users SET plan = 'pro'", "UPDATE users [every row]", 0),
        arguments("UPDATE OR IGNORE users SET a = (SELECT b FROM c WHERE c.id = users.id)",
            "UPDATE users [every row]", 0),
        arguments("UPDATE users SET a = 1 FROM teams WHERE teams.id = users.team", "UPDATE users", 0),
        arguments("DELETE FROM sessions WHERE expires_at < ?", "DELETE FROM sessions", 1),
        arguments("DELETE FROM sessions", "DELETE FROM sessions [every row]", 0),
        arguments("DELETE FROM sessions RETURNING id", "DELETE FROM sessions [every row]", 0),
        arguments("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT, release TEXT)",
            "CREATE TABLE notes", 0),
        arguments("CREATE TABLE copy AS SELECT * FROM notes", "CREATE TABLE copy", 0),
        arguments("CREATE UNIQUE INDEX users_email ON users (email)", "CREATE INDEX users_email", 0),
        arguments("CREATE VIEW active AS SELECT * FROM users WHERE active = 1", "CREATE VIEW active", 0),
        arguments("CREATE TEMP VIEW recent AS SELECT 1", "CREATE VIEW recent", 0),
        arguments("CREATE VIRTUAL TABLE docs USING fts5(title, body)", "CREATE VIRTUAL TABLE docs", 0),
        arguments("CREATE TRIGGER touch AFTER UPDATE ON notes BEGIN UPDATE notes SET updated = CASE WHEN 1 THEN 2 "
            + "END WHERE id = NEW.id; SELECT RAISE(ROLLBACK, 'no'); END; CREATE INDEX notes_updated ON notes "
            + "(updated)", "CREATE TRIGGER touch; CREATE INDEX notes_updated", 0),
        arguments("ALTER TABLE users ADD COLUMN plan TEXT", "ALTER TABLE users", 0),
        arguments("ALTER TABLE users RENAME TO members", "ALTER TABLE users", 0),
        arguments("ALTER TABLE users DROP COLUMN legacy", "ALTER TABLE users [drops column legacy of users]", 0),
        arguments("DROP TABLE IF EXISTS old_logs", "DROP TABLE old_logs [drops table old_logs]", 0),
        arguments("DROP INDEX users_email", "DROP INDEX users_email [drops index users_email]", 0),
        arguments("DELETE FROM a WHERE x = 1; UPDATE b SET y = 2; DROP VIEW v",
            "DELETE FROM a; UPDATE b [every row]; DROP VIEW v [drops view v]", 0));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("changes")
  void changesAreReadStatementByStatement(String sql, String described, int parameters) throws Exception {
    D1Sql.Script script = D1Sql.changes(sql);
    assertThat(script.statements().stream().map(w -> w.title() + (w.everyRow() ? " [every row]" : "")
        + (w.dropped() != null ? " [drops " + w.dropped() + "]" : "")).collect(Collectors.joining("; ")))
        .isEqualTo(described);
    assertThat(script.parameters()).isEqualTo(parameters);
  }

  static Stream<Arguments> refusedChanges() {
    return Stream.of(
        arguments("SELECT * FROM users", D1Sql.NOT_A_CHANGE),
        arguments("VALUES (1)", D1Sql.NOT_A_CHANGE),
        arguments("EXPLAIN DELETE FROM t", D1Sql.NOT_A_CHANGE),
        arguments("WITH x AS (SELECT 1) DELETE FROM t", D1Sql.NOT_A_CHANGE),
        arguments("WITH x AS (SELECT 1) SELECT * FROM x", D1Sql.NOT_A_CHANGE),
        arguments("PRAGMA foreign_keys = OFF", D1Sql.REFUSED),
        arguments("PRAGMA table_info(users)", D1Sql.REFUSED),
        arguments("UPDATE t SET a = 1; PRAGMA writable_schema = 1", D1Sql.REFUSED),
        arguments("ATTACH 'other.db' AS other", D1Sql.REFUSED),
        arguments("INSERT INTO other.t SELECT * FROM t; DETACH other", D1Sql.REFUSED),
        arguments("VACUUM", D1Sql.REFUSED),
        arguments("BEGIN TRANSACTION", D1Sql.REFUSED),
        arguments("UPDATE t SET a = 1; COMMIT", D1Sql.REFUSED),
        arguments("END", D1Sql.REFUSED),
        arguments("ROLLBACK", D1Sql.REFUSED),
        arguments("SAVEPOINT s", D1Sql.REFUSED),
        arguments("RELEASE s", D1Sql.REFUSED),
        arguments("REINDEX users", D1Sql.REFUSED),
        arguments("ANALYZE", D1Sql.REFUSED),
        arguments("INSERT INTO t SELECT load_extension('x')", D1Sql.REFUSED),
        arguments("CREATE TRIGGER t AFTER INSERT ON x BEGIN SELECT writefile('a', 'b'); END", D1Sql.REFUSED),
        arguments("CREATE VIRTUAL TABLE f USING fsdir('/')", D1Sql.REFUSED),
        arguments("CREATE VIRTUAL TABLE f USING fts3(body)", D1Sql.REFUSED),
        arguments("CREATE DATABASE x", D1Sql.REFUSED),
        arguments("DROP DATABASE x", D1Sql.REFUSED),
        arguments("ALTER INDEX i RENAME TO j", D1Sql.REFUSED),
        arguments("CREATE TRIGGER t AFTER INSERT ON x BEGIN DELETE FROM y;", D1Sql.UNREADABLE),
        arguments("CREATE TRIGGER begin AFTER INSERT ON x BEGIN DELETE FROM y; END", D1Sql.UNREADABLE),
        arguments("INSERT INTO t VALUES ('unclosed)", D1Sql.UNREADABLE),
        arguments("UPDATE t SET a = :value", D1Sql.UNREADABLE),
        arguments("UPDATE t SET a = 1 /* unclosed", D1Sql.UNREADABLE),
        arguments("INSERT INTO t VALUES ('\u0000')", D1Sql.UNREADABLE),
        arguments("INSERT INTO t VALUES (1); INSERT INTO t VALUES (?)", D1Sql.STATEMENTS),
        arguments("INSERT INTO t VALUES (1);".repeat(21), D1Sql.STATEMENTS));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("refusedChanges")
  void everythingElseIsRefusedAsAChange(String sql, String rule) {
    assertThatThrownBy(() -> D1Sql.changes(sql))
        .isInstanceOfSatisfying(Refusal.class, r -> assertThat(r.rule).as(r.getMessage()).isEqualTo(rule));
  }

  @Test
  void statementsKeepTheirExactTextAndATriggerKeepsItsBody() throws Exception {
    String sql = "-- schema of notes\nCREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);\n"
        + "CREATE TRIGGER notes_ai AFTER INSERT ON notes BEGIN\n  INSERT INTO log VALUES (NEW.id, ';');\n"
        + "  UPDATE stats SET n = n + 1;\nEND;\n/* done */";
    List<D1Sql.Write> writes = D1Sql.changes(sql).statements();
    assertThat(writes).hasSize(2);
    assertThat(writes.get(0).text(sql)).isEqualTo("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)");
    assertThat(writes.get(1).text(sql)).isEqualTo("CREATE TRIGGER notes_ai AFTER INSERT ON notes BEGIN\n  INSERT "
        + "INTO log VALUES (NEW.id, ';');\n  UPDATE stats SET n = n + 1;\nEND");
    assertThat(writes.get(1).everyRow()).as("a trigger's body is no statement of its own").isFalse();
    assertThat(D1Sql.changes("INSERT INTO t VALUES (1);".repeat(20)).statements()).hasSize(20);
  }

  @Test
  void parametersAreNumberedAsSqliteNumbersThem() throws Exception {
    assertThat(D1Sql.read("SELECT ?, ?, ?").parameters()).isEqualTo(3);
    assertThat(D1Sql.read("SELECT ?2, ?1").parameters()).isEqualTo(2);
    assertThat(D1Sql.read("SELECT ?5, ?").parameters()).isEqualTo(6);
    assertThat(D1Sql.read("SELECT '?', \"?\" -- ?").parameters()).isZero();
    assertThatThrownBy(() -> D1Sql.read("SELECT ?101")).hasMessageContaining("D1 binds ?1 to ?100");
    assertThatThrownBy(() -> D1Sql.read("SELECT ?0")).hasMessageContaining("D1 binds ?1 to ?100");
    assertThatThrownBy(() -> D1Sql.read("SELECT " + "?, ".repeat(100) + "?")).hasMessageContaining("more than 100");
  }

  @Test
  void paramsAreOneValuePerParameter() throws Exception {
    JsonMapper json = JsonMapper.builder().build();
    ObjectNode args = (ObjectNode) json.readTree("{\"params\":[\"a\",1,2.5,true,null]}");
    assertThat(D1Sql.params(args, 5)).hasSize(5);
    assertThatThrownBy(() -> D1Sql.params(args, 4)).hasMessageContaining("takes 4 parameters (?), and params holds 5");
    assertThatThrownBy(() -> D1Sql.params((ObjectNode) json.readTree("{}"), 1))
        .hasMessageContaining("passes no params");
    assertThat(D1Sql.params((ObjectNode) json.readTree("{}"), 0)).isNull();
    assertThatThrownBy(() -> D1Sql.params((ObjectNode) json.readTree("{\"params\":[{\"a\":1}]}"), 1))
        .hasMessageContaining("text, a number, true, false or null");
    assertThatThrownBy(() -> D1Sql.params((ObjectNode) json.readTree("{\"params\":\"a\"}"), 1))
        .hasMessageContaining("must be a list");
  }
}
