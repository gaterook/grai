package com.gaterook.connectors.sql;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import com.gaterook.connectors.sql.SqlClassifier.Analysis;
import com.gaterook.connectors.sql.SqlClassifier.Kind;
import com.gaterook.connectors.sql.SqlClassifier.StatementFacts;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The routes of report 04 §3.5 for each tool: what the classifier found, against the merged {@code sql} policy section
 * of the call and the connection's own lists. Rule ids are {@code <env>.sql.<rule>} ({@code prod.sql.block_ddl}).
 *
 * <ul>
 *   <li>{@code sql_query}: one READ statement, built-in functions only (another function is a request on dev and
 *       stage and refused on prod), tables on the allowlist. A write is refused: it belongs to sql_execute.</li>
 *   <li>{@code sql_execute}: DML or DDL (PostgreSQL up to {@value #MAX_STATEMENTS} statements in one
 *       transaction, MySQL one), always a request; a read is refused (it needs no approval); DDL is refused where the
 *       policy blocks it; a statement the gateway can't analyze is a request with a warning, refused where DDL is
 *       blocked or an allowlist restricts the tables (neither can be checked).</li>
 *   <li>A template's statement: like sql_query for a read, like sql_execute for a change.</li>
 *   <li>{@code sql_explain}: the statement it explains as for sql_query, and it must be a query; {@code analyze}
 *       only where the dialect runs one for a plan.</li>
 *   <li>{@code sql_list_objects}, {@code sql_describe_object}: the allowlist opens objects by schema; a view must
 *       also be on it and a trigger's table too, which execute checks once the catalog names them.</li>
 * </ul>
 * Transaction and session control, denied functions and tables off the allowlist are refused everywhere.
 */
final class SqlRules {

  static final int MAX_STATEMENTS = 20;

  /** The policy of one call. */
  /** @param database the database the call runs in, or {@code null} when the connection names none */
  record SqlPolicy(PolicyView view, SqlSyntax syntax, boolean denyDdl, Allowlist allowlist, List<String> deniedFunctions,
      List<String> allowedFunctions, Set<String> builtIns, String defaultSchema, String database) {

    static SqlPolicy of(PolicyView view, ConnectionConfig cfg, boolean mysql) {
      return of(view, cfg, mysql, ConnectionSettings.of(cfg, mysql));
    }

    static SqlPolicy of(PolicyView view, ConnectionConfig cfg, boolean mysql, ConnectionSettings s) {
      return of(view, cfg, SqlSyntax.of(mysql), s);
    }

    static SqlPolicy of(PolicyView view, ConnectionConfig cfg, SqlDialect dialect) {
      return of(view, cfg, dialect.syntax(), ConnectionSettings.of(cfg, dialect));
    }

    static SqlPolicy of(PolicyView view, ConnectionConfig cfg, SqlDialect dialect, ConnectionSettings s) {
      return of(view, cfg, dialect.syntax(), s);
    }

    static SqlPolicy of(PolicyView view, ConnectionConfig cfg, SqlSyntax syntax, ConnectionSettings s) {
      return new SqlPolicy(view, syntax, view.flag("denyDdl", false),
          Allowlist.of(view.strings("allowlist"), s.schemaAllowlist(), syntax, DatabaseSelection.selected(cfg)),
          view.strings("deniedFunctions"),
          s.allowedFunctions(), FunctionRules.fromMetadata(cfg.metadata()), s.defaultSchema(), s.database());
    }

    boolean mysql() {
      return syntax == SqlSyntax.MYSQL;
    }

    boolean sqlServer() {
      return syntax == SqlSyntax.SQLSERVER;
    }

    String rule(String id) {
      return view.rule(id);
    }

    String env() {
      return view.env() == null ? "this environment" : view.env().id();
    }
  }

  private SqlRules() {}

  // ── sql_query ───────────────────────────────────────────────────────────────────────────────────────────────

  static Classification query(Analysis a, SqlPolicy p) {
    Classification common = common(a, p, "sql_query");
    if (common != null) {
      return common;
    }
    if (a.count() > 1) {
      return Classification.deny(p.rule("multi-statement"), "sql_query runs one statement at a time; this has "
          + a.count() + ".", "Send them one by one.");
    }
    if (a.kind() == Kind.UNPARSED) {
      return Classification.deny(p.rule("unparsed"), detail(a) + " The gateway couldn't analyze it, so it doesn't run "
          + "it as a read.", "Rewrite it in plain SQL.");
    }
    if (a.kind() != Kind.READ) {
      return Classification.deny(p.rule("query-writes"), "sql_query only reads; this is "
          + a.statements().getFirst().type() + ".", "Use sql_execute: a person approves the exact statement.");
    }
    Classification tables = tables(a, p);
    if (tables != null) {
      return tables;
    }
    return functions(a, p);
  }

  // ── sql_explain ─────────────────────────────────────────────────────────────────────────────────────────────

  /** The statements sql_explain explains: queries, as the analysis types them ({@code WITH … SELECT} is SELECT). */
  static final Set<String> EXPLAINABLE = Set.of("SELECT", "VALUES", "TABLE");

  /**
   * {@code sql_explain}: the explained statement gets the rules of {@code sql_query} (one read, its tables on the
   * allowlist and in the call's database, no denied functions, any other function that isn't built in a request), and
   * it must be a query: an EXPLAIN, SHOW or DESCRIBE of its own is no statement to explain. {@code analyze} runs the
   * query, so a dialect that never runs one for a plan refuses it.
   *
   * @param analyzeRefusal why the dialect can't analyze, or {@code null}
   */
  static Classification explain(Analysis a, SqlPolicy p, boolean analyze, String analyzeRefusal) {
    Classification common = common(a, p, "sql_explain");
    if (common != null) {
      return common;
    }
    if (a.count() > 1) {
      return Classification.deny(p.rule("multi-statement"), "sql_explain explains one statement at a time; this has "
          + a.count() + ".", "Send them one by one.");
    }
    if (a.kind() == Kind.UNPARSED) {
      return Classification.deny(p.rule("unparsed"), detail(a) + " The gateway couldn't analyze it, so it doesn't "
          + "explain it.", "Rewrite it in plain SQL.");
    }
    String type = a.statements().getFirst().type();
    if (a.kind() != Kind.READ) {
      return Classification.deny(p.rule("explain-writes"), "sql_explain explains reads only; this is " + type + ".",
          "A change goes to sql_execute: GateRook estimates its rows before a person approves it.");
    }
    if (!EXPLAINABLE.contains(type)) {
      return Classification.deny(p.rule("explain-not-a-query"), "sql_explain explains one query (SELECT, WITH … "
          + "SELECT, VALUES or TABLE); this is " + type + ".", "Send the query itself: sql_explain adds the EXPLAIN.");
    }
    if (analyze && analyzeRefusal != null) {
      return Classification.deny(p.rule("explain-analyze"), analyzeRefusal, "Call sql_explain without analyze.");
    }
    Classification tables = tables(a, p);
    if (tables != null) {
      return tables;
    }
    return functions(a, p);
  }

  // ── sql_list_objects, sql_describe_object ───────────────────────────────────────────────────────────────────

  /** {@code sql_list_objects}: kinds the tool knows; the allowlist narrows the listing itself. */
  static Classification listObjects(JsonNode kinds, SqlPolicy p) {
    for (JsonNode k : kinds == null ? JsonNodeFactory.instance.arrayNode() : kinds) {
      if (SqlObjects.Kind.of(k.asString("")) == null) {
        return Classification.deny(p.rule("unknown-kind"), k.asString("?") + " isn't a kind of object.",
            "Use view, materialized_view, function, procedure, trigger, sequence or type.");
      }
    }
    return Classification.read();
  }

  /**
   * {@code sql_describe_object}: the object must be in a schema the allowlist may allow, and in the call's database.
   * A view or materialized view must also be on the allowlist, and a trigger's table, which only the catalog tells:
   * execute leaves out what isn't.
   */
  static Classification describeObject(String written, String kind, SqlPolicy p) {
    if (kind != null && SqlObjects.Kind.of(kind) == null) {
      return Classification.deny(p.rule("unknown-kind"), kind + " isn't a kind of object.",
          "Use view, materialized_view, function, procedure, trigger, sequence or type.");
    }
    String text = written == null ? "" : written;
    TableRef ref = IdentifierRules.table(text, p.syntax(), p.defaultSchema());
    if (ref == null) {
      return p.sqlServer() ? Classification.deny(p.rule("object-not-allowed"), "Use an object in the selected "
          + "database.", "Use schema.name.") : Classification.read();
    }
    if (IdentifierRules.otherDatabase(text, p.syntax(), p.database())) {
      return Classification.deny(p.rule("object-not-allowed"), "An object name must stay in the database of the call: "
          + text + ".", "Use schema.name.");
    }
    if (ref.schema() != null && p.allowlist().restricted() && !p.allowlist().mayAllowSchema(ref.schema())) {
      return Classification.deny(p.rule("object-not-allowed"), IdentifierRules.display(ref, p.syntax()) + " is in a "
          + "schema agents may not use on " + p.env() + ".", "Call sql_list_objects to see the objects you can use.");
    }
    return Classification.read();
  }

  // ── sql_execute ─────────────────────────────────────────────────────────────────────────────────────────────

  static Classification execute(Analysis a, SqlPolicy p) {
    Classification common = common(a, p, "sql_execute");
    if (common != null) {
      return common;
    }
    String batchProblem = SqlChangeBatch.problem(a, p.syntax(), false);
    if (batchProblem != null) {
      return Classification.deny(p.rule("multi-statement"), batchProblem, "Submit separate statements for approval.");
    }
    if (a.count() > MAX_STATEMENTS) {
      return Classification.deny(p.rule("too-many-statements"), "sql_execute runs at most " + MAX_STATEMENTS
          + " statements in one transaction; this has " + a.count() + ".", "Split the change.");
    }
    if (a.kind() == Kind.UNPARSED) {
      if (p.sqlServer() || p.denyDdl() || p.allowlist().restricted()) {
        return Classification.deny(p.rule("unparsed"), detail(a) + " The gateway couldn't analyze it, and on "
            + p.env() + " it checks " + (p.denyDdl() ? "that no statement changes the schema" : "which tables a "
            + "statement uses") + ".", "Rewrite it in plain SQL.");
      }
      return Classification.mutation("Not analyzed by the gateway: " + detail(a), facts(a));
    }
    if (a.statements().stream().allMatch(s -> s.kind() == Kind.READ)) {
      return Classification.deny(p.rule("execute-read"), "This is a read.", "Use sql_query; it doesn't need "
          + "approval.");
    }
    if (p.denyDdl() && a.kind() == Kind.DDL) {
      return blockDdl(a, p);
    }
    Classification tables = tables(a, p);
    if (tables != null) {
      return tables;
    }
    return Classification.mutation(changeReason(a), facts(a));
  }

  // ── Templates ───────────────────────────────────────────────────────────────────────────────────────────────

  static Classification template(Analysis a, SqlPolicy p, String tool) {
    Classification common = common(a, p, tool);
    if (common != null) {
      return common;
    }
    if (a.kind() == Kind.UNPARSED || a.count() != 1) {
      // Compiling refuses both; a stored template that no longer parses doesn't run.
      return Classification.deny(p.rule("unparsed"), "The statement of " + tool + " can't be analyzed.", null);
    }
    if (p.denyDdl() && a.kind() == Kind.DDL) {
      return blockDdl(a, p);
    }
    Classification tables = tables(a, p);
    if (tables != null) {
      return tables;
    }
    if (a.kind() == Kind.READ) {
      return functions(a, p);
    }
    return Classification.mutation(tool + " runs " + a.statements().getFirst().type() + ", which changes data",
        facts(a));
  }

  /** {@code sql_describe_table}: the table must be on the allowlist. */
  static Classification describe(TableRef table, SqlPolicy p) {
    if (p.sqlServer() && table == null) {
      return Classification.deny(p.rule("table-not-allowed"), "Use a table in the selected database.", "Use schema.table.");
    }
    if (table != null && !oracleDual(table, p) && !p.allowlist().allows(table)) {
      return notAllowed(IdentifierRules.display(table, p.syntax()), p);
    }
    return Classification.read();
  }

  // ── Shared rules ────────────────────────────────────────────────────────────────────────────────────────────

  /** Too complex, transaction and session control, denied functions: refused for every tool. */
  private static Classification common(Analysis a, SqlPolicy p, String tool) {
    if (p.syntax() == SqlSyntax.ORACLE && a.kind() == Kind.UNPARSED) {
      return Classification.deny(p.rule("unparsed"), "Oracle statements must be fully analyzed before they run.",
          "Use a single supported SQL statement without PL/SQL or optimizer hints.");
    }
    if (a.tooComplex()) {
      return Classification.deny(p.rule("too-complex"), a.problem(), "Simplify the statement.");
    }
    for (StatementFacts s : a.statements()) {
      if (s.kind() == Kind.FORBIDDEN) {
        String reason = switch (s.type()) {
          case JdbcSqlHistory.STATEMENT_TYPE -> JdbcSqlHistory.REFUSAL;
          case "SELECT" -> "SELECT … INTO OUTFILE isn't allowed: it writes a file on the database server.";
          case SqlClassifier.VARIABLE_ASSIGNMENT -> "Assigning a user variable (@v := …, INTO @v) isn't allowed: it "
              + "would outlive the call in a shared session.";
          case SqlClassifier.TEMPORARY_OBJECT -> "A temporary table, view or sequence isn't allowed: it would outlive "
              + "the call in a shared session and hide the table of that name from later calls.";
          default -> s.type() + " isn't allowed: GateRook runs every call in its own transaction and session.";
        };
        return Classification.deny(p.rule("forbidden"), reason, forbiddenHint(s));
      }
    }
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), p.syntax(), p.builtIns(), p.deniedFunctions(),
        p.allowedFunctions());
    if (!v.denied().isEmpty()) {
      return Classification.deny(p.rule("function-denied"), String.join(", ", v.denied()) + " isn't allowed through "
          + "GateRook: it acts outside the transaction.", null);
    }
    if (p.sqlServer() && a.functions().stream().anyMatch(f -> f.parts().size() > 2)) {
      return Classification.deny(p.rule("function-denied"), "A SQL Server function must stay in the selected database.",
          "Use schema.function and select the database with the database argument.");
    }
    return null;
  }

  private static String forbiddenHint(StatementFacts s) {
    return switch (s.type()) {
      case "SELECT" -> "Read the rows with sql_query instead.";
      case SqlClassifier.VARIABLE_ASSIGNMENT -> "Compute the value in the query itself.";
      case SqlClassifier.TEMPORARY_OBJECT -> "Use a CTE (WITH …) in the query, or a regular table.";
      case "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "END", "ABORT" ->
          "Send the statements without transaction control: sql_execute runs them in one transaction.";
      default -> null;
    };
  }

  /** Every table of every statement on the allowlist; a statement whose tables can't be named fails a restriction. */
  private static Classification tables(Analysis a, SqlPolicy p) {
    // With or without an allowlist: another database in front of a name is one this call wasn't made for.
    for (StatementFacts s : a.statements()) {
      for (String name : s.tables() == null ? List.<String>of() : s.tables()) {
        if (IdentifierRules.otherDatabase(name, p.syntax(), p.database())) {
          return Classification.deny(p.rule("table-not-allowed"), "A table name must stay in the database of the "
              + "call: " + name + ".", "Use schema.table.");
        }
      }
    }
    if (!p.allowlist().restricted() && !p.sqlServer()) {
      return null;
    }
    if (p.syntax() == SqlSyntax.SQLITE) {
      for (FunctionRules.FunctionRef f : a.functions()) {
        String name = IdentifierRules.asciiLower(f.parts().getLast().replaceAll("^[\\[\"`]|[\\]\"`]$", ""));
        if (name.startsWith("pragma_")) {
          // A pragma function reads the structure of any table it is given by name, past the allowlist.
          return Classification.deny(p.rule("table-not-allowed"), f.written() + " reads the structure of any table, "
              + "and on " + p.env() + " only some tables are open to agents.", "Call sql_describe_table instead.");
        }
      }
    }
    for (StatementFacts s : a.statements()) {
      if (s.tables() == null) {
        return Classification.deny(p.rule("table-not-allowed"), "The gateway can't tell which tables " + s.type()
            + " uses, and on " + p.env() + " only some tables are open to agents.", null);
      }
      for (String name : s.tables()) {
        if (p.mysql() && "dual".equalsIgnoreCase(name)) {
          // MySQL's FROM DUAL names no table.
          continue;
        }
        TableRef t = IdentifierRules.table(name, p.syntax(), p.defaultSchema());
        if (p.sqlServer() && t == null) {
          return Classification.deny(p.rule("table-not-allowed"), "SQL Server table names must stay in the selected "
              + "database: " + name + ".", "Use schema.table and select the database with the database argument.");
        }
        if (p.sqlServer() && p.allowlist().restricted() && !"dbo".equals(p.defaultSchema())
            && IdentifierRules.parts(name, p.syntax()).size() == 1) {
          return Classification.deny(p.rule("table-not-allowed"), "Qualify " + name + " with its schema: SQL Server "
              + "can fall back from the user's default schema to dbo.", "Use schema.table.");
        }
        if (s.kind() == Kind.READ && oracleDual(t, p)) {
          // SYS.DUAL is a real table: only reads bypass an application-schema allowlist.
          continue;
        }
        if (t == null || !p.allowlist().allows(t)) {
          return notAllowed(t == null ? name : IdentifierRules.display(t, p.syntax()), p);
        }
      }
    }
    return null;
  }

  private static boolean oracleDual(TableRef table, SqlPolicy p) {
    return p.syntax() == SqlSyntax.ORACLE && table != null && "SYS".equals(table.schema())
        && "DUAL".equals(table.name());
  }

  private static Classification notAllowed(String table, SqlPolicy p) {
    return Classification.deny(p.rule("table-not-allowed"), table + " isn't one of the tables agents may use on "
        + p.env() + ".", "Call sql_list_schemas to see the tables you can use.");
  }

  /**
   * Reads call built-in functions; another function may change data, so a person decides, on prod too. An approved
   * read still runs in a read-only transaction. SQL Server has none to contain it, so there it is refused.
   */
  private static Classification functions(Analysis a, SqlPolicy p) {
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), p.syntax(), p.builtIns(), p.deniedFunctions(),
        p.allowedFunctions());
    if (v.notBuiltIn().isEmpty()) {
      return Classification.read();
    }
    String names = String.join(", ", v.notBuiltIn());
    if (p.sqlServer()) {
      return Classification.deny(p.rule("function-not-built-in"), names + " cannot run as a SQL Server read: "
          + "SQL Server has no read-only transactions to contain an unknown function.",
          "Use supported built-in functions.");
    }
    ObjectNode facts = facts(a);
    ArrayNode fns = facts.putArray("functions");
    v.notBuiltIn().forEach(fns::add);
    return Classification.mutation("Calls " + names + ", which " + (v.notBuiltIn().size() == 1 ? "isn't a built-in "
        + "function" : "aren't built-in functions") + ": it may change data, so a person approves it", facts);
  }

  private static Classification blockDdl(Analysis a, SqlPolicy p) {
    String type = a.statements().stream().filter(s -> s.kind() == Kind.DDL).map(StatementFacts::type).findFirst()
        .orElse("DDL");
    return Classification.deny(p.rule("block_ddl"), "DDL is not allowed on " + p.env() + " (" + type + ").",
        "Ask a person to make schema changes outside GateRook.");
  }

  private static String changeReason(Analysis a) {
    if (a.count() == 1) {
      return a.statements().getFirst().type() + " changes data";
    }
    Set<String> types = new LinkedHashSet<>();
    a.statements().stream().filter(s -> s.kind() != Kind.READ).forEach(s -> types.add(s.type()));
    return a.count() + " statements change data (" + String.join(", ", types) + ")";
  }

  private static String detail(Analysis a) {
    return a.problem() == null ? "The gateway couldn't analyze this statement." : a.problem();
  }

  /** Non-secret facts for the audit: statement types and the tables the parser named. */
  static ObjectNode facts(Analysis a) {
    ObjectNode facts = JsonNodeFactory.instance.objectNode();
    facts.put("kind", a.kind().name().toLowerCase(java.util.Locale.ROOT));
    ArrayNode statements = facts.putArray("statements");
    for (StatementFacts s : a.statements()) {
      ObjectNode o = statements.addObject().put("type", s.type());
      if (s.tables() != null) {
        ArrayNode t = o.putArray("tables");
        s.tables().forEach(t::add);
      }
    }
    return facts;
  }

  /** The tables a change targets, resolved, for "Target table" in the request. */
  static List<String> targets(Analysis a, boolean mysql, String defaultSchema) {
    return targets(a, SqlSyntax.of(mysql), defaultSchema);
  }

  static List<String> targets(Analysis a, SqlDialect dialect, String defaultSchema) {
    return targets(a, dialect.syntax(), defaultSchema);
  }

  static List<String> targets(Analysis a, SqlSyntax syntax, String defaultSchema) {
    List<String> out = new ArrayList<>();
    for (StatementFacts s : a.statements()) {
      if (s.kind() == Kind.READ || s.targets() == null) {
        continue;
      }
      for (String name : s.targets()) {
        TableRef t = IdentifierRules.table(name, syntax, defaultSchema);
        String shown = t == null ? name : t.name().equals(name) ? name : IdentifierRules.display(t, syntax);
        if (!out.contains(shown)) {
          out.add(shown);
        }
      }
    }
    return out;
  }
}
