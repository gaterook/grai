package com.gaterook.connectors.sql;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TemplateKind;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.sql.IdentifierRules.Part;
import com.gaterook.connectors.sql.IdentifierRules.TableRef;
import com.gaterook.connectors.sql.SqlClassifier.Analysis;
import com.gaterook.connectors.sql.SqlClassifier.Kind;
import com.gaterook.connectors.sql.SqlClassifier.StatementFacts;
import com.gaterook.connectors.sql.SqlDialect.ServerInfo;
import com.gaterook.connectors.sql.SqlExecutor.BoundSql;
import com.gaterook.connectors.sql.SqlRules.SqlPolicy;
import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.SchemaResources;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLRecoverableException;
import java.sql.SQLTimeoutException;
import java.sql.SQLTransientConnectionException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The SQL connector of one dialect: PostgreSQL, MySQL/MariaDB, Oracle Database, SQL Server or a SQLite file (report 04,
 * ARCHITECTURE.md §10 C1, docs/sqlite.md).
 *
 * <p>The route of a call comes from {@link SqlClassifier} and {@link SqlRules} in {@link #classify}, without I/O. The
 * PostgreSQL, MySQL and Oracle enforce a READ ONLY transaction ending with ROLLBACK for every read: {@code sql_query}, introspection
 * and read templates ({@link SqlExecutor}). Oracle autonomous routines reached through views remain outside that
 * transaction, so database permissions and trusted schemas are also required. A change runs only after approval
 * ({@code ctx.approved()}), exactly as the person saw it ({@code approvedPayload}); Oracle and MySQL DDL can commit
 * implicitly. SQL Server instead requires strictly analyzed SELECTs and known built-in functions, with rollback;
 * a SELECT-only login supplies server-enforced protection.
 *
 * <p>{@code sql_explain} gives the statement it explains the rules of {@code sql_query} and runs the dialect's EXPLAIN
 * in a transaction that is rolled back (READ ONLY, or read-write for Oracle's plan table); with {@code analyze} the
 * query runs as {@code sql_query} would run it. {@code sql_list_objects} and {@code sql_describe_object} read views,
 * routines, triggers, sequences and types from the catalog ({@link SqlObjects}).
 *
 * <p>{@link #execute} gets no policy, so it checks again what it can without one (defence in depth): a read is one
 * analyzed read without denied functions, and without approval only built-in ones; a change needs approval. What only
 * the policy knows — the tables agents may use — {@link #classify} remembers for its call:
 * {@code sql_list_schemas} filters its listing with it, {@code sql_list_objects} and {@code sql_describe_object} the
 * objects they show.
 */
public final class JdbcSqlConnector implements Connector, SecretResolver.CredentialRotator {

  static final String SCHEMA_DIRECTORY = "sql";
  /** Rows of {@code sql_query} when the agent doesn't say, as its input schema's default. */
  static final int DEFAULT_QUERY_LIMIT = 50;
  /** Tables of {@code sql_list_schemas} when the agent doesn't say. */
  static final int DEFAULT_LIST_LIMIT = 500;

  private final SqlDialect dialect;
  private final ConnectorManifest manifest;
  private final SqlQueryTemplates templates;
  private final SqlPools pools;
  private final SqlExecutor executor;
  private final SqlActivity activity = new SqlActivity();
  private final TestProbe probe;
  private final CallPolicies policies = new CallPolicies();
  /** SSH tunnels of a server's connections (docs/ssh-tunnels.md); {@code null} for a database file. */
  private final SshTunnels tunnels;

  public JdbcSqlConnector(SqlDialect dialect) {
    this.dialect = Objects.requireNonNull(dialect, "dialect");
    SchemaResources schemas = SchemaResources.of(JdbcSqlConnector.class, SCHEMA_DIRECTORY);
    boolean server = dialect.syntax() != SqlSyntax.SQLITE;
    this.tunnels = server ? new SshTunnels() : null;
    JsonNode config = schemas.load(dialect.configSchemaName());
    this.manifest = ConnectorManifest.builder(dialect.type(), BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name(dialect.displayName())
        .icon("database")
        .group("Databases")
        .description(dialect.description())
        .configSchema(server ? SshTunnels.withTunnel(config) : config)
        .policySchema(schemas.load("policy"))
        .tools(SqlTools.definitions(schemas))
        .build();
    this.templates = new SqlQueryTemplates(dialect, schemas.load(SqlQueryTemplates.KIND + ".definition"),
        schemas.load(SqlTools.QUERY + ".output"));
    this.pools = new SqlPools(dialect);
    this.executor = new SqlExecutor(dialect);
    this.probe = new TestProbe(dialect);
  }

  public SqlDialect dialect() {
    return dialect;
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  @Override
  public List<TemplateKind> templateKinds() {
    return List.of(templates);
  }

  private boolean mysql() {
    return dialect.mysql();
  }

  private SqlSyntax syntax() {
    return dialect.syntax();
  }

  private boolean oracle() {
    return syntax() == SqlSyntax.ORACLE;
  }

  // ── Classification ──────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    ConnectionSettings settings;
    try {
      settings = callSettings(call, cfg, null);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("database-not-selected"), e.getMessage(), null);
    }
    SqlPolicy p = SqlPolicy.of(policy, cfg, syntax(), settings);
    if (call.template() != null) {
      TemplateCall t = TemplateCall.of(call.template().binding(), syntax());
      if (t.problem() != null) {
        return Classification.deny(p.rule("template-invalid"), t.problem(), "Save the template again.");
      }
      return SqlRules.template(t.analysis(), p, call.tool());
    }
    return switch (call.tool()) {
      case SqlTools.ACTIVITY, SqlTools.TOP_QUERIES -> Classification.read();
      case SqlTools.CANCEL -> Classification.mutation("Stop one of this client's running SQL reads");
      case SqlTools.LIST_SCHEMAS -> {
        policies.remember(call.callId(), p);
        yield Classification.read();
      }
      case SqlTools.DESCRIBE_TABLE -> SqlRules.describe(IdentifierRules.table(Objects.requireNonNullElse(
          call.string("table"), ""), syntax(), p.defaultSchema()), p);
      case SqlTools.QUERY -> SqlRules.query(SqlClassifier.analyze(call.string("sql"), syntax()), p);
      case SqlTools.EXECUTE -> {
        Analysis a = SqlClassifier.analyze(call.string("sql"), syntax());
        Classification verdict = SqlRules.execute(a, p);
        boolean rehearse = call.arguments().path("rehearse").asBoolean(false);
        if (verdict.kind() == Classification.Kind.DENY || !SqlChangeBatch.requiresHumanApproval(a, syntax(), rehearse)) yield verdict;
        String problem = SqlChangeBatch.problem(a, syntax(), rehearse);
        if (problem != null) yield Classification.deny(p.rule("rehearsal-unavailable"), problem, null);
        yield Classification.mutation(verdict.reason(), SqlRules.facts(a).put("requiresHumanApproval", true));
      }
      case SqlTools.EXPLAIN -> SqlRules.explain(SqlClassifier.analyze(call.string("sql"), syntax()), p,
          analyze(call.arguments()), dialect.analyzeRefusal());
      case SqlTools.LIST_OBJECTS -> {
        Classification c = SqlRules.listObjects(call.arguments().get("kinds"), p);
        if (c.kind() != Classification.Kind.DENY) {
          policies.remember(call.callId(), p);
        }
        yield c;
      }
      case SqlTools.DESCRIBE_OBJECT -> {
        Classification c = SqlRules.describeObject(call.string("object"), call.string("kind"), p);
        if (c.kind() != Classification.Kind.DENY) {
          // Only the catalog tells a view, which the allowlist must allow, or a trigger, whose table it must allow.
          policies.remember(call.callId(), p);
        }
        yield c;
      }
      default -> Classification.deny(p.rule("unknown-tool"), manifest.name() + " has no tool " + call.tool() + ".",
          null);
    };
  }

  /** {@code analyze} of a {@code sql_explain} call: only a JSON {@code true} turns it on. */
  static boolean analyze(JsonNode arguments) {
    JsonNode n = arguments == null ? null : arguments.get("analyze");
    return n != null && n.isBoolean() && n.booleanValue();
  }

  // ── The exact action ────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    ConnectionSettings s;
    try {
      s = callSettings(call, cfg, null);
    } catch (ConnectorException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
    String target = cfg.name() + " · " + s.target() + SshTunnels.via(cfg);
    if (call.template() != null) {
      return describeTemplate(call, cfg, s, target);
    }
    return switch (call.tool()) {
      case SqlTools.QUERY, SqlTools.EXECUTE -> describeSql(call, cfg, s, target);
      case SqlTools.CANCEL -> ActionPreview.of(ActionPreview.Kind.JSON, "json", call.arguments().toString(), target,
              "Stop one running SQL read on " + cfg.name())
          .withPayload(databasePayload(JsonNodeFactory.instance.objectNode().set("arguments", call.arguments()), cfg, s))
          .withImpact(List.of(new Field("Query handle", call.string("queryHandle"))));
      case SqlTools.EXPLAIN -> describeExplain(call, cfg, s, target);
      default -> {
        // A read tool an endpoint put in Approval: its arguments are the whole action.
        ObjectNode args = call.arguments().deepCopy();
        yield ActionPreview.of(ActionPreview.Kind.JSON, "json", args.toString(), target,
                shorten(call.tool() + " on " + cfg.name()))
            .withPayload(databasePayload(JsonNodeFactory.instance.objectNode().set("arguments", args), cfg, s))
            .withFacets(Map.of("tool", call.tool()))
            .withImpact(List.of(new Field("Transaction", readTransaction())));
      }
    };
  }

  private ObjectNode changePayload(String sql, ToolCall call) {
    ObjectNode payload = JsonNodeFactory.instance.objectNode().put("sql", sql);
    if (call.arguments().path("rehearse").asBoolean(false)) payload.put("rehearse", true);
    return payload;
  }

  private ActionPreview describeSql(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, String target) {
    String sql = Objects.requireNonNullElse(call.string("sql"), "");
    Analysis a = SqlClassifier.analyze(sql, syntax());
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("statement", statementTypes(a));
    if (SqlTools.QUERY.equals(call.tool())) {
      impact.add(new Field("Transaction", readTransaction()));
      warnings.addAll(functionWarnings(a, cfg, s));
    } else {
      List<String> targets = SqlRules.targets(a, syntax(), s.defaultSchema());
      impact.add(new Field("Target table", targets.isEmpty() ? (a.parsed() ? "None" : "Unknown: not analyzed")
          : String.join(", ", targets)));
      if (!targets.isEmpty()) {
        facets.put("tables", String.join(",", targets));
      }
      impact.add(new Field("Transaction", call.arguments().path("rehearse").asBoolean(false)
          ? "Rehearsal: run and roll back every statement" : transaction(a)));
      if (a.count() > 1 && dialect.sqlServer()) {
        warnings.add("SQL Server holds a table lock on each target until the transaction ends.");
      }
      if (!a.parsed()) {
        warnings.add("Not analyzed by the gateway: " + (a.problem() == null ? "it couldn't read this statement."
            : a.problem()) + " Check the exact text above.");
      }
      if ((mysql() || oracle()) && a.statements().stream().anyMatch(st -> st.kind() == Kind.DDL)) {
        warnings.add(dialect.displayName() + " commits a schema change at once: it can't be rolled back.");
      }
    }
    String summary = shorten(call.tool() + " on " + cfg.name() + ": " + statementTypes(a) + firstTargets(a, s)
        + (a.count() > 1 ? " (" + a.count() + " statements)" : ""));
    return ActionPreview.of(ActionPreview.Kind.SQL, "sql", sql, target, summary)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(databasePayload(changePayload(sql, call), cfg, s));
  }

  /**
   * {@code sql_explain} put to a person (a function that isn't built in, or Approval chosen for the tool): the query
   * as written, which is what EXPLAIN plans or, with analyze, runs; the fields say how.
   */
  private ActionPreview describeExplain(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, String target) {
    String sql = Objects.requireNonNullElse(call.string("sql"), "");
    boolean analyze = analyze(call.arguments());
    Analysis a = SqlClassifier.analyze(sql, syntax());
    List<String> warnings = new ArrayList<>(functionWarnings(a, cfg, s));
    if (!a.parsed()) {
      warnings.add("Not analyzed by the gateway: " + (a.problem() == null ? "it couldn't read this statement."
          : a.problem()));
    }
    String summary = shorten("sql_explain on " + cfg.name() + ": " + statementTypes(a) + firstTargets(a, s)
        + (analyze ? " (analyze)" : ""));
    return ActionPreview.of(ActionPreview.Kind.SQL, "sql", sql, target, summary)
        .withFields(List.of(new Field("Plan", planWords(analyze))))
        .withImpact(List.of(new Field("Transaction", dialect.planWrites() ? "Read-write for the plan table, always "
            + "rolled back" : readTransaction())))
        .withWarnings(warnings)
        .withFacets(Map.of("statement", statementTypes(a), "tool", SqlTools.EXPLAIN))
        .withPayload(databasePayload(JsonNodeFactory.instance.objectNode().put("sql", sql).put("analyze", analyze),
            cfg, s));
  }

  /** How the dialect explains, for the approver. */
  private String planWords(boolean analyze) {
    String planned = ": the query is planned, not run";
    String runs = ": the query runs, and its transaction is rolled back";
    return switch (syntax()) {
      case POSTGRES -> analyze ? PostgresDialect.EXPLAIN_ANALYZE + " (CockroachDB: EXPLAIN ANALYZE)" + runs
          : PostgresDialect.EXPLAIN + " (CockroachDB: EXPLAIN)" + planned;
      case MYSQL -> analyze ? "EXPLAIN ANALYZE (MariaDB: ANALYZE FORMAT=JSON)" + runs : "EXPLAIN FORMAT=JSON"
          + planned;
      case SQLITE -> "EXPLAIN QUERY PLAN" + planned;
      case SQLSERVER -> analyze ? "SET STATISTICS XML ON" + runs : "SET SHOWPLAN_XML ON: the query is compiled, not "
          + "run";
      case ORACLE -> "EXPLAIN PLAN SET STATEMENT_ID = '…' INTO " + OracleDialect.PLAN_TABLE + " FOR the query, then "
          + "DBMS_XPLAN.DISPLAY" + planned;
    };
  }

  private ActionPreview describeTemplate(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, String target) {
    ToolCall.TemplateBinding b = call.template();
    TemplateCall t = TemplateCall.of(b.binding(), syntax());
    List<Field> fields = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    fields.add(new Field("Template", t.name() + " · version " + b.version()));
    ObjectNode payload = JsonNodeFactory.instance.objectNode();
    try {
      // Durations ("-PT24H") become times now: the request stores them, and they run as approved.
      List<TemplateParams.Bound> values = TemplateParams.resolve(t.params(), t.order(), call.arguments(),
          Clock.systemUTC());
      fields.add(new Field("Parameters", TemplateParams.describe(values)));
      payload.set("values", TemplateParams.valuesJson(values));
    } catch (ConnectorException e) {
      warnings.add(e.getMessage());
      payload.putObject("values");
    }
    fields.add(new Field("Binding", "Values are bound by the driver, never pasted into the SQL"));
    List<Field> impact = new ArrayList<>();
    if (t.read()) {
      impact.add(new Field("Transaction", readTransaction()));
      warnings.addAll(functionWarnings(t.analysis(), cfg, s));
    } else {
      List<String> targets = SqlRules.targets(t.analysis(), syntax(), s.defaultSchema());
      impact.add(new Field("Target table", targets.isEmpty() ? "None" : String.join(", ", targets)));
      impact.add(new Field("Transaction", transaction(t.analysis())));
    }
    if (t.problem() != null) {
      warnings.add(t.problem());
    }
    return ActionPreview.of(ActionPreview.Kind.SQL, "sql", t.sql(), target,
            shorten(t.name() + " on " + cfg.name() + " (" + cfg.env().id() + ")"))
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(Map.of("template", t.name() + "@v" + b.version(), "statement", t.statement()))
        .withPayload(databasePayload(payload, cfg, s));
  }

  private ObjectNode databasePayload(ObjectNode payload, ConnectionConfig cfg, ConnectionSettings s) {
    if (DatabaseSelection.configured(cfg)) payload.put("database", s.database());
    return payload;
  }

  /** Resolve the approved database independently of mutable call arguments. */
  private ConnectionSettings callSettings(ToolCall call, ConnectionConfig cfg, ExecContext ctx)
      throws ConnectorException {
    String requested = call.template() == null ? call.string("database")
        : call.template().binding().path("database").asString(null);
    if (ctx != null && ctx.approved() && DatabaseSelection.configured(cfg)) {
      requested = ctx.approvedPayload().map(payload -> payload.path("database").asString(null)).orElse(null);
      if (requested == null) throw ConnectorException.denied("The approved action does not specify a database.");
    }
    String database = DatabaseSelection.resolve(cfg, requested);
    return ConnectionSettings.of(cfg, dialect).withDatabase(database, mysql());
  }

  /** Enforce database boundaries even when execute is called without the policy classifier. */
  private void checkSelectedTables(Analysis analysis, ConnectionConfig cfg, ConnectionSettings settings)
      throws ConnectorException {
    if (dialect.sqlServer()) {
      for (StatementFacts statement : analysis.statements()) {
        if (statement.tables() == null) {
          throw ConnectorException.denied("The gateway cannot verify the SQL Server database scope.");
        }
        for (String name : statement.tables()) {
          if (IdentifierRules.table(name, dialect, settings.defaultSchema()) == null) {
            throw ConnectorException.denied("SQL Server statements must stay in the selected database. Use schema.table.");
          }
        }
      }
      if (analysis.functions().stream().anyMatch(function -> function.parts().size() > 2)) {
        throw ConnectorException.denied("SQL Server functions must stay in the selected database.");
      }
      return;
    }
    for (StatementFacts statement : analysis.statements()) {
      for (String name : statement.tables() == null ? List.<String>of() : statement.tables()) {
        if (IdentifierRules.otherDatabase(name, syntax(), settings.database())) {
          throw ConnectorException.denied("Table " + name + " is outside the database of this call. Use schema.table.");
        }
      }
    }
    if (!mysql() || !DatabaseSelection.configured(cfg)) return;
    Allowlist scope = Allowlist.of(List.of(), settings.schemaAllowlist(), true, DatabaseSelection.selected(cfg));
    for (StatementFacts statement : analysis.statements()) {
      if (statement.tables() == null) {
        throw ConnectorException.denied("The gateway cannot verify this statement against the selected databases.");
      }
      for (String name : statement.tables()) {
        if (!scope.allows(IdentifierRules.table(name, true, settings.defaultSchema()))) {
          throw ConnectorException.denied("Table " + name + " is outside the selected database scope.");
        }
      }
    }
  }

  /** What the read of a request calls that isn't built in: the reason a person decides. */
  private List<String> functionWarnings(Analysis a, ConnectionConfig cfg, ConnectionSettings s) {
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), syntax(), FunctionRules.fromMetadata(cfg.metadata()),
        List.of(), s.allowedFunctions());
    if (v.notBuiltIn().isEmpty()) {
      return List.of();
    }
    if (dialect.sqlServer()) {
      return List.of("SQL Server reads refuse functions outside the known built-in set: "
          + String.join(", ", v.notBuiltIn()) + ".");
    }
    return List.of("Calls " + String.join(", ", v.notBuiltIn()) + (v.notBuiltIn().size() == 1 ? ", which isn't a "
        + "built-in function" : ", which aren't built-in functions") + ": it may change data or act outside the "
        + "database. It still runs in a read-only transaction that is rolled back.");
  }

  private String readTransaction() {
    return dialect.sqlServer() ? "Validated read query, always rolled back"
        : sqlite() ? "Read-only file handle, always rolled back" : "Read only, always rolled back";
  }

  private boolean sqlite() {
    return syntax() == SqlSyntax.SQLITE;
  }

  private String transaction(Analysis a) {
    if ((mysql() || oracle()) && a.statements().stream().anyMatch(st -> st.kind() == Kind.DDL)) {
      return "No: " + dialect.displayName() + " commits a schema change at once";
    }
    return a.count() > 1 ? "Yes, all " + a.count() + " statements in one, rolled back on any error"
        : "Yes, rolled back on error";
  }

  private static String statementTypes(Analysis a) {
    Set<String> types = new LinkedHashSet<>();
    a.statements().forEach(st -> types.add(st.type()));
    return types.isEmpty() ? "SQL" : String.join(", ", types);
  }

  private String firstTargets(Analysis a, ConnectionSettings s) {
    List<String> targets = SqlRules.targets(a, syntax(), s.defaultSchema());
    if (targets.isEmpty()) {
      return "";
    }
    return " " + (targets.size() <= 2 ? String.join(", ", targets) : targets.getFirst() + " and "
        + (targets.size() - 1) + " more");
  }

  /** At most 120 characters, for channels. */
  static String shorten(String s) {
    return s.length() <= 120 ? s : s.substring(0, 119) + "…";
  }

  // ── Impact, before the request exists ───────────────────────────────────────────────────────────────────────

  /**
   * A change gets its estimated rows from EXPLAIN, without running it, in a transaction that is always rolled back
   * (READ ONLY where the server plans a change in one: PostgreSQL; MySQL and MariaDB refuse EXPLAIN of a change in a
   * read-only transaction, and SQL Server has none). A statement that calls a function that isn't built in, or that the
   * connection doesn't list among its allowed functions, isn't planned: the planner may evaluate such a call, and
   * nobody has approved it yet. A statement the database can't even plan — a syntax error, a missing table in the
   * first statement — is refused here: no person is asked to approve what can't run. An unreachable database fails
   * the call.
   */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    String submittedSql = call.template() == null ? call.string("sql") : call.template().binding().path("sql").asString("");
    if (submittedSql != null && !JdbcSqlHistory.rawPermitted(syntax(), submittedSql)) {
      return PreparedAction.reject(JdbcSqlHistory.REFUSAL);
    }
    if (call.template() == null && SqlTools.EXECUTE.equals(call.tool())
        && call.arguments().path("rehearse").asBoolean(false) && syntax() != SqlSyntax.SQLITE) {
      return PreparedAction.reject(SqlChangeBatch.REHEARSAL_UNAVAILABLE);
    }
    if (SqlTools.CANCEL.equals(call.tool()) && call.template() == null) {
      ConnectionSettings s = callSettings(call, cfg, null);
      activity.check(owner(cfg, s, ctx), call.string("queryHandle"));
    }
    if (call.template() != null) {
      // A value the template can't take (a time that isn't one, a bound the schema doesn't express) would leave
      // the request without values: nobody approves a statement whose values are unknown.
      TemplateCall t = TemplateCall.of(call.template().binding(), syntax());
      if (t.problem() != null) {
        return PreparedAction.reject(t.problem());
      }
      try {
        TemplateParams.resolve(t.params(), t.order(), call.arguments(), ctx.clock());
      } catch (ConnectorException e) {
        return PreparedAction.reject(e.getMessage());
      }
    }
    ActionPreview preview = describeAction(call, cfg);
    ConnectionSettings s = callSettings(call, cfg, null);
    List<String> notPlanned = new ArrayList<>();
    List<BoundSql> changes = changes(call, cfg, s, preview, notPlanned);
    if (!notPlanned.isEmpty()) {
      List<String> warnings = new ArrayList<>(preview.warnings());
      warnings.addAll(notPlanned);
      preview = preview.withWarnings(warnings);
    }
    if (changes.isEmpty()) {
      return PreparedAction.approval(preview, null);
    }
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    List<String> types = statementTypesOf(call);
    Estimates estimates = executor.explain(pool, s, ctx, cfg.name(),
        (c, server, timeoutMs) -> estimate(c, server, changes));
    if (estimates.refusal() != null) {
      return PreparedAction.reject(estimates.refusal());
    }
    List<Field> impact = new ArrayList<>(preview.impact());
    impact.add(Math.min(1, impact.size()), new Field("Estimated rows", estimates.text(types)));
    impact.add(new Field("Statement timeout",
        SqlErrors.seconds(s.statementTimeout(ctx.limits().statementTimeout()))));
    List<String> warnings = new ArrayList<>(preview.warnings());
    warnings.addAll(estimates.warnings());
    return PreparedAction.approval(preview.withImpact(impact).withWarnings(warnings), null);
  }

  /**
   * The statements of a change, one per piece, as they would run, with {@code null} for those without a plan (DDL, a
   * read, a call of a function that isn't built in or allowed); empty for a call that changes nothing or that the
   * gateway can't split. Why a change isn't planned goes to {@code notPlanned}, for the approver.
   */
  private List<BoundSql> changes(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, ActionPreview preview,
      List<String> notPlanned) {
    if (call.template() != null) {
      TemplateCall t = TemplateCall.of(call.template().binding(), syntax());
      if (t.read() || t.problem() != null || t.analysis().kind() != Kind.DML || !EXPLAINABLE.contains(t.statement())) {
        return List.of();
      }
      String unplanned = unplannedCalls(t.analysis().functions(), cfg, s);
      if (unplanned != null) {
        notPlanned.add(notPlanned(unplanned, 0, 1));
        return List.of();
      }
      try {
        List<TemplateParams.Bound> values = TemplateParams.fromJson(t.params(), t.order(),
            preview.payload().path("values"));
        return List.of(BoundSql.template(t.jdbc(), values));
      } catch (ConnectorException | RuntimeException e) {
        return List.of();
      }
    }
    if (!SqlTools.EXECUTE.equals(call.tool())) {
      return List.of();
    }
    String sql = Objects.requireNonNullElse(call.string("sql"), "");
    Analysis a = SqlClassifier.analyze(sql, syntax());
    if (!a.parsed()) {
      return List.of();
    }
    List<String> pieces = SqlLexer.scan(sql, syntax()).statements();
    if (pieces.size() != a.count()) {
      return List.of();
    }
    List<BoundSql> out = new ArrayList<>();
    for (int i = 0; i < pieces.size(); i++) {
      StatementFacts st = a.statements().get(i);
      if (st.kind() != Kind.DML || !EXPLAINABLE.contains(st.type())) {
        out.add(null);
        continue;
      }
      String unplanned = unplannedCalls(st.functions(), cfg, s);
      if (unplanned != null) {
        notPlanned.add(notPlanned(unplanned, i, pieces.size()));
        out.add(null);
        continue;
      }
      out.add(BoundSql.plain(pieces.get(i)));
    }
    return out.stream().allMatch(Objects::isNull) ? List.of() : out;
  }

  /**
   * The calls of a statement that the planner must not see before a person approved it: functions that are denied,
   * or neither built in nor among the connection's allowed functions, as a list for the approver; {@code null} when
   * there are none.
   */
  private String unplannedCalls(List<FunctionRules.FunctionRef> functions, ConnectionConfig cfg, ConnectionSettings s) {
    FunctionRules.Verdict v = FunctionRules.check(functions, syntax(), FunctionRules.fromMetadata(cfg.metadata()),
        List.of(), s.allowedFunctions());
    if (v.clean()) {
      return null;
    }
    List<String> names = new ArrayList<>(v.denied());
    names.addAll(v.notBuiltIn());
    return String.join(", ", names) + (names.size() == 1 ? ", which isn't a built-in or allowed function"
        : ", which aren't built-in or allowed functions");
  }

  private static String notPlanned(String calls, int index, int count) {
    return (count == 1 ? "The rows it changes weren't estimated" : "The rows statement " + (index + 1) + " changes "
        + "weren't estimated") + ": it calls " + calls + ", and the database could run that while it plans the "
        + "statement.";
  }

  /**
   * Changes EXPLAIN can plan: not {@code CALL} (a syntax error after EXPLAIN) nor {@code EXPLAIN ANALYZE} itself; a
   * {@code SELECT} here is one that locks or carries a DELETE in a CTE.
   */
  private static final Set<String> EXPLAINABLE = Set.of("UPDATE", "DELETE", "INSERT", "MERGE", "REPLACE", "SELECT");

  private List<String> statementTypesOf(ToolCall call) {
    if (call.template() != null) {
      return List.of(TemplateCall.of(call.template().binding(), syntax()).statement());
    }
    return SqlClassifier.analyze(Objects.requireNonNullElse(call.string("sql"), ""), syntax()).statements().stream()
        .map(StatementFacts::type).toList();
  }

  /**
   * What EXPLAIN said.
   *
   * @param rows per statement: the estimate, -1 when unknown, {@code null} for a statement that isn't DML
   */
  private record Estimates(List<Long> rows, List<String> warnings, String refusal) {

    String text(List<String> types) {
      List<String> parts = new ArrayList<>();
      for (int i = 0; i < rows.size(); i++) {
        Long n = rows.get(i);
        if (n == null) {
          continue;
        }
        String count = n < 0 ? "unknown" : String.format(Locale.US, "%,d", n);
        parts.add(rows.size() == 1 ? count : (i < types.size() ? types.get(i) : "Statement " + (i + 1)) + ": "
            + count);
      }
      return parts.isEmpty() || rows.stream().filter(Objects::nonNull).allMatch(n -> n < 0)
          ? "Unknown" : String.join(" · ", parts) + " (from EXPLAIN)";
    }
  }

  private Estimates estimate(Connection c, ServerInfo server, List<BoundSql> statements) throws SQLException {
    List<Long> rows = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    for (int i = 0; i < statements.size(); i++) {
      BoundSql st = statements.get(i);
      if (st == null) {
        rows.add(null);
        continue;
      }
      try {
        OptionalLong n = dialect.estimateRows(c, server, st);
        rows.add(n.isPresent() ? n.getAsLong() : -1L);
      } catch (SQLException e) {
        String state = SqlErrors.state(e);
        if (SqlErrors.unreachable(e, state, syntax())) {
          throw e;
        }
        int code = e.getErrorCode();
        boolean syntax = "42601".equals(state) || (mysql() && code == 1064)
            || (dialect.sqlServer() && (code == 102 || code == 156));
        // A missing table or column, or a user that may not do it: no statement before this one changes that.
        boolean missing = "42P01".equals(state) || "42703".equals(state) || "42883".equals(state)
            || "42501".equals(state) || (mysql() && (code == 1146 || code == 1054 || code == 1142 || code == 1143))
            || (dialect.sqlServer() && (code == 207 || code == 208 || code == 229));
        if (syntax || (missing && i == 0)) {
          return new Estimates(rows, warnings, "The database can't run it, so nobody was asked to approve it: "
              + SqlErrors.describe(e) + ".");
        }
        rows.add(-1L);
        warnings.add("The impact of statement " + (i + 1) + " couldn't be estimated: " + SqlErrors.describe(e)
            + ".");
        if (syntax() == SqlSyntax.POSTGRES) {
          // PostgreSQL aborts the transaction at its first error: the plans after it can't be asked for.
          for (int j = i + 1; j < statements.size(); j++) {
            rows.add(statements.get(j) == null ? null : -1L);
          }
          break;
        }
      }
    }
    return new Estimates(rows, warnings, null);
  }

  // ── Execution ───────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    ConnectionSettings s = callSettings(call, cfg, ctx);
    if (call.template() != null) {
      return runTemplate(call, cfg, s, secrets, ctx);
    }
    return switch (call.tool()) {
      case SqlTools.ACTIVITY -> listActivity(cfg, s, secrets, ctx);
      case SqlTools.TOP_QUERIES -> activity.slowest(owner(cfg, s, ctx), ctx);
      case SqlTools.CANCEL -> {
        if (!ctx.approved() || ctx.approvalId().isEmpty() || ctx.approvedPayload().isEmpty()) {
          throw ConnectorException.denied("Approve the query handle before requesting cancellation.");
        }
        String handle = ctx.approvedPayload().get().path("arguments").path("queryHandle").asString("");
        yield activity.cancel(owner(cfg, s, ctx), handle);
      }
      case SqlTools.LIST_SCHEMAS -> listSchemas(call, cfg, s, secrets, ctx);
      case SqlTools.DESCRIBE_TABLE -> describeTable(call, cfg, s, secrets, ctx);
      case SqlTools.QUERY -> query(call, cfg, s, secrets, ctx);
      case SqlTools.EXECUTE -> change(call, cfg, s, secrets, ctx);
      case SqlTools.EXPLAIN -> explain(call, cfg, s, secrets, ctx);
      case SqlTools.LIST_OBJECTS -> listObjects(call, cfg, s, secrets, ctx);
      case SqlTools.DESCRIBE_OBJECT -> describeObject(call, cfg, s, secrets, ctx);
      default -> throw ConnectorException.badInput(manifest.name() + " has no tool " + call.tool() + ".");
    };
  }

  private ToolResult listActivity(ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    var owner = owner(cfg, s, ctx);
    var result = activity.list(owner, ctx);
    var sessions = activity.sessions(owner, result);
    if (sessions.isEmpty()) return result;
    var current = pool(cfg, s, secrets, ctx, false);
    if (!current.activityId.equals(owner.poolId()) || current.active() >= current.hikari.getMaximumPoolSize()) return result;
    // A new query may consume the last idle slot after the check above. Sample at most once per pool and never
    // let an optional metadata checkout hold the caller's live handles behind a long-running JDBC statement.
    long budget = Math.min(500, ctx.remaining().toMillis() - 100);
    if (budget <= 0 || !current.sampling.compareAndSet(false, true)) return result;
    var sample = new FutureTask<>(() -> executor.read(current, s, ctx, cfg.name(),
        (c, server, ms) -> SqlActivity.waits(c, syntax(), server, sessions, ms)));
    Thread.ofVirtual().name("gw-sql-activity").start(() -> {
      try {
        sample.run();
      } finally {
        current.sampling.set(false);
      }
    });
    try {
      activity.addWaits(owner, result, sessions, sample.get(budget, TimeUnit.MILLISECONDS));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw ConnectorException.timeout("SQL activity inspection was interrupted.");
    } catch (ExecutionException | TimeoutException ignored) {
      // The local handle list remains authoritative when the database cannot return optional wait samples.
    } finally {
      sample.cancel(true);
    }
    return result;
  }

  private SqlActivity.Owner owner(ConnectionConfig cfg, ConnectionSettings s, ExecContext ctx) throws ConnectorException {
    if (ctx.callerScope().filter(signed -> !signed.isBlank()).isEmpty()) {
      throw ConnectorException.denied("This call has no verified client scope for SQL activity.");
    }
    SqlPools.Pool current = pools.current(cfg.id(), s.database());
    return new SqlActivity.Owner(ctx.callerScope().get(), current != null && current.configVersion == cfg.version()
        ? current.activityId : null);
  }

  /** The arguments that run: the approved request's, or the call's. */
  private static JsonNode arguments(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().has("arguments")) {
      return ctx.approvedPayload().get().get("arguments");
    }
    return call.arguments();
  }

  private static String sql(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().path("sql").isString()) {
      return ctx.approvedPayload().get().get("sql").asString();
    }
    return Objects.requireNonNullElse(call.string("sql"), "");
  }

  private ToolResult query(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    String sql = sql(call, ctx);
    Analysis a = SqlClassifier.analyze(sql, syntax());
    if (!a.parsed() || a.count() != 1 || a.kind() != Kind.READ) {
      throw ConnectorException.denied("sql_query only runs one statement the gateway reads as a read.");
    }
    checkSelectedTables(a, cfg, s);
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), syntax(), FunctionRules.fromMetadata(cfg.metadata()),
        List.of(), s.allowedFunctions());
    if (!v.denied().isEmpty()) {
      throw ConnectorException.denied(String.join(", ", v.denied()) + " isn't allowed through GateRook.");
    }
    if (dialect.sqlServer() && !v.notBuiltIn().isEmpty()) {
      throw ConnectorException.denied("SQL Server reads only allow known built-in functions.");
    }
    if (!v.notBuiltIn().isEmpty() && !ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + String.join(", ", v.notBuiltIn()) + " isn't a built-in "
          + "function, so a person approves the call first.");
    }
    int limit = Math.max(1, Math.min(arguments(call, ctx).path("limit").asInt(DEFAULT_QUERY_LIMIT),
        ctx.limits().maxRows()));
    return runRead(cfg, s, secrets, ctx, BoundSql.plain(sql), limit);
  }

  /** {@code analyze} as it runs: the approved request's, or the call's. */
  private static boolean analyze(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().path("sql").isString()) {
      return analyze(ctx.approvedPayload().get());
    }
    return analyze(call.arguments());
  }

  /**
   * {@code sql_explain}: the checks of {@link #query} again (a read the gateway analyzed, in the call's databases, no
   * denied function, any other function only once approved), the query must be one, then the dialect's EXPLAIN in a
   * transaction that is rolled back ({@link SqlExecutor#plan}). With analyze the query runs as {@code sql_query}
   * would run it; a dialect that can't analyze refuses before anything is sent.
   */
  private ToolResult explain(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    String sql = sql(call, ctx);
    boolean analyze = analyze(call, ctx);
    Analysis a = SqlClassifier.analyze(sql, syntax());
    if (!a.parsed() || a.count() != 1 || a.kind() != Kind.READ
        || !SqlRules.EXPLAINABLE.contains(a.statements().getFirst().type())) {
      throw ConnectorException.denied("sql_explain only explains one query the gateway reads as a read.");
    }
    if (analyze && dialect.analyzeRefusal() != null) {
      throw ConnectorException.denied(dialect.analyzeRefusal());
    }
    checkSelectedTables(a, cfg, s);
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), syntax(), FunctionRules.fromMetadata(cfg.metadata()),
        List.of(), s.allowedFunctions());
    if (!v.denied().isEmpty()) {
      throw ConnectorException.denied(String.join(", ", v.denied()) + " isn't allowed through GateRook.");
    }
    if (dialect.sqlServer() && !v.notBuiltIn().isEmpty()) {
      throw ConnectorException.denied("SQL Server reads only allow known built-in functions.");
    }
    if (!v.notBuiltIn().isEmpty() && !ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + String.join(", ", v.notBuiltIn()) + " isn't a built-in "
          + "function, and the database may run it while it plans, so a person approves the call first.");
    }
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    BoundSql executable = executable(BoundSql.plain(sql));
    String[] server = {dialect.displayName()};
    SqlPlans.Plan plan = executor.plan(pool, s, ctx, cfg.name(), (c, info, timeoutMs) -> {
      if (info != null) {
        server[0] = info.label();
      }
      return dialect.explain(c, info, new SqlPlans.Request(executable.sql(), analyze,
          executor.statements(ctx, timeoutMs), SqlBounds.MAX_READ_CHARS));
    });
    if (plan.refusal() != null) {
      throw ConnectorException.badInput(plan.refusal());
    }
    return SqlPlans.result(plan, server[0], analyze, ctx.limits());
  }

  /**
   * Runs an admitted read and rolls back. PostgreSQL/MySQL additionally enforce READ ONLY; their tests call this
   * directly with writes to verify server enforcement. SQL Server must pass the admission checks before this call.
   */
  ToolResult runRead(ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets, ExecContext ctx,
      BoundSql statement, int limit) throws ConnectorException {
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    BoundSql executable = executable(statement);
    ResultReader.Read read = executor.read(pool, s, ctx, cfg.name(),
        (c, server, timeoutMs) -> executor.query(c, ctx, timeoutMs, executable, limit, activity,
            ctx.callerScope().filter(scope -> !scope.isBlank()).map(scope -> new SqlActivity.Owner(scope, pool.activityId)).orElse(null)));
    if (read == null) {
      return ToolResult.table(new ToolResult.Table(List.of(), JsonNodeFactory.instance.arrayNode(), null), null);
    }
    ToolResult result = ToolResult.table(read.table(), null);
    return read.truncatedReason() == null ? result : result.truncated(read.truncatedReason());
  }

  private ToolResult change(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    if (!ctx.approved()) {
      throw ConnectorException.denied("Not approved: sql_execute changes data, so a person approves it first.");
    }
    String sql = sql(call, ctx);
    Analysis a = SqlClassifier.analyze(sql, syntax());
    checkSelectedTables(a, cfg, s);
    if (a.tooComplex() || a.kind() == Kind.FORBIDDEN || ((oracle() || dialect.sqlServer()) && !a.parsed())) {
      throw ConnectorException.denied("This statement can't run through GateRook.");
    }
    boolean rehearse = ctx.approvedPayload().map(payload -> payload.path("rehearse").asBoolean(false)).orElse(false);
    if (call.arguments().path("rehearse").asBoolean(false) && !rehearse) {
      throw ConnectorException.denied("Approve this statement as a rehearsal before running it.");
    }
    String problem = SqlChangeBatch.problem(a, syntax(), rehearse);
    if (problem != null) throw ConnectorException.denied(problem);
    if (SqlChangeBatch.requiresHumanApproval(a, syntax(), rehearse)
        && (ctx.approvalId().isEmpty() || ctx.approvedPayload().filter(payload -> payload.path("sql").isString()).isEmpty())) {
      throw ConnectorException.denied("A human must approve the exact SQL batch or rehearsal.");
    }
    if (a.count() > SqlRules.MAX_STATEMENTS) {
      throw ConnectorException.denied("Too many statements for one sql_execute.");
    }
    FunctionRules.Verdict v = FunctionRules.check(a.functions(), syntax(), FunctionRules.fromMetadata(cfg.metadata()),
        List.of(), s.allowedFunctions());
    if (!v.denied().isEmpty()) {
      throw ConnectorException.denied(String.join(", ", v.denied()) + " isn't allowed through GateRook.");
    }
    List<String> types = a.statements().stream().map(StatementFacts::type).toList();
    if (SqlChangeBatch.requiresHumanApproval(a, syntax(), rehearse)) {
      var pool = pool(cfg, s, secrets, ctx, true);
      List<String> statements = SqlLexer.scan(sql, syntax()).statements();
      if (statements.size() != a.count()) throw ConnectorException.denied("Cannot verify the statements in this batch.");
      var results = executor.batch(pool, s, ctx, cfg.name(), !rehearse, (c, server, ms) -> {
        SqlChangeBatch.check(c, syntax(), s, server, a, ctx, ms);
        List<SqlExecutor.Applied> applied = new ArrayList<>();
        for (int i = 0; i < statements.size(); i++) {
          if (ctx.cancelled() || Thread.currentThread().isInterrupted() || ctx.remaining().isZero()) {
            throw ConnectorException.denied("Batch cancelled before all statements finished.");
          }
          applied.addAll(executor.change(c, ctx, ms, BoundSql.plain(statements.get(i)), List.of(types.get(i))));
        }
        return applied;
      });
      return changeResult(results, !rehearse);
    }
    return runChange(cfg, s, secrets, ctx, BoundSql.plain(sql), types);
  }

  private ToolResult runChange(ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets, ExecContext ctx,
      BoundSql statement, List<String> types) throws ConnectorException {
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, true);
    BoundSql executable = executable(statement);
    List<SqlExecutor.Applied> applied = executor.write(pool, s, ctx, cfg.name(),
        (c, server, timeoutMs) -> executor.change(c, ctx, timeoutMs, executable, types));
    return changeResult(applied);
  }

  /** Oracle JDBC accepts a SQL statement without its SQL-client terminator. */
  BoundSql executable(BoundSql statement) throws ConnectorException {
    if (!oracle()) return statement;
    SqlLexer.Scan scan = SqlLexer.scan(statement.sql(), syntax());
    List<String> pieces = scan.statements();
    if (scan.unterminated() || pieces.size() != 1) {
      throw ConnectorException.denied("Oracle runs one complete SQL statement per call.");
    }
    return new BoundSql(pieces.getFirst(), statement.values(), statement.prepared());
  }

  /** {@code {committed, rowsAffected, statements:[{type, rowsAffected, returning?}]}} and "1 row updated". */
  static ToolResult changeResult(List<SqlExecutor.Applied> applied) {
    return changeResult(applied, true);
  }

  private static ToolResult changeResult(List<SqlExecutor.Applied> applied, boolean committed) {
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    out.put("committed", committed);
    long total = 0;
    ArrayNode statements = out.putArray("statements");
    List<String> parts = new ArrayList<>();
    for (SqlExecutor.Applied a : applied) {
      ObjectNode o = statements.addObject().put("type", a.type()).put("rowsAffected", a.rowsAffected());
      total += Math.max(0, a.rowsAffected());
      if (a.returning() != null) {
        o.set("returning", rowsAsObjects(a.returning()));
        if (a.returningTruncated()) {
          o.put("returningTruncated", true);
        }
      }
      parts.add(done(a));
    }
    out.put("rowsAffected", total);
    String text = applied.size() == 1 ? parts.getFirst() : "Committed " + applied.size() + " statements: "
        + String.join(", ", parts);
    return ToolResult.json(out, committed ? text : "Rehearsal rolled back. " + String.join(", ", parts));
  }

  /** Rows keyed by column name: the core masks a known-sensitive key ({@code email}) as it would a column. */
  private static ArrayNode rowsAsObjects(ToolResult.Table t) {
    ArrayNode rows = JsonNodeFactory.instance.arrayNode();
    for (JsonNode row : t.rows()) {
      ObjectNode o = rows.addObject();
      for (int i = 0; i < t.columns().size() && i < row.size(); i++) {
        o.set(t.columns().get(i).name(), row.get(i));
      }
    }
    return rows;
  }

  private static String done(SqlExecutor.Applied a) {
    String verb = switch (a.type()) {
      case "UPDATE" -> "updated";
      case "INSERT" -> "inserted";
      case "DELETE" -> "deleted";
      case "MERGE" -> "merged";
      case "REPLACE" -> "replaced";
      default -> null;
    };
    if (verb == null) {
      return a.type() + (a.rowsAffected() > 0 ? " (" + rows(a.rowsAffected()) + ")" : " done");
    }
    return rows(a.rowsAffected()) + " " + verb;
  }

  private static String rows(long n) {
    return String.format(Locale.US, "%,d", n) + (n == 1 ? " row" : " rows");
  }

  // ── Templates ───────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * A compiled template as the core keeps it ({@link SqlQueryTemplates#compile}). What runs is derived again from the
   * saved SQL — its JDBC form, the placeholder order, its class — and must match the binding, so a binding can't run
   * anything but its own statement.
   */
  record TemplateCall(String name, String sql, String jdbc, List<String> order, List<TemplateParams.Param> params,
      Analysis analysis, String statement, boolean read, Integer maxRows, String problem) {

    static TemplateCall of(JsonNode binding, boolean mysql) {
      return of(binding, mysql ? SqlSyntax.MYSQL : SqlSyntax.POSTGRES);
    }

    static TemplateCall of(JsonNode binding, SqlSyntax syntax) {
      String name = binding.path("name").asString("template");
      String sql = binding.path("sql").asString("");
      List<String> errors = new ArrayList<>();
      List<TemplateParams.Param> params = TemplateParams.parse(binding.path("params"), errors);
      Set<String> declared = new LinkedHashSet<>();
      params.forEach(p -> declared.add(p.name()));
      NamedSql named = NamedSql.compile(sql, syntax, declared);
      Analysis a = SqlClassifier.analyze(sql, syntax);
      Integer maxRows = binding.path("maxRows").isIntegralNumber() ? binding.get("maxRows").asInt() : null;
      String statement = a.statements().isEmpty() ? "SQL" : a.statements().getFirst().type();
      List<String> storedOrder = new ArrayList<>();
      binding.path("order").forEach(n -> storedOrder.add(n.asString()));
      String problem = null;
      if (!errors.isEmpty() || !named.errors().isEmpty()) {
        problem = "The template " + name + " no longer compiles: " + String.join(" ", errors.isEmpty()
            ? named.errors() : errors);
      } else if (!named.jdbc().equals(binding.path("jdbc").asString("")) || !named.order().equals(storedOrder)) {
        problem = "The binding of " + name + " doesn't match its SQL.";
      } else if (!a.parsed() || a.count() != 1) {
        problem = "The statement of " + name + " can't be analyzed.";
      }
      boolean read = a.parsed() && a.count() == 1 && a.kind() == Kind.READ;
      return new TemplateCall(name, sql, named.jdbc(), named.order(), params, a, statement, read, maxRows, problem);
    }
  }

  private ToolResult runTemplate(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    TemplateCall t = TemplateCall.of(call.template().binding(), syntax());
    if (t.problem() != null) {
      throw ConnectorException.denied(t.problem());
    }
    checkSelectedTables(t.analysis(), cfg, s);
    if (t.analysis().kind() == Kind.FORBIDDEN) {
      throw ConnectorException.denied(t.name() + " can't run through GateRook.");
    }
    FunctionRules.Verdict v = FunctionRules.check(t.analysis().functions(), syntax(),
        FunctionRules.fromMetadata(cfg.metadata()), List.of(), s.allowedFunctions());
    if (!v.denied().isEmpty()) {
      throw ConnectorException.denied(String.join(", ", v.denied()) + " isn't allowed through GateRook.");
    }
    if (dialect.sqlServer() && t.read() && !v.notBuiltIn().isEmpty()) {
      throw ConnectorException.denied("SQL Server reads only allow known built-in functions.");
    }
    boolean needsApproval = !t.read() || !v.notBuiltIn().isEmpty();
    if (needsApproval && !ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + t.name() + " " + (t.read() ? "calls a function that isn't "
          + "built in" : "changes data") + ", so a person approves it first.");
    }
    List<TemplateParams.Bound> values = ctx.approved() && ctx.approvedPayload().isPresent()
        ? TemplateParams.fromJson(t.params(), t.order(), ctx.approvedPayload().get().path("values"))
        : TemplateParams.resolve(t.params(), t.order(), call.arguments(), ctx.clock());
    BoundSql statement = BoundSql.template(t.jdbc(), values);
    if (t.read()) {
      int limit = ctx.limits().maxRows();
      if (t.maxRows() != null) {
        limit = Math.min(limit, t.maxRows());
      }
      return runRead(cfg, s, secrets, ctx, statement, Math.max(1, limit));
    }
    return runChange(cfg, s, secrets, ctx, statement, List.of(t.statement()));
  }

  // ── Introspection ───────────────────────────────────────────────────────────────────────────────────────────

  private ToolResult listSchemas(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    SqlPolicy p = policies.take(call.callId());
    if (p == null) {
      // Only classify knows which tables the policy opens; without it the listing could show what it hides.
      throw ConnectorException.denied("sql_list_schemas wasn't classified for this call.");
    }
    JsonNode args = arguments(call, ctx);
    String schema = blankToNull(args.path("schema").asString(null));
    String pattern = blankToNull(args.path("pattern").asString(null));
    int limit = Math.max(1, Math.min(args.path("limit").asInt(DEFAULT_LIST_LIMIT), 1_000));
    String onlySchema = null;
    if (schema != null) {
      List<Part> parts = IdentifierRules.parts(schema, syntax());
      if (parts.size() != 1) {
        throw ConnectorException.badInput(schema + " isn't a schema name.");
      }
      onlySchema = IdentifierRules.normalize(parts.getFirst(), syntax());
    }
    Allowlist allowlist = p.allowlist();
    String only = onlySchema;
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    SqlCatalog.Listing listing = executor.read(pool, s, ctx, cfg.name(), (c, server, timeoutMs) ->
        dialect.catalog().forCall(ctx, timeoutMs).list(c, only, pattern, allowlist::allows, limit));
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    ArrayNode schemas = out.putArray("schemas");
    for (String name : listing.schemas()) {
      int[] count = listing.counts().getOrDefault(name, new int[2]);
      if (allowlist.restricted() && count[0] + count[1] == 0 && !allowlist.mayAllowSchema(name)) {
        continue;
      }
      schemas.addObject().put("name", name).put("tables", count[0]).put("views", count[1]);
    }
    ArrayNode tables = out.putArray("tables");
    StringBuilder text = new StringBuilder();
    String current = null;
    List<String> names = new ArrayList<>();
    for (SqlCatalog.Table t : listing.tables()) {
      ObjectNode o = tables.addObject().put("schema", t.schema()).put("name", t.name()).put("kind", t.kind());
      if (t.estimatedRows() == null) {
        o.putNull("estimatedRows");
      } else {
        o.put("estimatedRows", t.estimatedRows());
      }
      if (t.comment() == null) {
        o.putNull("comment");
      } else {
        o.put("comment", t.comment());
      }
      if (!t.schema().equals(current)) {
        flush(text, current, names, listing.counts());
        current = t.schema();
      }
      names.add(IdentifierRules.quoteIfNeeded(t.name(), syntax()) + ("table".equals(t.kind()) ? "" : " (" + t.kind()
          + ")"));
    }
    flush(text, current, names, listing.counts());
    out.put("truncated", listing.truncated());
    if (text.isEmpty()) {
      text.append(schemas.isEmpty() ? "No schemas you may use." : "No tables match.");
    }
    if (listing.truncated()) {
      text.append("\nMore tables match: narrow it with schema or pattern.");
    }
    return ToolResult.json(out, text.toString().strip());
  }

  private static void flush(StringBuilder text, String schema, List<String> names, Map<String, int[]> counts) {
    if (schema == null || names.isEmpty()) {
      names.clear();
      return;
    }
    int[] count = counts.getOrDefault(schema, new int[2]);
    text.append(schema).append(" (").append(count[0]).append(count[0] == 1 ? " table" : " tables");
    if (count[1] > 0) {
      text.append(", ").append(count[1]).append(count[1] == 1 ? " view" : " views");
    }
    text.append("): ").append(String.join(", ", names)).append('\n');
    names.clear();
  }

  private ToolResult describeTable(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    String written = arguments(call, ctx).path("table").asString("");
    TableRef table = IdentifierRules.table(written, syntax(), s.defaultSchema());
    if (table == null || table.schema() == null) {
      throw ConnectorException.badInput(table == null ? written + " isn't a table name: write table, schema.table or "
          + (mysql() ? "`Mixed`.`Case`." : "\"Mixed\".\"Case\".") : "Qualify " + written + " with its database: "
          + cfg.name() + " has no default database.");
    }
    if (mysql() && DatabaseSelection.configured(cfg) && !DatabaseSelection.selected(cfg).contains(table.schema())) {
      throw ConnectorException.denied("Database " + table.schema() + " is not selected for " + cfg.name() + ".");
    }
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    boolean health = arguments(call, ctx).path("indexHealth").asBoolean(false);
    Optional<ObjectNode> found = executor.read(pool, s, ctx, cfg.name(), (c, server, timeoutMs) -> {
      var description = dialect.catalog().forCall(ctx, timeoutMs).describe(c, table);
      if (health && description.isPresent()) SqlIndexHealth.add(c, dialect, server, table, description.get(), ctx, timeoutMs);
      return description;
    });
    if (found.isEmpty()) {
      throw ConnectorException.badInput("Table " + IdentifierRules.display(table, syntax()) + " not found on "
          + cfg.name() + ". Call sql_list_schemas to see the tables.");
    }
    ObjectNode d = found.get();
    return ToolResult.json(d, describeText(d));
  }

  /**
   * {@code sql_list_objects}: the kinds the database has, in the schemas the call's allowlist may allow, views and
   * materialized views only where it allows them, and triggers only where it allows their table
   * ({@link SqlObjects.Filter}); the kinds it doesn't have are named with the reason.
   */
  private ToolResult listObjects(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    SqlPolicy p = policies.take(call.callId());
    if (p == null) {
      // Only classify knows which tables the policy opens; without it the listing could show what it hides.
      throw ConnectorException.denied("sql_list_objects wasn't classified for this call.");
    }
    JsonNode args = arguments(call, ctx);
    for (JsonNode k : args.path("kinds")) {
      if (SqlObjects.Kind.of(k.asString("")) == null) {
        throw ConnectorException.badInput(k.asString("?") + " isn't a kind of object.");
      }
    }
    List<SqlObjects.Kind> kinds = SqlObjects.kinds(args.path("kinds"));
    String schema = blankToNull(args.path("schema").asString(null));
    String pattern = blankToNull(args.path("pattern").asString(null));
    int limit = Math.max(1, Math.min(args.path("limit").asInt(SqlObjects.DEFAULT_LIMIT), SqlObjects.MAX_LIMIT));
    String onlySchema = null;
    if (schema != null) {
      List<Part> parts = IdentifierRules.parts(schema, syntax());
      if (parts.size() != 1) {
        throw ConnectorException.badInput(schema + " isn't a schema name.");
      }
      onlySchema = IdentifierRules.normalize(parts.getFirst(), syntax());
    }
    SqlObjects.Filter filter = new SqlObjects.Filter(p.allowlist(), syntax());
    String only = onlySchema;
    record Found(SqlObjects.Listing listing, List<SqlObjects.Skipped> skipped) {}
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    Found found = executor.read(pool, s, ctx, cfg.name(), (c, server, timeoutMs) -> {
      SqlCatalog catalog = dialect.catalog().forCall(ctx, timeoutMs);
      Set<SqlObjects.Kind> present = java.util.EnumSet.noneOf(SqlObjects.Kind.class);
      List<SqlObjects.Skipped> skipped = new ArrayList<>();
      for (SqlObjects.Kind k : kinds) {
        String why = catalog.missing(k, server);
        if (why == null) {
          present.add(k);
        } else {
          skipped.add(new SqlObjects.Skipped(k, why));
        }
      }
      SqlObjects.Listing listing = present.isEmpty() || (only != null && !filter.schema(only))
          ? new SqlObjects.Listing(List.of(), false)
          : catalog.objects(c, server, only, pattern, present, filter, limit);
      return new Found(listing, List.copyOf(skipped));
    });
    return SqlObjects.listing(found.listing(), found.skipped(), syntax(), ctx.limits());
  }

  /**
   * {@code sql_describe_object}: the object's schema must be one the allowlist may allow, a view or trigger also its
   * table; what it doesn't allow is not found, as if it weren't there. Definitions are read up to the response limit
   * and cut to the call's limits ({@link SqlObjects#description}).
   */
  private ToolResult describeObject(ToolCall call, ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets,
      ExecContext ctx) throws ConnectorException {
    SqlPolicy p = policies.take(call.callId());
    if (p == null) {
      throw ConnectorException.denied("sql_describe_object wasn't classified for this call.");
    }
    JsonNode args = arguments(call, ctx);
    String written = args.path("object").asString("");
    String kindName = blankToNull(args.path("kind").asString(null));
    SqlObjects.Kind kind = kindName == null ? null : SqlObjects.Kind.of(kindName);
    if (kindName != null && kind == null) {
      throw ConnectorException.badInput(kindName + " isn't a kind of object.");
    }
    TableRef ref = IdentifierRules.table(written, syntax(), s.defaultSchema());
    if (ref == null || ref.schema() == null) {
      throw ConnectorException.badInput(ref == null ? written + " isn't an object name: write name, schema.name or "
          + (mysql() ? "`Mixed`.`Case`." : "\"Mixed\".\"Case\".") : "Qualify " + written + " with its database: "
          + cfg.name() + " has no default database.");
    }
    if (IdentifierRules.otherDatabase(written, syntax(), s.database())) {
      throw ConnectorException.denied("Object " + written + " is outside the database of this call. Use schema.name.");
    }
    if (mysql() && DatabaseSelection.configured(cfg) && !DatabaseSelection.selected(cfg).contains(ref.schema())) {
      throw ConnectorException.denied("Database " + ref.schema() + " is not selected for " + cfg.name() + ".");
    }
    SqlObjects.Filter filter = new SqlObjects.Filter(p.allowlist(), syntax());
    if (!filter.schema(ref.schema())) {
      throw ConnectorException.denied(IdentifierRules.display(ref, syntax()) + " is in a schema agents may not use.");
    }
    int maxChars = (int) Math.min(SqlBounds.MAX_READ_CHARS, Math.max(16_384, ctx.limits().maxResponseBytes()));
    record Found(String missing, List<SqlObjects.Description> objects) {}
    SqlPools.Pool pool = pool(cfg, s, secrets, ctx, false);
    Found found = executor.read(pool, s, ctx, cfg.name(), (c, server, timeoutMs) -> {
      SqlCatalog catalog = dialect.catalog().forCall(ctx, timeoutMs);
      String missing = kind == null ? null : catalog.missing(kind, server);
      return missing != null ? new Found(missing, List.of())
          : new Found(null, catalog.describeObject(c, server, ref, kind, maxChars));
    });
    if (found.missing() != null) {
      throw ConnectorException.badInput(found.missing());
    }
    List<SqlObjects.Description> allowed = found.objects().stream().filter(filter::allows).toList();
    if (allowed.isEmpty()) {
      throw ConnectorException.badInput("Object " + IdentifierRules.display(ref, syntax()) + (kind == null ? ""
          : " (" + kind.words() + ")") + " not found on " + cfg.name() + ". Call sql_list_objects to see the "
          + "objects you can use.");
    }
    return SqlObjects.description(allowed, found.objects().size() >= SqlObjects.MAX_DESCRIBED, syntax(),
        ctx.limits());
  }

  /** {@code public.orders (table, ~1,204 rows): id bigint not null, status text · primary key (id) · 2 indexes}. */
  static String describeText(ObjectNode d) {
    StringBuilder out = new StringBuilder();
    out.append(d.path("schema").asString()).append('.').append(d.path("name").asString()).append(" (")
        .append(d.path("kind").asString());
    if (d.path("estimatedRows").isNumber()) {
      out.append(", ~").append(String.format(Locale.US, "%,d", d.get("estimatedRows").asLong())).append(" rows");
    }
    out.append("): ");
    List<String> columns = new ArrayList<>();
    for (JsonNode c : d.path("columns")) {
      columns.add(c.path("name").asString() + " " + c.path("type").asString()
          + (c.path("nullable").asBoolean(true) ? "" : " not null"));
    }
    out.append(String.join(", ", columns));
    List<String> pk = new ArrayList<>();
    d.path("primaryKey").forEach(n -> pk.add(n.asString()));
    if (!pk.isEmpty()) {
      out.append(" · primary key (").append(String.join(", ", pk)).append(')');
    }
    int indexes = d.path("indexes").size();
    if (indexes > 0) {
      out.append(" · ").append(indexes).append(indexes == 1 ? " index" : " indexes");
    }
    int fks = d.path("foreignKeys").size();
    if (fks > 0) {
      out.append(" · ").append(fks).append(fks == 1 ? " foreign key" : " foreign keys");
    }
    return out.toString();
  }

  /**
   * describe_connection: what the connector knows without I/O — the server, where names resolve, how reads and
   * changes run. A table goes through {@code sql_describe_table}, which checks the tables agents may use.
   */
  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object) {
    ConnectionSettings s = ConnectionSettings.of(cfg, dialect);
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    JsonNode meta = cfg.metadata();
    out.put("server", meta != null && meta.path("serverVersion").isString() ? meta.get("serverVersion").asString()
        : dialect.displayName());
    if (meta != null && meta.path("replica").asBoolean(false)) {
      out.put("replica", true);
    }
    if (!mysql() && s.database() != null) {
      out.put(oracle() ? "serviceName" : "database", s.database());
    }
    if (s.file() != null && s.file().path() != null) {
      // The name of the file only: its folders say where on this computer, which the agent doesn't need.
      String path = s.file().path().replace('\\', '/');
      out.put("file", path.substring(path.lastIndexOf('/') + 1));
    }
    if (s.defaultSchema() != null) {
      out.put(mysql() ? "defaultDatabase" : "defaultSchema", s.defaultSchema());
    }
    if (!s.schemaAllowlist().isEmpty()) {
      ArrayNode a = out.putArray(mysql() ? "databases" : "schemas");
      s.schemaAllowlist().forEach(a::add);
    }
    if (DatabaseSelection.configured(cfg)) {
      ArrayNode databases = out.putArray("databases");
      DatabaseSelection.selected(cfg).forEach(databases::add);
      out.put("databaseSelection", "Pass database on SQL tool calls when more than one database is selected.");
    }
    out.put("reads", dialect.sqlServer()
        ? "One validated SELECT per sql_query, always rolled back; use a SELECT-only database user for server-enforced protection"
        : sqlite() ? "One statement per sql_query, through a read-only handle of the file, rolled back"
        : "One statement per sql_query, in a read-only transaction that is rolled back");
    out.put("changes", oracle() ? "One statement per sql_execute, after approval"
        : "Up to " + SqlRules.MAX_STATEMENTS + " statements per sql_execute in one transaction, after "
        + "approval");
    out.put("plans", dialect.analyzeRefusal() == null ? "sql_explain plans one read query; with analyze it runs the "
        + "query as sql_query would and rolls it back" : "sql_explain plans one read query without running it");
    out.put("objects", sqlite() ? "sql_list_objects lists the file's views and triggers; sql_describe_object shows "
        + "one's definition" : "sql_list_objects lists views, routines, triggers, sequences and types; "
        + "sql_describe_object shows one's definition");
    if (object != null && !object.isBlank()) {
      out.put("table", "Call sql_describe_table with table " + object + ".");
      out.put("object", "For a view, routine, trigger or sequence, call sql_describe_object with object " + object
          + ".");
    }
    return Optional.of(out);
  }

  // ── Test connection, health, rotation ───────────────────────────────────────────────────────────────────────

  /** Through the SSH tunnel first when the connection has one: its host key, its sign-in, then the database. */
  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    if (tunnels == null) {
      return probe.test(cfg, secrets, ctx);
    }
    return tunnels.test(cfg, secrets, ctx, route -> through(route, () -> probe.test(cfg, secrets, ctx)));
  }

  @Override
  public TestResult discoverDatabases(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    if (tunnels == null) {
      return probe.discoverDatabases(cfg, secrets, ctx);
    }
    return tunnels.test(cfg, secrets, ctx, route -> through(route, () -> probe.discoverDatabases(cfg, secrets, ctx)));
  }

  /**
   * Setup help for the form ({@link SqlSuggestions}). Through an SSH tunnel, Host is as the SSH server sees it: what
   * listens on this computer says nothing about it, so only the service is asked, through the tunnel.
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    if (tunnels == null || !SshTunnels.configured(cfg)) {
      return SqlSuggestions.suggest(dialect, probe, cfg, secrets, ctx, scope);
    }
    if (scope == Suggestions.Scope.LOCAL) {
      return Suggestions.none();
    }
    return tunnels.suggest(cfg, secrets, ctx,
        route -> through(route, () -> SqlSuggestions.suggest(dialect, probe, cfg, secrets, ctx, scope)));
  }

  /** {@code work} with the call's route where direct connections find it ({@link SqlTunnel#ROUTE}). */
  private static <T, X extends Exception> T through(SshTunnels.Route route, ScopedValue.CallableOp<T, X> work)
      throws X {
    return route == null ? work.call() : ScopedValue.where(SqlTunnel.ROUTE, route).call(work);
  }

  /**
   * The route of this version of the connection for its calls, its session open with this call's secrets; {@code null}
   * without a tunnel.
   */
  private SshTunnels.Route route(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (tunnels == null) {
      return null;
    }
    SshTunnels.Route route = tunnels.route(cfg);
    if (route != null) {
      route.open(secrets, ctx);
    }
    return route;
  }

  /**
   * A direct connection and one {@code SELECT 1} (the latency), never the pool: health says whether a new connection
   * gets through, and it doesn't take one of the pool's connections from a call.
   */
  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    ConnectionSettings s = ConnectionSettings.of(cfg, dialect);
    SshTunnels.Route route;
    try {
      dialect.checkTarget(s, ctx);
      route = route(cfg, secrets, ctx);
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    }
    return through(route, () -> healthOf(cfg, s, secrets, ctx));
  }

  private HealthResult healthOf(ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets, ExecContext ctx) {
    try (Credentials login = Credentials.resolve(cfg, secrets);
         Connection c = connect(s, login, ctx)) {
      try (Statement st = c.createStatement()) {
        st.setQueryTimeout(3);
        long started = System.nanoTime();
        st.execute(dialect.pingSql());
        return HealthResult.healthy((System.nanoTime() - started) / 1_000_000);
      }
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    } catch (SQLException e) {
      TestResult failure = probe.failure(e, s, cfg.string("/credentials/user"));
      return HealthResult.unreachable(failure.error().message());
    } catch (IOException e) {
      return HealthResult.unreachable("The CA certificate can't be used: " + e.getMessage());
    }
  }

  /**
   * A connection outside the pool, with the budget of Test connection; for reads where the dialect tells. Auto's
   * transport is asked of the server before the login goes there.
   */
  private Connection connect(ConnectionSettings s, Credentials login, ExecContext ctx)
      throws SQLException, IOException {
    SshTunnels.Dialer tunnel = SqlTunnel.dialer(dialect, s);
    ConnectionSettings bounded = SqlTunnel.within(tunnel, () -> dialect.resolveTransport(
        s.withConnectTimeoutAtMost(TestProbe.BUDGET_MS), TestProbe.BUDGET_MS));
    Properties props = dialect.properties(bounded, TestProbe.certificates(ctx), TestProbe.BUDGET_MS);
    if (login.user() != null) {
      props.setProperty("user", login.user());
    }
    if (login.password().length > 0) {
      props.setProperty("password", new String(login.password()));
    }
    try {
      Connection c = SqlTunnel.connect(dialect, tunnel, dialect.driver(), dialect.url(bounded), props);
      if (c == null) {
        throw new SQLException("The driver doesn't take this URL.", "08001");
      }
      return c;
    } finally {
      props.remove("password");
    }
  }

  @Override
  public boolean canRotate(ConnectionConfig cfg, String field) {
    return !dialect.sqlServer() && !sqlite() && ConnectionSettings.PASSWORD.equals(field)
        && cfg.string("/credentials/user") != null;
  }

  /**
   * Rotate at the source: logs in with the current password and sets {@code next} for the connection's own user —
   * PostgreSQL through pgjdbc's {@code alterUserPassword} (hashed on this side, so no server log sees it), MySQL with
   * {@code ALTER USER CURRENT_USER() IDENTIFIED BY ?}. The core stores {@code next} as the new version only after this
   * returns; the pool of the old version closes after its calls.
   */
  @Override
  public void rotate(ConnectionConfig cfg, SecretResolver current, String field, char[] next, ExecContext ctx)
      throws ConnectorException {
    if (!canRotate(cfg, field)) {
      throw ConnectorException.badInput("Only the password of " + cfg.name() + " rotates at the source.");
    }
    if (current.isSet(field) && "dynamic".equals(current.meta(field).source())) {
      throw ConnectorException.badInput(cfg.name() + " uses short-lived logins: they rotate in their store.");
    }
    if (next == null || next.length < 16) {
      throw ConnectorException.badInput("A new password has at least 16 characters.");
    }
    ConnectionSettings s = ConnectionSettings.of(cfg, dialect);
    SshTunnels.Route route = route(cfg, current, ctx);
    through(route, () -> {
      rotateAt(cfg, s, current, field, next, ctx);
      return null;
    });
    pools.drop(cfg.id());
  }

  private void rotateAt(ConnectionConfig cfg, ConnectionSettings s, SecretResolver current, String field, char[] next,
      ExecContext ctx) throws ConnectorException {
    boolean opened = false;
    try (Credentials login = Credentials.resolve(cfg, current);
         Connection c = connect(s, login, ctx)) {
      opened = true;
      c.setAutoCommit(true);
      SqlDialect.ServerInfo server = dialect.identify(c);
      try {
        dialect.changePassword(c, server, login.user(), next);
      } catch (SQLException e) {
        if (answerLost(e)) {
          // The change was sent and its answer never came: the server may have applied it.
          throw ConnectorException.outcomeUnknown("The connection to " + cfg.name() + " failed while it changed the "
              + "password, so whether it took the new one is not known.", e);
        }
        throw e;
      }
    } catch (SQLException e) {
      throw SqlErrors.of(e, syntax(), opened ? SqlErrors.Phase.STATEMENT : SqlErrors.Phase.CONNECT, cfg.name(),
          ctx.env() == null ? "this environment" : ctx.env().id(), Duration.ofMillis(TestProbe.BUDGET_MS));
    } catch (IOException e) {
      throw ConnectorException.badInput("The CA certificate can't be used: " + e.getMessage());
    }
  }

  /**
   * Whether a failure of the password change is no answer of the server: the connection broke (SQLSTATE class 08,
   * the driver's connection and recoverable exceptions) or the driver gave up waiting ({@link SQLTimeoutException}).
   * The server may have applied the change then. Its own refusals (permissions, policy, syntax) are answers.
   */
  static boolean answerLost(SQLException e) {
    SQLException next = e;
    for (int link = 0; next != null && link < 16; link++, next = next.getNextException()) {
      String state = next.getSQLState();
      if (next instanceof SQLTimeoutException || next instanceof SQLRecoverableException
          || next instanceof SQLTransientConnectionException || next instanceof SQLNonTransientConnectionException
          || (state != null && state.startsWith("08"))) {
        return true;
      }
    }
    return false;
  }

  // ── Pools ───────────────────────────────────────────────────────────────────────────────────────────────────

  /** The pool of reads, or with {@code write} of approved changes where the dialect keeps them apart (SQLite). */
  private SqlPools.Pool pool(ConnectionConfig cfg, ConnectionSettings s, SecretResolver secrets, ExecContext ctx,
      boolean write) throws ConnectorException {
    dialect.checkTarget(s, ctx);
    // The tunnel's session first, with this call's secrets: the pool's new connections are its channels.
    SshTunnels.Route route = route(cfg, secrets, ctx);
    Credentials login = Credentials.resolve(cfg, secrets);
    try {
      return pools.pool(cfg, s, login, TestProbe.certificates(ctx), write, SqlTunnel.dialer(dialect, route, s));
    } catch (IOException e) {
      throw ConnectorException.badInput("The CA certificate of " + cfg.name() + " can't be used: " + e.getMessage());
    } catch (IllegalStateException e) {
      throw ConnectorException.unavailable(manifest.name() + " is shutting down.", e);
    }
  }

  /** Tests: the pools of this connector. */
  SqlPools pools() {
    return pools;
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    pools.drop(connectionId);
    if (tunnels != null) {
      tunnels.forget(connectionId);
    }
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    pools.drop(connectionId);
    if (tunnels != null) {
      tunnels.forget(connectionId);
    }
  }

  @Override
  public void close() {
    pools.close();
    if (tunnels != null) {
      tunnels.close();
    }
  }

  private static String blankToNull(String s) {
    return s == null || s.isBlank() ? null : s;
  }

  // ── Policy of a call ────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The merged policy {@link #classify} saw for a {@code sql_list_schemas} call, for {@link #execute} of the same
   * call ({@code ExecContext} carries no policy). The core classifies every call — an approved one again, right before
   * it runs — so an entry lives seconds; a time limit and a bounded size keep forgotten ones from piling up.
   */
  static final class CallPolicies {
    static final int MAX = 4_096;
    static final long TTL_NANOS = Duration.ofMinutes(5).toNanos();

    private record Entry(SqlPolicy policy, long at) {}

    private final ConcurrentHashMap<String, Entry> byCall = new ConcurrentHashMap<>();

    void remember(String callId, SqlPolicy policy) {
      if (callId == null) {
        return;
      }
      long now = System.nanoTime();
      if (byCall.size() >= MAX) {
        byCall.values().removeIf(e -> now - e.at() > TTL_NANOS);
        if (byCall.size() >= MAX) {
          byCall.clear();
        }
      }
      byCall.put(callId, new Entry(policy, now));
    }

    SqlPolicy take(String callId) {
      Entry e = callId == null ? null : byCall.remove(callId);
      return e == null || System.nanoTime() - e.at() > TTL_NANOS ? null : e.policy();
    }
  }
}
