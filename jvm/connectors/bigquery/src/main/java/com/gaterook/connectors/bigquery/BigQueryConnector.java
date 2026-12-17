package com.gaterook.connectors.bigquery;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.TestResult.Hint;
import com.gaterook.connector.api.TestResult.Severity;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudLocal;
import com.gaterook.connectors.cloudauth.GcpSpec;
import com.gaterook.connectors.support.SealedCursors;
import com.gaterook.connectors.support.WarehouseJobs;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.OutputSanitizer;
import com.gaterook.connectors.support.SchemaResources;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Google BigQuery (docs/bigquery.md): datasets, tables, row previews, dry runs and GoogleSQL reads;
 * {@code bigquery_execute} runs one DML or DDL statement a person approved.
 *
 * <p>{@link #classify} reads the text by GoogleSQL's tokens ({@link GoogleSql}) and picks the route without I/O. The
 * guarantee comes from BigQuery itself before anything runs: a dry run, which is free and runs nothing, names the
 * statement type, the tables it reads and the bytes it would process. A read runs only when BigQuery calls it a
 * {@code SELECT} of datasets on the connection's list within its byte limit, and runs with that limit as
 * {@code maximumBytesBilled}. A change shows the same facts in its approval, runs once with a request id derived from
 * the approval, and is never retried. {@code bigquery_dry_run} answers with that dry run itself, of a read or a change
 * alike, and only when everything it names is on the connection's list. {@code bigquery_preview_rows} reads a table's
 * stored rows through {@code tabledata.list}, which runs no query and bills nothing.
 */
public final class BigQueryConnector implements Connector {

  static final String TYPE = "bigquery";
  /** Cursors of the BigQuery reads: a query job and the page token of its results, or the page token of a listing. */
  static final SealedCursors CURSORS = new SealedCursors("bq1.", "bigquery", Duration.ofHours(24));
  static final int DEFAULT_LIMIT = 100;
  static final int MAX_PARAMETERS = 100;
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Pattern PARAMETER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,127}");
  private static final Set<String> PARAMETER_TYPES = Set.of("STRING", "INT64", "FLOAT64", "NUMERIC", "BIGNUMERIC",
      "BOOL", "DATE", "DATETIME", "TIME", "TIMESTAMP");
  /** Statement types of a dry run that never run as a change: data movement, procedures, access, reservations. */
  private static final List<String> NEVER_CHANGES = List.of("SCRIPT", "EXPORT", "LOAD", "CALL", "ROW_ACCESS_POLIC",
      "CAPACITY", "RESERVATION", "ASSIGNMENT");
  /** What a dry run's answer says happened. */
  static final String NOTHING_RAN = "A dry run: nothing ran and nothing was billed.";
  /** The tables and views a dry run's answer names, and the columns it lists. */
  static final int MAX_NAMED = 100;
  static final int MAX_DRY_RUN_COLUMNS = 200;
  /** The fields one preview may ask for, their length together, and the rows one tabledata.list page may ask for. */
  static final int MAX_PREVIEW_FIELDS = 100;
  static final int MAX_SELECTED_CHARS = 8_000;
  static final long MAX_PREVIEW_PAGE = 100_000;

  private final CloudCredentials cloud;
  private final CloudLocal local;
  private final WarehouseJobs jobs = new WarehouseJobs(TYPE);
  private final BigQueryApi api;
  private final ConnectorManifest manifest;

  public BigQueryConnector(CloudCredentials cloud) {
    this(cloud, new CloudLocal(Objects.requireNonNull(cloud, "cloud").endpoints()));
  }

  /** @param local what this computer's gcloud knows, for the form's suggestions (tests: their own files) */
  BigQueryConnector(CloudCredentials cloud, CloudLocal local) {
    this.cloud = Objects.requireNonNull(cloud, "cloud");
    this.local = Objects.requireNonNull(local, "local");
    this.api = new BigQueryApi(cloud);
    SchemaResources schemas = SchemaResources.of(BigQueryConnector.class, TYPE);
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("Google BigQuery")
        .icon("database")
        .group("Databases")
        .description("Datasets, tables, free row previews and dry runs, and GoogleSQL queries with a cost limit. "
            + "Changes wait for approval.")
        .configSchema(schemas.load("config"))
        .tools(jobs.appendTo(BigQueryTools.definitions(schemas)))
        .access(new ConnectorManifest.RequiredAccess(List.of("bigquery.googleapis.com", "oauth2.googleapis.com",
            "iamcredentials.googleapis.com"), List.of(),
            List.of("~/.config/gcloud/application_default_credentials.json")))
        .build();
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  // ── Classification ──────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    if (jobs.handles(call.tool())) {
      return jobs.classify(call);
    }
    BigQuerySettings s;
    try {
      s = BigQuerySettings.of(cfg);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("bad-config"), e.getMessage(), "Complete the connection's settings.");
    }
    String env = policy.env() == null ? "this environment" : policy.env().id();
    switch (call.tool()) {
      case BigQueryTools.LIST_DATASETS -> {
        return Classification.read();
      }
      case BigQueryTools.LIST_TABLES, BigQueryTools.LIST_ROUTINES, BigQueryTools.LIST_MODELS -> {
        String[] d = s.dataset(call.string("dataset"));
        if (d == null || !BigQuerySettings.DATASET.matcher(d[1]).matches()) {
          return Classification.deny(policy.rule("bad-argument"), "Name a dataset: dataset or project.dataset.",
              "Call bigquery_list_datasets to see the datasets.");
        }
        return s.allows(d[0], d[1]) ? Classification.read() : notAllowed(d[0] + "." + d[1], env, policy);
      }
      case BigQueryTools.DESCRIBE_TABLE -> {
        String[] t = s.table(call.string("table"));
        if (t == null || !BigQuerySettings.DATASET.matcher(t[1]).matches() || t[2].isEmpty()) {
          return Classification.deny(policy.rule("bad-argument"), "Name a table: dataset.table or "
              + "project.dataset.table.", "Call bigquery_list_tables to see the tables.");
        }
        return s.allows(t[0], t[1]) ? Classification.read() : notAllowed(t[0] + "." + t[1], env, policy);
      }
      case BigQueryTools.PREVIEW_ROWS -> {
        String[] t = previewed(s, call.string("table"));
        if (t == null) {
          return Classification.deny(policy.rule("bad-argument"), "Name a table: dataset.table or "
              + "project.dataset.table.", "Call bigquery_list_tables to see the tables.");
        }
        String problem = previewFields(call.arguments().path("fields"));
        if (problem != null) {
          return Classification.deny(policy.rule("bad-argument"), problem, "Call bigquery_describe_table to see the "
              + "columns.");
        }
        return s.allows(t[0], t[1]) ? Classification.read() : notAllowed(t[0] + "." + t[1], env, policy);
      }
      case BigQueryTools.QUERY, BigQueryTools.EXECUTE -> {
        String problem = parameters(call.arguments().path("parameters"));
        if (problem != null) {
          return Classification.deny(policy.rule("bad-argument"), problem, null);
        }
        GoogleSql.Statement st = GoogleSql.read(call.string("sql"));
        boolean read = BigQueryTools.QUERY.equals(call.tool());
        if (st.kind() == GoogleSql.Kind.READ || st.kind() == GoogleSql.Kind.DML || st.kind() == GoogleSql.Kind.DDL) {
          String metadata = metadataOffTheList(call.string("sql"), s);
          if (metadata != null) {
            return Classification.deny(policy.rule("table-not-allowed"), metadata, "Read it as "
                + "dataset.INFORMATION_SCHEMA.… of a dataset of this connection, or call bigquery_list_tables.");
          }
        }
        return switch (st.kind()) {
          case UNREADABLE -> Classification.deny(policy.rule("unparsed"), st.problem() + " The gateway doesn't run "
              + "what it can't read.", "Rewrite it in plain GoogleSQL.");
          case FORBIDDEN -> Classification.deny(policy.rule("forbidden"), st.problem(), null);
          case READ -> read ? Classification.read() : Classification.deny(policy.rule("execute-read"), "This is a "
              + "read.", "Use bigquery_query; it doesn't need approval.");
          case DML, DDL -> {
            if (read) {
              yield Classification.deny(policy.rule("query-writes"), "bigquery_query only reads; this is "
                  + st.type() + ".", "Use bigquery_execute: a person approves the exact statement.");
            }
            Classification offList = changeOffTheList(st, s, env, policy);
            if (offList != null) {
              yield offList;
            }
            ObjectNode facts = F.objectNode().put("statement", st.type());
            if (st.target() != null) {
              facts.put("target", st.target());
            }
            yield Classification.mutation(st.type() + (st.target() == null ? "" : " on " + st.target())
                + " changes data", facts);
          }
        };
      }
      case BigQueryTools.DRY_RUN -> {
        String problem = parameters(call.arguments().path("parameters"));
        if (problem != null) {
          return Classification.deny(policy.rule("bad-argument"), problem, null);
        }
        // Nothing runs, so DML and DDL are reads here; what a call may name is what bigquery_execute may.
        GoogleSql.Statement st = GoogleSql.read(call.string("sql"));
        return switch (st.kind()) {
          case UNREADABLE -> Classification.deny(policy.rule("unparsed"), st.problem() + " The gateway doesn't "
              + "dry-run what it can't read.", "Rewrite it in plain GoogleSQL.");
          case FORBIDDEN -> Classification.deny(policy.rule("forbidden"), st.problem(), null);
          case READ, DML, DDL -> {
            String metadata = metadataOffTheList(call.string("sql"), s);
            if (metadata != null) {
              yield Classification.deny(policy.rule("table-not-allowed"), metadata, "Read it as "
                  + "dataset.INFORMATION_SCHEMA.… of a dataset of this connection, or call bigquery_list_tables.");
            }
            Classification offList = st.kind() == GoogleSql.Kind.READ ? null
                : changeOffTheList(st, s, env, policy);
            yield offList != null ? offList : Classification.read();
          }
        };
      }
      default -> {
        return Classification.deny(policy.rule("unknown-tool"), manifest.name() + " has no tool " + call.tool() + ".",
            null);
      }
    }
  }

  /**
   * Why a DML or DDL statement names something off the connection's list of datasets, or {@code null}: while the list
   * limits datasets, the statement must name its table (or dataset) as {@code dataset.table} in one of them.
   */
  private static Classification changeOffTheList(GoogleSql.Statement st, BigQuerySettings s, String env,
      PolicyView policy) {
    if (s.datasets().isEmpty()) {
      return null;
    }
    String[] target = target(st, s);
    if (target == null) {
      return Classification.deny(policy.rule("table-not-allowed"), "The gateway can't tell what " + st.type()
          + " changes, and on " + env + " only some datasets are open to agents.", "Name the table as dataset.table.");
    }
    return s.allows(target[0], target[1]) ? null : notAllowed(target[0] + "." + target[1], env, policy);
  }

  /**
   * Why the statement reads the INFORMATION_SCHEMA of a dataset off the connection's list, or {@code null}: BigQuery's
   * dry run doesn't name these views among the tables a statement reads, so the list is applied to them here.
   */
  static String metadataOffTheList(String sql, BigQuerySettings s) {
    if (s.datasets().isEmpty()) {
      return null;
    }
    GoogleSql.Metadata metadata = GoogleSql.informationSchema(sql);
    if (metadata.problem() != null) {
      return metadata.problem() + " Only some datasets are open to agents on this connection.";
    }
    for (String[] dataset : metadata.datasets()) {
      String project = dataset[0] == null ? s.project() : dataset[0];
      if (!s.allows(project, dataset[1])) {
        return "The statement reads the INFORMATION_SCHEMA of " + project + "." + dataset[1] + ", which isn't one of "
            + "the datasets of this connection.";
      }
    }
    return null;
  }

  /** The {@code [project, dataset, table]} a preview names, or {@code null} when it names no table. */
  static String[] previewed(BigQuerySettings s, String table) {
    String[] t = s.table(table);
    return t == null || !BigQuerySettings.DATASET.matcher(t[1]).matches()
        || !BigQuerySettings.TABLE.matcher(t[2]).matches() || GoogleSql.historyTable(t[1], t[2]) ? null : t;
  }

  /**
   * Why {@code fields} aren't top-level column names, or {@code null}: tabledata.list takes them as one comma-separated
   * list in which a dot selects into a record, so a name may hold neither.
   */
  static String previewFields(JsonNode fields) {
    if (fields == null || fields.isMissingNode() || fields.isNull()) {
      return null;
    }
    if (!fields.isArray()) {
      return "fields must be a list of column names.";
    }
    if (fields.size() > MAX_PREVIEW_FIELDS) {
      return "At most " + MAX_PREVIEW_FIELDS + " fields per preview.";
    }
    for (JsonNode f : fields) {
      String name = f.isString() ? f.asString() : "";
      if (name.isEmpty() || name.length() > 300 || name.chars().anyMatch(ch -> ch == ',' || ch == '.' || ch == '`'
          || Character.isISOControl(ch))) {
        return (name.isEmpty() ? "A field" : OutputSanitizer.sanitize(shorten(name, 80))) + " isn't a column name: "
            + "fields are top-level columns, without dots, commas or backticks.";
      }
    }
    return null;
  }

  /** The {@code [project, dataset, …]} a change names: a dataset for {@code … SCHEMA}, a table otherwise. */
  private static String[] target(GoogleSql.Statement st, BigQuerySettings s) {
    if (st.target() == null) {
      return null;
    }
    return st.schema() ? s.dataset(st.target()) : s.table(st.target());
  }

  private static Classification notAllowed(String dataset, String env, PolicyView policy) {
    return Classification.deny(policy.rule("table-not-allowed"), dataset + " isn't one of the datasets agents may "
        + "use on " + env + ".", "Call bigquery_list_datasets to see the datasets you can use.");
  }

  /** Why {@code parameters} aren't BigQuery's named scalar parameters, or {@code null}. */
  static String parameters(JsonNode parameters) {
    if (parameters == null || parameters.isMissingNode() || parameters.isNull()) {
      return null;
    }
    if (!parameters.isArray()) {
      return "parameters must be an array of {name, type, value}.";
    }
    if (parameters.size() > MAX_PARAMETERS) {
      return "At most " + MAX_PARAMETERS + " parameters per statement.";
    }
    for (JsonNode p : parameters) {
      if (!PARAMETER.matcher(p.path("name").asString("")).matches()) {
        return "A parameter needs a name such as since (written @since in the SQL).";
      }
      if (!PARAMETER_TYPES.contains(p.path("type").asString(""))) {
        return "Parameter " + p.path("name").asString() + " has a type BigQuery parameters don't take here.";
      }
      JsonNode v = p.path("value");
      if (!(v.isString() || v.isNumber() || v.isBoolean() || v.isNull())) {
        return "Parameter " + p.path("name").asString() + " needs a single value.";
      }
    }
    return null;
  }

  // ── The exact action ────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    if (jobs.handles(call.tool())) {
      return jobs.preview(call, cfg);
    }
    String where = cfg.name() + " · " + cfg.string("/project")
        + (cfg.string("/location") == null ? "" : " · " + cfg.string("/location"));
    JsonNode parameters = call.arguments().path("parameters");
    List<Field> fields = new ArrayList<>();
    if (parameters.isArray() && !parameters.isEmpty()) {
      fields.add(new Field("Parameters", shorten(parameters.toString(), 2_000)));
    }
    if (BigQueryTools.EXECUTE.equals(call.tool())) {
      String sql = Objects.requireNonNullElse(call.string("sql"), "");
      GoogleSql.Statement st = GoogleSql.read(sql);
      ObjectNode payload = F.objectNode().put("sql", sql);
      if (parameters.isArray()) {
        payload.set("parameters", parameters.deepCopy());
      }
      return ActionPreview.of(ActionPreview.Kind.SQL, "sql", sql, where, shorten(BigQueryTools.EXECUTE + " on "
              + cfg.name() + ": " + st.type() + (st.target() == null ? "" : " " + st.target()), 120))
          .withFields(fields)
          .withImpact(List.of(new Field("Target", st.target() == null ? "Unknown: not analyzed" : st.target()),
              new Field("Transaction", "One statement; BigQuery applies it whole or not at all"),
              new Field("Retried", "No: a request whose answer is lost is reported as unknown")))
          .withFacets(Map.of("statement", st.type(), "target", Objects.requireNonNullElse(st.target(), "")))
          .withPayload(payload);
    }
    // A read tool an endpoint put in Approval: its arguments are the whole action.
    ObjectNode args = call.arguments().deepCopy();
    if (BigQueryTools.QUERY.equals(call.tool()) || BigQueryTools.DRY_RUN.equals(call.tool())) {
      return ActionPreview.of(ActionPreview.Kind.SQL, "sql", Objects.requireNonNullElse(call.string("sql"), ""),
              where, shorten(call.tool() + " on " + cfg.name(), 120))
          .withFields(fields)
          .withPayload(F.objectNode().set("arguments", args))
          .withFacets(Map.of("tool", call.tool()))
          .withImpact(List.of(BigQueryTools.QUERY.equals(call.tool()) ? new Field("Reads", "Rows, no change")
              : new Field("Runs", "Nothing: BigQuery's dry run, free")));
    }
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", args.toString(), where,
            shorten(call.tool() + " on " + cfg.name(), 120))
        .withPayload(F.objectNode().set("arguments", args))
        .withFacets(Map.of("tool", call.tool()))
        .withImpact(List.of(new Field("Reads", BigQueryTools.PREVIEW_ROWS.equals(call.tool())
            ? "Stored rows of one table through tabledata.list: no query, no change" : "Metadata, no change")));
  }

  /**
   * BigQuery's facts before a person is asked: the dry run's statement type, tables and bytes. A statement BigQuery
   * refuses, a read sent as a change, a script, a dataset off the list or more bytes than the limit is never put to a
   * person.
   */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (jobs.handles(call.tool())) {
      var c = new BigQueryApi.Call(cfg, BigQuerySettings.of(cfg), secrets, ctx);
      return jobs.prepare(call, cfg, ctx, jobRemote(c));
    }
    ActionPreview preview = describeAction(call, cfg);
    boolean change = BigQueryTools.EXECUTE.equals(call.tool());
    boolean query = BigQueryTools.QUERY.equals(call.tool()) && !call.arguments().path("cursor").isString();
    if (!change && !query) {
      return PreparedAction.approval(preview, null);
    }
    BigQuerySettings s = BigQuerySettings.of(cfg);
    String sql = Objects.requireNonNullElse(call.string("sql"), "");
    GoogleSql.Statement statement = GoogleSql.read(sql);
    if (statement.kind() == GoogleSql.Kind.FORBIDDEN || statement.kind() == GoogleSql.Kind.UNREADABLE) {
      return PreparedAction.reject(statement.problem());
    }
    DryRun dry;
    try {
      dry = dryRun(new BigQueryApi.Call(cfg, s, secrets, ctx), sql,
          call.arguments().path("parameters"));
      if (change) {
        dry.checkChange(s);
      } else {
        dry.checkRead(s);
      }
    } catch (ConnectorException e) {
      if (e.kind() == ConnectorException.Kind.BAD_INPUT || e.kind() == ConnectorException.Kind.DENIED) {
        return PreparedAction.reject(e.getMessage());
      }
      throw e;
    }
    List<Field> impact = new ArrayList<>();
    impact.add(new Field("Statement type", dry.statementType()));
    impact.add(new Field("Bytes processed", BigQueryApi.gib(dry.bytes()) + " (dry run estimate; limit "
        + BigQueryApi.gib(s.maxBytesBilled()) + ")"));
    if (!dry.tables().isEmpty()) {
      impact.add(new Field("Tables read", shorten(String.join(", ", dry.tables()), 2_000)));
    }
    impact.addAll(preview.impact());
    return PreparedAction.approval(preview.withImpact(impact), null);
  }

  private static String shorten(String s, int max) {
    return s.length() <= max ? s : s.substring(0, max - 1) + "…";
  }

  // ── Execution ───────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    BigQuerySettings s = BigQuerySettings.of(cfg);
    BigQueryApi.Call c = new BigQueryApi.Call(cfg, s, secrets, ctx);
    if (jobs.handles(call.tool())) {
      return jobs.execute(call, cfg, ctx, jobRemote(c));
    }
    return switch (call.tool()) {
      case BigQueryTools.LIST_DATASETS -> listDatasets(c, arguments(call, ctx));
      case BigQueryTools.LIST_TABLES -> listTables(c, arguments(call, ctx));
      case BigQueryTools.LIST_ROUTINES, BigQueryTools.LIST_MODELS -> listDatasetObjects(c, arguments(call, ctx),
          call.tool());
      case BigQueryTools.DESCRIBE_TABLE -> describeTable(c, arguments(call, ctx));
      case BigQueryTools.PREVIEW_ROWS -> previewRows(c, arguments(call, ctx));
      case BigQueryTools.DRY_RUN -> dryRunAnswer(c, arguments(call, ctx));
      case BigQueryTools.QUERY -> query(c, arguments(call, ctx));
      case BigQueryTools.EXECUTE -> change(c);
      default -> throw ConnectorException.badInput(manifest.name() + " has no tool " + call.tool() + ".");
    };
  }

  /** The arguments that run: the approved request's, or the call's. */
  private static JsonNode arguments(ToolCall call, ExecContext ctx) {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().has("arguments")) {
      return ctx.approvedPayload().get().get("arguments");
    }
    return call.arguments();
  }

  private ToolResult listDatasets(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    BigQuerySettings s = c.settings();
    int limit = Math.max(1, Math.min(args.path("limit").asInt(100), 1_000));
    String hash = SealedCursors.hash(F.objectNode().put("list", "datasets"));
    String token = args.path("cursor").isString() ? CURSORS.open(c.ctx(), BigQueryTools.LIST_DATASETS,
        args.get("cursor").asString(), c.cfg().id(), hash).asString(null) : null;
    JsonNode r = api.get(c, BigQueryApi.path("projects", s.project(), "datasets") + BigQueryApi.query("maxResults",
        Integer.toString(limit), "pageToken", token), "BigQuery datasets.list");
    ObjectNode out = F.objectNode().put("project", s.project());
    ArrayNode datasets = out.putArray("datasets");
    List<String> names = new ArrayList<>();
    for (JsonNode d : r.path("datasets")) {
      String project = d.path("datasetReference").path("projectId").asString(s.project());
      String id = d.path("datasetReference").path("datasetId").asString("");
      if (s.allows(project, id)) {
        ObjectNode e = datasets.addObject().put("dataset", id);
        if (d.path("location").isString()) {
          e.put("location", d.get("location").asString());
        }
        names.add(id);
      }
    }
    String next = r.path("nextPageToken").asString(null);
    if (next != null) {
      out.put("nextCursor", CURSORS.seal(c.ctx(), BigQueryTools.LIST_DATASETS, c.cfg().id(), hash,
          F.stringNode(next)));
    }
    return ToolResult.json(out, names.isEmpty() ? "No datasets you may use in " + s.project() + "."
        : names.size() + (names.size() == 1 ? " dataset: " : " datasets: ") + String.join(", ", names)
            + (next == null ? "" : "\nMore datasets: pass nextCursor."));
  }

  private String[] listedDataset(BigQuerySettings s, JsonNode args) throws ConnectorException {
    String[] d = s.dataset(args.path("dataset").asString(null));
    if (d == null || !BigQuerySettings.DATASET.matcher(d[1]).matches()) {
      throw ConnectorException.badInput("Name a dataset: dataset or project.dataset.");
    }
    if (!s.allows(d[0], d[1])) {
      throw ConnectorException.denied(d[0] + "." + d[1] + " isn't one of the datasets of this connection.");
    }
    return d;
  }

  private ToolResult listDatasetObjects(BigQueryApi.Call c, JsonNode args, String tool) throws ConnectorException {
    String[] dataset = listedDataset(c.settings(), args);
    boolean routines = BigQueryTools.LIST_ROUTINES.equals(tool);
    String kind = routines ? "routine" : "model";
    String collection = kind + "s";
    String reference = kind + "Reference";
    String type = kind + "Type";
    String fields = "nextPageToken," + collection + "(" + reference + "," + type + (routines ? ",language)" : ")");
    String hash = SealedCursors.hash(F.objectNode().put("project", dataset[0]).put("dataset", dataset[1])
        .put("version", c.cfg().version()));
    String page = args.path("cursor").isString() ? CURSORS.open(c.ctx(), tool, args.get("cursor").asString(),
        c.cfg().id(), hash).asString(null) : null;
    int limit = Math.clamp(args.path("limit").asInt(100), 1, Math.max(1, Math.min(1000, c.ctx().limits().maxRows())));
    JsonNode answer = api.get(c, BigQueryApi.path("projects", dataset[0], "datasets", dataset[1], collection)
        + BigQueryApi.query("maxResults", Integer.toString(limit), "pageToken", page, "fields", fields),
        "BigQuery " + collection + ".list");
    ObjectNode out = F.objectNode().put("dataset", dataset[0] + "." + dataset[1]);
    ArrayNode rows = out.putArray(collection);
    for (JsonNode item : answer.path(collection)) {
      JsonNode ref = item.path(reference);
      if (!dataset[0].equals(ref.path("projectId").asString("")) || !dataset[1].equals(ref.path("datasetId")
          .asString("")) || !ref.path(kind + "Id").isString()) {
        throw ConnectorException.denied("BigQuery returned an object whose dataset could not be verified.");
      }
      if (rows.size() >= limit) {
        break;
      }
      ObjectNode row = rows.addObject().put("name", ref.path(kind + "Id").asString())
          .put("type", item.path(type).asString("UNKNOWN"));
      if (routines && item.path("language").isString()) {
        row.put("language", item.path("language").asString());
      }
    }
    String next = answer.path("nextPageToken").asString(null);
    if (next != null && !next.isBlank()) {
      out.put("nextCursor", CURSORS.seal(c.ctx(), tool, c.cfg().id(), hash, F.stringNode(next)));
    }
    return ToolResult.json(out, rows.size() + " " + collection + " in " + dataset[1] + ".");
  }

  private ToolResult listTables(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    String[] d = listedDataset(c.settings(), args);
    int limit = Math.max(1, Math.min(args.path("limit").asInt(100), 1_000));
    String hash = SealedCursors.hash(F.objectNode().put("dataset", d[0] + "." + d[1]));
    String token = args.path("cursor").isString() ? CURSORS.open(c.ctx(), BigQueryTools.LIST_TABLES,
        args.get("cursor").asString(), c.cfg().id(), hash).asString(null) : null;
    JsonNode r = api.get(c, BigQueryApi.path("projects", d[0], "datasets", d[1], "tables")
        + BigQueryApi.query("maxResults", Integer.toString(limit), "pageToken", token), "BigQuery tables.list");
    ObjectNode out = F.objectNode().put("dataset", d[0] + "." + d[1]);
    ArrayNode tables = out.putArray("tables");
    List<String> names = new ArrayList<>();
    for (JsonNode t : r.path("tables")) {
      String id = t.path("tableReference").path("tableId").asString("");
      String kind = kind(t.path("type").asString("TABLE"));
      tables.addObject().put("table", id).put("kind", kind);
      names.add(id + ("table".equals(kind) ? "" : " (" + kind + ")"));
    }
    String next = r.path("nextPageToken").asString(null);
    if (next != null) {
      out.put("nextCursor", CURSORS.seal(c.ctx(), BigQueryTools.LIST_TABLES, c.cfg().id(), hash, F.stringNode(next)));
    }
    return ToolResult.json(out, names.isEmpty() ? "No tables in " + d[1] + "." : d[1] + ": " + String.join(", ", names)
        + (next == null ? "" : "\nMore tables: pass nextCursor."));
  }

  private static String kind(String type) {
    return type.toLowerCase(Locale.ROOT).replace('_', ' ');
  }

  private ToolResult describeTable(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    BigQuerySettings s = c.settings();
    String[] t = s.table(args.path("table").asString(null));
    if (t == null || !BigQuerySettings.DATASET.matcher(t[1]).matches() || t[2].isEmpty()) {
      throw ConnectorException.badInput("Name a table: dataset.table or project.dataset.table.");
    }
    if (!s.allows(t[0], t[1])) {
      throw ConnectorException.denied(t[0] + "." + t[1] + " isn't one of the datasets of this connection.");
    }
    JsonNode r = api.get(c, BigQueryApi.path("projects", t[0], "datasets", t[1], "tables", t[2]),
        "BigQuery tables.get");
    ObjectNode out = F.objectNode().put("table", t[0] + "." + t[1] + "." + t[2])
        .put("kind", kind(r.path("type").asString("TABLE")));
    if (r.path("description").isString()) {
      out.put("description", Rows.text(r.get("description").asString(), 2_000).asString());
    }
    if (r.has("numRows")) {
      out.set("rows", Rows.integer(r.get("numRows").asString()));
    }
    if (r.has("numBytes")) {
      out.set("bytes", Rows.integer(r.get("numBytes").asString()));
    }
    out.set("columns", fields(r.path("schema").path("fields"), 0));
    if (r.has("timePartitioning")) {
      out.put("partitioning", r.path("timePartitioning").path("type").asString("") + " on "
          + r.path("timePartitioning").path("field").asString("_PARTITIONTIME"));
    } else if (r.has("rangePartitioning")) {
      out.put("partitioning", "RANGE on " + r.path("rangePartitioning").path("field").asString(""));
    }
    if (r.path("requirePartitionFilter").asBoolean(false)
        || r.path("timePartitioning").path("requirePartitionFilter").asBoolean(false)) {
      out.put("requiresPartitionFilter", true);
    }
    if (r.path("clustering").path("fields").isArray()) {
      ArrayNode clustering = out.putArray("clustering");
      r.path("clustering").path("fields").forEach(clustering::add);
    }
    JsonNode view = r.path("view").path("query").isString() ? r.path("view").path("query")
        : r.path("materializedView").path("query");
    if (view.isString()) {
      out.put("viewQuery", Rows.text(view.asString(), 8_000).asString());
    }
    StringBuilder text = new StringBuilder(out.path("table").asString()).append(" (")
        .append(out.path("kind").asString());
    if (out.path("rows").isNumber()) {
      text.append(", ").append(String.format(Locale.US, "%,d", out.get("rows").asLong())).append(" rows");
    }
    text.append("): ");
    List<String> cols = new ArrayList<>();
    out.path("columns").forEach(col -> cols.add(col.path("name").asString() + " " + col.path("type").asString()));
    text.append(String.join(", ", cols));
    if (out.has("partitioning")) {
      text.append(" · partitioned by ").append(out.get("partitioning").asString());
    }
    if (out.has("requiresPartitionFilter")) {
      text.append(" · queries must filter on the partitioning column");
    }
    return ToolResult.json(out, text.toString());
  }

  private static ArrayNode fields(JsonNode fields, int depth) {
    ArrayNode out = F.arrayNode();
    for (JsonNode f : fields) {
      String type = f.path("type").asString("");
      String mode = f.path("mode").asString("NULLABLE");
      ObjectNode col = out.addObject().put("name", f.path("name").asString(""))
          .put("type", "REPEATED".equals(mode) ? "ARRAY<" + type + ">" : type)
          .put("nullable", !"REQUIRED".equals(mode));
      if (f.path("description").isString()) {
        col.put("description", Rows.text(f.get("description").asString(), 500).asString());
      }
      if (f.path("fields").isArray() && depth < Rows.MAX_DEPTH) {
        col.set("fields", fields(f.get("fields"), depth + 1));
      }
    }
    return out;
  }

  /**
   * {@code bigquery_preview_rows}: stored rows of one table through {@code tabledata.list}, which runs no query and
   * bills nothing, typed by the table's schema as a query's rows are typed by theirs. The table's metadata comes
   * first ({@code tables.get}, free as well): a view, a materialized view or an external table stores no rows to
   * list, and the fields asked for must be its top-level columns. They are sent in the table's order, so the cells
   * line up with the columns whichever order BigQuery returns them in.
   *
   * <p>The cursor holds BigQuery's page token and how many rows of that page were shown already: a page cut at the
   * response size is read again from its token and goes on past those rows.
   */
  private ToolResult previewRows(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    ExecContext ctx = c.ctx();
    BigQuerySettings s = c.settings();
    String[] t = previewed(s, args.path("table").asString(null));
    if (t == null) {
      throw ConnectorException.badInput("Name a table: dataset.table or project.dataset.table.");
    }
    if (!s.allows(t[0], t[1])) {
      throw ConnectorException.denied(t[0] + "." + t[1] + " isn't one of the datasets of this connection.");
    }
    String problem = previewFields(args.path("fields"));
    if (problem != null) {
      throw ConnectorException.badInput(problem);
    }
    String name = t[0] + "." + t[1] + "." + t[2];
    String tablePath = BigQueryApi.path("projects", t[0], "datasets", t[1], "tables", t[2]);
    JsonNode meta = api.get(c, tablePath, "BigQuery tables.get");
    String type = meta.path("type").asString("TABLE");
    if (!type.equals("TABLE") && !type.equals("SNAPSHOT")) {
      throw ConnectorException.badInput(name + " is " + switch (type) {
        case "VIEW" -> "a view";
        case "MATERIALIZED_VIEW" -> "a materialized view";
        case "EXTERNAL" -> "an external table";
        default -> "a " + kind(type);
      } + ", which stores no rows that tabledata.list could read. Query it with bigquery_query, after "
          + "bigquery_dry_run shows what that would process.");
    }
    ArrayNode selected = F.arrayNode();
    List<String> names = new ArrayList<>();
    boolean some = args.path("fields").isArray() && !args.get("fields").isEmpty();
    if (some) {
      Map<String, String> wanted = new LinkedHashMap<>();
      args.get("fields").forEach(f -> wanted.putIfAbsent(f.asString().toLowerCase(Locale.ROOT), f.asString()));
      for (JsonNode f : meta.path("schema").path("fields")) {
        if (wanted.remove(f.path("name").asString("").toLowerCase(Locale.ROOT)) != null) {
          selected.add(f);
          names.add(f.path("name").asString(""));
        }
      }
      if (!wanted.isEmpty()) {
        List<String> columns = new ArrayList<>();
        meta.path("schema").path("fields").forEach(f -> columns.add(f.path("name").asString("")));
        throw ConnectorException.badInput(OutputSanitizer.sanitize(shorten(wanted.values().iterator().next(), 80))
            + " isn't a column of " + name + ". Its columns: " + String.join(", ", columns.subList(0,
            Math.min(columns.size(), 50))) + (columns.size() > 50 ? ", …" : "") + ".");
      }
    } else {
      meta.path("schema").path("fields").forEach(selected::add);
    }
    ObjectNode schema = F.objectNode();
    schema.set("fields", selected);
    String fieldsParam = some ? String.join(",", names) : null;
    if (fieldsParam != null && fieldsParam.length() > MAX_SELECTED_CHARS) {
      throw ConnectorException.badInput("Those fields are too long together for one request: ask for fewer.");
    }
    ObjectNode request = F.objectNode().put("table", name);
    names.forEach(request.putArray("fields")::add);
    String hash = SealedCursors.hash(request);
    String token = null;
    long skip = 0;
    if (args.path("cursor").isString()) {
      JsonNode at = CURSORS.open(ctx, BigQueryTools.PREVIEW_ROWS, args.get("cursor").asString(), c.cfg().id(), hash);
      token = at.path("t").isString() ? at.get("t").asString() : null;
      skip = Math.max(0, at.path("s").asLong(0));
    }
    int limit = Math.max(1, Math.min(args.path("limit").asInt(DEFAULT_LIMIT), ctx.limits().maxRows()));
    JsonNode page;
    for (int hop = 0; ; hop++) {
      page = api.get(c, tablePath + "/data" + BigQueryApi.query("maxResults", Long.toString(Math.min(skip + limit,
          MAX_PREVIEW_PAGE)), "pageToken", token, "selectedFields", fieldsParam, "formatOptions.useInt64Timestamp",
          "true"), "BigQuery tabledata.list");
      int n = page.path("rows").size();
      String following = page.path("pageToken").asString("");
      if (skip < n || following.isEmpty() || hop >= 2) {
        break;
      }
      // The page holds fewer rows than were shown of it before (the table changed): the rest is on the next one.
      skip -= n;
      token = following;
    }
    JsonNode rows = page.path("rows");
    long budget = Math.max(4_096, ctx.limits().maxResponseBytes() * 3 / 4 - 2_048);
    long used = 0;
    boolean cut = false;
    ArrayNode shown = F.arrayNode();
    int i = (int) Math.min(skip, rows.size());
    for (; i < rows.size() && shown.size() < limit; i++) {
      ArrayNode cells = Rows.row(rows.get(i), schema, ctx.limits().maxCellChars());
      used += cells.toString().length();
      if (used > budget && !shown.isEmpty()) {
        cut = true;
        break;
      }
      shown.add(cells);
    }
    String following = page.path("pageToken").asString("");
    String next = null;
    if (i < rows.size()) {
      // Rows of this page are left: the same page again, past what was shown.
      ObjectNode at = F.objectNode().put("s", i);
      if (token == null) {
        at.putNull("t");
      } else {
        at.put("t", token);
      }
      next = CURSORS.seal(ctx, BigQueryTools.PREVIEW_ROWS, c.cfg().id(), hash, at);
    } else if (!following.isEmpty()) {
      next = CURSORS.seal(ctx, BigQueryTools.PREVIEW_ROWS, c.cfg().id(), hash, F.objectNode().put("t", following)
          .put("s", Math.max(0, skip - rows.size())));
    }
    ObjectNode facts = F.objectNode().put("table", name).put("kind", kind(type))
        .put("totalRows", Rows.count(page.path("totalRows")));
    ToolResult result = ToolResult.table(new ToolResult.Table(List.copyOf(Rows.columns(schema)), shown, next), facts);
    return cut ? result.truncated("size_limit") : result;
  }

  /**
   * What BigQuery's dry run said about a statement.
   *
   * @param tables   the tables it reads, as {@code project.dataset.table}, those behind views included
   * @param refs     the project and dataset of every table, logical view and DDL target the dry run names
   * @param views    the logical views it reads, as {@code project.dataset.view}
   * @param accuracy how exact {@code bytes} is ({@code PRECISE}, {@code UPPER_BOUND}, …), or {@code null}
   * @param target   a DDL statement's table, dataset or routine as {@code project.dataset…}, or {@code null}
   * @param schema   the columns of a SELECT's result, or a missing node
   */
  record DryRun(String statementType, long bytes, List<String> tables, List<String[]> refs, List<String> views,
      String accuracy, String target, JsonNode schema) {

    /** Check tables, logical views and DDL targets before showing a plan, requesting approval or running SQL. */
    void checkDatasets(BigQuerySettings s) throws ConnectorException {
      for (String[] ref : refs) {
        if (GoogleSql.historyTable(ref[1], ref[2])) {
          throw ConnectorException.denied("Use bigquery_job_history for jobs submitted by this client.");
        }
        if (!s.allows(ref[0], ref[1])) {
          throw ConnectorException.denied("BigQuery's dry run refers to an object outside the datasets of this "
              + "connection.");
        }
      }
    }

    /** A read: BigQuery calls it a SELECT, of datasets on the list, within the byte limit. */
    void checkRead(BigQuerySettings s) throws ConnectorException {
      if (!"SELECT".equals(statementType)) {
        throw ConnectorException.denied("BigQuery reads this as " + statementType + ", not a SELECT: bigquery_query "
            + "doesn't run it.");
      }
      checkDatasets(s);
      checkBytes(s);
    }

    /** A change: not a read, a script, data movement or access control; datasets on the list; within the limit. */
    void checkChange(BigQuerySettings s) throws ConnectorException {
      if ("SELECT".equals(statementType)) {
        throw ConnectorException.badInput("This is a read. Use bigquery_query; it doesn't need approval.");
      }
      for (String never : NEVER_CHANGES) {
        if (statementType.contains(never)) {
          throw ConnectorException.denied("BigQuery reads this as " + statementType + ", which GateRook doesn't "
              + "run: scripts, exports, loads, procedures, access policies and reservations stay with people.");
        }
      }
      checkDatasets(s);
      checkBytes(s);
    }

    private void checkBytes(BigQuerySettings s) throws ConnectorException {
      if (bytes > s.maxBytesBilled()) {
        throw ConnectorException.denied("The statement would process " + BigQueryApi.gib(bytes) + ", more than the "
            + "connection's limit of " + BigQueryApi.gib(s.maxBytesBilled()) + ". Select fewer columns, filter on the "
            + "partitioning column, or ask a person to raise the limit.");
      }
    }
  }

  /** A dry run of {@code sql}: free, runs nothing. */
  private DryRun dryRun(BigQueryApi.Call c, String sql, JsonNode parameters) throws ConnectorException {
    ObjectNode job = F.objectNode();
    ObjectNode configuration = job.putObject("configuration").put("dryRun", true);
    configuration.set("query", queryConfig(sql, parameters));
    ObjectNode reference = job.putObject("jobReference").put("projectId", c.settings().project());
    if (c.settings().location() != null) {
      reference.put("location", c.settings().location());
    }
    JsonNode r = api.post(c, BigQueryApi.path("projects", c.settings().project(), "jobs"), job,
        "BigQuery dry run", false);
    JsonNode q = r.path("statistics").path("query");
    List<String> tables = new ArrayList<>();
    List<String[]> refs = new ArrayList<>();
    for (JsonNode t : q.path("referencedTables")) {
      String[] ref = {t.path("projectId").asString(""), t.path("datasetId").asString(""),
          t.path("tableId").asString("")};
      refs.add(ref);
      tables.add(ref[0] + "." + ref[1] + "." + ref[2]);
    }
    List<String> views = new ArrayList<>();
    for (JsonNode v : q.path("referencedLogicalViews")) {
      String[] ref = {v.path("projectId").asString(""), v.path("datasetId").asString(""),
          v.path("tableId").asString("")};
      refs.add(ref);
      views.add(ref[0] + "." + ref[1] + "." + ref[2]);
    }
    String target = null;
    for (String field : List.of("ddlTargetTable", "ddlTargetDataset", "ddlTargetRoutine", "ddlDestinationTable")) {
      JsonNode t = q.path(field);
      if (!t.isObject()) {
        continue;
      }
      String[] ref = {t.path("projectId").asString(""), t.path("datasetId").asString(""),
          t.path(field.equals("ddlTargetRoutine") ? "routineId" : "tableId").asString("")};
      refs.add(ref);
      if (target == null && !field.equals("ddlDestinationTable")) {
        target = ref[0] + "." + ref[1] + (ref[2].isEmpty() ? "" : "." + ref[2]);
      }
    }
    long bytes = Rows.count(q.has("totalBytesProcessed") ? q.get("totalBytesProcessed")
        : r.path("statistics").path("totalBytesProcessed"));
    return new DryRun(q.path("statementType").asString("UNKNOWN"), bytes, List.copyOf(tables), List.copyOf(refs),
        List.copyOf(views), q.path("totalBytesProcessedAccuracy").asString(null), target,
        q.path("schema"));
  }

  /**
   * {@code bigquery_dry_run}: BigQuery's dry run of one statement the gateway can read, as an answer. The connection's
   * list of datasets applies to everything the dry run names (the tables it reads, those behind views included, the
   * views, a DDL statement's target): a statement that reaches past the list is refused without naming what it
   * reaches, so no table, size or column from outside the connection's datasets is shown.
   */
  private ToolResult dryRunAnswer(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    BigQuerySettings s = c.settings();
    String sql = args.path("sql").asString("");
    GoogleSql.Statement st = GoogleSql.read(sql);
    if (st.kind() != GoogleSql.Kind.READ && st.kind() != GoogleSql.Kind.DML && st.kind() != GoogleSql.Kind.DDL) {
      throw ConnectorException.denied("bigquery_dry_run only dry-runs one statement the gateway can read.");
    }
    String metadata = metadataOffTheList(sql, s);
    if (metadata != null) {
      throw ConnectorException.denied(metadata);
    }
    String problem = parameters(args.path("parameters"));
    if (problem != null) {
      throw ConnectorException.badInput(problem);
    }
    if (st.kind() != GoogleSql.Kind.READ && !s.datasets().isEmpty()) {
      String[] target = target(st, s);
      if (target == null || !s.allows(target[0], target[1])) {
        throw ConnectorException.denied("The statement changes a dataset that isn't one of this connection's.");
      }
    }
    DryRun dry = dryRun(c, sql, args.path("parameters"));
    dry.checkDatasets(s);
    boolean within = dry.bytes() <= s.maxBytesBilled();
    ObjectNode out = F.objectNode().put("statementType", dry.statementType()).put("bytesProcessed", dry.bytes());
    if (dry.accuracy() == null) {
      out.putNull("bytesAccuracy");
    } else {
      out.put("bytesAccuracy", dry.accuracy());
    }
    out.put("maxBytesBilled", s.maxBytesBilled()).put("withinLimit", within);
    int more = 0;
    ArrayNode tables = out.putArray("tables");
    for (String t : dry.tables()) {
      if (tables.size() < MAX_NAMED) {
        tables.add(t);
      } else {
        more++;
      }
    }
    ArrayNode views = out.putArray("views");
    for (String v : dry.views()) {
      if (views.size() < MAX_NAMED) {
        views.add(v);
      } else {
        more++;
      }
    }
    if (more > 0) {
      out.put("moreTables", more);
    }
    if (dry.target() == null) {
      out.putNull("target");
    } else {
      out.put("target", dry.target());
    }
    List<ToolResult.Column> columns = Rows.columns(dry.schema());
    if (dry.schema().path("fields").isArray()) {
      ArrayNode cols = out.putArray("columns");
      columns.stream().limit(MAX_DRY_RUN_COLUMNS).forEach(col -> cols.addObject().put("name", col.name())
          .put("type", col.type()));
      if (columns.size() > MAX_DRY_RUN_COLUMNS) {
        out.put("moreColumns", columns.size() - MAX_DRY_RUN_COLUMNS);
      }
    }
    String runsWith = runsWith(st, dry.statementType(), within);
    if (runsWith == null) {
      out.putNull("runsWith");
    } else {
      out.put("runsWith", runsWith);
    }
    out.put("note", NOTHING_RAN);
    return ToolResult.json(out, dryRunText(dry, s, st, runsWith, columns));
  }

  /**
   * The tool that would run a dry-run statement: {@code bigquery_query} for what BigQuery and the gateway both read as
   * a SELECT, {@code bigquery_execute} for DML and DDL of a kind it runs; {@code null} over the byte limit and for
   * what GateRook doesn't run.
   */
  static String runsWith(GoogleSql.Statement st, String statementType, boolean within) {
    if (!within) {
      return null;
    }
    if (st.kind() == GoogleSql.Kind.READ) {
      return "SELECT".equals(statementType) ? BigQueryTools.QUERY : null;
    }
    if ("SELECT".equals(statementType) || NEVER_CHANGES.stream().anyMatch(statementType::contains)) {
      return null;
    }
    return BigQueryTools.EXECUTE;
  }

  private static String dryRunText(DryRun dry, BigQuerySettings s, GoogleSql.Statement st, String runsWith,
      List<ToolResult.Column> columns) {
    StringBuilder text = new StringBuilder(dry.statementType()).append(": would process ")
        .append(BigQueryApi.size(dry.bytes()));
    if (dry.accuracy() != null && !dry.accuracy().equals("PRECISE")) {
      text.append(" (").append(dry.accuracy().toLowerCase(Locale.ROOT).replace('_', ' ')).append(')');
    }
    boolean within = dry.bytes() <= s.maxBytesBilled();
    text.append(within ? ", within" : ", more than").append(" the connection's limit of ")
        .append(BigQueryApi.size(s.maxBytesBilled())).append('.');
    if (!dry.tables().isEmpty() || !dry.views().isEmpty()) {
      List<String> names = new ArrayList<>(dry.tables().stream().limit(20).toList());
      dry.views().stream().limit(20).forEach(v -> names.add(v + " (view)"));
      int left = dry.tables().size() + dry.views().size() - names.size();
      text.append("\nReads ").append(String.join(", ", names)).append(left > 0 ? " and " + left + " more" : "")
          .append('.');
    }
    if (dry.target() != null) {
      text.append("\nTarget: ").append(dry.target()).append('.');
    }
    if (!columns.isEmpty()) {
      List<String> cols = columns.stream().limit(20).map(col -> col.name() + " " + col.type()).toList();
      text.append("\nColumns: ").append(String.join(", ", cols)).append(columns.size() > cols.size() ? ", …" : "");
    }
    if (runsWith != null) {
      text.append("\nRuns with ").append(runsWith).append(runsWith.equals(BigQueryTools.EXECUTE)
          ? " after a person approves it." : ".");
    } else if (!within) {
      text.append("\nOver the limit, so GateRook doesn't run it: select fewer columns or filter on the partitioning "
          + "column.");
    } else {
      text.append("\nGateRook doesn't run what BigQuery reads as ").append(dry.statementType())
          .append(st.kind() == GoogleSql.Kind.READ ? " through bigquery_query." : ".");
    }
    return text.append('\n').append(NOTHING_RAN).toString();
  }

  private static ObjectNode queryConfig(String sql, JsonNode parameters) {
    ObjectNode query = F.objectNode().put("query", sql).put("useLegacySql", false);
    if (parameters != null && parameters.isArray() && !parameters.isEmpty()) {
      query.put("parameterMode", "NAMED");
      ArrayNode out = query.putArray("queryParameters");
      for (JsonNode p : parameters) {
        ObjectNode q = out.addObject().put("name", p.path("name").asString());
        q.putObject("parameterType").put("type", p.path("type").asString());
        JsonNode v = p.path("value");
        ObjectNode value = q.putObject("parameterValue");
        // A NULL parameter is a value without "value".
        if (!v.isNull() && !v.isMissingNode()) {
          value.put("value", v.isString() ? v.asString() : v.toString());
        }
      }
    }
    return query;
  }

  private ToolResult query(BigQueryApi.Call c, JsonNode args) throws ConnectorException {
    ExecContext ctx = c.ctx();
    BigQuerySettings s = c.settings();
    String sql = args.path("sql").asString("");
    GoogleSql.Statement st = GoogleSql.read(sql);
    if (st.kind() != GoogleSql.Kind.READ) {
      throw ConnectorException.denied("bigquery_query only runs one statement the gateway reads as a read.");
    }
    String metadata = metadataOffTheList(sql, s);
    if (metadata != null) {
      throw ConnectorException.denied(metadata);
    }
    String problem = parameters(args.path("parameters"));
    if (problem != null) {
      throw ConnectorException.badInput(problem);
    }
    int limit = Math.max(1, Math.min(args.path("limit").asInt(DEFAULT_LIMIT), ctx.limits().maxRows()));
    ObjectNode request = F.objectNode().put("sql", sql);
    request.set("parameters", args.path("parameters").isArray() ? args.get("parameters") : F.arrayNode());
    String hash = SealedCursors.hash(request);
    JsonNode page;
    String jobId;
    String location;
    long start = 0;
    if (args.path("cursor").isString()) {
      JsonNode at = CURSORS.open(ctx, BigQueryTools.QUERY, args.get("cursor").asString(), c.cfg().id(), hash);
      jobId = at.path("job").asString("");
      location = at.path("location").asString(null);
      start = Math.max(0, at.path("index").asLong(0));
      page = results(c, jobId, location, start, limit);
    } else {
      DryRun dry = dryRun(c, sql, args.path("parameters"));
      dry.checkRead(s);
      ObjectNode body = queryConfig(sql, args.path("parameters"));
      body.put("maxResults", limit).put("timeoutMs", waitMs(ctx)).put("maximumBytesBilled",
          Long.toString(s.maxBytesBilled())).put("useQueryCache", true);
      body.putObject("formatOptions").put("useInt64Timestamp", true);
      body.putObject("labels").put("gaterook", "read");
      if (s.location() != null) {
        body.put("location", s.location());
      }
      page = api.post(c, BigQueryApi.path("projects", s.project(), "queries"), body, "BigQuery query", false);
      jobId = page.path("jobReference").path("jobId").asString("");
      location = page.path("jobReference").path("location").asString(s.location());
      submitted(c, page, "query");
    }
    if (!page.path("jobComplete").asBoolean(false)) {
      page = complete(c, jobId, location, start, limit);
    }
    ObjectNode facts = F.objectNode().put("job", jobId);
    if (page.has("totalBytesProcessed")) {
      facts.put("bytesProcessed", Rows.count(page.get("totalBytesProcessed")));
    }
    if (page.has("cacheHit")) {
      facts.put("cacheHit", page.get("cacheHit").asBoolean(false));
    }
    facts.put("totalRows", Rows.count(page.path("totalRows")));
    return table(c, page, limit, hash, jobId, location, start, facts);
  }

  /** How long one request waits for a query: what the call has left, at most 20 s, leaving time to answer. */
  private static long waitMs(ExecContext ctx) {
    long left = ctx.remaining().minus(Duration.ofSeconds(1)).toMillis();
    return Math.max(1_000, Math.min(20_000, left));
  }

  /** {@code jobs.getQueryResults}: rows of a finished job from {@code start}, or a wait for a running one. */
  private JsonNode results(BigQueryApi.Call c, String jobId, String location, long start, int limit)
      throws ConnectorException {
    if (jobId == null || jobId.isBlank()) {
      throw ConnectorException.badInput("The cursor names no query job. Start again without cursor.");
    }
    return api.get(c, BigQueryApi.path("projects", c.settings().project(), "queries", jobId) + BigQueryApi.query(
        "maxResults", Integer.toString(limit), "startIndex", Long.toString(start), "location", location, "timeoutMs",
        Long.toString(waitMs(c.ctx())), "formatOptions.useInt64Timestamp", "true"), "BigQuery getQueryResults");
  }

  /** Waits for a running query until the call's deadline, then cancels its job. */
  private JsonNode complete(BigQueryApi.Call c, String jobId, String location, long start, int limit)
      throws ConnectorException {
    while (c.ctx().remaining().compareTo(Duration.ofSeconds(2)) > 0) {
      JsonNode page = results(c, jobId, location, start, limit);
      if (page.path("jobComplete").asBoolean(false)) {
        return page;
      }
    }
    try {
      api.post(c, BigQueryApi.path("projects", c.settings().project(), "jobs", jobId, "cancel")
          + BigQueryApi.query("location", location), F.objectNode(), "BigQuery jobs.cancel", false);
    } catch (ConnectorException e) {
      // The job stops at its own limits; the call ends either way.
    }
    throw ConnectorException.timeout("The query didn't finish within the call's time, so GateRook cancelled job "
        + jobId + ". Narrow it, or filter on the partitioning column.");
  }

  /**
   * One page of rows within the row limit and the response budget. The cursor names the job and the next row's
   * index, so a page cut at the response size goes on exactly where it stopped.
   */
  private static ToolResult table(BigQueryApi.Call c, JsonNode page, int limit, String hash, String jobId,
      String location, long start, ObjectNode facts) {
    ExecContext ctx = c.ctx();
    JsonNode schema = page.path("schema");
    List<ToolResult.Column> columns = Rows.columns(schema);
    ArrayNode rows = F.arrayNode();
    long budget = Math.max(4_096, ctx.limits().maxResponseBytes() * 3 / 4 - 2_048);
    long used = 0;
    String truncated = null;
    for (JsonNode row : page.path("rows")) {
      if (rows.size() >= limit) {
        break;
      }
      ArrayNode cells = Rows.row(row, schema, ctx.limits().maxCellChars());
      used += cells.toString().length();
      if (used > budget && !rows.isEmpty()) {
        truncated = "size_limit";
        break;
      }
      rows.add(cells);
    }
    long shown = start + rows.size();
    String next = null;
    if (shown < Rows.count(page.path("totalRows")) && !jobId.isBlank()) {
      ObjectNode at = F.objectNode().put("job", jobId).put("index", shown);
      if (location != null) {
        at.put("location", location);
      }
      next = CURSORS.seal(ctx, BigQueryTools.QUERY, c.cfg().id(), hash, at);
    }
    ToolResult result = ToolResult.table(new ToolResult.Table(List.copyOf(columns), rows, next), facts);
    return truncated == null ? result : result.truncated(truncated);
  }

  private ToolResult change(BigQueryApi.Call c) throws ConnectorException {
    ExecContext ctx = c.ctx();
    if (!ctx.approved()) {
      throw ConnectorException.denied("Not approved: bigquery_execute changes data, so a person approves it first.");
    }
    JsonNode payload = ctx.approvedPayload().orElseThrow(() -> ConnectorException.denied("The approved action "
        + "carries no statement."));
    String sql = payload.path("sql").asString("");
    GoogleSql.Statement st = GoogleSql.read(sql);
    if (st.kind() != GoogleSql.Kind.DML && st.kind() != GoogleSql.Kind.DDL) {
      throw ConnectorException.denied("bigquery_execute runs one analyzed DML or DDL statement.");
    }
    BigQuerySettings s = c.settings();
    if (!s.datasets().isEmpty()) {
      String[] target = target(st, s);
      if (target == null || !s.allows(target[0], target[1])) {
        throw ConnectorException.denied("The statement changes a dataset that isn't one of this connection's.");
      }
    }
    String metadata = metadataOffTheList(sql, s);
    if (metadata != null) {
      throw ConnectorException.denied(metadata + " Not executed.");
    }
    String problem = parameters(payload.path("parameters"));
    if (problem != null) {
      throw ConnectorException.badInput(problem);
    }
    dryRun(c, sql, payload.path("parameters")).checkChange(s);
    ObjectNode body = queryConfig(sql, payload.path("parameters"));
    body.put("timeoutMs", waitMs(ctx)).put("maximumBytesBilled", Long.toString(s.maxBytesBilled()));
    body.putObject("labels").put("gaterook", "change");
    if (s.location() != null) {
      body.put("location", s.location());
    }
    // BigQuery runs one request id once: the same approval can't run its statement twice.
    body.put("requestId", requestId(ctx));
    JsonNode r = api.post(c, BigQueryApi.path("projects", s.project(), "queries"), body, "BigQuery change", true);
    String jobId = r.path("jobReference").path("jobId").asString("");
    String location = r.path("jobReference").path("location").asString(s.location());
    submitted(c, r, "change");
    String affected = r.path("numDmlAffectedRows").asString(null);
    if (!r.path("jobComplete").asBoolean(false)) {
      affected = awaitChange(c, jobId, location);
    }
    ObjectNode out = F.objectNode().put("committed", true).put("statement", st.type()).put("job", jobId);
    if (affected != null) {
      out.set("rowsAffected", Rows.integer(affected));
    }
    String text = affected == null ? st.type() + " done." : affected + (affected.equals("1") ? " row" : " rows")
        + " affected by " + st.type() + ".";
    return ToolResult.json(out, text);
  }

  private void submitted(BigQueryApi.Call c, JsonNode response, String operation) throws ConnectorException {
    JsonNode ref = response.path("jobReference");
    BigQuerySettings settings = c.settings();
    String location = ref.path("location").asString("");
    String id = ref.path("jobId").asString("");
    if ((ref.has("location") && (!ref.path("location").isString() || !location.matches("[A-Za-z0-9-]{2,40}")
        || (settings.location() != null && !settings.location().equalsIgnoreCase(location))))
        || (ref.has("projectId") && !settings.project().equals(ref.path("projectId").asString("")))) {
      String message = "BigQuery returned a job outside the submitted project or location.";
      if ("change".equals(operation)) {
        throw ConnectorException.outcomeUnknown(message + " Inspect the submitted change before retrying.", null);
      }
      throw ConnectorException.denied(message);
    }
    if (settings.project().equals(ref.path("projectId").asString("")) && !location.isBlank()
        && id.matches("[A-Za-z0-9_-]{1,1024}")) {
      var job = new WarehouseJobs.Resource(id, location);
      jobs.submitted(c.cfg(), c.ctx(), job, operation);
      if (response.path("status").isObject()) {
        jobs.observed(c.cfg(), c.ctx(), job, jobStatistics(response.get("status"), response.at("/statistics/query/totalBytesBilled")));
      } else if (response.path("jobComplete").asBoolean(false) && !response.has("errors")) {
        jobs.observed(c.cfg(), c.ctx(), job, new WarehouseJobs.Snapshot(WarehouseJobs.State.SUCCEEDED,
            WarehouseJobs.counter(response.path("totalBytesBilled")), null, null, null));
      }
    }
  }

  private static final java.util.Set<String> JOB_ERROR_CODES = java.util.Set.of("accessDenied", "backendError",
      "badRequest", "billingNotEnabled", "billingTierLimitExceeded", "blocked", "duplicate", "internalError",
      "invalid", "invalidQuery", "jobBackendError", "jobInternalError", "jobRateLimitExceeded", "notFound",
      "notImplemented", "quotaExceeded", "rateLimitExceeded", "resourceInUse", "resourcesExceeded",
      "responseTooLarge", "stopped", "tableUnavailable", "timeout");

  private static WarehouseJobs.Snapshot jobStatistics(JsonNode state, JsonNode billed) {
    String code = state.at("/errorResult/reason").asString("");
    WarehouseJobs.State phase = switch (state.path("state").asString("")) {
      case "PENDING" -> WarehouseJobs.State.QUEUED;
      case "RUNNING" -> WarehouseJobs.State.RUNNING;
      case "DONE" -> !state.path("errorResult").isObject() ? WarehouseJobs.State.SUCCEEDED
          : "stopped".equals(code) ? WarehouseJobs.State.CANCELLED : WarehouseJobs.State.FAILED;
      default -> WarehouseJobs.State.UNKNOWN;
    };
    String safeCode = !state.path("errorResult").isObject() ? null : JOB_ERROR_CODES.contains(code) ? code : "other";
    return new WarehouseJobs.Snapshot(phase, WarehouseJobs.counter(billed), null, safeCode, null);
  }

  private WarehouseJobs.Remote jobRemote(BigQueryApi.Call c) {
    return new WarehouseJobs.ReportingRemote() {
      @Override
      public WarehouseJobs.Snapshot snapshot(WarehouseJobs.Resource job) throws ConnectorException {
        JsonNode answer = api.get(c, BigQueryApi.path("projects", c.settings().project(), "jobs", job.id())
            + BigQueryApi.query("location", job.location(), "fields", "jobReference,status(state,errorResult(reason)),statistics(query(totalBytesBilled))"),
            "BigQuery jobs.get");
        JsonNode ref = answer.path("jobReference");
        if (!job.id().equals(ref.path("jobId").asString("")) || !c.settings().project().equals(ref.path("projectId")
            .asString("")) || !job.location().equalsIgnoreCase(ref.path("location").asString(""))) {
          throw ConnectorException.denied("BigQuery could not confirm the identity of this job.");
        }
        return jobStatistics(answer.path("status"), answer.at("/statistics/query/totalBytesBilled"));
      }

      @Override
      public void cancel(WarehouseJobs.Resource job) throws ConnectorException {
        api.post(c, BigQueryApi.path("projects", c.settings().project(), "jobs", job.id(), "cancel")
            + BigQueryApi.query("location", job.location()), F.objectNode(), "BigQuery jobs.cancel", true);
      }
    };
  }

  /** BigQuery's request id for an approved change: a UUID of the approval's id (at most 36 ASCII characters). */
  static String requestId(ExecContext ctx) {
    String id = ctx.approvalId().orElse(ctx.callId());
    return UUID.nameUUIDFromBytes(("gaterook-bigquery|" + id).getBytes(StandardCharsets.UTF_8)).toString();
  }

  /**
   * Waits for a change job to finish: the rows it changed, or {@code null} when BigQuery reports none. A failed job
   * changed nothing, as BigQuery applies a statement whole or not at all; a job whose state can't be learned leaves
   * the outcome unknown.
   */
  private String awaitChange(BigQueryApi.Call c, String jobId, String location) throws ConnectorException {
    ExecContext ctx = c.ctx();
    try {
      while (ctx.remaining().compareTo(Duration.ofSeconds(2)) > 0) {
        JsonNode r = results(c, jobId, location, 0, 1);
        if (r.path("jobComplete").asBoolean(false)) {
          return r.path("numDmlAffectedRows").asString(null);
        }
      }
    } catch (ConnectorException e) {
      // getQueryResults answers a failed job with its error: ask the job itself what happened.
    }
    JsonNode job;
    try {
      job = api.get(c, BigQueryApi.path("projects", c.settings().project(), "jobs", jobId)
          + BigQueryApi.query("location", location), "BigQuery jobs.get");
    } catch (ConnectorException e) {
      throw ConnectorException.outcomeUnknown("GateRook lost track of change job " + jobId + ", so whether it ran "
          + "is not known. Check the job in the BigQuery console before retrying.", e);
    }
    if (!"DONE".equals(job.path("status").path("state").asString(""))) {
      throw ConnectorException.outcomeUnknown("BigQuery is still running the change as job " + jobId + ". Check the "
          + "job in the BigQuery console before retrying.", null);
    }
    JsonNode error = job.path("status").path("errorResult");
    if (error.isObject()) {
      throw ConnectorException.resourceError("BigQuery stopped the change (job " + jobId + "): " + OutputSanitizer
          .sanitize(BigQueryApi.firstLine(error.path("message").asString(""))) + ". Nothing changed.", null);
    }
    return job.path("statistics").path("query").path("numDmlAffectedRows").asString(null);
  }

  // ── Test connection, health, describe ───────────────────────────────────────────────────────────────────────

  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    BigQuerySettings s;
    try {
      s = BigQuerySettings.of(cfg);
    } catch (ConnectorException e) {
      return TestResult.failure("bigquery.settings", e.getMessage(), null);
    }
    BigQueryApi.Call c = new BigQueryApi.Call(cfg, s, secrets, ctx);
    List<TestResult.Check> checks = new ArrayList<>();
    int visible = 0;
    boolean more;
    List<String> first = new ArrayList<>();
    long started = System.nanoTime();
    try {
      JsonNode r = api.get(c, BigQueryApi.path("projects", s.project(), "datasets") + BigQueryApi.query("maxResults",
          "200"), "BigQuery datasets.list");
      for (JsonNode d : r.path("datasets")) {
        String id = d.path("datasetReference").path("datasetId").asString("");
        if (s.allows(d.path("datasetReference").path("projectId").asString(s.project()), id)) {
          visible++;
          if (first.size() < 5) {
            first.add(id);
          }
        }
      }
      more = r.path("nextPageToken").isString();
    } catch (ConnectorException e) {
      return TestResult.failure(e.kind() == ConnectorException.Kind.RESOURCE_UNAVAILABLE ? "bigquery.credentials"
          : "bigquery.datasets", e.getMessage(), null);
    }
    long latency = ms(started);
    checks.add(new TestResult.Check("datasets", true, latency, visible + (more ? "+" : "")
        + (visible == 1 ? " dataset" : " datasets") + " agents may use"
        + (first.isEmpty() ? "" : ": " + String.join(", ", first) + (visible > first.size() || more ? ", …" : ""))));
    long dryStarted = System.nanoTime();
    try {
      dryRun(c, "SELECT 1", null);
      checks.add(new TestResult.Check("jobs", true, ms(dryStarted), "Can run query jobs in " + s.project()
          + " (dry run)"));
    } catch (ConnectorException e) {
      return TestResult.failure("bigquery.jobs", "The credentials can list datasets but not run queries in "
          + s.project() + ": " + e.getMessage(), null).withChecks(checks);
    }
    TestResult.Permissions permissions = new TestResult.Permissions(TestResult.Level.UNKNOWN,
        "GoogleSQL SELECT of " + (s.datasets().isEmpty() ? "every dataset the credentials may read"
            : "the listed datasets"), null, List.of(), F.objectNode().put("maxBytesBilled", s.maxBytesBilled()));
    TestResult result = TestResult.success(latency, "Google BigQuery · " + s.project(), s.credentials().identity(),
        permissions).withChecks(checks).withMetadata(F.objectNode().put("serverVersion", "BigQuery")
        .put("project", s.project()));
    for (Hint h : hints(cfg.env(), s, visible)) {
      result = result.withHint(h);
    }
    return result;
  }

  /** The project from this computer or the key; signed in, the datasets, their locations and the projects. */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return BigQuerySuggestions.suggest(cfg, secrets, ctx, scope, api, cloud, local);
  }

  static List<Hint> hints(Env env, BigQuerySettings s, int visible) {
    List<Hint> out = new ArrayList<>();
    if (env != Env.DEV && s.credentials().source() == GcpSpec.Source.ADC && s.credentials().impersonate() == null) {
      out.add(new Hint(Severity.WARNING, "bigquery.personal-credentials", "/credentials/impersonate", "Calls use "
          + "your own Google sign-in. On " + env.id() + ", impersonate a service account with "
          + "roles/bigquery.dataViewer on the datasets and roles/bigquery.jobUser on the project."));
    }
    out.add(new Hint(Severity.INFO, "bigquery.read-only-boundary", null, "BigQuery has no read-only session: GateRook "
        + "runs only what BigQuery's dry run calls a SELECT, and the credentials' roles are the boundary. Readers "
        + "need roles/bigquery.dataViewer, not dataEditor."));
    if (visible == 0) {
      out.add(new Hint(Severity.WARNING, "bigquery.no-datasets", "/datasets", "The credentials see no dataset "
          + (s.datasets().isEmpty() ? "" : "matching the connection's list ") + "in " + s.project() + "."));
    }
    return out;
  }

  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    try {
      BigQuerySettings s = BigQuerySettings.of(cfg);
      long started = System.nanoTime();
      api.get(new BigQueryApi.Call(cfg, s, secrets, ctx), BigQueryApi.path("projects", s.project(), "datasets")
          + BigQueryApi.query("maxResults", "1"), "BigQuery datasets.list");
      return HealthResult.healthy(ms(started));
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    }
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object) {
    ObjectNode out = F.objectNode().put("project", cfg.string("/project"));
    if (cfg.string("/location") != null) {
      out.put("location", cfg.string("/location"));
    }
    List<String> datasets = cfg.strings("/datasets");
    if (datasets.isEmpty()) {
      out.put("datasets", "Every dataset the credentials may read");
    } else {
      ArrayNode a = out.putArray("datasets");
      datasets.forEach(a::add);
    }
    out.put("bytesPerStatement", BigQueryApi.gib(BigQuerySettings.maxBytes(cfg)));
    out.put("reads", "One GoogleSQL SELECT per bigquery_query, checked by a dry run; name tables as dataset.table "
        + "and pass values as named parameters (@name)");
    out.put("dryRuns", "bigquery_dry_run shows what one statement, a read or a change, would process and read "
        + "without running it: free");
    out.put("previews", "bigquery_preview_rows reads a table's stored rows through tabledata.list, without a query: "
        + "free");
    out.put("changes", "One DML or DDL statement per bigquery_execute, after approval");
    if (object != null && !object.isBlank()) {
      out.put("table", "Call bigquery_describe_table with table " + object + ".");
    }
    return Optional.of(out);
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    jobs.forget(connectionId);
    cloud.evict(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    jobs.forget(connectionId);
    cloud.evict(connectionId);
  }

  private static long ms(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000;
  }
}
