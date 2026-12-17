package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.EndpointView;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.mongodb.Ejson.BadArgument;
import com.gaterook.connectors.mongodb.PipelineValidator.Verdict;
import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.LocalPorts;
import com.gaterook.connectors.support.SchemaResources;
import com.mongodb.MongoException;
import com.mongodb.ReadPreference;
import com.mongodb.WriteConcern;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.MongoCursor;
import com.mongodb.client.model.CountOptions;
import com.mongodb.client.model.EstimatedDocumentCountOptions;
import com.mongodb.client.model.UpdateOptions;
import com.mongodb.client.result.UpdateResult;
import java.net.InetSocketAddress;
import java.text.NumberFormat;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.bson.BsonArray;
import org.bson.BsonBoolean;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonNull;
import org.bson.BsonString;
import org.bson.RawBsonDocument;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * MongoDB reads and changes over the synchronous driver.
 *
 * <p>No tool takes an arbitrary command, runs server-side JavaScript or drops a database. {@code mongo_find},
 * {@code mongo_aggregate}, {@code mongo_count} and {@code mongo_explain} are reads. {@code mongo_insert},
 * {@code mongo_update}, {@code mongo_update_many}, {@code mongo_delete}, {@code mongo_delete_many},
 * {@code mongo_create_index}, {@code mongo_drop_index} and {@code mongo_drop_collection} classify as MUTATION and
 * default to Approval; they run only an approved payload, on the primary, never retried ({@link MongoChanges}).
 * {@link PipelineValidator} checks namespaces, update syntax and server-side JavaScript before the network, in
 * {@code classify}, {@code prepare} and {@code execute}, on the documents the driver sends. The user's roles are the
 * server-side boundary; Test connection shows them ({@code connectionStatus {showPrivileges: true}}).
 *
 * <p>Calls: one cached client per connection version and login ({@link MongoClientCache}); documents read as
 * {@link RawBsonDocument} within the call's limits ({@code n + 1} documents, {@code maxTimeMS}, the response budget,
 * long values cut), relaxed Extended JSON out with {@code $numberLong} outside ±2^53, {@code comment} = the call id
 * (DBAs see it in {@code currentOp} and the profiler). {@code mongodb+srv://} resolves SRV and TXT with the gateway's
 * own DNS client ({@link SrvDns}).
 */
public final class MongoConnector implements Connector {

  static {
    // Before any call, test or health check, which would otherwise initialize the driver's codec classes from two
    // threads at once and could leave both waiting for each other.
    BsonClasses.ready();
  }

  public static final String TYPE = "mongodb";

  private static final List<String> TOOLS = List.of(MongoTools.FIND, MongoTools.AGGREGATE, MongoTools.COUNT,
      MongoTools.EXPLAIN, MongoTools.INSERT, MongoTools.UPDATE, MongoTools.UPDATE_MANY, MongoTools.DELETE,
      MongoTools.DELETE_MANY, MongoTools.CREATE_INDEX, MongoTools.DROP_INDEX, MongoTools.DROP_COLLECTION, MongoTools.CREATE_COLLECTION,
      MongoTools.RENAME_COLLECTION, MongoTools.COLLECTION_STATS, MongoTools.DATABASE_STATS);

  private final ConnectorManifest manifest;
  private final SrvDns dns;
  private final MongoProbe probe;
  /** SSH tunnels of the connections that have one (docs/ssh-tunnels.md). */
  private final SshTunnels tunnels = new SshTunnels();
  private final MongoClientCache clients;

  /** The connector with the system's DNS servers. */
  public MongoConnector() {
    this(Nameservers::system);
  }

  /** The connector asking one DNS server for SRV and TXT records (tests; the core's test override). */
  public MongoConnector(InetSocketAddress dnsServer) {
    this(() -> Nameservers.fixed(dnsServer));
  }

  MongoConnector(Supplier<Nameservers> nameservers) {
    SchemaResources schemas = SchemaResources.of(MongoConnector.class, "mongodb");
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("MongoDB")
        .icon("leaf")
        .group("Databases")
        .description("Find, count, aggregate and explain queries; insert, update and delete documents; manage "
            + "indexes. Changes require approval by default.")
        .configSchema(SshTunnels.withTunnel(schemas.load("config")))
        .tools(MongoTools.definitions(schemas))
        .build();
    this.dns = new SrvDns(nameservers);
    this.probe = new MongoProbe(dns);
    this.clients = new MongoClientCache((s, login, readTimeout, route) -> MongoClients.create(ClientSettings.build(s,
        login, dns, Duration.ofMillis(s.serverSelectionTimeoutMs()), readTimeout, route)), Instant::now);
  }

  /**
   * The route of this version of the connection for its calls, its SSH session open with this call's secrets;
   * {@code null} without a tunnel (docs/ssh-tunnels.md).
   */
  private SshTunnels.Route route(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    SshTunnels.Route route = tunnels.route(cfg);
    if (route != null) {
      route.open(secrets, ctx);
    }
    return route;
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  /** The tools with the strictest limits of the endpoint's MongoDB connections in their descriptions. */
  @Override
  public List<ToolDefinition> tools(EndpointView endpoint) {
    if (endpoint == null || endpoint.connections().isEmpty()) {
      return manifest.tools();
    }
    int docs = MongoArgs.MAX_LIMIT;
    Duration time = null;
    long request = 0;
    for (ConnectionConfig c : endpoint.connections()) {
      Limits l = endpoint.limitsByConnection().get(c.id());
      if (l == null) {
        continue;
      }
      docs = Math.min(docs, Math.max(1, l.maxRows()));
      Duration t = timeLimit(MongoSettings.of(c), l);
      time = time == null || t.compareTo(time) < 0 ? t : time;
      if (l.maxRequestBytes() > 0) {
        request = request == 0 ? l.maxRequestBytes() : Math.min(request, l.maxRequestBytes());
      }
    }
    return time == null ? manifest.tools() : MongoTools.withLimits(manifest.tools(), docs, time, request);
  }

  // ── classify ────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    if (!TOOLS.contains(call.tool())) {
      return Classification.deny(policy.rule("unknown-tool"), "MongoDB has no tool " + call.tool() + ".", null);
    }
    MongoSettings s = MongoSettings.of(cfg);
    if (!s.usable()) {
      return Classification.deny(policy.rule("bad-config"), cfg.name() + " can't be used: " + s.problemText()
          + " Ask the user to fix the connection in GateRook.", null);
    }
    MongoArgs args;
    try {
      args = MongoArgs.parse(call.tool(), call.arguments(), s.defaultDatabase());
    } catch (BadArgument e) {
      return Classification.deny(policy.rule("bad-argument"), e.getMessage(), "Filters, updates, projections, sorts and "
          + "stages are Extended JSON: {\"_id\": {\"$oid\": \"…\"}}, {\"at\": {\"$gte\": {\"$date\": "
          + "\"2026-10-22T00:00:00Z\"}}}.");
    }
    Optional<Verdict> v = new PipelineValidator(new Namespaces(s.namespaceAllowlist(), s.databases())).check(call.tool(), args);
    if (v.isPresent()) {
      return Classification.deny(policy.rule(v.get().rule()), v.get().reason(), v.get().hint());
    }
    String large = MongoChanges.tooLarge(args, policy.limits());
    if (large != null) {
      return Classification.deny(policy.rule("request-too-large"), large, null);
    }
    return args instanceof MongoArgs.Change c ? Classification.mutation(MongoChanges.reason(c))
        : Classification.read();
  }

  // ── approval ─────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The command before the call's limits are known: {@link #prepare} adds them.
   */
  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    MongoSettings s = MongoSettings.of(cfg);
    MongoArgs args = MongoArgs.parse(call.tool(), call.arguments(), s.defaultDatabase());
    return preview(cfg, s, args, args.limit(), s.maxTimeMs() == null ? 0 : s.maxTimeMs());
  }

  /**
   * The reviewed command with this call's limits. A change other than an update also shows what it would touch now
   * (the matching documents, the collection's documents and indexes), read within part of the 5 s budget; a read
   * that fails leaves its line out, and a definite answer that there is nothing to drop rejects the request.
   */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    MongoSettings s = MongoSettings.of(cfg);
    if (!s.usable()) {
      return PreparedAction.reject(cfg.name() + " can't be used: " + s.problemText());
    }
    MongoArgs args;
    try {
      args = MongoArgs.parse(call.tool(), call.arguments(), s.defaultDatabase());
    } catch (BadArgument e) {
      return PreparedAction.reject(e.getMessage());
    }
    Optional<Verdict> verdict = new PipelineValidator(new Namespaces(s.namespaceAllowlist(), s.databases()))
        .check(call.tool(), args);
    if (verdict.isPresent()) {
      return PreparedAction.reject(verdict.get().reason());
    }
    String large = MongoChanges.tooLarge(args, ctx.limits());
    if (large != null) {
      return PreparedAction.reject(large);
    }
    int n = Math.min(args.limit(), Math.max(1, ctx.limits().maxRows()));
    int maxTime = (int) timeLimit(s, ctx.limits()).toMillis();
    if (args instanceof MongoArgs.CollectionChange collection && collection.rename()) {
      long remaining = Math.min(maxTime > 0 ? maxTime : Long.MAX_VALUE, ctx.remaining().toMillis() - 100);
      if (remaining <= 0) return PreparedAction.reject("No time remains to verify the collection UUID.");
      try {
        SshTunnels.Route route = route(cfg, secrets, ctx);
        try (MongoLogin login = MongoLogin.resolve(s, secrets);
             MongoClientCache.Lease lease = clients.acquire(cfg, s, login, readTimeout(ctx.limits()), route)) {
          args = collection.pinned(MongoCollections.currentUuid(lease.client(), collection, remaining));
        }
      } catch (ConnectorException | MongoException | IllegalArgumentException e) {
        return PreparedAction.reject("Cannot verify the source collection UUID. Check the connection and "
            + "listCollections permission before retrying.");
      }
    }
    ActionPreview preview = preview(cfg, s, args, n, maxTime);
    if (args instanceof MongoArgs.Change c && MongoChanges.measures(c)) {
      MongoChanges.Impact impact = impact(cfg, s, secrets, ctx, c);
      if (impact.reject() != null) {
        return PreparedAction.reject(impact.reject());
      }
      List<String> warnings = new ArrayList<>(preview.warnings());
      warnings.addAll(impact.warnings());
      preview = preview.withImpact(impact.fields()).withWarnings(warnings);
    }
    return PreparedAction.approval(preview, null);
  }

  /** The impact of a change, or none when the server can't tell within the budget. */
  private MongoChanges.Impact impact(ConnectionConfig cfg, MongoSettings s, SecretResolver secrets, ExecContext ctx,
      MongoArgs.Change c) {
    long budget = Math.min(MongoChanges.IMPACT_MS, ctx.remaining().toMillis() - MongoChanges.IMPACT_MARGIN_MS);
    if (budget < 200) {
      return MongoChanges.Impact.NONE;
    }
    long until = System.nanoTime() + budget * 1_000_000;
    try {
      SshTunnels.Route route = route(cfg, secrets, ctx);
      try (MongoLogin login = MongoLogin.resolve(s, secrets);
           MongoClientCache.Lease lease = clients.acquire(cfg, s, login, readTimeout(ctx.limits()), route)) {
        return MongoChanges.impact(lease.client(), c, until, ctx.clock().millis(), "gaterook " + ctx.callId());
      }
    } catch (ConnectorException | MongoException | IllegalArgumentException | IllegalStateException e) {
      // No impact lines: the change can still be reviewed and approved as it is.
      return MongoChanges.Impact.NONE;
    }
  }

  private static ActionPreview preview(ConnectionConfig cfg, MongoSettings s, MongoArgs args, int n,
      int maxTimeMs) {
    if (args instanceof MongoArgs.Update u) {
      return updatePreview(cfg, s, u, maxTimeMs);
    }
    if (args instanceof MongoArgs.Change c) {
      return MongoChanges.preview(cfg, s, c, maxTimeMs);
    }
    if (args instanceof MongoArgs.Stats stats) {
      String label = stats.collection() == null ? "Sum storage counts across permitted collections of " + stats.database()
          : "Read storage counts for " + stats.database() + "." + stats.collection();
      return ActionPreview.of(ActionPreview.Kind.JSON, "json", Ejson.relaxed(MongoCollections.statsCommand(stats)),
          cfg.name() + " · " + stats.database(), label).withPayload(stats.canonical());
    }
    BsonDocument command = wireCommand(args, n, maxTimeMs);
    String verb = switch (args) {
      case MongoArgs.Find f -> "find";
      case MongoArgs.Count c -> "count";
      case MongoArgs.Explain e -> "explain";
      default -> "aggregate";
    };
    String ns = args.database() + "." + args.collection();
    ObjectNode payload = args.canonical();
    if (!(args instanceof MongoArgs.Count)) {
      payload.put("limit", n);
    }
    payload.put("maxTimeMS", maxTimeMs);
    NumberFormat numbers = NumberFormat.getIntegerInstance(Locale.US);
    List<ActionPreview.Field> fields = new ArrayList<>(List.of(new ActionPreview.Field("Database", args.database()),
        new ActionPreview.Field("Collection", args.collection()),
        new ActionPreview.Field("Read preference", s.readPreference())));
    switch (args) {
      case MongoArgs.Count c -> fields.add(new ActionPreview.Field("Count", c.estimate()
          ? "estimated from the collection's metadata" : "exact: every matching document"));
      case MongoArgs.Explain e -> {
        fields.add(new ActionPreview.Field("Explains", (e.query() instanceof MongoArgs.Find ? "find" : "aggregate")
            + ", at most " + numbers.format(n) + " documents"));
        fields.add(new ActionPreview.Field("Verbosity", e.executes() ? "executionStats: runs the query"
            : "queryPlanner: plans the query, runs nothing"));
      }
      default -> fields.add(new ActionPreview.Field("Documents returned", "at most " + numbers.format(n)));
    }
    fields.add(new ActionPreview.Field("Time limit", maxTimeMs > 0 ? MongoTools.seconds(Duration.ofMillis(maxTimeMs))
        + " (maxTimeMS)" : "the environment's"));
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", Ejson.relaxed(command),
            cfg.name() + " · " + s.target(args.database()) + SshTunnels.via(cfg), verb + " " + ns + " · " + cfg.name()
                + " (" + cfg.env().id() + ")")
        .withFields(fields)
        .withFacets(Map.of("mongo.namespace", ns, "mongo.command", verb))
        .withPayload(payload);
  }

  private static ActionPreview updatePreview(ConnectionConfig cfg, MongoSettings s, MongoArgs.Update args,
      int maxTimeMs) {
    String verb = args.many() ? "updateMany" : "update";
    String ns = args.database() + "." + args.collection();
    ObjectNode payload = args.canonical();
    payload.put("maxTimeMS", maxTimeMs);
    String target = (s.parsed() == null ? "?" : String.join(",", s.parsed().hosts()) + "/" + args.database())
        + " · primary";
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", Ejson.relaxed(wireCommand(args, 1, maxTimeMs)),
            cfg.name() + " · " + target + SshTunnels.via(cfg), verb + " " + ns + " · " + cfg.name() + " ("
                + cfg.env().id() + ")")
        .withFields(List.of(new ActionPreview.Field("Database", args.database()),
            new ActionPreview.Field("Collection", args.collection()),
            new ActionPreview.Field("Documents affected", args.many() ? "all matching documents" : "at most one"),
            new ActionPreview.Field("Upsert", args.upsert() ? "insert if no match" : "disabled"),
            new ActionPreview.Field("Write concern", MongoChanges.ACKNOWLEDGED),
            new ActionPreview.Field("Time limit", maxTimeMs > 0
                ? MongoTools.seconds(Duration.ofMillis(maxTimeMs)) : "the environment's")))
        .withFacets(Map.of("mongo.namespace", ns, "mongo.command", verb))
        .withPayload(payload);
  }

  /**
   * The reviewed command: reads fetch {@code n + 1} documents without disk spill, and an explanation wraps exactly
   * that command; changes carry their exact documents, filter, keys and options. Without {@code maxTimeMS} (0) it is
   * the command a change sends: the driver then adds the time left, which can be less than the displayed one.
   */
  static BsonDocument wireCommand(MongoArgs args, int n, int maxTimeMs) {
    return switch (args) {
      case MongoArgs.Count c -> timed(c.estimate() ? new BsonDocument("count", new BsonString(c.collection()))
          : new BsonDocument("aggregate", new BsonString(c.collection())).append("pipeline", new BsonArray(List.of(
              new BsonDocument("$match", c.filter()), new BsonDocument("$group", new BsonDocument("_id",
                  new BsonInt32(1)).append("n", new BsonDocument("$sum", new BsonInt32(1))))))), maxTimeMs);
      // The explained command carries no time limit of its own: the explain command's applies to it. An explained
      // aggregation needs the cursor option that the driver adds to every aggregate it sends.
      case MongoArgs.Explain e -> {
        BsonDocument explained = wireCommand(e.query(), n, 0);
        if (e.query() instanceof MongoArgs.Aggregate) {
          explained.append("cursor", new BsonDocument());
        }
        yield timed(new BsonDocument("explain", explained).append("verbosity", new BsonString(e.verbosity())),
            maxTimeMs);
      }
      case MongoArgs.Insert i -> timed(new BsonDocument("insert", new BsonString(i.collection()))
          .append("documents", new BsonArray(i.documents())).append("ordered", BsonBoolean.TRUE), maxTimeMs);
      case MongoArgs.Delete d -> timed(new BsonDocument("delete", new BsonString(d.collection()))
          .append("deletes", new BsonArray(List.of(new BsonDocument("q", d.filter())
              .append("limit", new BsonInt32(d.many() ? 0 : 1))))).append("ordered", BsonBoolean.TRUE), maxTimeMs);
      case MongoArgs.CreateIndex i -> timed(new BsonDocument("createIndexes", new BsonString(i.collection()))
          .append("indexes", new BsonArray(List.of(i.spec()))), maxTimeMs);
      case MongoArgs.DropIndex d -> timed(new BsonDocument("dropIndexes", new BsonString(d.collection()))
          .append("index", new BsonString(d.name())), maxTimeMs);
      case MongoArgs.CollectionChange x -> timed(MongoCollections.command(x), maxTimeMs);
      case MongoArgs.Stats x -> timed(MongoCollections.statsCommand(x), maxTimeMs);
      case MongoArgs.DropCollection d -> timed(new BsonDocument("drop", new BsonString(d.collection())), maxTimeMs);
      case MongoArgs.Update u -> {
        BsonDocument update = new BsonDocument("q", u.filter()).append("u", u.update())
            .append("multi", BsonBoolean.valueOf(u.many())).append("upsert", BsonBoolean.valueOf(u.upsert()));
        if (u.arrayFilters() != null) {
          update.append("arrayFilters", u.arrayFilters());
        }
        // No writeConcern: the update runs with WriteConcern.ACKNOWLEDGED, the server's default, which the driver
        // doesn't send.
        yield timed(new BsonDocument("update", new BsonString(u.collection()))
            .append("updates", new BsonArray(List.of(update))).append("ordered", BsonBoolean.TRUE), maxTimeMs);
      }
      case MongoArgs.Find f -> {
        BsonDocument c = new BsonDocument("find", new BsonString(f.collection())).append("filter", f.filter());
        if (f.projection() != null) {
          c.append("projection", f.projection());
        }
        if (f.sort() != null) {
          c.append("sort", f.sort());
        }
        c.append("skip", new BsonInt32(f.skip())).append("limit", new BsonInt32(n + 1));
        if (maxTimeMs > 0) {
          c.append("maxTimeMS", new BsonInt32(maxTimeMs));
        }
        c.append("allowDiskUse", BsonBoolean.FALSE);
        yield c;
      }
      case MongoArgs.Aggregate a -> {
        BsonArray stages = new BsonArray(new ArrayList<>(a.pipeline().getValues()));
        stages.add(new BsonDocument("$limit", new BsonInt32(n + 1)));
        BsonDocument c = new BsonDocument("aggregate", new BsonString(a.collection())).append("pipeline", stages);
        if (maxTimeMs > 0) {
          c.append("maxTimeMS", new BsonInt32(maxTimeMs));
        }
        c.append("allowDiskUse", BsonBoolean.FALSE);
        yield c;
      }
    };
  }

  private static BsonDocument timed(BsonDocument command, int maxTimeMs) {
    if (maxTimeMs > 0) {
      command.append("maxTimeMS", new BsonInt32(maxTimeMs));
    }
    return command;
  }

  // ── execute ─────────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (!TOOLS.contains(call.tool())) {
      throw ConnectorException.badInput("MongoDB has no tool " + call.tool() + ".");
    }
    MongoSettings s = MongoSettings.of(cfg);
    if (!s.usable()) {
      throw ConnectorException.badInput(cfg.name() + " can't be used: " + s.problemText());
    }
    // An approved call runs what the person saw (its canonical arguments), never the agent's arguments again.
    Optional<JsonNode> approved = ctx.approved() ? ctx.approvedPayload() : Optional.empty();
    JsonNode raw = approved.isPresent() ? approved.get() : call.arguments();
    MongoArgs args;
    try {
      args = MongoArgs.parse(call.tool(), raw, s.defaultDatabase());
    } catch (BadArgument e) {
      throw ConnectorException.badInput(e.getMessage());
    }
    if (args instanceof MongoArgs.CollectionChange && ctx.approvalId().isEmpty()) {
      throw ConnectorException.denied("A human must approve creating or renaming a collection.");
    }
    if (args instanceof MongoArgs.CollectionChange collection && collection.rename() && approved.isPresent()) {
      args = collection.pinned(MongoCollections.approvedUuid(approved.get().path("sourceUuid")));
    }
    // Defence in depth: the same validation as classify, on the documents about to be sent.
    Optional<Verdict> v = new PipelineValidator(new Namespaces(s.namespaceAllowlist(), s.databases())).check(call.tool(), args);
    if (v.isPresent()) {
      throw ConnectorException.denied(v.get().reason());
    }
    if (args instanceof MongoArgs.Change c && (!ctx.approved() || approved.isEmpty())) {
      throw ConnectorException.denied(MongoChanges.unapproved(c));
    }
    Limits limits = ctx.limits();
    String large = MongoChanges.tooLarge(args, limits);
    if (large != null) {
      throw ConnectorException.denied(large);
    }
    int n = Math.min(args.limit(), Math.max(1, limits.maxRows()));
    long maxTime = timeLimit(s, limits).toMillis();
    if (approved.isPresent()) {
      n = Math.min(n, Math.max(1, approved.get().path("limit").asInt(n)));
      int approvedTime = approved.get().path("maxTimeMS").asInt(0);
      if (approvedTime > 0) {
        maxTime = Math.min(maxTime, approvedTime);
      }
    }
    maxTime = Math.min(maxTime, ctx.remaining().toMillis() - 100);
    if (maxTime <= 0) {
      throw ConnectorException.timeout("No time was left for the query on " + cfg.name() + ".");
    }
    SshTunnels.Route route = route(cfg, secrets, ctx);
    try (MongoLogin login = MongoLogin.resolve(s, secrets);
         MongoClientCache.Lease lease = clients.acquire(cfg, s, login, readTimeout(limits), route)) {
      maxTime = Math.min(maxTime, ctx.remaining().toMillis() - 100);
      if (maxTime <= 0) {
        throw ConnectorException.timeout("No time was left for the query on " + cfg.name() + ".");
      }
      MongoClient client = lease.client();
      try {
        return run(client, call.tool(), cfg, s, args, n, (int) maxTime, limits, ctx);
      } catch (MongoException e) {
        // A change that may have reached the server is an unknown outcome, never "unreachable": only a failure
        // before it was sent may name the tunnel.
        throw MongoTunnel.call(route, args instanceof MongoArgs.Change c
            ? MongoErrors.change(e, cfg.name(), s, client, MongoChanges.kind(c))
            : MongoErrors.call(e, cfg.name(), s, client));
      }
    } catch (MongoException | IllegalArgumentException e) {
      // The client couldn't be built: the connection string (its TXT lookup) or the TLS settings.
      throw MongoTunnel.call(route, MongoErrors.call(e instanceof MongoException me ? me
          : new MongoException(e.getMessage(), e), cfg.name(), s, null));
    }
  }

  private static ToolResult run(MongoClient client, String tool, ConnectionConfig cfg, MongoSettings s,
      MongoArgs args, int n, int maxTimeMs, Limits limits, ExecContext ctx) throws ConnectorException {
    if (args instanceof MongoArgs.Stats stats) return MongoCollections.stats(client, stats, s, ctx, maxTimeMs,
        "gaterook " + ctx.callId());
    MongoCollection<RawBsonDocument> col = client.getDatabase(args.database())
        .getCollection(args.collection(), RawBsonDocument.class);
    String comment = "gaterook " + ctx.callId();
    long start = System.nanoTime();
    return switch (args) {
      case MongoArgs.Stats stats -> throw new IllegalStateException("Statistics already handled.");
      case MongoArgs.Update u -> update(col, tool, cfg, u, maxTimeMs, comment, start);
      case MongoArgs.Change c -> MongoChanges.execute(client, tool, cfg, c, maxTimeMs, comment, start, limits);
      case MongoArgs.Count c -> count(client, col, cfg, c, maxTimeMs, comment, start);
      case MongoArgs.Explain e -> MongoExplain.run(client, cfg, s, e, n, maxTimeMs, limits, comment, start);
      case MongoArgs.Query q -> read(client, col, tool, cfg, s, q, n, maxTimeMs, limits, ctx, comment, start);
    };
  }

  /** {@code mongo_find} and {@code mongo_aggregate}: a cursor read within the call's limits ({@link DocReader}). */
  private static ToolResult read(MongoClient client, MongoCollection<RawBsonDocument> col, String tool,
      ConnectionConfig cfg, MongoSettings s, MongoArgs.Query args, int n, int maxTimeMs, Limits limits,
      ExecContext ctx, String comment, long start) {
    int batch = Math.min(n + 1, 101);
    MongoCursor<RawBsonDocument> cursor = switch (args) {
      case MongoArgs.Find f -> {
        var find = col.find(f.filter()).skip(f.skip()).limit(n + 1).batchSize(batch)
            .maxTime(maxTimeMs, TimeUnit.MILLISECONDS).allowDiskUse(false).comment(comment);
        if (f.projection() != null) {
          find.projection(f.projection());
        }
        if (f.sort() != null) {
          find.sort(f.sort());
        }
        yield find.cursor();
      }
      case MongoArgs.Aggregate a -> {
        List<BsonDocument> stages = new ArrayList<>();
        a.pipeline().forEach(st -> stages.add(st.asDocument()));
        stages.add(new BsonDocument("$limit", new BsonInt32(n + 1)));
        yield col.aggregate(stages).batchSize(batch).maxTime(maxTimeMs, TimeUnit.MILLISECONDS)
            .allowDiskUse(false).comment(comment).cursor();
      }
    };
    ctx.onCancel(cursor::close);
    long budget = Math.max(4_096, limits.maxResponseBytes());
    DocReader.Page page = DocReader.read(cursor, n, budget, Math.max(256, limits.maxCellChars()), start);
    List<String> warnings = new ArrayList<>();
    if (page.returned() == 0 && page.truncatedReason() == null && !exists(client, args)) {
      warnings.add("Collection " + args.database() + "." + args.collection() + " doesn't exist. Call "
          + "describe_connection to list collections.");
    }
    if (page.returned() == 0 && "size_limit".equals(page.truncatedReason())) {
      warnings.add("The first document is larger than the size limit. Project the fields you need.");
    }
    return DocReader.result(tool, cfg.name(), args.database(), args.collection(), page, s.readPreference(),
        warnings, n);
  }

  private static ToolResult update(MongoCollection<RawBsonDocument> collection, String tool, ConnectionConfig cfg,
      MongoArgs.Update args, int timeoutMs, String comment, long start) {
    // Writes always target the primary, acknowledge the result and obey the full operation deadline. The client
    // disables retryWrites so a non-idempotent update is never automatically replayed after an uncertain result.
    var col = collection.withReadPreference(ReadPreference.primary()).withWriteConcern(WriteConcern.ACKNOWLEDGED)
        .withTimeout(timeoutMs, TimeUnit.MILLISECONDS);
    UpdateOptions options = new UpdateOptions().upsert(args.upsert()).comment(comment);
    if (args.arrayFilters() != null) {
      options.arrayFilters(args.arrayFilters().getValues().stream().map(v -> v.asDocument()).toList());
    }
    UpdateResult result;
    if (args.update() instanceof BsonArray pipeline) {
      List<BsonDocument> stages = pipeline.getValues().stream().map(v -> v.asDocument()).toList();
      result = args.many() ? col.updateMany(args.filter(), stages, options)
          : col.updateOne(args.filter(), stages, options);
    } else {
      result = args.many() ? col.updateMany(args.filter(), args.update().asDocument(), options)
          : col.updateOne(args.filter(), args.update().asDocument(), options);
    }
    ObjectNode out = Ejson.JSON.createObjectNode();
    out.put("tool", tool);
    out.put("connection", cfg.name());
    out.put("database", args.database());
    out.put("collection", args.collection());
    out.put("acknowledged", result.wasAcknowledged());
    out.put("matchedCount", result.getMatchedCount());
    out.put("modifiedCount", result.getModifiedCount());
    out.set("upsertedId", Ejson.tree(new BsonDocument("id",
        result.getUpsertedId() == null ? BsonNull.VALUE : result.getUpsertedId())).get("id"));
    out.put("elapsedMs", Duration.ofNanos(System.nanoTime() - start).toMillis());
    return ToolResult.json(out, "Matched " + result.getMatchedCount() + " and modified " + result.getModifiedCount()
        + " documents in " + args.database() + "." + args.collection() + " on " + cfg.name()
        + (result.getUpsertedId() == null ? "." : "; inserted one document (upsert)."));
  }

  /**
   * {@code mongo_count}: {@code countDocuments} (an aggregation of {@code $match} and {@code $group}) or, with
   * {@code estimate}, {@code estimatedDocumentCount} (the collection's metadata), on the connection's read preference
   * within {@code maxTimeMS}.
   */
  private static ToolResult count(MongoClient client, MongoCollection<RawBsonDocument> col, ConnectionConfig cfg,
      MongoArgs.Count args, int maxTimeMs, String comment, long start) {
    long n = args.estimate()
        ? col.estimatedDocumentCount(new EstimatedDocumentCountOptions().maxTime(maxTimeMs, TimeUnit.MILLISECONDS)
            .comment(comment))
        : col.countDocuments(args.filter(), new CountOptions().maxTime(maxTimeMs, TimeUnit.MILLISECONDS)
            .comment(comment));
    long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();
    List<String> warnings = new ArrayList<>();
    if (n == 0 && !exists(client, args)) {
      warnings.add("Collection " + args.database() + "." + args.collection() + " doesn't exist. Call "
          + "describe_connection to list collections.");
    }
    ObjectNode out = Ejson.JSON.createObjectNode();
    out.put("database", args.database());
    out.put("collection", args.collection());
    out.put("count", n);
    out.put("estimated", args.estimate());
    out.put("elapsedMs", elapsed);
    ArrayNode w = out.putArray("warnings");
    warnings.forEach(w::add);
    String ns = args.database() + "." + args.collection();
    String number = NumberFormat.getIntegerInstance(Locale.US).format(n);
    StringBuilder text = new StringBuilder(args.estimate()
        ? "About " + number + (n == 1 ? " document" : " documents") + " in " + ns + " on " + cfg.name()
            + " (estimated from the collection's metadata)"
        : number + (n == 1 ? " document matches" : " documents match") + " in " + ns + " on " + cfg.name());
    text.append(" · ").append(elapsed).append(" ms");
    for (String warning : warnings) {
      text.append("\nNote: ").append(warning);
    }
    return ToolResult.json(out, text.toString());
  }

  /** MongoDB answers no documents for a collection that isn't there: one {@code listCollections} tells them apart. */
  static boolean exists(MongoClient client, MongoArgs args) {
    try {
      BsonDocument r = client.getDatabase(args.database()).runCommand(new BsonDocument("listCollections",
          new BsonInt32(1)).append("filter", new BsonDocument("name", new BsonString(args.collection())))
          .append("nameOnly", BsonBoolean.TRUE).append("authorizedCollections", BsonBoolean.TRUE),
          BsonDocument.class);
      return !r.getDocument("cursor", new BsonDocument()).getArray("firstBatch", new BsonArray()).isEmpty();
    } catch (MongoException e) {
      return true;
    }
  }

  /** {@code maxTimeMS}: the environment's statement timeout, or the connection's own if stricter. */
  static Duration timeLimit(MongoSettings s, Limits limits) {
    long ms = Math.max(1, limits.statementTimeout().toMillis());
    if (s.maxTimeMs() != null && s.maxTimeMs() > 0) {
      ms = Math.min(ms, s.maxTimeMs());
    }
    return Duration.ofMillis(ms);
  }

  /** The socket waits longer than any {@code maxTimeMS} of the connection, so the server's limit answers first. */
  static Duration readTimeout(Limits limits) {
    return Duration.ofMillis(Math.max(5_000, limits.statementTimeout().toMillis() + 2_000));
  }

  // ── test, health, describe ──────────────────────────────────────────────────────────────────────────────────

  /** Through the SSH tunnel first when the connection has one: its host key, its sign-in, then MongoDB. */
  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return tunnels.test(cfg, secrets, ctx, route -> probe.test(cfg, secrets, ctx, route));
  }

  @Override
  public TestResult discoverDatabases(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return tunnels.test(cfg, secrets, ctx, route -> probe.test(cfg, secrets, ctx, route));
  }

  /**
   * {@code localhost} on this computer; signed in, the databases the user may read ({@link MongoSuggestions}).
   * Through an SSH tunnel the host is as the SSH server sees it: only the service is asked, through the tunnel.
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    if (!SshTunnels.configured(cfg)) {
      return MongoSuggestions.suggest(cfg, secrets, ctx, scope, dns, LocalPorts::listening);
    }
    if (scope == Suggestions.Scope.LOCAL) {
      return Suggestions.none();
    }
    return tunnels.suggest(cfg, secrets, ctx,
        route -> MongoSuggestions.suggest(cfg, secrets, ctx, scope, dns, LocalPorts::listening, route));
  }

  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    SshTunnels.Route route;
    try {
      route = route(cfg, secrets, ctx);
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    }
    HealthResult h = probe.health(cfg, secrets, ctx, clients, route);
    String tunnel = h.state() == HealthResult.State.UNREACHABLE ? MongoTunnel.message(route) : null;
    return tunnel == null ? h : HealthResult.unreachable(tunnel);
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object)
      throws ConnectorException {
    MongoSettings s = MongoSettings.of(cfg);
    if (!s.usable()) {
      throw ConnectorException.badInput(cfg.name() + " can't be used: " + s.problemText());
    }
    SshTunnels.Route route = route(cfg, secrets, ctx);
    try (MongoLogin login = MongoLogin.resolve(s, secrets);
         MongoClientCache.Lease lease = clients.acquire(cfg, s, login, readTimeout(ctx.limits()), route)) {
      try {
        return Optional.of(MongoDescribe.describe(lease.client(), s, new Namespaces(s.namespaceAllowlist(), s.databases()), ctx,
            object));
      } catch (MongoDescribe.ObjectRefused e) {
        throw ConnectorException.denied(e.getMessage());
      } catch (MongoException e) {
        throw MongoTunnel.call(route, MongoErrors.call(e, cfg.name(), s, lease.client()));
      }
    } catch (MongoException | IllegalArgumentException e) {
      throw MongoTunnel.call(route, MongoErrors.call(e instanceof MongoException me ? me
          : new MongoException(e.getMessage(), e), cfg.name(), s, null));
    }
  }

  // ── lifecycle ───────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public void onConnectionChanged(String connectionId) {
    clients.drop(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    clients.drop(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void close() {
    clients.close();
    tunnels.close();
  }

  /** How many clients are open now (tests of the cache's lifecycle). */
  int openClients() {
    return clients.size();
  }

  /** The DNS servers asked for {@code mongodb+srv://} now. */
  Nameservers nameservers() {
    return dns.current();
  }
}
