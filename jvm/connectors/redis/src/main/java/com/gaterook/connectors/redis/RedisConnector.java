package com.gaterook.connectors.redis;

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
import com.gaterook.connector.api.SecretUnavailableException;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.ssh.SshTunnels;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.LocalPorts;
import com.gaterook.connectors.support.SchemaResources;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import redis.clients.jedis.exceptions.JedisException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Bounded Redis reads and changes over Jedis 8: three reads ({@code redis_get}, {@code redis_scan}, {@code redis_info})
 * and sixteen typed changes — writes, deletions of keys and elements, expirations, counters, pub/sub messages and
 * stream entries ({@link RedisTools}).
 *
 * <p>Tools never take raw commands. Changes are classified as mutations, default to approval and run only with the
 * payload a person approved (or under an explicit Bypass), never with the agent's arguments again. Every command goes
 * through {@link RedisCommandExecutor}, with separate allowlists for reads of keys, writes, the server's state and
 * connection probes. Commands outside those lists are refused before the network. The account's ACL is the real
 * boundary on the server, and Test connection shows what it allows. Keys and channels outside the connection's
 * allowlist or in its denylist are refused ({@code redis_get}, every change) or hidden ({@code redis_scan}). Values
 * are untrusted content: the core masks secrets in them before anyone sees them.
 *
 * <p>Redis Cluster and Sentinel aren't supported (Test connection says so); Redis 6.0+ is required ({@code HELLO}),
 * 6.2+ for {@code redis_lpop} and {@code redis_rpop} (their count form).
 */
public final class RedisConnector implements Connector {

  public static final String TYPE = "redis";

  private final ConnectorManifest manifest;
  /** SSH tunnels of the connections that have one (docs/ssh-tunnels.md). */
  private final SshTunnels tunnels = new SshTunnels();
  private final RedisClients clients;

  public RedisConnector() {
    this(Clock.systemUTC());
  }

  RedisConnector(Clock clock) {
    SchemaResources schemas = SchemaResources.of(RedisConnector.class, "redis");
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("Redis")
        .icon("layers")
        .group("Databases")
        .description("Read, write and delete values, scan keys by pattern, publish messages and read server info. "
            + "Changes require approval by default.")
        .configSchema(SshTunnels.withTunnel(schemas.load("config")))
        .tools(RedisTools.definitions(schemas))
        .build();
    this.clients = new RedisClients(clock);
  }

  /**
   * A session of the connection's pool, through its SSH tunnel when it has one (docs/ssh-tunnels.md): the tunnel's
   * session is opened with this call's secrets, and a pool made now connects through the tunnel as long as it lives.
   */
  private RedisSession open(ConnectionConfig cfg, RedisSettings s, SecretResolver secrets, Instant deadline,
      ExecContext ctx) throws ConnectorException {
    SshTunnels.Route route = tunnels.route(cfg);
    if (route == null) {
      return clients.open(cfg, s, Credentials.resolve(s, secrets), deadline);
    }
    route.open(secrets, ctx);
    return ScopedValue.where(GuardedSocketFactory.ROUTE, route)
        .call(() -> clients.open(cfg, s, Credentials.resolve(s, secrets), deadline));
  }

  /** {@code work} with {@code route} where the socket factories made in it find it; directly without one. */
  private static <T, X extends Exception> T through(SshTunnels.Route route, ScopedValue.CallableOp<T, X> work)
      throws X {
    return route == null ? work.call() : ScopedValue.where(GuardedSocketFactory.ROUTE, route).call(work);
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  @Override
  public List<ToolDefinition> tools(EndpointView endpoint) {
    return RedisTools.forEndpoint(manifest.tools(), endpoint);
  }

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    RedisSettings s;
    try {
      s = RedisSettings.parse(cfg);
    } catch (RedisSettings.InvalidSettingsException e) {
      return Classification.deny(policy.rule("config-invalid"), "The settings of " + cfg.name() + " can't be used: "
          + e.getMessage(), "Ask the person to fix the connection in GateRook.");
    }
    try {
      RedisRequest request = RedisRequest.of(call.tool(), call.arguments(), cfg, s);
      return request instanceof RedisWrite w ? Classification.mutation(w.reason()) : Classification.read();
    } catch (RedisRequest.Refusal r) {
      return Classification.deny(policy.rule(r.rule), r.getMessage(), r.hint);
    }
  }

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    return preview(call, cfg, null);
  }

  /** The action a person approves, with the call's limits: LPOP and RPOP ask for at most the row limit. */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return PreparedAction.approval(preview(call, cfg, ctx.limits()), null);
  }

  /**
   * The exact action. With {@code limits} (the approval's {@code prepare}), the count of {@code LPOP} and {@code RPOP}
   * is cut to the call's row limit before anything exists to approve, so that the command shown and stored is the one
   * that runs; {@code execute} refuses a stored count the limit no longer allows rather than change it.
   */
  private ActionPreview preview(ToolCall call, ConnectionConfig cfg, Limits limits) {
    try {
      RedisSettings s = RedisSettings.parse(cfg);
      RedisRequest request = RedisRequest.of(call.tool(), call.arguments(), cfg, s);
      String lowered = null;
      if (limits != null && limits.maxRows() > 0 && request instanceof RedisWrite w && w.pops()
          && w.items() > limits.maxRows()) {
        request = RedisRequest.of(call.tool(), w.payload().deepCopy().put("count", limits.maxRows()), cfg, s);
        lowered = "count is lowered from " + w.items() + " to " + limits.maxRows() + ", the call's row limit.";
      }
      ActionPreview p = Actions.preview(request, s.withDatabase(request.database()), cfg);
      if (lowered == null) {
        return p;
      }
      List<String> warnings = new ArrayList<>(p.warnings());
      warnings.add(lowered);
      return p.withWarnings(warnings);
    } catch (RedisSettings.InvalidSettingsException | RedisRequest.Refusal e) {
      // classify() denies such a call before any request exists; this preview only ever shows what was asked.
      return ActionPreview.of(ActionPreview.Kind.JSON, "json", call.arguments().toString(), cfg.name(),
          call.tool() + " on " + cfg.name());
    }
  }

  /** Through the SSH tunnel first when the connection has one: its host key, its sign-in, then Redis. */
  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return tunnels.test(cfg, secrets, ctx, route -> through(route, () -> testDirect(cfg, secrets, ctx)));
  }

  private TestResult testDirect(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    RedisSettings s;
    try {
      s = RedisSettings.parse(cfg);
    } catch (RedisSettings.InvalidSettingsException e) {
      return TestResult.failure("redis.config", e.getMessage(), null);
    }
    try (Credentials login = Credentials.resolve(s, secrets)) {
      return RedisProbe.run(cfg, s, login, ctx);
    } catch (SecretUnavailableException e) {
      return TestResult.failure("redis.secret", e.getMessage(), null);
    }
  }

  @Override
  public TestResult discoverDatabases(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    return test(cfg, secrets, ctx);
  }

  /** {@code localhost} on this computer; signed in, the server's databases and keys ({@link RedisSuggestions}). */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    if (!SshTunnels.configured(cfg)) {
      return RedisSuggestions.suggest(cfg, secrets, ctx, scope, LocalPorts::listening);
    }
    // Through a tunnel the host is as the SSH server sees it: what answers on this computer says nothing about it.
    if (scope == Suggestions.Scope.LOCAL) {
      return Suggestions.none();
    }
    return tunnels.suggest(cfg, secrets, ctx,
        route -> through(route, () -> RedisSuggestions.suggest(cfg, secrets, ctx, scope, port -> false)));
  }

  /** {@code PING} on the pool, at most 2 s; over 1 s is "Slow" (report 05 §5). */
  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    RedisSettings s;
    try {
      s = RedisSettings.parse(cfg);
    } catch (RedisSettings.InvalidSettingsException e) {
      return HealthResult.unreachable(e.getMessage());
    }
    Instant deadline = earlier(ctx.clock().instant().plus(Duration.ofSeconds(2)), ctx.deadline());
    try (RedisSession session = open(cfg, s, secrets, deadline, ctx)) {
      long t0 = System.nanoTime();
      session.call(Cmd.PING);
      return HealthResult.healthy((System.nanoTime() - t0) / 1_000_000);
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    } catch (JedisException e) {
      return HealthResult.unreachable(RedisErrors.of(e, s).message());
    }
  }

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    RedisSettings s;
    try {
      s = RedisSettings.parse(cfg);
    } catch (RedisSettings.InvalidSettingsException e) {
      throw ConnectorException.badInput("The settings of " + cfg.name() + " can't be used: " + e.getMessage());
    }
    // An approved call runs the stored request, not the arguments again.
    Optional<JsonNode> approved = ctx.approved() ? ctx.approvedPayload() : Optional.empty();
    if (ctx.approved() && approved.isEmpty()) {
      throw ConnectorException.badInput("The approved Redis request is missing its stored payload.");
    }
    JsonNode arguments = approved.isPresent() ? approved.get() : call.arguments();
    String tool = approved.isPresent() ? approved.get().path("tool").asString(call.tool()) : call.tool();
    RedisRequest r;
    try {
      r = RedisRequest.of(tool, arguments, cfg, s);
    } catch (RedisRequest.Refusal e) {
      throw e.rule.equals("key-not-allowed") || e.rule.equals("database-not-allowed")
          ? ConnectorException.denied(e.getMessage())
          : ConnectorException.badInput(e.getMessage() + (e.hint == null ? "" : " " + e.hint));
    }
    s = s.withDatabase(r.database());
    if (r instanceof RedisWrite write) {
      write.checkLimits(ctx);
      if (write.command() == Cmd.RENAMENX && ctx.approvalId().isEmpty()) {
        throw ConnectorException.denied("A human must approve renaming a Redis key.");
      }
      // Defence in depth: the core sends a change here only with the payload a person approved, or under Bypass.
      if (!ctx.approved() || approved.isEmpty()) {
        throw ConnectorException.denied(write.tool() + " changes Redis: it runs only with the request a person "
            + "approved, or under an explicit Bypass. Nothing was sent to Redis.");
      }
    }
    Budget budget = Budget.of(ctx.limits(), switch (r) {
      case RedisRequest.Get g -> g.limit();
      case RedisRequest.Scan sc -> sc.count();
      case RedisRequest.Info i -> 1;
      case RedisInspection inspection -> inspection.limit();
      case RedisWrite w -> w.items();
    });
    try (RedisSession session = open(cfg, s, secrets, ctx.deadline(), ctx)) {
      ctx.onCancel(session::abort);
      if (r instanceof RedisWrite write) {
        write.checkLimits(ctx);
        return write.result(session.write(write, write.keep(budget)), budget);
      }
      if (r instanceof RedisInspection inspection) return inspection.read(session, budget);
      if (r instanceof RedisRequest.Info info) {
        ObjectNode out = RedisInfo.read(session, info, budget);
        ToolResult result = ToolResult.json(out, RedisText.info(out));
        return out.path("truncated").asBoolean(false) ? result.truncated("partial") : result;
      }
      RedisReads.Reading reading = switch (r) {
        case RedisRequest.Get g -> RedisReads.get(session, g, budget, ctx, s.cursorScope(cfg.id()));
        case RedisRequest.Scan sc -> ScanLoop.scan(session, sc, budget, ctx, s.cursorScope(cfg.id()));
        case RedisInspection ignored -> throw new IllegalStateException("Inspection already handled");
        case RedisRequest.Info ignored -> throw new IllegalStateException("INFO already handled");
        case RedisWrite ignored -> throw new IllegalStateException("Write already handled");
      };
      if (!s.databases().isEmpty()) {
        reading.structured().put("database", s.database());
      }
      String text = r instanceof RedisRequest.Get ? RedisText.get(reading.structured(), s.database())
          : RedisText.scan(reading.structured());
      ToolResult result = ToolResult.json(reading.structured(), text);
      return reading.structured().path("truncated").asBoolean(false) ? result.truncated("partial") : result;
    } catch (JedisException e) {
      if (ctx.cancelled()) {
        throw ConnectorException.timeout("The call was stopped at its deadline.");
      }
      throw RedisErrors.call(e, s);
    }
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object)
      throws ConnectorException {
    RedisSettings s;
    try {
      s = RedisSettings.parse(cfg);
    } catch (RedisSettings.InvalidSettingsException e) {
      throw ConnectorException.badInput("The settings of " + cfg.name() + " can't be used: " + e.getMessage());
    }
    if (s.databases().size() > 1) {
      if (object != null && !object.isBlank()) {
        throw ConnectorException.badInput("Choose a database with redis_scan and pass the key pattern as pattern.");
      }
      ObjectNode out = JsonNodeFactory.instance.objectNode();
      var databases = out.putArray("databases");
      s.databases().forEach(databases::add);
      out.put("databaseRequired", true);
      var allow = out.putArray("keyAllowlist");
      s.keyAllowlist().forEach(pattern -> allow.add(pattern.pattern()));
      var deny = out.putArray("keyDenylist");
      s.keyDenylist().forEach(pattern -> deny.add(pattern.pattern()));
      out.put("reads", "Pass database with every Redis tool to choose one of the selected databases.");
      return Optional.of(out);
    }
    try (RedisSession session = open(cfg, s, secrets, ctx.deadline(), ctx)) {
      ctx.onCancel(session::abort);
      return Optional.of(RedisDescribe.describe(session, object));
    } catch (JedisException e) {
      throw RedisErrors.call(e, s);
    }
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    clients.evict(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    clients.evict(connectionId);
    tunnels.forget(connectionId);
  }

  @Override
  public void close() {
    clients.close();
    tunnels.close();
  }

  /** The pools (tests). */
  RedisClients clients() {
    return clients;
  }

  private static Instant earlier(Instant a, Instant b) {
    return b == null || a.isBefore(b) ? a : b;
  }
}
