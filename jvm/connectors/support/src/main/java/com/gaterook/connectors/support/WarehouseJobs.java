package com.gaterook.connectors.support;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.UUID;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** A bounded in-process history of jobs submitted by an authenticated caller through one connection revision. */
public final class WarehouseJobs {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Duration RETENTION = Duration.ofHours(24);
  private static final int CAPACITY = 2048;
  private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();
  private final LinkedHashMap<Coordinate, Instant> unavailable = new LinkedHashMap<>();
  // Only on overflow: two time-bounded hash slots conservatively retain exclusions after their exact keys leave
  // the cache. A hash collision can suppress history for a new job, but can never grant ownership.
  private long[] overflowUntil;
  private final String history;
  private final String status;
  private final String cancel;

  public WarehouseJobs(String type) {
    history = type + "_job_history";
    status = type + "_job_status";
    cancel = type + "_job_cancel";
  }

  public enum State { QUEUED, RUNNING, SUCCEEDED, FAILED, CANCELLED, UNKNOWN }

  /** Resource coordinates captured from the submission, never from the job-management request. */
  public record Resource(String id, String location) {}

  private record Entry(String handle, String caller, String connection, long version, Resource resource,
      String operation, Instant submitted, Snapshot last, Instant checked) {
    Entry(String handle, String caller, String connection, long version, Resource resource, String operation, Instant submitted) {
      this(handle, caller, connection, version, resource, operation, submitted, null, null);
    }

    Entry observed(Snapshot value, Instant time) {
      return new Entry(handle, caller, connection, version, resource, operation, submitted, value, time);
    }
  }

  /** Provider-authorized data for exactly one execution. Free-form error messages and query text stay in the provider. */
  public record Snapshot(State state, Long bytesBilled, Long bytesScanned, String errorCode, Integer errorCategory) {
    public Snapshot {
      java.util.Objects.requireNonNull(state);
      if (bytesBilled != null && bytesBilled < 0 || bytesScanned != null && bytesScanned < 0
          || errorCategory != null && (errorCategory < 1 || errorCategory > 3)
          || errorCode != null && !errorCode.matches("[A-Za-z0-9_]{1,64}")) {
        throw new IllegalArgumentException("Invalid warehouse job statistics");
      }
    }

    void write(ObjectNode out) {
      out.put("state", state.name());
      if (bytesBilled != null) out.put("bytesBilled", bytesBilled);
      if (bytesScanned != null) out.put("bytesScanned", bytesScanned);
      if (errorCode != null) out.put("errorCode", errorCode);
      if (errorCategory != null) out.put("errorCategory", errorCategory);
    }
  }

  /** A nonnegative provider counter encoded as an integer or a decimal string (BigQuery INT64). */
  public static Long counter(JsonNode value) {
    if (value.isIntegralNumber() && value.canConvertToLong() && value.asLong() >= 0) return value.asLong();
    if (!value.isString() || !value.asString().matches("[0-9]{1,19}")) return null;
    try {
      return Long.valueOf(value.asString());
    } catch (NumberFormatException overflow) {
      return null;
    }
  }


  private record Coordinate(String connection, long version, Resource resource) {}

  /** The provider must verify its resource coordinates and return only the execution state. */
  public interface Remote {
    State status(Resource job) throws ConnectorException;

    void cancel(Resource job) throws ConnectorException;
  }

  public interface ReportingRemote extends Remote {
    Snapshot snapshot(Resource job) throws ConnectorException;

    @Override
    default State status(Resource job) throws ConnectorException {
      return snapshot(job).state();
    }
  }

  public List<ToolDefinition> appendTo(List<ToolDefinition> tools) {
    SchemaResources schemas = SchemaResources.of(WarehouseJobs.class, "warehouse-jobs");
    List<ToolDefinition> all = new ArrayList<>(tools);
    all.add(read(history, "List my recent jobs", "The latest jobs this client started on this connection revision "
        + "in this GateRook process, up to 24 hours ago. Use the handle for status or cancellation.", schemas, "history"));
    all.add(read(status, "Get my job's status", "Check the provider's status for one job from this client's history.",
        schemas, "status"));
    all.add(ToolDefinition.builder(cancel).title("Cancel my job")
        .description("Ask a person to approve cancellation of one running job from this client's history.")
        .inputSchema(schemas.load("cancel.input")).annotations(ToolDefinition.Annotations.write(true))
        .nature(ToolDefinition.Nature.MUTATION).defaultMode(ToolDefinition.Mode.APPROVAL, ToolDefinition.Mode.APPROVAL)
        .resultShape(ToolDefinition.ResultShape.JSON).build());
    return List.copyOf(all);
  }

  private static ToolDefinition read(String name, String title, String description, SchemaResources schemas,
      String schema) {
    return ToolDefinition.builder(name).title(title).description(description).inputSchema(schemas.load(schema + ".input"))
        .outputSchema(schemas.load(schema + ".output")).annotations(ToolDefinition.Annotations.read())
        .nature(ToolDefinition.Nature.READ).defaultMode(ToolDefinition.Mode.READ_ONLY, ToolDefinition.Mode.READ_ONLY)
        .resultShape(ToolDefinition.ResultShape.JSON).build();
  }

  public boolean handles(String name) {
    return history.equals(name) || status.equals(name) || cancel.equals(name);
  }

  public Classification classify(ToolCall call) {
    return cancel.equals(call.tool()) ? Classification.mutation("Cancels a warehouse job", F.objectNode())
        : Classification.read();
  }

  /** A submission without authenticated provenance remains usable as an ordinary query, but cannot be managed here. */
  public synchronized void submitted(ConnectionConfig cfg, ExecContext ctx, Resource resource, String operation) {
    if (resource.id() == null || resource.id().isBlank() || resource.id().length() > 1024) {
      return;
    }
    String caller = ctx.callerScope().orElse("");
    Instant now = ctx.clock().instant();
    prune(now);
    Coordinate key = new Coordinate(cfg.id(), cfg.version(), resource);
    var it = entries.values().iterator();
    while (it.hasNext()) {
      Entry entry = it.next();
      if (entry.connection().equals(cfg.id()) && entry.version() == cfg.version() && entry.resource().equals(resource)) {
        if (!entry.caller().equals(caller)) {
          it.remove();
          quarantine(key, now.plus(RETENTION));
        }
        return;
      }
    }
    if (caller.isBlank() || quarantined(key, now)) {
      quarantine(key, now.plus(RETENTION));
      return;
    }
    if (entries.size() >= CAPACITY) {
      Entry retired = entries.pollFirstEntry().getValue();
      quarantine(new Coordinate(retired.connection(), retired.version(), retired.resource()), retired.submitted().plus(RETENTION));
    }
    String handle = UUID.randomUUID().toString();
    entries.put(handle, new Entry(handle, caller, cfg.id(), cfg.version(), resource, operation, now));
  }

  private boolean quarantined(Coordinate key, Instant now) {
    if (unavailable.containsKey(key)) return true;
    int hash = key.hashCode();
    return overflowUntil != null && overflowUntil[hash & 0xffff] > now.toEpochMilli()
        && overflowUntil[hash >>> 16] > now.toEpochMilli();
  }

  private void quarantine(Coordinate key, Instant until) {
    if (!unavailable.containsKey(key) && unavailable.size() >= CAPACITY) {
      var oldest = unavailable.pollFirstEntry();
      if (overflowUntil == null) overflowUntil = new long[65536];
      int hash = oldest.getKey().hashCode();
      long expiry = oldest.getValue().toEpochMilli();
      overflowUntil[hash & 0xffff] = Math.max(overflowUntil[hash & 0xffff], expiry);
      overflowUntil[hash >>> 16] = Math.max(overflowUntil[hash >>> 16], expiry);
    }
    unavailable.merge(key, until, (a, b) -> a.isAfter(b) ? a : b);
  }

  public synchronized void forget(String connection) {
    entries.values().removeIf(e -> {
      if (!e.connection().equals(connection)) return false;
      quarantine(new Coordinate(e.connection(), e.version(), e.resource()), e.submitted().plus(RETENTION));
      return true;
    });
  }

  private void prune(Instant now) {
    Instant cutoff = now.minus(RETENTION);
    entries.values().removeIf(e -> !e.submitted().isAfter(cutoff));
    unavailable.values().removeIf(expiry -> !expiry.isAfter(now));
  }

  private static boolean owns(Entry entry, ConnectionConfig cfg, String caller) {
    return entry.caller().equals(caller) && entry.connection().equals(cfg.id()) && entry.version() == cfg.version();
  }

  private static String caller(ExecContext ctx) throws ConnectorException {
    return ctx.callerScope().filter(s -> !s.isBlank())
        .orElseThrow(() -> ConnectorException.denied("Job management needs an authenticated calling client."));
  }

  private synchronized Entry find(ConnectionConfig cfg, ExecContext ctx, String handle) throws ConnectorException {
    String owner = caller(ctx);
    prune(ctx.clock().instant());
    Entry entry = entries.get(handle);
    if (entry == null || !owns(entry, cfg, owner)) {
      throw ConnectorException.denied("No available job matches this handle for this client and connection.");
    }
    return entry;
  }

  private synchronized ToolResult history(ConnectionConfig cfg, ExecContext ctx, int limit) throws ConnectorException {
    String owner = caller(ctx);
    prune(ctx.clock().instant());
    ObjectNode out = F.objectNode();
    var jobs = out.putArray("jobs");
    for (Entry entry : entries.reversed().values()) {
      if (owns(entry, cfg, owner) && jobs.size() < limit) {
        ObjectNode row = jobs.addObject().put("handle", entry.handle()).put("jobId", entry.resource().id())
            .put("submittedAt", entry.submitted().toString()).put("operation", entry.operation());
        if (entry.last() != null) {
          entry.last().write(row);
          row.put("checkedAt", entry.checked().toString());
        }
      }
    }
    return ToolResult.json(out, jobs.size() + " recent jobs.");
  }

  /** Cache a verified result from an existing query poll. A read without managed ownership can still complete. */
  public synchronized void observed(ConnectionConfig cfg, ExecContext ctx, Resource resource, Snapshot result) {
    String owner = ctx.callerScope().orElse("");
    if (owner.isBlank()) return;
    Instant now = ctx.clock().instant();
    prune(now);
    for (Entry entry : entries.values()) {
      if (owns(entry, cfg, owner) && entry.resource().equals(resource)) {
        cache(entry, result, now);
        return;
      }
    }
  }

  private void cache(Entry entry, Snapshot result, Instant time) {
    if (entry.checked() != null) {
      if (time.isBefore(entry.checked())) return;
      // A poll started before completion may finish later. Keep the verified terminal observation.
      if (terminal(entry.last().state()) && !terminal(result.state())) return;
    }
    entries.put(entry.handle(), entry.observed(result, time));
  }

  private static boolean terminal(State state) {
    return state == State.SUCCEEDED || state == State.FAILED || state == State.CANCELLED;
  }

  private synchronized void checked(ConnectionConfig cfg, ExecContext ctx, String handle, Snapshot result, Instant began)
      throws ConnectorException {
    // The call may have lost its ownership while the provider request was in flight.
    cache(find(cfg, ctx, handle), result, began);
  }

  public ActionPreview preview(ToolCall call, ConnectionConfig cfg) {
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", call.tool(), cfg.name(), call.tool() + " on " + cfg.name())
        .withPayload(F.objectNode().set("arguments", call.arguments().deepCopy()));
  }

  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, ExecContext ctx, Remote remote)
      throws ConnectorException {
    if (!cancel.equals(call.tool())) {
      return PreparedAction.approval(preview(call, cfg), null);
    }
    Entry job = find(cfg, ctx, call.string("handle"));
    ensureRunning(remote.status(job.resource()));
    return PreparedAction.approval(ActionPreview.of(ActionPreview.Kind.TEXT, "text",
            "Cancel job " + job.resource().id(), cfg.name(), "Cancel " + job.operation() + " on " + cfg.name())
        .withFields(List.of(new ActionPreview.Field("Job", job.resource().id()),
            new ActionPreview.Field("Submitted", job.submitted().toString())))
        .withPayload(F.objectNode().put("handle", job.handle()).put("operation", cancel)), null);
  }

  public ToolResult execute(ToolCall call, ConnectionConfig cfg, ExecContext ctx, Remote remote)
      throws ConnectorException {
    if (cancel.equals(call.tool())) {
      JsonNode payload = ctx.approvedPayload().orElse(null);
      if (!ctx.approved() || ctx.approvalId().isEmpty() || payload == null || !cancel.equals(payload.path("operation").asString(""))) {
        throw ConnectorException.denied("An approved cancellation for this job is required.");
      }
      Entry job = find(cfg, ctx, payload.path("handle").asString(""));
      ensureRunning(remote.status(job.resource()));
      find(cfg, ctx, job.handle());
      remote.cancel(job.resource());
      return ToolResult.json(F.objectNode().put("handle", job.handle()).put("cancellationRequested", true),
          "Cancellation requested. Check job status for the outcome.");
    }
    JsonNode args = ctx.approvedPayload().map(p -> p.path("arguments")).orElse(call.arguments());
    if (history.equals(call.tool())) {
      return history(cfg, ctx, Math.clamp(args.path("limit").asInt(25), 1, Math.max(1, Math.min(100, ctx.limits().maxRows()))));
    }
    Entry job = find(cfg, ctx, args.path("handle").asString(""));
    if (remote instanceof ReportingRemote reporter) {
      Instant began = ctx.clock().instant();
      Snapshot result = reporter.snapshot(job.resource());
      checked(cfg, ctx, job.handle(), result, began);
      ObjectNode out = F.objectNode().put("handle", job.handle());
      result.write(out);
      return ToolResult.json(out, result.state().name());
    }
    State state = remote.status(job.resource());
    find(cfg, ctx, job.handle());
    return ToolResult.json(F.objectNode().put("handle", job.handle()).put("state", state.name()), state.name());
  }

  private static void ensureRunning(State state) throws ConnectorException {
    if (state != State.QUEUED && state != State.RUNNING) {
      throw ConnectorException.denied("The job is no longer confirmed queued or running. Check its status.");
    }
  }
}
