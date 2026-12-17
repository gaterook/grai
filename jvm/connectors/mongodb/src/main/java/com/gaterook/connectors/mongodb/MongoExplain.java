package com.gaterook.connectors.mongodb;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoDatabase;
import java.nio.charset.StandardCharsets;
import java.text.NumberFormat;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.bson.BsonArray;
import org.bson.BsonDocument;
import org.bson.BsonNumber;
import org.bson.BsonString;
import org.bson.BsonValue;
import org.bson.RawBsonDocument;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code mongo_explain} (report 05 §3): the {@code explain} command around the find or aggregation that
 * {@code mongo_find} or {@code mongo_aggregate} would send ({@link MongoConnector#wireCommand}: {@code n + 1}
 * documents, no disk spill), with the call's {@code maxTimeMS} on the connection's read preference. {@code
 * queryPlanner} plans and runs nothing; {@code executionStats} runs the query.
 *
 * <p>The answer is a summary read off the server's document — the winning plan's stage tree, the indexes it uses,
 * whether it scans the collection, the aggregation's stages, and with {@code executionStats} what it returned and
 * examined — and the document itself when it fits the call's response budget, its long values cut like a read's and
 * without {@code serverInfo} and shard connection strings (the servers' hosts). The summary reads the raw answer
 * lazily along the shapes explain has (a find, a pipeline pushed into the query layer, {@code $cursor} stages,
 * shards), and is bounded in nodes and depth whatever the server sends.
 */
final class MongoExplain {

  /** Nodes and depth of the stage tree the summary shows, and of the walk that finds the indexes. */
  static final int TREE_NODES = 64;
  static final int TREE_DEPTH = 24;
  private static final int WALK_NODES = 2_000;
  private static final int WALK_DEPTH = 64;
  private static final int MAX_INDEXES = 32;
  private static final int MAX_STAGES = 60;
  /** Winning plans read: the top one, one per {@code $cursor} stage, one per shard. */
  private static final int MAX_PLANS = 16;
  /** A shards document larger than this is decoded for no summary. */
  private static final int MAX_SHARDS_BYTES = 2 * 1024 * 1024;
  /** A key pattern longer than this is left out of its node. */
  private static final int MAX_KEY_PATTERN = 1_024;
  /** Keys of the answer that say where the servers are, not how the query runs. */
  private static final Set<String> HOSTS = Set.of("serverInfo", "connectionString");
  private static final Set<String> PROTOCOL = Set.of("ok", "$clusterTime", "operationTime");

  private MongoExplain() {}

  /** One input of a stage, and the shard whose plan it is. */
  private record Input(BsonDocument stage, String shard) {}

  static ToolResult run(MongoClient client, ConnectionConfig cfg, MongoSettings s, MongoArgs.Explain e, int n,
      int maxTimeMs, Limits limits, String comment, long start) {
    MongoDatabase db = client.getDatabase(e.database());
    BsonDocument command = MongoConnector.wireCommand(e, n, maxTimeMs).append("comment", new BsonString(comment));
    RawBsonDocument reply = db.runCommand(command, db.getReadPreference(), RawBsonDocument.class);
    long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();
    ObjectNode summary = summary(reply, e.executes());
    String plan = planLine(reply);
    List<String> warnings = new ArrayList<>();
    if (summary.path("collectionScan").asBoolean()) {
      warnings.add("The winning plan scans the whole collection (COLLSCAN): an index on the filtered or sorted fields "
          + "would avoid that.");
    }
    if ("EOF".equals(summary.at("/winningPlan/stage").asString(null)) && !MongoConnector.exists(client, e)) {
      warnings.add("Collection " + e.database() + "." + e.collection() + " doesn't exist. Call describe_connection "
          + "to list collections.");
    }

    // The document within what is left of the budget once the summary is counted, twice like every read: in the
    // structured content and in the text.
    long budget = Math.max(4_096, limits.maxResponseBytes());
    int maxChars = Math.max(256, limits.maxCellChars());
    long room = budget - DocReader.OVERHEAD - 2L * (summary.toString().getBytes(StandardCharsets.UTF_8).length
        + plan.length() + 512);
    JsonNode document = null;
    String documentText = null;
    int cutValues = 0;
    if (room > 0 && 2 * BoundedBson.atLeast(reply, maxChars, room / 2) + 2 <= room) {
      int[] cut = new int[1];
      BsonDocument decoded = BoundedBson.decode(reply, maxChars, cut);
      strip(decoded, 0);
      PROTOCOL.forEach(decoded::remove);
      String json = Ejson.relaxed(decoded);
      if (2L * json.getBytes(StandardCharsets.UTF_8).length + 2 <= room) {
        document = Ejson.JSON.readTree(json);
        documentText = json;
        cutValues = cut[0];
      }
    }
    if (document == null) {
      warnings.add("The server's explain document is larger than the size limit, so it was left out; the summary "
          + "is complete.");
    }
    if (cutValues > 0) {
      warnings.add(cutValues + (cutValues == 1 ? " value was" : " values were") + " cut: long strings to their first "
          + "characters, binary data to its size.");
    }

    String operation = e.query() instanceof MongoArgs.Find ? "find" : "aggregate";
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    out.put("database", e.database());
    out.put("collection", e.collection());
    out.put("operation", operation);
    out.put("verbosity", e.verbosity());
    out.set("summary", summary);
    out.set("explain", document == null ? JsonNodeFactory.instance.nullNode() : document);
    out.put("truncated", document == null);
    if (document == null) {
      out.put("truncatedReason", "size_limit");
    } else {
      out.putNull("truncatedReason");
    }
    out.put("elapsedMs", elapsed);
    out.put("readPreference", s.readPreference());
    ArrayNode w = out.putArray("warnings");
    warnings.forEach(w::add);

    NumberFormat numbers = NumberFormat.getIntegerInstance(Locale.US);
    StringBuilder text = new StringBuilder("Explain of ").append(operation).append(' ').append(e.database())
        .append('.').append(e.collection()).append(" on ").append(cfg.name()).append(" (").append(e.verbosity())
        .append(") · ").append(elapsed).append(" ms\nPlan: ").append(plan);
    List<String> indexes = new ArrayList<>();
    summary.path("indexes").forEach(i -> indexes.add(i.asString()));
    if (!indexes.isEmpty()) {
      text.append(" · ").append(indexes.size() == 1 ? "index " : "indexes ").append(String.join(", ", indexes));
    }
    text.append(summary.path("collectionScan").asBoolean() ? " · collection scan" : " · no collection scan");
    if (e.executes() && summary.has("nReturned")) {
      text.append("\nReturned ").append(numbers.format(summary.path("nReturned").asLong())).append(" · keys examined ")
          .append(numbers.format(summary.path("totalKeysExamined").asLong())).append(" · documents examined ")
          .append(numbers.format(summary.path("totalDocsExamined").asLong())).append(" · ")
          .append(numbers.format(summary.path("executionTimeMillis").asLong())).append(" ms on the server");
    }
    if (documentText != null) {
      text.append('\n').append(documentText);
    }
    for (String warning : warnings) {
      text.append("\nNote: ").append(warning);
    }
    ToolResult r = ToolResult.json(out, text.toString());
    return document == null ? r.truncated("size_limit") : r;
  }

  // ── summary ───────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The summary of an explain answer: {@code winningPlan} (the first winning plan's tree), {@code indexes} and
   * {@code collectionScan} (over every winning plan), {@code stages} of an aggregation, and with {@code stats} the
   * first {@code executionStats}' {@code nReturned}, {@code totalKeysExamined}, {@code totalDocsExamined} and
   * {@code executionTimeMillis}.
   */
  static ObjectNode summary(BsonDocument explain, boolean stats) {
    List<BsonDocument> plans = new ArrayList<>();
    List<BsonDocument> executions = new ArrayList<>();
    collect(explain, plans, executions, true);
    ObjectNode out = JsonNodeFactory.instance.objectNode();
    if (plans.isEmpty()) {
      out.putNull("winningPlan");
    } else {
      out.set("winningPlan", tree(root(plans.getFirst()), null, 0, new int[1]));
    }
    Set<String> indexes = new LinkedHashSet<>();
    boolean[] scan = new boolean[1];
    int[] walked = new int[1];
    for (BsonDocument plan : plans) {
      walk(root(plan), indexes, scan, 0, walked);
    }
    ArrayNode names = out.putArray("indexes");
    indexes.forEach(names::add);
    out.put("collectionScan", scan[0]);
    if (explain.get("stages") instanceof BsonArray stages) {
      ArrayNode a = out.putArray("stages");
      for (BsonValue stage : stages) {
        if (a.size() == MAX_STAGES) {
          a.add("…");
          break;
        }
        if (stage instanceof BsonDocument d && !d.isEmpty()) {
          a.add(PipelineValidator.clip(d.getFirstKey()));
        }
      }
    }
    if (stats && !executions.isEmpty()) {
      BsonDocument first = executions.getFirst();
      for (String field : List.of("nReturned", "totalKeysExamined", "totalDocsExamined", "executionTimeMillis")) {
        if (first.get(field) instanceof BsonNumber number) {
          out.put(field, number.longValue());
        }
      }
    }
    return out;
  }

  /**
   * The winning plans and execution statistics of an answer, where explain puts them: its {@code queryPlanner} (a
   * find, or a pipeline the query layer runs whole), its {@code $cursor} stages, and each shard's own answer.
   */
  private static void collect(BsonDocument explain, List<BsonDocument> plans, List<BsonDocument> executions,
      boolean top) {
    if (explain.get("queryPlanner") instanceof BsonDocument planner
        && planner.get("winningPlan") instanceof BsonDocument plan && plans.size() < MAX_PLANS) {
      plans.add(plan);
    }
    if (explain.get("executionStats") instanceof BsonDocument execution) {
      executions.add(execution);
    }
    if (explain.get("stages") instanceof BsonArray stages) {
      for (BsonValue stage : stages) {
        if (stage instanceof BsonDocument d && d.get("$cursor") instanceof BsonDocument cursor) {
          collect(cursor, plans, executions, false);
        }
      }
    }
    if (top && explain.get("shards") instanceof BsonDocument shards && size(shards) <= MAX_SHARDS_BYTES) {
      for (BsonValue shard : shards.values()) {
        if (shard instanceof BsonDocument d) {
          collect(d, plans, executions, false);
        }
      }
    }
  }

  private static int size(BsonDocument d) {
    return d instanceof RawBsonDocument raw ? raw.getByteBuffer().remaining() : 0;
  }

  /** A slot-based plan keeps the stages of the classic one under {@code queryPlan}. */
  private static BsonDocument root(BsonDocument plan) {
    return plan.get("queryPlan") instanceof BsonDocument queryPlan ? queryPlan : plan;
  }

  /** The stages a stage reads from, in order, with the shard of a plan a shard runs. */
  private static List<Input> inputs(BsonDocument stage) {
    List<Input> out = new ArrayList<>();
    for (String key : List.of("inputStage", "outerStage", "innerStage", "thenStage", "elseStage")) {
      if (stage.get(key) instanceof BsonDocument d) {
        out.add(new Input(d, null));
      }
    }
    if (stage.get("inputStages") instanceof BsonArray inputs) {
      for (BsonValue v : inputs) {
        if (v instanceof BsonDocument d) {
          out.add(new Input(d, null));
        }
      }
    }
    if (stage.get("shards") instanceof BsonArray shards) {
      for (BsonValue v : shards) {
        if (v instanceof BsonDocument shard && shard.get("winningPlan") instanceof BsonDocument plan) {
          out.add(new Input(root(plan), shard.get("shardName") instanceof BsonString name ? name.getValue() : null));
        }
      }
    }
    return out;
  }

  /** {@code {"stage": "FETCH", "inputStages": [{"stage": "IXSCAN", "indexName": "status_1", …}]}}, bounded. */
  private static ObjectNode tree(BsonDocument stage, String shard, int depth, int[] nodes) {
    nodes[0]++;
    ObjectNode n = JsonNodeFactory.instance.objectNode();
    n.put("stage", text(stage.get("stage")));
    if (shard != null) {
      n.put("shard", PipelineValidator.clip(shard));
    }
    if (stage.get("indexName") instanceof BsonString index) {
      n.put("indexName", PipelineValidator.clip(index.getValue()));
    }
    if (stage.get("keyPattern") instanceof BsonDocument key) {
      String json = Ejson.relaxed(key);
      if (json.length() <= MAX_KEY_PATTERN) {
        n.set("keyPattern", Ejson.JSON.readTree(json));
      }
    }
    List<Input> inputs = inputs(stage);
    if (!inputs.isEmpty()) {
      if (depth + 1 >= TREE_DEPTH || nodes[0] >= TREE_NODES) {
        n.put("truncated", true);
      } else {
        ArrayNode children = n.putArray("inputStages");
        for (Input input : inputs) {
          if (nodes[0] >= TREE_NODES) {
            n.put("truncated", true);
            break;
          }
          children.add(tree(input.stage(), input.shard(), depth + 1, nodes));
        }
      }
    }
    return n;
  }

  private static void walk(BsonDocument stage, Set<String> indexes, boolean[] scan, int depth, int[] nodes) {
    if (depth > WALK_DEPTH || nodes[0]++ > WALK_NODES) {
      return;
    }
    if ("COLLSCAN".equals(text(stage.get("stage")))) {
      scan[0] = true;
    }
    if (stage.get("indexName") instanceof BsonString index && indexes.size() < MAX_INDEXES) {
      indexes.add(PipelineValidator.clip(index.getValue()));
    }
    for (Input input : inputs(stage)) {
      walk(input.stage(), indexes, scan, depth + 1, nodes);
    }
  }

  /**
   * {@code LIMIT > FETCH > IXSCAN status_1}, {@code OR(IXSCAN a_1, IXSCAN b_1)}: the first plan in one line, then
   * the aggregation stages that run after the query layer ({@code · then $group, $sort}).
   */
  static String planLine(BsonDocument explain) {
    List<BsonDocument> plans = new ArrayList<>();
    collect(explain, plans, new ArrayList<>(), true);
    StringBuilder out = new StringBuilder();
    if (plans.isEmpty()) {
      out.append("not reported");
    } else {
      line(root(plans.getFirst()), 0, out);
    }
    if (explain.get("stages") instanceof BsonArray stages && stages.size() > 1) {
      List<String> after = new ArrayList<>();
      for (int i = 1; i < stages.size() && after.size() < 10; i++) {
        if (stages.get(i) instanceof BsonDocument d && !d.isEmpty()) {
          after.add(PipelineValidator.clip(d.getFirstKey()));
        }
      }
      out.append(" · then ").append(String.join(", ", after)).append(stages.size() > 11 ? ", …" : "");
    }
    return out.length() <= 500 ? out.toString() : out.substring(0, 500) + "…";
  }

  private static void line(BsonDocument stage, int depth, StringBuilder out) {
    out.append(text(stage.get("stage")));
    if (stage.get("indexName") instanceof BsonString index) {
      out.append(' ').append(PipelineValidator.clip(index.getValue()));
    }
    List<Input> inputs = inputs(stage);
    if (inputs.isEmpty() || out.length() > 500) {
      return;
    }
    if (depth >= TREE_DEPTH) {
      out.append(" > …");
      return;
    }
    if (inputs.size() == 1) {
      out.append(" > ");
      line(inputs.getFirst().stage(), depth + 1, out);
      return;
    }
    out.append('(');
    for (int i = 0; i < inputs.size() && i < 5; i++) {
      if (i > 0) {
        out.append(", ");
      }
      line(inputs.get(i).stage(), depth + 1, out);
    }
    out.append(inputs.size() > 5 ? ", …)" : ")");
  }

  private static String text(BsonValue v) {
    return v instanceof BsonString s ? PipelineValidator.clip(s.getValue()) : "?";
  }

  /** Removes what says where the servers are, at any depth of the decoded answer. */
  private static void strip(BsonValue value, int depth) {
    if (depth > Ejson.MAX_DEPTH + 64) {
      return;
    }
    if (value instanceof BsonDocument d) {
      HOSTS.forEach(d::remove);
      for (Map.Entry<String, BsonValue> e : d.entrySet()) {
        strip(e.getValue(), depth + 1);
      }
    } else if (value instanceof BsonArray a) {
      for (BsonValue v : a) {
        strip(v, depth + 1);
      }
    }
  }
}
