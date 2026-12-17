package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.SealedCursors;
import java.nio.charset.StandardCharsets;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Read one page of a table's current stream. Both the endpoint and the ARN come from verified connection data. */
final class StreamRecords {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private StreamRecords() {}

  static ToolResult read(DynamoApi api, DynamoApi.Call c, String table, JsonNode args) throws ConnectorException {
    String shard = args.path("shard").asString("");
    if (!shard.isEmpty() && !shard.matches("[A-Za-z0-9_-]{1,128}")) {
      throw ConnectorException.badInput("Choose a shard from this table's stream.");
    }
    JsonNode description = api.call(c, "DescribeTable", F.objectNode().put("TableName", table),
        c.settings().readPolicy(), false).path("Table");
    String arn = description.path("LatestStreamArn").asString("");
    if (!table.equals(description.path("TableName").asString("")) || !c.settings().streamOf(arn, table)
        || !description.path("StreamSpecification").path("StreamEnabled").asBoolean(false)) {
      throw ConnectorException.denied("DynamoDB did not confirm an enabled stream for this table.");
    }
    String hash = SealedCursors.hash(F.arrayNode().add(c.cfg().version()).add(arn).add(shard));
    String cursor = args.path("cursor").asString(null);
    JsonNode position = cursor == null ? F.objectNode()
        : DynamoDbConnector.CURSORS.open(c.ctx(), DynamoTools.STREAMS, cursor, c.cfg().id(), hash);
    int limit = Math.clamp(args.path("limit").asInt(25), 1, Math.max(1, Math.min(100, c.ctx().limits().maxRows())));
    ObjectNode out = F.objectNode().put("table", table);
    if (shard.isEmpty()) {
      ObjectNode request = F.objectNode().put("StreamArn", arn).put("Limit", limit);
      if (position.has("afterShard")) {
        request.put("ExclusiveStartShardId", position.path("afterShard").asString());
      }
      JsonNode stream = api.stream(c, "DescribeStream", request, arn).path("StreamDescription");
      if (!arn.equals(stream.path("StreamArn").asString("")) || !table.equals(stream.path("TableName").asString(""))) {
        throw ConnectorException.denied("DynamoDB returned a different stream.");
      }
      ArrayNode shards = out.putArray("shards");
      for (JsonNode item : stream.path("Shards")) {
        if (shards.size() >= limit) {
          break;
        }
        String id = item.path("ShardId").asString("");
        if (id.matches("[A-Za-z0-9_-]{1,128}")) {
          shards.add(id);
        }
      }
      String next = stream.path("LastEvaluatedShardId").asString("");
      if (!next.isBlank()) {
        out.put("nextCursor", DynamoDbConnector.CURSORS.seal(c.ctx(), DynamoTools.STREAMS, c.cfg().id(), hash,
            F.objectNode().put("afterShard", next)));
      }
      return ToolResult.json(out, shards.size() + " stream shards.");
    }
    ObjectNode iteratorRequest = F.objectNode().put("StreamArn", arn).put("ShardId", shard);
    if (position.has("sequence")) {
      iteratorRequest.put("ShardIteratorType", "AFTER_SEQUENCE_NUMBER").put("SequenceNumber", position.path("sequence").asString());
    } else {
      iteratorRequest.put("ShardIteratorType", "TRIM_HORIZON");
    }
    String iterator = position.path("iterator").asString(null);
    if (iterator == null) {
      iterator = api.stream(c, "GetShardIterator", iteratorRequest, arn).path("ShardIterator").asString("");
    }
    if (iterator.isBlank() || iterator.length() > 2048) {
      throw ConnectorException.resourceError("DynamoDB returned no usable shard iterator.", null);
    }
    JsonNode page = api.stream(c, "GetRecords", F.objectNode().put("ShardIterator", iterator).put("Limit", limit), arn);
    ArrayNode records = out.putArray("records");
    long remaining = c.ctx().limits().maxResponseBytes() / 2;
    String sequence = null;
    boolean cut = false;
    for (JsonNode record : page.path("Records")) {
      long bytes = record.toString().getBytes(StandardCharsets.UTF_8).length;
      if (bytes > remaining && records.isEmpty()) {
        throw ConnectorException.badInput("One stream record exceeds this endpoint's response limit.");
      }
      if (bytes > remaining || records.size() == limit) {
        cut = true;
        break;
      }
      String next = record.path("dynamodb").path("SequenceNumber").asString("");
      if (!next.matches("[0-9]{1,40}")) {
        throw ConnectorException.resourceError("DynamoDB returned a record without a sequence number.", null);
      }
      records.add(record);
      remaining -= bytes;
      sequence = next;
    }
    String next = page.path("NextShardIterator").asString("");
    if (cut || !next.isBlank()) {
      ObjectNode continuation = cut ? F.objectNode().put("sequence", sequence) : F.objectNode().put("iterator", next);
      out.put("nextCursor", DynamoDbConnector.CURSORS.seal(c.ctx(), DynamoTools.STREAMS, c.cfg().id(), hash,
          continuation));
    }
    return ToolResult.json(out, records.size() + " stream records.");
  }
}
