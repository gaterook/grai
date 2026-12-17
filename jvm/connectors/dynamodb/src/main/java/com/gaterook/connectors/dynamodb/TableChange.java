package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolResult;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The exact table-management request and its destination, rechecked after approval. */
record TableChange(String tool, String operation, String table, ObjectNode request, String impact) {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  static boolean handles(String tool) {
    return DynamoTools.CREATE.equals(tool) || DynamoTools.DELETE.equals(tool) || DynamoTools.TTL.equals(tool);
  }

  static TableChange parse(String tool, JsonNode args, ConnectionConfig cfg, DynamoSettings settings)
      throws ConnectorException {
    String table = args.path("table").asString("");
    if (!PartiQl.TABLE.matcher(table).matches() || !settings.allows(table)) {
      throw ConnectorException.denied("Select a table allowed on this connection.");
    }
    ObjectNode request = F.objectNode().put("TableName", table);
    if (DynamoTools.TTL.equals(tool)) {
      String attribute = attribute(args, "attribute");
      if (!args.path("enabled").isBoolean()) {
        throw ConnectorException.badInput("Choose whether to enable or disable TTL.");
      }
      boolean enabled = args.path("enabled").asBoolean();
      request.putObject("TimeToLiveSpecification").put("AttributeName", attribute).put("Enabled", enabled);
      return new TableChange(tool, "UpdateTimeToLive", table, request, enabled
          ? "DynamoDB will delete items whose timestamp has expired in " + attribute + "."
          : "DynamoDB will stop expiring items using " + attribute + ".");
    }
    if (cfg.env() != Env.DEV || !cfg.strings("/advanced/testTables").contains(table)) {
      throw ConnectorException.denied("Table creation and deletion need a dev connection and an exact name in Test tables.");
    }
    if (DynamoTools.DELETE.equals(tool)) {
      return new TableChange(tool, "DeleteTable", table, request, "Permanently delete this test table and every item in it.");
    }
    if (!DynamoTools.CREATE.equals(tool)) {
      throw ConnectorException.badInput("Unknown table operation.");
    }
    String name = attribute(args, "partitionKey");
    String type = args.path("keyType").asString("S");
    if (!Set.of("S", "N", "B").contains(type)) {
      throw ConnectorException.badInput("Choose a string, numeric or binary partition key.");
    }
    request.put("BillingMode", "PAY_PER_REQUEST");
    request.putArray("KeySchema").addObject().put("AttributeName", name).put("KeyType", "HASH");
    request.putArray("AttributeDefinitions").addObject().put("AttributeName", name).put("AttributeType", type);
    return new TableChange(tool, "CreateTable", table, request, "Create a test table with on-demand billing.");
  }

  private static String attribute(JsonNode args, String field) throws ConnectorException {
    String name = args.path(field).asString("");
    if (name.isBlank() || name.length() > 255 || name.chars().anyMatch(Character::isISOControl)) {
      throw ConnectorException.badInput("Enter an attribute name of up to 255 characters.");
    }
    return name;
  }

  private String tableId(DynamoApi api, DynamoApi.Call call) throws ConnectorException {
    JsonNode described = api.call(call, "DescribeTable", F.objectNode().put("TableName", table),
        call.settings().readPolicy(), false).path("Table");
    String id = described.path("TableId").asString("");
    if (!table.equals(described.path("TableName").asString("")) || id.isBlank()
        || !"ACTIVE".equals(described.path("TableStatus").asString(""))) {
      throw ConnectorException.denied("DynamoDB must identify an active table before this change.");
    }
    if (DynamoTools.DELETE.equals(tool) && described.path("DeletionProtectionEnabled").asBoolean(false)) {
      throw ConnectorException.denied("This table has deletion protection enabled.");
    }
    return id;
  }

  ActionPreview preview(ConnectionConfig cfg, JsonNode args, String tableId) {
    ObjectNode payload = F.objectNode().put("operation", tool).put("connection", cfg.id()).put("version", cfg.version());
    payload.set("arguments", args.deepCopy());
    if (tableId != null) {
      payload.put("tableId", tableId);
    }
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", request.toString(), cfg.name(), operation + " on " + table)
        .withImpact(List.of(new ActionPreview.Field("Effect", impact))).withPayload(payload);
  }

  PreparedAction prepare(DynamoApi api, DynamoApi.Call call, JsonNode args) throws ConnectorException {
    String tableId = DynamoTools.CREATE.equals(tool) ? null : tableId(api, call);
    return PreparedAction.approval(preview(call.cfg(), args, tableId), null);
  }

  static ToolResult execute(String tool, DynamoApi api, DynamoApi.Call call) throws ConnectorException {
    JsonNode payload = call.ctx().approvedPayload().orElse(null);
    if (!call.ctx().approved() || call.ctx().approvalId().isEmpty() || payload == null || !tool.equals(payload.path("operation").asString(""))
        || !call.cfg().id().equals(payload.path("connection").asString(""))
        || call.cfg().version() != payload.path("version").asLong(-1)) {
      throw ConnectorException.denied("A current approval for this table operation and connection is required.");
    }
    TableChange change = parse(tool, payload.path("arguments"), call.cfg(), call.settings());
    if (!DynamoTools.CREATE.equals(tool) && !change.tableId(api, call).equals(payload.path("tableId").asString(""))) {
      throw ConnectorException.denied("The table changed after approval. Request a new approval.");
    }
    api.call(call, change.operation(), change.request(), call.settings().actionPolicy(change.operation(), change.table()), true);
    return ToolResult.json(F.objectNode().put("accepted", true).put("table", change.table())
        .put("operation", change.operation()), "DynamoDB accepted " + change.operation() + " for " + change.table() + ".");
  }
}
