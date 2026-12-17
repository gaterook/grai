package com.gaterook.connectors.gcp;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** A conditional change to one text object. A generation of zero means create only. */
record StorageChange(StorageRead target, String operation, String generation, String text) {

  static final String TOOL = "gcp_storage_change";
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  static StorageChange of(JsonNode args, GcpPolicy policy, long limit) throws Refusal {
    StorageRead target = StorageRead.of(args, policy);
    String op = args.path("operation").asString("");
    String generation = args.path("ifGenerationMatch").asString("0");
    if ((!op.equals("put") && !op.equals("delete")) || !generation.matches("0|[1-9][0-9]{0,19}")) {
      throw new Refusal("bad_input", "Choose put or delete and a valid object generation.", null);
    }
    if (op.equals("delete") && (generation.equals("0") || args.has("text"))) {
      throw new Refusal("bad_input", "A delete needs the current object generation and carries no text.", null);
    }
    String text = args.path("text").asString(null);
    if (op.equals("put") && (!args.path("text").isString() || Call.utf8(text) > Math.min(limit, 256 * 1024L))) {
      throw new Refusal("bad_input", "Provide UTF-8 text within this endpoint's request limit, up to 256 KiB.", null);
    }
    return new StorageChange(target, op, generation, text);
  }

  ActionPreview preview(ConnectionConfig cfg) {
    ObjectNode payload = F.objectNode().put("tool", TOOL).put("connectionId", cfg.id()).put("version", cfg.version())
        .put("operation", operation).put("bucket", target.bucket()).put("object", target.object())
        .put("ifGenerationMatch", generation);
    if (text != null) {
      payload.put("text", text);
    }
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", text == null ? "Delete object" : text,
        "gs://" + target.bucket() + "/" + target.object(), operation + " on " + cfg.name())
        .withFields(List.of(new ActionPreview.Field("Generation condition", generation))).withPayload(payload);
  }

  ToolResult run(Call c, ApiCall checker) throws ConnectorException {
    checker.requireBucket(target.bucket());
    if (!c.ctx().acquire("gcp:" + c.settings().consumerProject() + ":api", ApiCall.API_PER_MINUTE)) {
      throw ConnectorException.resourceError("GateRook's Google API quota is exhausted. Try again in a minute.", null);
    }
    String root = c.base("gcp.storage", ApiCall.STORAGE).toString().replaceAll("/$", "");
    URI uri;
    if (operation.equals("put")) {
      uri = URI.create(root + "/upload/storage/v1/b/" + target.bucket() + "/o?uploadType=media&"
          + Call.param("name", target.object()) + "&ifGenerationMatch=" + generation + "&fields=generation");
      c.api().uploadText(uri, text.getBytes(StandardCharsets.UTF_8));
    } else {
      uri = URI.create(root + "/" + target.path() + "?ifGenerationMatch=" + generation);
      c.api().request("DELETE", uri, null, "Cloud Storage", true);
    }
    return ToolResult.json(F.objectNode().put("operation", operation).put("bucket", target.bucket())
        .put("object", target.object()).put("applied", true), "Cloud Storage applied the conditional " + operation + ".");
  }
}
