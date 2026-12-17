package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

final class QueueSend extends Change {
  private final String queue;
  private final String message;

  private QueueSend(String queue, String message) {
    this.queue = queue;
    this.message = message;
  }

  static QueueSend parse(ObjectNode args, long maxBytes) throws Refusal {
    Args.only(args, CloudflareTools.QUEUE_SEND, Set.of("queue", "message", "connection", "note"));
    Args.note(args);
    String queue = Args.required(args, "queue", Args.HEX32, "a queue ID", "Use cloudflare_queues to find its ID.");
    String message = Args.string(args, "message", 16384);
    if (message == null || Answers.F.objectNode().put("content_type", "text").put("body", message)
        .toString().getBytes(StandardCharsets.UTF_8).length > Math.min(32768, maxBytes)) {
      throw Refusal.badInput("Supply one text message within the endpoint's byte limit.", null);
    }
    return new QueueSend(queue, message);
  }

  @Override String tool() { return CloudflareTools.QUEUE_SEND; }
  @Override String what() { return "Queues"; }
  @Override Classification classification(String connection) { return Classification.mutation("Send one queue message."); }

  @Override Request request(Call c) {
    return new Request("POST", c.api().uri("accounts", c.settings().accountId(), "queues", queue, "messages"),
        Answers.F.objectNode().put("body", message).put("content_type", "text"));
  }

  @Override Context context(Call c, Request request) {
    return new Context(queue, "Send one Cloudflare Queue message", List.of(new ActionPreview.Field("Queue ID", queue)),
        List.of(), List.of("A consumer may process the message immediately."), Map.of(), null);
  }

  @Override void stillCurrent(Call c, Request request, JsonNode state) {
    // Queue IDs are immutable and the core binds the exact account, ID and message to the approval.
  }

  @Override ToolResult answer(Call c, Request request, CloudflareApi.Answer response) {
    return ToolResult.json(Answers.F.objectNode().put("queue", queue).put("accepted", true), "Cloudflare accepted the message.");
  }
}
