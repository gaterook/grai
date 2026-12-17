package com.gaterook.connectors.cloudflare;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * Every change takes the agent's note for the approver, which the core shows as unverified: its schema declares it, and
 * a call with a note classifies, prepares and runs exactly as the same call without one. The note never reaches the
 * request, the approved payload or the comparison before sending.
 */
class ChangeNoteTest extends CloudflareTestBase {

  static final String NOTE = "Customers see stale prices after the 14:00 import (ticket OPS-4711).";
  private static final String NOTE_SCHEMA = "{\"type\":\"string\",\"maxLength\":500,\"description\":\"Why you need "
      + "this change. Shown to the approver as unverified.\"}";
  private static final String W = "/accounts/" + ACCOUNT + "/workers/scripts/api";
  private static final String PAGES = "/accounts/" + ACCOUNT + "/pages/projects/site";
  private static final String V1 = "bcf48806-b317-4351-9ee7-36e7d557d4de";
  private static final String DEPLOYMENT = "0f5bd2bd-7d6d-4a31-8d43-2b2ca6c2e6e1";
  private static final String LIVE = "1f5bd2bd-7d6d-4a31-8d43-2b2ca6c2e6e1";

  /** One call of every change; {@link #routes} gives the fake what each reads and sends. */
  static final Map<String, String> CALLS = new LinkedHashMap<>();

  static {
    CALLS.put(CloudflareTools.QUEUE_SEND, "{\"queue\":\"" + RECORD + "\",\"message\":\"test message\"}");
    CALLS.put(CloudflareTools.DNS_CHANGE, "{\"zone\":\"example.com\",\"action\":\"update\",\"record\":\"" + RECORD
        + "\",\"ttl\":600}");
    CALLS.put(CloudflareTools.CACHE_PURGE, "{\"zone\":\"example.com\",\"hosts\":[\"www.example.com\"]}");
    CALLS.put(CloudflareTools.WORKERS_DEPLOY, "{\"script\":\"api\",\"versions\":[{\"version\":\"" + V1
        + "\",\"percentage\":100}],\"message\":\"Roll back\"}");
    CALLS.put(CloudflareTools.PAGES_DEPLOYMENT, "{\"project\":\"site\",\"deployment\":\"" + DEPLOYMENT
        + "\",\"action\":\"rollback\"}");
    CALLS.put(CloudflareTools.KV_CHANGE, "{\"action\":\"put\",\"namespace\":\"" + RECORD + "\",\"key\":\"greeting\","
        + "\"value\":\"hello\"}");
    CALLS.put(CloudflareTools.D1_EXECUTE, "{\"database\":\"" + D1Test.DB + "\",\"sql\":\"UPDATE users SET plan = ? "
        + "WHERE id = ?\",\"params\":[\"pro\",7]}");
  }

  @BeforeEach
  void routes() {
    cf.zones(ACCOUNT, ZONE, "example.com");
    cf.ok("POST", "/accounts/" + ACCOUNT + "/queues/" + RECORD + "/messages", "{}");
    String record = "{\"id\":\"" + RECORD + "\",\"type\":\"A\",\"name\":\"www.example.com\",\"content\":"
        + "\"192.0.2.10\",\"ttl\":1,\"modified_on\":\"2026-11-10T08:00:00Z\"}";
    cf.ok("GET", "/zones/" + ZONE + "/dns_records/" + RECORD, record);
    cf.ok("PATCH", "/zones/" + ZONE + "/dns_records/" + RECORD, record.replace("\"ttl\":1", "\"ttl\":600"));
    cf.ok("POST", "/zones/" + ZONE + "/purge_cache", "{\"id\":\"9a7806061c88ada191ed06f989cc3dac\"}");
    cf.ok("GET", W + "/deployments", "{\"deployments\":[{\"id\":\"d1\",\"versions\":[{\"version_id\":\"" + DEPLOYMENT
        + "\",\"percentage\":100}]}]}");
    cf.ok("GET", W + "/versions/" + V1, "{\"id\":\"" + V1 + "\",\"number\":11}");
    cf.ok("POST", W + "/deployments", "{\"id\":\"d2\"}");
    cf.ok("GET", PAGES, "{\"name\":\"site\",\"canonical_deployment\":{\"id\":\"" + LIVE + "\",\"environment\":"
        + "\"production\"}}");
    cf.ok("GET", PAGES + "/deployments/" + DEPLOYMENT, "{\"id\":\"" + DEPLOYMENT + "\",\"environment\":"
        + "\"production\",\"latest_stage\":{\"name\":\"deploy\",\"status\":\"success\"}}");
    cf.ok("POST", PAGES + "/deployments/" + DEPLOYMENT + "/rollback", "{\"id\":\"" + DEPLOYMENT + "\"}");
    String kv = "/accounts/" + ACCOUNT + "/storage/kv/namespaces/" + RECORD;
    cf.kvNamespace(ACCOUNT, RECORD, "CACHE", true);
    cf.ok("GET", kv + "/keys", "[]");
    cf.fail("GET", kv + "/values/greeting", 404, 10009, "get: 'key not found'");
    cf.ok("PUT", kv + "/values/greeting", "{}");
    cf.d1Database(ACCOUNT, D1Test.DB, "app");
    cf.ok("POST", D1Test.D1 + "/" + D1Test.DB + "/query", "[{\"results\":[],\"meta\":{\"changes\":1},\"success\":"
        + "true}]");
  }

  @Test
  void everyChangeDeclaresTheNoteAndNoReadDoes() {
    List<String> changes = new ArrayList<>();
    for (ToolDefinition t : connector.manifest().tools()) {
      if (t.mutating()) {
        changes.add(t.name());
        assertThat(t.inputSchema().at("/properties/note")).as(t.name()).isEqualTo(json(NOTE_SCHEMA));
        assertThat(t.inputSchema().path("required").toString()).as(t.name()).doesNotContain("note");
      } else {
        assertThat(t.inputSchema().at("/properties/note").isMissingNode()).as(t.name()).isTrue();
      }
    }
    assertThat(changes).containsExactlyInAnyOrderElementsOf(CloudflareTools.CHANGES);
    assertThat(CALLS.keySet()).as("a call of every change in this test").containsExactlyInAnyOrderElementsOf(
        CloudflareTools.CHANGES);
  }

  @Test
  void aNoteChangesNothingButWhatTheApproverReads() throws Exception {
    for (Map.Entry<String, String> e : CALLS.entrySet()) {
      String tool = e.getKey();
      ToolCall plain = call(tool, e.getValue());
      ObjectNode withNote = json(e.getValue()).put("note", NOTE);
      ToolCall noted = new ToolCall("tc_cloudflare_test", tool, "cf-dev", withNote, null);

      Classification a = classify(plain, cfg(null));
      Classification b = classify(noted, cfg(null));
      assertThat(b.kind()).as(tool + ": " + b.reason()).isEqualTo(Classification.Kind.MUTATION);
      assertThat(b.reason()).as(tool).isEqualTo(a.reason());
      assertThat(b.facts()).as(tool).isEqualTo(a.facts());

      PreparedAction p = prepare(plain, cfg(null));
      PreparedAction q = prepare(noted, cfg(null));
      assertThat(q.outcome()).as(tool + ": " + q.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
      assertThat(q.preview().text()).as(tool).isEqualTo(p.preview().text()).doesNotContain(NOTE);
      assertThat(q.preview().payload()).as(tool).isEqualTo(p.preview().payload());
      assertThat(q.preview().toString()).as(tool).doesNotContain(NOTE);
      assertThat(q.preparedState()).as(tool).isEqualTo(p.preparedState());
      assertThat(connector.describeAction(noted, cfg(null)).toString()).as(tool).doesNotContain(NOTE);

      // The call with its note runs on the approval of the same call without one: no comparison sees the note.
      int before = cf.changes().size();
      ToolResult r = approve(noted, cfg(null), p);
      assertThat(r.isError()).as(tool).isFalse();
      assertThat(cf.changes()).as(tool).hasSize(before + 1);
      RecordedRequest sent = cf.changes().getLast();
      assertThat(sent.getUrl() + " " + (sent.getBody() == null ? "" : sent.getBody().utf8())).as(tool)
          .doesNotContain(NOTE);
    }
  }

  @Test
  void aNoteIsShortTextAndReadsTakeNone() {
    for (String bad : List.of("42", "\"" + "x".repeat(501) + "\"", "\"a bell \\u0007\"")) {
      Classification c = classify(call(CloudflareTools.CACHE_PURGE, "{\"zone\":\"example.com\",\"everything\":true,"
          + "\"note\":" + bad + "}"), cfg(null));
      assertThat(c.ruleId()).as(bad).isEqualTo("dev.cloudflare.bad_input");
    }
    assertThat(classify(call(CloudflareTools.CACHE_PURGE, "{\"zone\":\"example.com\",\"everything\":true,\"note\":"
        + "\"" + "x".repeat(500) + "\"}"), cfg(null)).kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(classify(call(CloudflareTools.ZONES, "{\"note\":\"why\"}"), cfg(null)).ruleId())
        .isEqualTo("dev.cloudflare.bad_input");
    assertThat(cf.requests).isEmpty();
  }
}
