package com.gaterook.connectors.cloudflare;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import mockwebserver3.RecordedRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cloudflare_kv_change}: the exact form a put sends, what the key holds now (never the value of a key named like
 * a credential), and a change that runs only as approved, and only while the key is as the approval showed it.
 */
class KvChangeTest extends CloudflareTestBase {

  private static final String NS = "/accounts/" + ACCOUNT + "/storage/kv/namespaces/" + RECORD;
  private static final String VALUE = NS + "/values/flags%2Fcheckout";
  private static final String CURRENT = "{\"enabled\":false,\"webhook_secret\":\"whsec_1\"}";

  /** What the fake holds for the key: its value ({@code null}: no key), expiration and entry in the key list. */
  private final AtomicReference<String> value = new AtomicReference<>(CURRENT);
  private final AtomicReference<String> expires = new AtomicReference<>("1893456000");
  private final AtomicReference<String> listed = new AtomicReference<>("[{\"name\":\"flags/checkout\","
      + "\"expiration\":1893456000,\"metadata\":{\"owner\":\"growth\"}},{\"name\":\"flags/checkout-v2\"}]");

  @BeforeEach
  void namespace() {
    cf.kvNamespace(ACCOUNT, RECORD, "CACHE", true);
    cf.on("GET", NS + "/keys", r -> FakeCloudflare.envelope(200, listed.get(), "{\"count\":2,\"cursor\":\"\"}"));
    cf.on("GET", VALUE, r -> value.get() == null ? FakeCloudflare.error(404, 10009, "get: 'key not found'")
        : expires.get() == null ? FakeCloudflare.raw("application/octet-stream", value.get().getBytes(UTF_8))
        : FakeCloudflare.raw("application/octet-stream", value.get().getBytes(UTF_8), "expiration", expires.get()));
  }

  private static ToolCall put(String rest) {
    return call(CloudflareTools.KV_CHANGE, "{\"action\":\"put\",\"namespace\":\"CACHE\",\"key\":\"flags/checkout\","
        + rest + "}");
  }

  @Test
  void aPutShowsTheExactFormAndWhatTheKeyHoldsNow() throws Exception {
    ToolCall call = put("\"value\":\"{\\\"enabled\\\":true}\",\"expirationTtl\":3600,\"metadata\":{\"owner\":"
        + "\"growth\",\"ticket\":\"OPS-1\"}");
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.outcome()).as(p.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ActionPreview preview = p.preview();
    String meta = "{\"owner\":\"growth\",\"ticket\":\"OPS-1\"}";
    String boundary = KvChange.boundary("{\"enabled\":true}", meta);
    String form = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"value\"\r\n\r\n{\"enabled\":true}\r\n"
        + "--" + boundary + "\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n" + meta + "\r\n"
        + "--" + boundary + "--\r\n";
    assertThat(boundary).matches("gaterook-[0-9a-f]{32}");
    assertThat(preview.kind()).isEqualTo(ActionPreview.Kind.HTTP);
    assertThat(preview.text()).isEqualTo("PUT " + cf.base() + VALUE + "?expiration_ttl=3600\n"
        + "Authorization: Bearer ‹masked›\nContent-Type: multipart/form-data; boundary=" + boundary + "\n\n" + form);
    assertThat(preview.summary()).isEqualTo("Write KV key flags/checkout in CACHE (" + RECORD + ")");
    assertThat(preview.fields()).extracting(ActionPreview.Field::value).contains("CACHE (" + RECORD + ")",
        "flags/checkout");
    assertThat(preview.impact()).extracting(ActionPreview.Field::label).containsExactly("Now", "Value now",
        "Metadata now", "After");
    assertThat(preview.impact().get(0).value()).isEqualTo("exists · " + CURRENT.length() + " bytes · expires "
        + "2030-01-01T00:00:00Z");
    assertThat(preview.impact().get(1).value()).contains("\"webhook_secret\":\"‹masked›\"").doesNotContain("whsec_1");
    assertThat(preview.impact().get(2).value()).isEqualTo("{\"owner\":\"growth\"}");
    assertThat(preview.impact().get(3).value()).isEqualTo("16 bytes of text · expires 3600 s after the write · "
        + "metadata " + meta);
    assertThat(preview.warnings()).containsExactly("Replaces the value of flags/checkout.");
    assertThat(preview.auditFacets()).containsEntry("cloudflare.namespace", "CACHE")
        .containsEntry("cloudflare.action", "kv.put").containsEntry("cloudflare.account", ACCOUNT);
    assertThat(preview.payload().path("method").asString()).isEqualTo("PUT");
    assertThat(preview.payload().path("contentType").asString()).isEqualTo("multipart/form-data; boundary="
        + boundary);
    assertThat(preview.payload().path("body").asString()).isEqualTo(form);
    assertThat(preview.toString()).doesNotContain(FakeCloudflare.TOKEN, "whsec_1");
    JsonNode state = p.preparedState();
    assertThat(state.path("exists").asBoolean()).isTrue();
    assertThat(state.path("expiration").asString()).isEqualTo("1893456000");
    assertThat(state.path("value").asString()).isEqualTo(KvChange.sha256(CURRENT.getBytes(UTF_8)));
    assertThat(state.path("metadata").asString()).isEqualTo(KvChange.hash(json("{\"owner\":\"growth\"}")));
    assertThat(cf.sent("GET", NS + "/keys").getFirst().getUrl().queryParameter("prefix")).isEqualTo("flags/checkout");
    assertThat(cf.changes()).as("nothing changed before the approval").isEmpty();

    cf.ok("PUT", VALUE, "{}");
    ToolResult r = approve(call, cfg(null), p);
    RecordedRequest sent = cf.sent("PUT", VALUE).getFirst();
    assertThat(sent.getUrl().queryParameter("expiration_ttl")).isEqualTo("3600");
    assertThat(sent.getHeaders().get("Content-Type")).isEqualTo("multipart/form-data; boundary=" + boundary);
    assertThat(sent.getBody().utf8()).isEqualTo(form);
    assertThat(s(r).path("view").asString()).isEqualTo("kv.put");
    assertThat(s(r).at("/item/bytes").asInt()).isEqualTo(16);
    assertThat(s(r).at("/item/expirationTtl").asInt()).isEqualTo(3600);
    assertThat(s(r).path("notes").toString()).contains("eventually consistent");
  }

  @Test
  void aKeyThatChangedAfterTheApprovalIsNotWritten() throws Exception {
    ToolCall call = put("\"value\":\"on\"");
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.preview().warnings()).containsExactly("Replaces the value of flags/checkout, and removes its "
        + "metadata and its expiration, so it no longer expires.");
    assertThat(p.preview().text()).startsWith("PUT " + cf.base() + VALUE + "\n");

    value.set("{\"enabled\":true}");
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOf(ConnectorException.class)
        .hasMessageContaining("changed after the approval (its value changed)");
    value.set(CURRENT);
    listed.set("[{\"name\":\"flags/checkout\",\"expiration\":1893456000,\"metadata\":{\"owner\":\"billing\"}}]");
    assertThatThrownBy(() -> approve(call, cfg(null), p)).hasMessageContaining("(its metadata changed)");
    listed.set("[{\"name\":\"flags/checkout\",\"expiration\":1893456000,\"metadata\":{\"owner\":\"growth\"}}]");
    expires.set("1893459600");
    assertThatThrownBy(() -> approve(call, cfg(null), p)).hasMessageContaining("(its expiration changed)");
    value.set(null);
    assertThatThrownBy(() -> approve(call, cfg(null), p)).hasMessageContaining("(it was deleted)");
    assertThat(cf.changes()).isEmpty();

    value.set(CURRENT);
    expires.set("1893456000");
    cf.ok("PUT", VALUE, "{}");
    approve(call, cfg(null), p);
    assertThat(cf.sent("PUT", VALUE).getFirst().getBody().utf8()).contains("name=\"value\"\r\n\r\non\r\n")
        .doesNotContain("metadata");
  }

  @Test
  void theValueOfAKeyNamedLikeACredentialIsNeverRead() throws Exception {
    listed.set("[{\"name\":\"stripe_api_key\",\"metadata\":{\"rotated\":\"2026-11-01\"}}]");
    ToolCall call = call(CloudflareTools.KV_CHANGE, "{\"action\":\"put\",\"namespace\":\"" + RECORD + "\",\"key\":"
        + "\"stripe_api_key\",\"value\":\"sk_test_replacement\"}");
    PreparedAction p = prepare(call, cfg(null));
    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().impact().get(0).value()).isEqualTo("exists · value not read: the key is named like a "
        + "credential · doesn't expire");
    assertThat(p.preview().impact()).extracting(ActionPreview.Field::label).doesNotContain("Value now");
    assertThat(p.preview().warnings()).contains("stripe_api_key is named like a credential: GateRook doesn't read or "
        + "show its current value.");
    assertThat(p.preparedState().path("read").asBoolean()).isFalse();
    assertThat(p.preparedState().path("value").isNull()).isTrue();

    cf.ok("PUT", NS + "/values/stripe_api_key", "{}");
    listed.set("[{\"name\":\"stripe_api_key\",\"metadata\":{\"rotated\":\"2026-11-20\"}}]");
    assertThatThrownBy(() -> approve(call, cfg(null), p)).hasMessageContaining("(its metadata changed)");
    listed.set("[{\"name\":\"stripe_api_key\",\"metadata\":{\"rotated\":\"2026-11-01\"}}]");
    approve(call, cfg(null), p);
    assertThat(cf.sent("PUT", NS + "/values/stripe_api_key")).hasSize(1);
    assertThat(cf.requests).as("the value is never requested").noneMatch(r -> r.getMethod().equals("GET")
        && r.getUrl().encodedPath().contains("/values/"));
  }

  @Test
  void aDeleteSendsNoBodyAndNothingToChangeNeedsNoApproval() throws Exception {
    ToolCall delete = call(CloudflareTools.KV_CHANGE, "{\"action\":\"delete\",\"namespace\":\"CACHE\",\"key\":"
        + "\"flags/checkout\"}");
    PreparedAction p = prepare(delete, cfg(null));
    assertThat(p.preview().text()).isEqualTo("DELETE " + cf.base() + VALUE + "\nAuthorization: Bearer ‹masked›\n");
    assertThat(p.preview().impact().getLast().value()).isEqualTo("deleted");
    assertThat(p.preview().warnings()).containsExactly("Deletes flags/checkout: Workers that read it get null.");
    cf.ok("DELETE", VALUE, "{}");
    approve(delete, cfg(null), p);
    RecordedRequest sent = cf.sent("DELETE", VALUE).getFirst();
    assertThat(sent.getBody() == null || sent.getBody().size() == 0).isTrue();

    value.set(null);
    listed.set("[]");
    PreparedAction gone = prepare(delete, cfg(null));
    assertThat(gone.outcome()).isEqualTo(PreparedAction.Outcome.NO_CHANGE);
    assertThat(gone.message()).contains("doesn't exist in namespace CACHE");

    value.set("on");
    expires.set(null);
    listed.set("[{\"name\":\"flags/checkout\"}]");
    PreparedAction same = prepare(put("\"value\":\"on\""), cfg(null));
    assertThat(same.outcome()).isEqualTo(PreparedAction.Outcome.NO_CHANGE);
    assertThat(same.message()).contains("already holds this value");
    assertThat(prepare(put("\"value\":\"on\",\"expirationTtl\":600"), cfg(null)).outcome())
        .as("an expiration is a change").isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(cf.sent("DELETE", VALUE)).hasSize(1);
  }

  @Test
  void aNamespaceThatKeepsEncodedKeysTakesOnlyPlainOnes() throws Exception {
    String legacy = "/accounts/" + ACCOUNT + "/storage/kv/namespaces/" + ZONE2;
    cf.ok("GET", legacy, "{\"id\":\"" + ZONE2 + "\",\"title\":\"LEGACY\",\"supports_url_encoding\":false}");
    cf.ok("GET", legacy + "/keys", "[]");
    cf.fail("GET", legacy + "/values/plain-key_1.v2", 404, 10009, "get: 'key not found'");
    PreparedAction encoded = prepare(call(CloudflareTools.KV_CHANGE, "{\"action\":\"put\",\"namespace\":\"" + ZONE2
        + "\",\"key\":\"a/b\",\"value\":\"x\"}"), cfg(null));
    assertThat(encoded.outcome()).isEqualTo(PreparedAction.Outcome.REJECT);
    assertThat(encoded.message()).contains("doesn't URL-decode keys in its URLs");
    PreparedAction plain = prepare(call(CloudflareTools.KV_CHANGE, "{\"action\":\"put\",\"namespace\":\"" + ZONE2
        + "\",\"key\":\"plain-key_1.v2\",\"value\":\"x\"}"), cfg(null));
    assertThat(plain.outcome()).as(plain.message()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(plain.preview().impact().getFirst().value()).isEqualTo("doesn't exist");

    cf.ok("GET", legacy, "{\"id\":\"" + ZONE2 + "\",\"title\":\"LEGACY\"}");
    assertThat(prepare(call(CloudflareTools.KV_CHANGE, "{\"action\":\"delete\",\"namespace\":\"" + ZONE2
        + "\",\"key\":\"a:b\"}"), cfg(null)).message()).contains("Cloudflare doesn't say whether");
    assertThat(cf.changes()).isEmpty();
  }

  @Test
  void aValueFitsTheFixedCapAndTheCallsRequestSize() {
    String big = "x".repeat(KvChange.MAX_VALUE + 1);
    Classification tooBig = classify(put("\"value\":\"" + big + "\""), cfg(null));
    assertThat(tooBig.ruleId()).isEqualTo("dev.cloudflare.bad_input");
    assertThat(tooBig.reason()).contains("writes at most 65536 here");
    Limits small = new Limits(1_000, 1_000, 512 * 1024, 1_024, 256 * 1024, 64 * 1024, 8 * 1024,
        Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);
    Classification overRequest = connector.classify(put("\"value\":\"" + "x".repeat(2_000) + "\""), cfg(null),
        new PolicyView(Env.DEV, "dev.cloudflare", JsonNodeFactory.instance.objectNode(), small));
    assertThat(overRequest.reason()).contains("writes at most 1024 here");
    assertThat(classify(put("\"value\":\"" + "x".repeat(KvChange.MAX_VALUE) + "\""), cfg(null)).kind())
        .isEqualTo(Classification.Kind.MUTATION);
    ObjectNode heavy = JsonNodeFactory.instance.objectNode();
    heavy.put("notes", "n".repeat(1_100));
    Classification metadata = classify(put("\"value\":\"x\",\"metadata\":" + heavy), cfg(null));
    assertThat(metadata.reason()).contains("KV keeps at most 1024");
    assertThat(cf.requests).isEmpty();
  }

  @Test
  void aChangeRunsOnlyAsApprovedAndALostAnswerIsAnUnknownOutcome() throws Exception {
    ToolCall call = put("\"value\":\"on\"");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of()))
        .hasMessageContaining("runs only after a person approved it");
    PreparedAction p = prepare(call, cfg(null));
    ObjectNode tampered = (ObjectNode) p.preview().payload().deepCopy();
    tampered.put("body", tampered.path("body").asString().replace("\r\non\r\n", "\r\noff\r\n"));
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of().approved(tampered,
        p.preparedState()))).hasMessageContaining("doesn't match the request that was approved");
    assertThatThrownBy(() -> connector.execute(put("\"value\":\"off\""), cfg(null), secrets, TestCtx.of()
        .approved(p.preview().payload(), p.preparedState())))
        .hasMessageContaining("doesn't match the request that was approved");
    assertThatThrownBy(() -> connector.execute(call, cfg(null), secrets, TestCtx.of().approved(p.preview()
        .payload(), null))).hasMessageContaining("no record of what this change was approved against");
    assertThat(cf.changes()).isEmpty();

    cf.on("PUT", VALUE, r -> new mockwebserver3.MockResponse.Builder()
        .onResponseStart(mockwebserver3.SocketEffect.ShutdownConnection.INSTANCE).build());
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN))
        .hasMessageContaining("may have been applied");
    cf.fail("PUT", VALUE, 503, 10001, "service unavailable");
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN))
        .hasMessageContaining("failed (503)").hasMessageContaining("may have been applied");
    cf.fail("PUT", VALUE, 403, 10000, "Authentication error");
    assertThatThrownBy(() -> approve(call, cfg(null), p))
        .hasMessageContaining("Workers KV Storage · Read, or Edit to write or delete values");
    assertThat(cf.sent("PUT", VALUE)).as("each approved call sent once, never retried").hasSize(3);
  }
}
