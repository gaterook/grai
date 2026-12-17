package com.gaterook.connectors.cloudflare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import org.junit.jupiter.api.Test;

class PlatformToolsTest extends CloudflareTestBase {
  @Test
  void accountMetadataUsesFixedPathsAndOmitsCredentials() throws Exception {
    String accounts = "/accounts/" + ACCOUNT;
    cf.ok("GET", accounts + "/hyperdrive/configs",
        "[{\"id\":\"db\",\"name\":\"inventory\",\"origin\":{\"password\":\"secret-origin\"}}]");
    var hyper = read(call("cloudflare_hyperdrive", "{}"), cfg(""));
    assertThat(s(hyper).at("/items/0/name").asString()).isEqualTo("inventory");
    assertThat(hyper.toString()).doesNotContain("secret-origin");
    cf.ok("GET", accounts + "/workers/durable_objects/namespaces/" + RECORD + "/objects",
        "[{\"id\":\"object1\",\"hasStoredData\":true,\"value\":\"hidden-content\"}]");
    var objects = read(call("cloudflare_durable_objects", "{\"namespace\":\"" + RECORD + "\"}"), cfg(""));
    assertThat(s(objects).at("/items/0/id").asString()).isEqualTo("object1");
    assertThat(objects.toString()).doesNotContain("hidden-content");
    cf.ok("GET", accounts + "/queues", "[{\"queue_id\":\"" + RECORD + "\",\"queue_name\":\"events\"}]");
    assertThat(s(read(call("cloudflare_queues", "{}"), cfg(""))).at("/items/0/queue_name").asString()).isEqualTo("events");
  }

  @Test
  void queueSendChecksTheExactApprovedMessageAndQueue() throws Exception {
    String path = "/accounts/" + ACCOUNT + "/queues/" + RECORD + "/messages";
    var config = cfg("");
    var send = call("cloudflare_queue_send", "{\"queue\":\"" + RECORD + "\",\"message\":\"test message\"}");
    var prepared = prepare(send, config);
    assertThat(prepared.preview().text()).contains("test message", RECORD);
    var bypass = org.mockito.Mockito.spy(TestCtx.of().approved(prepared.preview().payload(), prepared.preparedState()));
    org.mockito.Mockito.doReturn(java.util.Optional.empty()).when(bypass).approvalId();
    assertThatThrownBy(() -> connector.execute(send, config, secrets, bypass)).hasMessageContaining("person");
    var changed = call("cloudflare_queue_send", "{\"queue\":\"" + RECORD + "\",\"message\":\"other\"}");
    assertThatThrownBy(() -> approve(changed, config, prepared)).isInstanceOf(ConnectorException.class);
    cf.ok("POST", path, "{}");
    assertThat(s(approve(send, config, prepared)).path("accepted").asBoolean()).isTrue();
  }

  @Test
  void selectedZoneExposesItsSettingAndRuleMetadata() throws Exception {
    cf.zones(ACCOUNT, ZONE, "example.com");
    var config = cfg("\"zones\":[\"example.com\"]");
    String base = "/zones/" + ZONE;
    cf.ok("GET", base + "/settings/ssl", "{\"id\":\"ssl\",\"value\":\"strict\"}");
    assertThat(s(read(call("cloudflare_zone_security", "{\"zone\":\"example.com\"}"), config))
        .at("/item/value").asString()).isEqualTo("strict");
    String waf = base + "/rulesets/phases/http_request_firewall_custom/entrypoint";
    cf.ok("GET", waf, """
        {"phase":"http_request_firewall_custom","rules":[{"id":"rule-1","action":"block","enabled":true,
        "expression":"confidential expression","action_parameters":{"headers":["confidential header"]}}]}
        """);
    var rules = s(read(call("cloudflare_zone_security", "{\"zone\":\"example.com\",\"view\":\"waf\"}"), config));
    assertThat(rules.at("/items/0/action").asString()).isEqualTo("block");
    assertThat(rules.toString()).doesNotContain("confidential");
  }

  @Test
  void unselectedZoneAndArbitrarySettingsAreDeniedBeforeIo() {
    var config = cfg("\"zones\":[\"example.com\"]");
    assertThat(classify(call("cloudflare_zone_security", "{\"zone\":\"other.test\",\"view\":\"waf\"}"), config).kind())
        .isEqualTo(Classification.Kind.DENY);
    assertThat(classify(call("cloudflare_zone_security", "{\"zone\":\"example.com\",\"setting\":\"custom_key\"}"), config).kind())
        .isEqualTo(Classification.Kind.DENY);
  }
}
