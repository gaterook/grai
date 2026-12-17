package com.gaterook.plugin.protocol.host;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.ResourceDescriptor;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.plugin.protocol.Gpp;
import com.gaterook.plugin.protocol.GppJson;
import com.gaterook.plugin.protocol.JsonRpcPeer;
import com.gaterook.plugin.protocol.Messages;
import com.gaterook.plugin.protocol.ModuleManifests;
import com.gaterook.plugin.protocol.PluginManifest;
import com.gaterook.plugin.protocol.RpcException;
import com.gaterook.plugin.protocol.SecretWire;
import com.gaterook.plugin.protocol.WireCodec;
import com.gaterook.plugin.protocol.testing.FakeHost;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Tests the extended GPP/1 connector methods: {@code connector/health}, {@code connector/discoverProjects},
 * {@code connector/browseFiles}, {@code connector/resources}, and {@code connector/readResource}.
 */
class ConnectorEndpointExtendedMethodsTest {

  private static final String GENERATION = "ext@1.0.0";
  private static final Limits LIMITS = new Limits(1000, 1000, 524_288, 1_048_576, 262_144, 65_536, 8192,
      Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(10), null);
  private static final Duration WAIT = Duration.ofSeconds(5);
  private static final ConnectionConfig CFG = new ConnectionConfig("c1", "prod-box", "ext", Env.DEV, 1,
      GppJson.object().put("host", "box.example.com"), Set.of("/token"), null);

  private FakeHost host;
  private JsonRpcPeer peer;

  @BeforeEach
  void start() throws Exception {
    host = FakeHost.startModules(load -> List.of(new ExtendedConnector()));
    peer = new JsonRpcPeer(host.stdout(), host.stdin(), new JsonRpcPeer.Handler() {
      @Override
      public Object handle(String method, JsonNode params, JsonRpcPeer.Incoming call) throws RpcException {
        if (Gpp.SECRETS_GET.equals(method)) {
          return SecretWire.text("tok-123".toCharArray(), "v1", null);
        }
        throw new RpcException(Gpp.METHOD_NOT_FOUND, "No method " + method);
      }

      @Override
      public void notification(String method, JsonNode params) {}
    }, JsonRpcPeer.Options.defaults().name("core")).start();
    peer.request(Gpp.PLUGIN_LOAD, new Messages.Load(GENERATION, 1, "/unused/ext.jar", "0".repeat(64), "/tmp/ext",
        new Messages.Sandbox(false, List.of(), List.of())).write()).get(WAIT);
  }

  @AfterEach
  void stop() {
    peer.close();
    host.close();
  }

  private Messages.Test testParams() {
    return new Messages.Test(GENERATION, "call-1", "ct_tok", CFG, 5_000, LIMITS, Messages.EgressGrant.NONE);
  }

  @Test
  void healthDiscoverProjectsBrowseFilesAndResourcesRoundTrip() throws Exception {
    HealthResult health = WireCodec.health(peer.request(Gpp.CONNECTOR_HEALTH, testParams().write()).get(WAIT));
    assertThat(health.state()).isEqualTo(HealthResult.State.HEALTHY);
    assertThat(health.latencyMs()).isEqualTo(17L);

    TestResult projects = WireCodec.test(
        peer.request(Gpp.CONNECTOR_DISCOVER_PROJECTS, testParams().write()).get(WAIT));
    assertThat(projects.ok()).isTrue();
    assertThat(projects.details().path("projects").get(0).asString()).isEqualTo("proj-alpha");
    assertThat(projects.details().path("projects").get(1).asString()).isEqualTo("proj-beta");

    TestResult files = WireCodec.test(
        peer.request(Gpp.CONNECTOR_BROWSE_FILES, new Messages.BrowseFiles(testParams(), "/var/log").write()).get(WAIT));
    assertThat(files.ok()).isTrue();
    assertThat(files.details().path("path").asString()).isEqualTo("/var/log");
    assertThat(files.details().path("entries").get(0).path("name").asString()).isEqualTo("app.log");

    JsonNode resNode = peer.request(Gpp.CONNECTOR_RESOURCES,
        new Messages.Resources(GENERATION, CFG).write()).get(WAIT);
    List<ResourceDescriptor> resources = WireCodec.resources(resNode.path("resources"));
    assertThat(resources).singleElement().satisfies(r -> {
      assertThat(r.uri()).isEqualTo("mcpgw://connections/prod-box/runbooks");
      assertThat(r.name()).isEqualTo("Runbooks");
      assertThat(r.mimeType()).isEqualTo("application/json");
    });

    ToolResult read = WireCodec.result(peer.request(Gpp.CONNECTOR_READ_RESOURCE,
        new Messages.ReadResource(testParams(), "mcpgw://connections/prod-box/runbooks").write()).get(WAIT));
    assertThat(read.structuredContent().path("count").asInt()).isEqualTo(2);

    assertThatThrownBy(() -> peer.request(Gpp.CONNECTOR_READ_RESOURCE,
        new Messages.ReadResource(testParams(), "mcpgw://connections/prod-box/missing").write()).get(WAIT))
        .isInstanceOfSatisfying(RpcException.class, e -> {
          assertThat(e.code()).isEqualTo(Gpp.CONNECTOR_ERROR);
          assertThat(e.data().path("kind").asString()).isEqualTo("BAD_INPUT");
        });
  }

  @Test
  void moduleManifestsRecordsExtendedCapabilities() throws Exception {
    ObjectNode descriptor = GppJson.object();
    descriptor.put("id", "ext");
    descriptor.put("version", "1.0.0");
    descriptor.put("name", "Extended");
    descriptor.put("moduleClass", "com.gaterook.connectors.ext.ExtModule");
    ObjectNode req = descriptor.putObject("requires");
    req.put("gateway", ">=2.1.0 & <3.0.0");
    req.put("connectorApi", ">=2.1.0 & <3.0.0");
    descriptor.putObject("access");
    ObjectNode written = ModuleManifests.write(descriptor, List.of(new ExtendedConnector()));
    PluginManifest parsed = PluginManifest.parse(written);
    assertThat(parsed.type("ext").orElseThrow().capabilities())
        .contains("health", "discoverProjects", "browseFiles", "resources");
  }

  private static final class ExtendedConnector implements Connector {
    private final ConnectorManifest manifest = ConnectorManifest.builder("ext", "1.0.0",
        ConnectorManifest.Kind.BUILT_IN).name("Ext").icon("terminal").group("Ops").description("Extended test")
        .configSchema(GppJson.MAPPER.readTree("{\"type\":\"object\",\"properties\":{\"host\":{\"type\":\"string\"}}}"))
        .tools(List.of(ToolDefinition.builder("ext_ping").title("Ping").description("Pings.")
            .inputSchema(GppJson.MAPPER.readTree(
                "{\"type\":\"object\",\"required\":[\"connection\"],\"properties\":{\"connection\":{\"type\":\"string\"}}}"))
            .build()))
        .build();

    @Override
    public ConnectorManifest manifest() {
      return manifest;
    }

    @Override
    public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
      return Classification.read();
    }

    @Override
    public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
      return ActionPreview.of(ActionPreview.Kind.TEXT, "text", "ping", cfg.name(), "ping");
    }

    @Override
    public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
      return TestResult.success(10, "1.0", "ok", null);
    }

    @Override
    public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
      return HealthResult.healthy(17);
    }

    @Override
    public TestResult discoverProjects(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
      ObjectNode details = GppJson.object();
      ArrayNode projects = details.putArray("projects");
      projects.add("proj-alpha").add("proj-beta");
      return TestResult.success(5, null, null, null).withDetails(details);
    }

    @Override
    public TestResult browseFiles(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String path) {
      ObjectNode details = GppJson.object();
      details.put("path", path);
      details.put("parent", "/var");
      details.put("truncated", false);
      details.putArray("entries").addObject().put("name", "app.log").put("type", "file");
      return TestResult.success(8, null, null, null).withDetails(details);
    }

    @Override
    public List<ResourceDescriptor> resources(ConnectionConfig cfg) {
      return List.of(new ResourceDescriptor(ResourceDescriptor.prefix(cfg.name()) + "runbooks", "Runbooks",
          "application/json", "Configured runbooks"));
    }

    @Override
    public ToolResult readResource(String uri, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
        throws ConnectorException {
      if (uri.endsWith("/runbooks")) {
        return ToolResult.json(GppJson.object().put("count", 2), "2 runbooks");
      }
      throw ConnectorException.badInput("No resource " + uri);
    }

    @Override
    public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
      return ToolResult.text("pong");
    }
  }
}
