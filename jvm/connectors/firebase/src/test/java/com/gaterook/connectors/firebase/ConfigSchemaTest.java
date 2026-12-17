package com.gaterook.connectors.firebase;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.support.SchemaResources;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** The connection forms and tool schemas: valid JSON Schema 2020-12, and what they accept is what the code accepts. */
class ConfigSchemaTest {

  private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
  private static final SchemaResources FIRESTORE = SchemaResources.of(FirestoreConnector.class, "firestore");
  private static final SchemaResources RTDB = SchemaResources.of(RtdbConnector.class, "firebase-rtdb");

  @Test
  void everySchemaIsValidJsonSchema2020() {
    Schema meta = REGISTRY.getSchema(SchemaLocation.of("https://json-schema.org/draft/2020-12/schema"));
    Map<String, JsonNode> schemas = new LinkedHashMap<>();
    for (String name : List.of("config", "firestore_list_collections.input", "firestore_get_document.input",
        "firestore_query.input", "firestore_count.input", "firestore_count.output", "firestore_write.input",
        "firestore_batch_write.input")) {
      schemas.put("firestore " + name, FIRESTORE.load(name));
    }
    for (String name : List.of("config", "rtdb_get.input", "rtdb_write.input")) {
      schemas.put("firebase-rtdb " + name, RTDB.load(name));
    }
    schemas.forEach((name, schema) -> {
      assertThat(meta.validate(schema)).as(name).isEmpty();
      Schema compiled = REGISTRY.getSchema(SchemaLocation.of("urn:firebase:test:" + name.replace(' ', ':')), schema);
      compiled.initializeValidators();
    });
  }

  /** What the core checks a call against before the connector sees it: the calls of before still pass, new ones too. */
  @Test
  void theToolSchemasTakeTheCallsOfBeforeAndTheNewOnes() {
    String batch = "{\"connection\": \"c\", \"writes\": [%s]}";
    StringBuilder hundred = new StringBuilder();
    for (int i = 0; i < 101; i++) {
      hundred.append(i == 0 ? "" : ", ").append("{\"operation\": \"delete\", \"document\": \"o/d-").append(i)
          .append("\"}");
    }
    String hundredAndOne = hundred.toString();
    String justHundred = hundredAndOne.substring(0, hundredAndOne.lastIndexOf(", {"));
    Map<String, List<String>> valid = Map.of(
        "firestore firestore_write.input", List.of(
            "{\"connection\": \"c\", \"operation\": \"create\", \"document\": \"users/a\", \"fields\": {\"a\": 1}, "
                + "\"note\": \"n\"}",
            "{\"connection\": \"c\", \"operation\": \"update\", \"document\": \"users/a\", \"fields\": {\"a\": 1}}",
            "{\"connection\": \"c\", \"operation\": \"delete\", \"document\": \"users/a\"}",
            "{\"connection\": \"c\", \"operation\": \"set\", \"document\": \"users/a\", \"fields\": {}}",
            "{\"connection\": \"c\", \"operation\": \"set\", \"document\": \"users/a\", \"merge\": true, \"fields\": "
                + "{\"a\": 1}}"),
        "firestore firestore_batch_write.input", List.of(
            batch.formatted("{\"operation\": \"set\", \"document\": \"users/a\", \"merge\": true, \"fields\": {}}"),
            batch.formatted(justHundred),
            "{\"connection\": \"c\", \"writes\": [{\"operation\": \"create\", \"document\": \"users/a\"}], \"note\": "
                + "\"n\"}"),
        "firestore firestore_count.input", List.of("{\"connection\": \"c\", \"collection\": \"orders\"}",
            "{\"connection\": \"c\", \"collectionGroup\": \"orders\", \"where\": [{\"field\": \"a\", \"op\": \"==\", "
                + "\"value\": 1}], \"aggregations\": [{\"op\": \"count\", \"upTo\": 1}, {\"op\": \"sum\", "
                + "\"field\": \"total\", \"alias\": \"revenue\"}, {\"op\": \"avg\", \"field\": \"total\"}]}"),
        "firebase-rtdb rtdb_write.input", List.of(
            "{\"connection\": \"c\", \"operation\": \"set\", \"path\": \"/a\", \"value\": 1, \"note\": \"n\"}",
            "{\"connection\": \"c\", \"operation\": \"update\", \"path\": \"/\", \"value\": {\"a/b\": null}}",
            "{\"connection\": \"c\", \"operation\": \"delete\", \"path\": \"/a\"}",
            "{\"connection\": \"c\", \"operation\": \"push\", \"path\": \"/messages\", \"value\": {\"t\": \"hi\"}}"));
    Map<String, List<String>> invalid = Map.of(
        "firestore firestore_write.input", List.of(
            "{\"connection\": \"c\", \"operation\": \"upsert\", \"document\": \"users/a\"}",
            "{\"connection\": \"c\", \"operation\": \"set\", \"document\": \"users/a\", \"merge\": \"yes\"}",
            "{\"connection\": \"c\", \"operation\": \"set\", \"document\": \"users/a\", \"writes\": []}"),
        "firestore firestore_batch_write.input", List.of(batch.formatted(""), batch.formatted(hundredAndOne),
            batch.formatted("{\"operation\": \"set\", \"document\": \"users/a\", \"note\": \"n\"}"),
            batch.formatted("{\"operation\": \"upsert\", \"document\": \"users/a\"}"),
            batch.formatted("{\"document\": \"users/a\"}")),
        "firestore firestore_count.input", List.of(
            "{\"connection\": \"c\", \"collection\": \"o\", \"aggregations\": [{\"op\": \"max\", \"field\": \"a\"}]}",
            "{\"connection\": \"c\", \"collection\": \"o\", \"aggregations\": [{\"op\": \"count\", \"upTo\": 0}]}",
            "{\"connection\": \"c\", \"collection\": \"o\", \"aggregations\": [{\"op\": \"count\", \"alias\": "
                + "\"a.b\"}]}",
            "{\"connection\": \"c\", \"collection\": \"o\", \"aggregations\": []}",
            "{\"connection\": \"c\", \"collection\": \"o\", \"limit\": 5}"),
        "firebase-rtdb rtdb_write.input", List.of(
            "{\"connection\": \"c\", \"operation\": \"post\", \"path\": \"/messages\", \"value\": 1}",
            "{\"connection\": \"c\", \"operation\": \"push\", \"path\": \"\", \"value\": 1}"));
    valid.forEach((name, calls) -> {
      Schema schema = schema(name);
      for (String call : calls) {
        assertThat(schema.validate(TestCtx.JSON.readTree(call))).as(name + " " + call).isEmpty();
      }
    });
    invalid.forEach((name, calls) -> {
      Schema schema = schema(name);
      for (String call : calls) {
        assertThat(schema.validate(TestCtx.JSON.readTree(call))).as(name + " " + call).isNotEmpty();
      }
    });
  }

  private static Schema schema(String name) {
    String[] parts = name.split(" ");
    return REGISTRY.getSchema((parts[0].equals("firestore") ? FIRESTORE : RTDB).load(parts[1]));
  }

  @Test
  void theDatabaseUrlPatternAcceptsWhatTheConnectionAccepts() {
    Schema config = REGISTRY.getSchema(RTDB.load("config"));
    for (String url : List.of("https://acme-default-rtdb.firebaseio.com", "https://acme.firebaseio.com/",
        "https://acme-eu.europe-west1.firebasedatabase.app", "http://acme.firebaseio.com", "https://acme.web.app",
        "https://acme.firebaseapp.com", "https://a.b.firebaseio.com", "https://acme.firebaseio.com/users",
        "https://acme.firebaseio.com:443", "https://acme.firebasedatabase.app", "https://firebaseio.com")) {
      boolean schema = config.validate(TestCtx.JSON.readTree("{\"databaseUrl\": \"" + url + "\", \"credentials\": "
          + "{\"source\": \"adc\"}}")).isEmpty();
      boolean code = RtdbSettings.database(url) != null && !url.contains(":443");
      assertThat(schema).as(url).isEqualTo(code);
    }
    assertThat(config.validate(TestCtx.JSON.readTree("{\"databaseUrl\": \"https://acme.firebaseio.com\", "
        + "\"credentials\": {\"source\": \"adc\", \"quotaProject\": \"x\"}}"))).as("no billed project for a database")
        .isNotEmpty();
    assertThat(config.validate(TestCtx.JSON.readTree("{\"databaseUrl\": \"https://acme.firebaseio.com\", "
        + "\"credentials\": {\"source\": \"serviceAccountKey\"}}"))).as("a key needs its secret").isNotEmpty();
    for (String path : List.of("users", "public-*", "a?")) {
      assertThat(config.validate(TestCtx.JSON.readTree("{\"databaseUrl\": \"https://acme.firebaseio.com\", "
          + "\"paths\": [\"" + path + "\"], \"credentials\": {\"source\": \"adc\"}}"))).as(path).isEmpty();
    }
    for (String path : List.of("users/alice", "a.b", "$x", "a#", "a[0]", "%2e")) {
      assertThat(config.validate(TestCtx.JSON.readTree("{\"databaseUrl\": \"https://acme.firebaseio.com\", "
          + "\"paths\": [\"" + path + "\"], \"credentials\": {\"source\": \"adc\"}}"))).as(path).isNotEmpty();
    }
  }

  @Test
  void theCollectionsAndTheProjectAreWhatFirestoreNames() {
    Schema config = REGISTRY.getSchema(FIRESTORE.load("config"));
    for (String entry : List.of("orders", "audit-*", "/orders", "users/*/orders", "tenants/acme/**")) {
      assertThat(config.validate(firestore("acme-stage", entry))).as(entry).isEmpty();
    }
    for (String entry : List.of("users//orders", "users/", "a#b", "a%2Fb", "a\\\\b", "/")) {
      assertThat(config.validate(firestore("acme-stage", entry))).as(entry).isNotEmpty();
    }
    for (String project : List.of("ACME", "a", "acme_stage", "-acme")) {
      assertThat(config.validate(firestore(project, "orders"))).as(project).isNotEmpty();
    }
    ObjectNode named = (ObjectNode) firestore("acme-stage", "orders");
    named.put("database", "audit-db");
    assertThat(config.validate(named)).isEmpty();
    named.put("database", "Audit");
    assertThat(config.validate(named)).isNotEmpty();
  }

  @Test
  void theEmulatorIsOnlyForDevAndOnlyThePersonSetsIt() {
    Map<String, JsonNode> emulators = Map.of(
        "Firestore emulator", FIRESTORE.load("config").at("/properties/advanced/properties/emulator"),
        "Realtime Database emulator", RTDB.load("config").at("/properties/advanced/properties/emulator"));
    emulators.forEach((title, emulator) -> {
      assertThat(emulator.path("title").asString()).isEqualTo(title);
      assertThat(emulator.path("x-person-only").asBoolean()).as(title).isTrue();
      assertThat(emulator.path("x-forbidden-env").toString()).as(title).isEqualTo("[\"stage\",\"prod\"]");
      assertThat(emulator.has("default")).as(title + ": no value is allowed on stage or prod").isFalse();
      assertThat(emulator.path("description").asString()).as(title).startsWith("Dev connections only: the " + title)
          .contains("instead of Google", "admin token", "Only you set it: an AI import can't.");
    });
    assertThat(FIRESTORE.load("config").at("/properties/advanced/x-collapsed").asBoolean()).isTrue();
    assertThat(RTDB.load("config").at("/properties/advanced/x-collapsed").asBoolean()).isTrue();
  }

  @Test
  void theEmulatorPatternAcceptsWhatTheConnectionAccepts() {
    Schema firestore = REGISTRY.getSchema(FIRESTORE.load("config"));
    Schema rtdb = REGISTRY.getSchema(RTDB.load("config"));
    for (String emulator : List.of("http://localhost:8080", "http://localhost:8080/", "https://localhost:9000",
        "http://127.0.0.1:1", "http://127.0.0.1:65535", "http://[::1]:8080", "http://localhost", "http://localhost:0",
        "http://localhost:65536", "http://localhost:99999", "http://127.0.0.2:8080", "http://10.0.0.5:8080",
        "http://localhost.:8080", "http://firebase-emulator:8080", "http://localhost:8080/x", "http://localhost:8080?x",
        "http://localhost:8080?ns=acme", "http://user@localhost:8080", "ftp://localhost:8080", "localhost:8080",
        "https://firestore.googleapis.com", "https://acme-default-rtdb.firebaseio.com")) {
      ObjectNode advanced = TestCtx.JSON.createObjectNode();
      advanced.putObject("advanced").put("emulator", emulator);
      ObjectNode fs = (ObjectNode) firestore("demo-acme", "orders");
      fs.setAll(advanced);
      ObjectNode db = (ObjectNode) TestCtx.JSON.readTree("{\"databaseUrl\": \"https://demo-acme-default-rtdb"
          + ".firebaseio.com\", \"credentials\": {\"source\": \"adc\"}}");
      db.setAll(advanced);
      for (Emulator.Kind kind : Emulator.Kind.values()) {
        boolean schema = (kind == Emulator.Kind.FIRESTORE ? firestore.validate(fs) : rtdb.validate(db)).isEmpty();
        boolean code;
        try {
          code = Emulator.parse(emulator, Env.DEV, kind) != null;
        } catch (ConnectorException e) {
          code = false;
        }
        assertThat(schema).as(kind + " " + emulator).isEqualTo(code);
      }
    }
  }

  @Test
  void theSmokeConnectionsAreValidConnections() throws Exception {
    JsonNode smoke;
    try (InputStream in = getClass().getClassLoader().getResourceAsStream("META-INF/mcp-gateway/smoke/firebase.json")) {
      smoke = TestCtx.JSON.readTree(in);
    }
    for (JsonNode touch : smoke.path("touches")) {
      String type = touch.at("/connection/type").asString();
      Schema config = REGISTRY.getSchema((type.equals("firestore") ? FIRESTORE : RTDB).load("config"));
      assertThat(config.validate(touch.at("/connection/config"))).as(touch.path("name").asString()).isEmpty();
    }
  }

  private static JsonNode firestore(String project, String collection) {
    return TestCtx.JSON.readTree("{\"project\": \"" + project + "\", \"collections\": [\"" + collection + "\"], "
        + "\"credentials\": {\"source\": \"adc\"}}");
  }
}
