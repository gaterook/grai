package com.grai;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.grai.Model.Description;
import com.grai.Model.Snapshot;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class QuerySearchTest {
    private static Snapshot graph;

    @BeforeAll static void prepare() throws Exception {
        graph = QueriesTest.snapshot("v1", List.of(
                QueriesTest.source("a/Other.java", """
                        class Other {
                            void unreserve() {}
                            void reserveSlow() {}
                        }
                        """),
                QueriesTest.source("z/Basket.java", """
                        class Basket {
                            void buy() {}
                            void reserveFast() {}
                            Basket addOrder() { return this; }
                            void checkout() { addOrder().addOrder(); }
                        }
                        """)));
        String id = id("Basket#buy()");
        var summary = new Description(id, "proof", "Validates available stock.", "local", "codex", Map.of());
        graph = new Snapshot(graph.id(), graph.hashes(), graph.analysis(), Map.of(id, summary));
    }

    private static String id(String name) {
        return graph.analysis().symbols().stream().filter(s -> s.signature().equals(name)).findFirst().orElseThrow().id();
    }

    private static JsonArray search(String query, String kind, List<String> hits) throws IOException {
        var args = new JsonObject();
        args.addProperty("query", query);
        args.add("kinds", new JsonArray());
        args.getAsJsonArray("kinds").add(kind);
        return new Queries(graph, null, null, (q, limit) -> hits).run("search", args).getAsJsonArray("results");
    }

    @Test void sameLexicalTierUsesBm25AndPrefixBeatsSubstring() throws Exception {
        var hits = List.of(id("Other#unreserve()"), id("Basket#reserveFast()"), id("Other#reserveSlow()"));
        var rows = search("reserve", "method", hits);
        assertEquals("Basket#reserveFast()", rows.get(0).getAsJsonObject().get("symbol").getAsString());
        assertEquals("Other#reserveSlow()", rows.get(1).getAsJsonObject().get("symbol").getAsString());
        assertEquals("Other#unreserve()", rows.get(2).getAsJsonObject().get("symbol").getAsString());
    }

    @Test void findsQualifiedTermsAndDescriptionsWithoutFullText() throws Exception {
        assertArrayEquals(new String[]{"HTTP", "Client", "sha", "256", "Hash", "v", "2", "Api"},
                QuerySearch.SEPARATOR.split("HTTPClient_sha256Hash_v2Api"));
        for (String query : List.of("Basket buy", "stock available", "buy stock")) {
            var first = search(query, "method", List.of()).get(0).getAsJsonObject();
            assertEquals("Basket#buy()", first.get("symbol").getAsString());
            assertEquals(query.equals("Basket buy") ? "signature_parts" : "derived_summary",
                    first.get("basis").getAsString());
        }
        var first = search("aO", "method", List.of()).get(0).getAsJsonObject();
        assertEquals("Basket#addOrder()", first.get("symbol").getAsString());
    }

    @Test void chainedCallsHaveDistinctSearchIdentities() throws Exception {
        var rows = search("addOrder", "call", List.of());
        assertEquals(2, rows.size());
        assertNotEquals(rows.get(0).getAsJsonObject().get("id"), rows.get(1).getAsJsonObject().get("id"));
    }

    @Test void shortTermsMatchWholeIdentifierParts() throws Exception {
        assertTrue(QuerySearch.Parts.of("getUserId").has("userid"));
        assertTrue(QuerySearch.Parts.of("reserveItems").has("reserve"));
        assertTrue(QuerySearch.Parts.of("ids").has("id"));
        assertTrue(QuerySearch.Parts.of("user_id").has("id"));
        assertTrue(QuerySearch.Parts.of("FileIO").has("io"));
        assertFalse(QuerySearch.Parts.of("validate").has("id"));
        assertFalse(QuerySearch.Parts.of("FileConfiguration").has("io"));
        var parts = QueriesTest.snapshot("parts", List.of(
                QueriesTest.source("src/User.java", "class User { long id; long getId() { return id; } }"),
                QueriesTest.source("src/UserValidator.java", "class UserValidator { boolean validate() { return true; } }"),
                QueriesTest.source("src/FileIO.java", "class FileIO { void read() {} }"),
                QueriesTest.source("src/FileConfiguration.java", "class FileConfiguration {}")));
        var queries = new Queries(parts, null, null, (q, limit) -> List.of());
        var user = names(queries, "user id", "type", "method", "field");
        assertEquals(List.of("User#id", "User#getId()"), user);
        var id = names(queries, "id", "method");
        assertTrue(id.contains("User#getId()") && id.stream().noneMatch(s -> s.contains("validate")), id::toString);
        assertEquals(List.of("FileIO"), names(queries, "file io", "type"));
    }

    private static List<String> names(Queries queries, String query, String... kinds) throws IOException {
        var args = new JsonObject();
        args.addProperty("query", query);
        args.add("kinds", new JsonArray());
        for (String kind : kinds) args.getAsJsonArray("kinds").add(kind);
        return queries.run("search", args).getAsJsonArray("results").asList().stream()
                .map(row -> row.getAsJsonObject().get("symbol").getAsString()).toList();
    }
}
