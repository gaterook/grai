package com.gaterook.connectors.http;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Egress;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connector.api.ToolDefinition.Risk;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;
import tools.jackson.databind.node.ObjectNode;

/**
 * The tools of HTTP API (report 10 §3, kit endpoint-detail). A GET can have side effects and every request opens a
 * channel out, so all of them are open-world with CHANNEL egress. {@code http_get} reads, Read only by default;
 * {@code http_request} is MIXED: GET and HEAD classify as READ, yet its mode is always Approval.
 *
 * <p>The GraphQL tools work on the GraphQL paths a person declared ({@code graphqlPaths}): {@code http_graphql} and
 * {@code http_graphql_schema} POST a query, which GraphQL defines as a read, and are Read only on every environment;
 * {@code http_graphql_mutation} POSTs one mutation, which waits for a person on every environment.
 */
final class HttpTools {

  static final String GET = "http_get";
  static final String REQUEST = "http_request";
  static final String GRAPHQL = "http_graphql";
  static final String GRAPHQL_MUTATION = "http_graphql_mutation";
  static final String GRAPHQL_SCHEMA = "http_graphql_schema";

  private HttpTools() {}

  /** Whether a built-in tool is one of the GraphQL tools (a template's tool never is). */
  static boolean graphql(String tool) {
    return tool.equals(GRAPHQL) || tool.equals(GRAPHQL_MUTATION) || tool.equals(GRAPHQL_SCHEMA);
  }

  private static ObjectNode withChecks(SchemaResources schemas, String resource) {
    ObjectNode input = (ObjectNode) schemas.load(resource);
    ((ObjectNode) input.get("properties")).set("expect", schemas.load("response-checks"));
    return input;
  }

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        ToolDefinition.builder(GET)
            .title("HTTP GET")
            .description("GET or HEAD on the allowed paths of the API. GraphQL to a GraphQL path the connection "
                + "declares goes through http_graphql.")
            .inputSchema(withChecks(schemas, "http_get.input"))
            .outputSchema(schemas.load("http_get.output"))
            .annotations(new Annotations(true, false, true, true))
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .risk(new Risk(true, true, Egress.CHANNEL))
            .build(),
        ToolDefinition.builder(REQUEST)
            .title("HTTP request (needs approval)")
            .description("POST, PUT, PATCH or DELETE on the allowed paths. You approve the exact request. On a "
                + "GraphQL path the connection declares, http_graphql reads queries without approval.")
            .inputSchema(withChecks(schemas, "http_request.input"))
            .annotations(new Annotations(false, true, false, true))
            .nature(Nature.MIXED)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .risk(new Risk(true, true, Egress.CHANNEL))
            .build(),
        ToolDefinition.builder(GRAPHQL)
            .title("GraphQL query")
            .description("Runs one GraphQL query, introspection included, on a GraphQL path the connection declares, "
                + "as a read without approval: the status, data and errors. Mutations go through "
                + "http_graphql_mutation.")
            .inputSchema(withChecks(schemas, "http_graphql.input"))
            .outputSchema(schemas.load("http_graphql.output"))
            .annotations(new Annotations(true, false, true, true))
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .risk(new Risk(true, true, Egress.CHANNEL))
            .build(),
        ToolDefinition.builder(GRAPHQL_MUTATION)
            .title("GraphQL mutation (needs approval)")
            .description("Runs one GraphQL mutation on a GraphQL path the connection declares. You approve the exact "
                + "request: the operation, the document and the variables. Sent once, never retried.")
            .inputSchema(withChecks(schemas, "http_graphql_mutation.input"))
            .annotations(new Annotations(false, true, false, true))
            .nature(Nature.MUTATION)
            .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
            .resultShape(ResultShape.JSON)
            .risk(new Risk(true, true, Egress.CHANNEL))
            .build(),
        ToolDefinition.builder(GRAPHQL_SCHEMA)
            .title("GraphQL schema")
            .description("Summarizes the schema of a GraphQL path the connection declares, by introspection: the "
                + "query and mutation root fields with their arguments and the names of all types, or one type in "
                + "full with type. A read without approval.")
            .inputSchema(schemas.load("http_graphql_schema.input"))
            .outputSchema(schemas.load("http_graphql_schema.output"))
            .annotations(new Annotations(true, false, true, true))
            .nature(Nature.READ)
            .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
            .resultShape(ResultShape.JSON)
            .risk(new Risk(true, true, Egress.CHANNEL))
            .build());
  }
}
