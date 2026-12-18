package com.gaterook.connectors.search;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.Connector;
import java.net.URI;

// Use the search module's original test contexts. Cloud backends have explicit
// loopback-only test constructors for replacing their production endpoints.
public final class Reference {
  public static void main(String[] args) throws Exception {
    String type = args[0];
    URI endpoint = URI.create(args[4]);
    if (!"127.0.0.1".equals(endpoint.getHost())) {
      throw new IllegalArgumentException("A test endpoint must use loopback.");
    }
    Connector connector = switch (type) {
      case "qdrant" -> Connectors.qdrant();
      case "chroma" -> Connectors.chroma();
      case "milvus" -> Connectors.milvus();
      case "weaviate" -> Connectors.weaviate();
      case "typesense" -> Connectors.typesense();
      case "meilisearch" -> Connectors.meilisearch();
      case "pinecone" -> new VectorConnector(new PineconeBackend(endpoint));
      case "algolia" -> new SearchConnector(new AlgoliaBackend(endpoint));
      case "azure-ai-search" -> new SearchConnector(new AzureSearchBackend(endpoint));
      default -> throw new IllegalArgumentException("Unexpected connector.");
    };
    var config = TestCtx.config(type, args[1]);
    var call = TestCtx.call(args[2], args[3]);
    var check = connector.classify(call, config, TestCtx.policy(type));
    if (!check.kind().name().equals(args[5])) {
      throw new AssertionError(check);
    }
    if (check.kind() == Classification.Kind.DENY) {
      return;
    }
    var secrets = new TestSecrets();
    for (var field : new String[] {"/apiKey", "/auth/apiKey", "/auth/token", "/auth/password"}) {
      secrets.with(field, "token-secret");
    }
    var ctx = TestCtx.of();
    if (check.kind() == Classification.Kind.MUTATION) {
      var prepared = connector.prepare(call, config, secrets, ctx);
      if (prepared.preview() == null) {
        throw new AssertionError(prepared.message());
      }
      ctx = ctx.approved(prepared.preview().payload());
    }
    System.out.print(connector.execute(call, config, secrets, ctx).structuredContent());
  }
}
