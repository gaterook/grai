package com.gaterook.connectors.search.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.search.Connectors;
import java.time.Clock;
import java.util.List;

/** Vector databases and search engines as a connector module. */
public final class SearchModule implements ConnectorModule {

  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        Connectors.pinecone(),
        Connectors.qdrant(),
        Connectors.milvus(),
        Connectors.weaviate(),
        Connectors.chroma(),
        Connectors.algolia(),
        Connectors.meilisearch(),
        Connectors.typesense(),
        Connectors.azureAiSearch(cloud));
  }

  @Override
  public void close() {
    cloud.close();
  }
}
