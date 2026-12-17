package com.gaterook.connectors.azure.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.azure.AzureConnector;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.cosmosdb.CosmosDbConnector;
import java.time.Clock;
import java.util.List;

/** Azure and Azure Cosmos DB as a connector module. */
public final class AzureModule implements ConnectorModule {

  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new AzureConnector(cloud), new CosmosDbConnector(false));
  }

  @Override
  public void close() {
    cloud.close();
  }
}
