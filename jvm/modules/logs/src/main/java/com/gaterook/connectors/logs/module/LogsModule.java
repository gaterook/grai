package com.gaterook.connectors.logs.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.logs.BackendConnector;
import com.gaterook.connectors.logs.LogsConnector;
import java.time.Clock;
import java.util.List;

/** Shared and dedicated log backend connectors as a connector module. */
public final class LogsModule implements ConnectorModule {

  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        new LogsConnector(cloud),
        new BackendConnector("gcp-logging", cloud),
        new BackendConnector("loki", cloud),
        new BackendConnector("cloudwatch", cloud),
        new BackendConnector("opensearch", cloud),
        new BackendConnector("elasticsearch", cloud),
        new BackendConnector("azure-monitor", cloud));
  }

  @Override
  public void close() {
    cloud.close();
  }
}
