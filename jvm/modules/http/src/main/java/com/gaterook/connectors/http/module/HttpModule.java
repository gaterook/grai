package com.gaterook.connectors.http.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.http.HttpConnector;
import java.util.List;

/** HTTP API, OpenAPI and GraphQL as a connector module. */
public final class HttpModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new HttpConnector());
  }
}
