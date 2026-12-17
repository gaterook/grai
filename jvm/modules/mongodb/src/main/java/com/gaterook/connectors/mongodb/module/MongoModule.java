package com.gaterook.connectors.mongodb.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.mongodb.MongoConnector;
import java.util.List;

/** MongoDB as a connector module. */
public final class MongoModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new MongoConnector());
  }
}
