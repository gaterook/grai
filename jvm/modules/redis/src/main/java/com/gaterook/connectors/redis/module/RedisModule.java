package com.gaterook.connectors.redis.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.redis.RedisConnector;
import java.util.List;

/** Redis as a connector module. */
public final class RedisModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new RedisConnector());
  }
}
