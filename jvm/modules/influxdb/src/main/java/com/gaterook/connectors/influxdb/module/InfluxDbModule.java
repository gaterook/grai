package com.gaterook.connectors.influxdb.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.influxdb.InfluxDbConnector;
import java.util.List;

/** InfluxDB as a connector module. */
public final class InfluxDbModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new InfluxDbConnector());
  }
}
