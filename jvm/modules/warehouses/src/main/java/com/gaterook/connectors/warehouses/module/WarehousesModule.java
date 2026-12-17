package com.gaterook.connectors.warehouses.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.cloudflare.CloudflareConnector;
import com.gaterook.connectors.databricks.DatabricksConnector;
import com.gaterook.connectors.snowflake.SnowflakeConnector;
import com.gaterook.connectors.trino.TrinoConnector;
import java.util.List;

/** Snowflake, Databricks SQL, Trino and Cloudflare as a connector module. */
public final class WarehousesModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        new SnowflakeConnector(),
        new DatabricksConnector(),
        new TrinoConnector(),
        new CloudflareConnector());
  }
}
