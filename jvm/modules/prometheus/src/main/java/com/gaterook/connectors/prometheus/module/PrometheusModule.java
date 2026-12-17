package com.gaterook.connectors.prometheus.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.prometheus.AlertmanagerConnector;
import com.gaterook.connectors.prometheus.PrometheusConnector;
import java.time.Clock;
import java.util.List;

/** Prometheus and Alertmanager as a connector module. */
public final class PrometheusModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    Clock clock = Clock.systemUTC();
    return List.of(new PrometheusConnector(clock), new AlertmanagerConnector(clock));
  }
}
