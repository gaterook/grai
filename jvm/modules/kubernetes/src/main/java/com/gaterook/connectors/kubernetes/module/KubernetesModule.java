package com.gaterook.connectors.kubernetes.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.kubernetes.KubernetesConnector;
import java.util.List;

/** Kubernetes as a connector module. */
public final class KubernetesModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new KubernetesConnector());
  }
}
