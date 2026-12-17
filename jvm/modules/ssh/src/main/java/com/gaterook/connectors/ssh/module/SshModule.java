package com.gaterook.connectors.ssh.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.ssh.SshConnector;
import com.gaterook.connectors.ssh.SshLogsConnector;
import java.util.List;

/** SSH and SSH log files as a connector module. */
public final class SshModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(new SshConnector(), new SshLogsConnector());
  }
}
