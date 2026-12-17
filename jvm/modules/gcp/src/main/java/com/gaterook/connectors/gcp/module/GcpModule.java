package com.gaterook.connectors.gcp.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.bigquery.BigQueryConnector;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.firebase.FirestoreConnector;
import com.gaterook.connectors.firebase.RtdbConnector;
import com.gaterook.connectors.gcp.GcpConnector;
import com.gaterook.connectors.spanner.SpannerConnector;
import java.time.Clock;
import java.util.List;

/** GCP, BigQuery, Spanner, Cloud Firestore and Firebase Realtime Database as a connector module. */
public final class GcpModule implements ConnectorModule {

  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        new GcpConnector(cloud),
        new BigQueryConnector(cloud),
        new SpannerConnector(cloud),
        new FirestoreConnector(cloud),
        new RtdbConnector(cloud));
  }

  @Override
  public void close() {
    cloud.close();
  }
}
