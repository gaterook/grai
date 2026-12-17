package com.gaterook.connectors.aws.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.athena.AthenaConnector;
import com.gaterook.connectors.aws.AwsConnector;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudEndpoints;
import com.gaterook.connectors.dynamodb.DynamoDbConnector;
import com.gaterook.connectors.redshift.RedshiftConnector;
import com.gaterook.connectors.s3.S3Connector;
import java.time.Clock;
import java.util.List;

/** AWS, S3, DynamoDB, Redshift and Athena as a connector module. */
public final class AwsModule implements ConnectorModule {

  private final CloudCredentials cloud = new CloudCredentials(CloudEndpoints.PRODUCTION, Clock.systemUTC());

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        new AwsConnector(cloud),
        new S3Connector(cloud),
        new DynamoDbConnector(cloud),
        new RedshiftConnector(cloud),
        new AthenaConnector(cloud));
  }

  @Override
  public void close() {
    cloud.close();
  }
}
