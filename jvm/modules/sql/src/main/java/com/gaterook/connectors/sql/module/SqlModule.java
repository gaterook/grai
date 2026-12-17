package com.gaterook.connectors.sql.module;

import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorModule;
import com.gaterook.connector.api.ModuleContext;
import com.gaterook.connectors.sql.JdbcSqlConnector;
import com.gaterook.connectors.sql.MySqlDialect;
import com.gaterook.connectors.sql.PostgresDialect;
import com.gaterook.connectors.sql.SqliteDialect;
import java.util.List;

/** PostgreSQL, MySQL/MariaDB and SQLite as a standalone connector module. */
public final class SqlModule implements ConnectorModule {

  @Override
  public List<Connector> connectors(ModuleContext context) {
    return List.of(
        new JdbcSqlConnector(new PostgresDialect()),
        new JdbcSqlConnector(new MySqlDialect()),
        new JdbcSqlConnector(new SqliteDialect()));
  }
}
