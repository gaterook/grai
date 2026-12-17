-- The disposable ClickHouse that ClickHouseServerIT runs against (docs/clickhouse.md, "Verify"). Run it as an
-- administrator, with clickhouse client --multiquery < server-it.sql and that user's credentials.
-- Every login has the password of TestCalls.PASSWORD.
CREATE DATABASE analytics;
CREATE TABLE analytics.events (id UInt64, value String) ENGINE = MergeTree ORDER BY id;

-- The test login: it changes rows of analytics. Like every login here, it has no grant on system tables.
CREATE USER gw_reader IDENTIFIED BY 'cnry-clickhouse-pass-7e2a41';
GRANT SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON analytics.* TO gw_reader;

-- Readers as docs/clickhouse.md advises: SELECT without readonly, and readonly = 1 that lets the connector set the
-- four settings every read carries and the one a cancellation adds. A profile with readonly = 2 refuses the readonly=1
-- of every read.
CREATE USER gw_select IDENTIFIED BY 'cnry-clickhouse-pass-7e2a41';
CREATE USER gw_readonly IDENTIFIED BY 'cnry-clickhouse-pass-7e2a41' SETTINGS readonly = 1,
  allow_ddl CHANGEABLE_IN_READONLY, max_execution_time CHANGEABLE_IN_READONLY,
  max_result_rows CHANGEABLE_IN_READONLY, result_overflow_mode CHANGEABLE_IN_READONLY,
  replace_running_query CHANGEABLE_IN_READONLY;
CREATE USER gw_readonly2 IDENTIFIED BY 'cnry-clickhouse-pass-7e2a41' SETTINGS readonly = 2;
GRANT SELECT ON analytics.* TO gw_select, gw_readonly, gw_readonly2;
