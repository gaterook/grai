# Native SQL worker

This module builds a separate GPP/1 executable. It has its own Go module graph to keep SQL drivers out of the CLI. The release build uses the linker variable `main.enabledTypes` to register only the migrated dialects.

## Supported behavior

- SQLite opens an existing local database by absolute file path. The worker checks the real path, denies GRAI's private directory, uses a read-only file handle and rolls back every read. It advertises the original ten SQLite tool definitions. Changes require approval and run on a separate read-write handle. Rehearsals and multi-statement changes are restricted to verified transactional DML. SQLite's authorizer checks policy at compilation, and column metadata comes from the driver. Query activity, cancellation and recent timings are scoped to the client, connection version and selected database.
- PostgreSQL, MySQL and MariaDB use a single selected database, the default schema and request-scoped GPP credentials. Remote connections require TLS with hostname verification and system trust. Only loopback connections can explicitly disable TLS. A destination must be permitted by the core.
- In the remote database pilot the three supported tools are `sql_list_schemas`, `sql_describe_table` and `sql_query`. The worker advertises the original tool definitions from the SQL module in `tools.json`. It reports schema metadata for the active schema and column details for ordinary tables. SQLite also reports primary keys, indexes and foreign key references.
- Remote pilot queries use a restricted grammar. Examples include `SELECT 1 AS answer`, `SELECT COUNT(*) FROM notes`, and `SELECT id, body FROM notes WHERE id >= 10 ORDER BY id DESC LIMIT 5`. The worker rebuilds the statement using quoted identifiers and bound values. The core handles masking before rendering the results.
- Remote pilot connections still exclude writes, joins, views as query targets, index diagnostics, multiple selected databases, custom certificates, SSH tunnels and extra schema, table or function policies. Unsupported calls fail without retrying through JDBC.

## Verification

From this directory, run `CGO_ENABLED=0 go test ./...`, `go test -race ./...` and `go vet ./...`. Tests include a real SQLite database and a GPP subprocess. The native host test also builds a binary and runs it through the core's host manager.

Run `GRAI_SQL_TEST_DOCKER=1 go test -count=1 -run TestRemoteDatabases ./...` to exercise local PostgreSQL, MySQL and MariaDB containers. The test requires the locally cached images named in `remote_test.go`. It binds ephemeral ports to loopback, uses disposable credentials and removes the containers when done.
