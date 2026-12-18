# Native SQL worker pilot

This module builds a separate GPP/1 executable. It has its own Go module graph to keep SQL drivers out of the CLI. Only integration tests inject this worker. The release index always uses the complete JDBC implementation.

## Supported behavior

- SQLite opens an existing local database by absolute file path. The pilot checks the real path, denies GRAI's private directory, uses a read-only file handle, and rolls back every read.
- PostgreSQL, MySQL and MariaDB use a single selected database, the default schema and request-scoped GPP credentials. Remote connections require TLS with hostname verification and system trust. Only loopback connections can explicitly disable TLS. A destination must be permitted by the core.
- The three supported tools are `sql_list_schemas`, `sql_describe_table` and `sql_query`. The worker advertises the original tool definitions from the SQL module in `tools.json`. It reports schema metadata for the active schema and column details for ordinary tables. SQLite also reports primary keys, indexes and foreign key references.
- Queries use a restricted grammar. Examples include `SELECT 1 AS answer`, `SELECT COUNT(*) FROM notes`, and `SELECT id, body FROM notes WHERE id >= 10 ORDER BY id DESC LIMIT 5`. The worker rebuilds the statement using quoted identifiers and bound values. The core handles masking before rendering the results.
- Writes, templates, arbitrary SQL, joins, views as query targets, index diagnostics, multiple selected databases, custom certificates, SSH tunnels, and extra schema, table or function policies remain outside this pilot. Unsupported calls fail without retrying through JDBC.

## Verification

From this directory, run `CGO_ENABLED=0 go test ./...`, `go test -race ./...` and `go vet ./...`. Tests include a real SQLite database and a GPP subprocess. The native host test also builds a binary and runs it through the core's host manager.

Run `GRAI_SQL_TEST_DOCKER=1 go test -count=1 -run TestRemoteDatabases ./...` to exercise local PostgreSQL, MySQL and MariaDB containers. The test requires the locally cached images named in `remote_test.go`. It binds ephemeral ports to loopback, uses disposable credentials and removes the containers when done.
