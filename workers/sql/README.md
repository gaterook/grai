# Native SQL worker

This module builds a separate GPP/1 executable. It has its own Go module graph to keep SQL drivers out of the CLI. The release build uses the linker variable `main.enabledTypes` to register only the migrated dialects.

## Supported behavior

- SQLite opens an existing local database by absolute file path. The worker checks the real path, denies GRAI's private directory, uses a read-only file handle and rolls back every read. It advertises the original ten SQLite tool definitions. Changes require approval and run on a separate read-write handle. Rehearsals and multi-statement changes are restricted to verified transactional DML. SQLite's authorizer checks policy at compilation, and column metadata comes from the driver. Query activity, cancellation and recent timings are scoped to the client, connection version and selected database.
- PostgreSQL uses pgx and parses statements with go-pgquery before checking tables, function calls, writable CTEs, DDL and approval requirements. The worker runs all ten SQL tools, including JSON plans with execution statistics and object descriptions. Query results retain source columns across aliases. Multiple selected databases require an explicit choice on each tool call.
- Remote connections use scoped credentials, pinned target addresses, custom CA or system trust, and optional SSH direct-tcpip channels. Explicit plaintext requires loopback or an SSH tunnel. Built-in SSH authentication supports passwords, private keys and signed certificates. Docker mode resolves a running container on the specified local bridge through the verified SSH connection. It accepts the CLI, non-interactive sudo and a loopback Docker API proxy. Legacy SSH algorithms require explicit opt-in.
- MySQL and MariaDB share the ten SQL tools and use go-sql-driver/mysql with TiDB’s standalone SQL parser. Transactional batches require a verified InnoDB table, metadata locks, explicit trigger visibility, and no triggers. MySQL and MariaDB expose different plan formats and catalog objects. The driver uses server-side parameter binding.
- A call reads at most 65 MiB from a database server, counted below TLS and renewed after each result row, so a row as large as MySQL's default packet still fits. A connection test, which runs before anyone approves the server, reads at most 8 MiB, several times the largest answer a real server gives it. PostgreSQL messages have the same limits, and a server that floods ParameterStatus messages is refused. Text cells, plans and catalog listings are measured before they are copied, decoded or kept, and connection test answers before they are kept. The worker checks the values read by its own queries (the connection test, the session check before each call, the catalog, index statistics, Oracle plans and the checks before an approved batch) itself rather than through database/sql conversions, whose errors copy the value and the column name. For PostgreSQL, pgx's database/sql adapter still decodes each value by the type the server gives its column before the worker sees it, so the worker refuses an integer, float, boolean, date, timestamp or MAC address longer than any real one, and a numeric value in binary form, before pgx parses it, and measures column names before it scans a row. For MySQL, go-sql-driver parses the integer and float columns of an answer to a statement without values before the worker sees them. A query keeps the rows read before an oversized row and marks its result truncated. A connection test, or a query without such rows, fails with a message that names the limit, and an approved change with an oversized RETURNING row rolls back. The worker sets a 1 GiB soft memory limit unless GOMEMLIMIT is set.
- Unsupported SQL, connection parameters and permissions fail closed. The worker does not retry through JDBC. Saved SQL templates are outside the current Go core call path.

## Verification

From this directory, run `CGO_ENABLED=0 go test ./...`, `go test -race ./...` and `go vet ./...`. Tests include a real SQLite database and a GPP subprocess. The native host test also builds a binary and runs it through the core's host manager.

Run `GRAI_SQL_TEST_DOCKER=1 go test -count=1 -run TestRemoteDatabases ./...` to exercise local PostgreSQL, MySQL and MariaDB containers. The test requires the locally cached images named in `remote_test.go`. It binds ephemeral ports to loopback, uses disposable credentials and removes the containers when done.

## SQL Server build

Build the separate SQL Server executable from this directory with `CGO_ENABLED=0 go build -tags sqlserver .`. It uses the Microsoft driver, the Bytebase T-SQL grammar, and the published SQL Server definitions. SQL Server has no server-enforced read-only transaction flag. Use a SELECT-only login for read-only access. The worker parses the complete batch, rejects unknown functions, external sources and dynamic execution, and rolls reads back.

Run `go test -race -tags sqlserver ./...` for the classification corpus and all ten operations through GPP with offline database fixtures. To also exercise a disposable loopback SQL Server, set GRAI_SQLSERVER_TEST_PORT and GRAI_SQLSERVER_TEST_PASSWORD for an instance whose license was accepted by its administrator. The test creates a temporary database and drops it at the end.

## Oracle build

Build the separate Oracle executable with `CGO_ENABLED=0 go build -tags oracle .`. It uses go-ora and the Bytebase PL/SQL grammar. The connector accepts one analyzed SQL statement per call and blocks anonymous PL/SQL, database links and stored functions. It starts read-only transactions explicitly and rejects SYS logins. EXPLAIN PLAN uses a generated statement ID and rolls back plan table changes.

Run `GRAI_SQL_TEST_DOCKER=1 CGO_ENABLED=0 go test -tags oracle ./...` for all ten tools against a disposable Oracle Free container. The fixture requires the cached image digest in oracle_test.go.
