# InfluxDB

Databases, measurements and SQL or InfluxQL reads of InfluxDB 3, 2.x and 1.x. Writes wait for approval.

## What you can ask

- “How did the temperature of machine 4 change today?” Runs at once
- “Which tags and fields does the measurement cpu have?” Runs at once
- “Write the missing reading of 10 o’clock.” Waits for you

## Connect

1. Ask your AI app: **“Connect InfluxDB through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **InfluxDB**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List InfluxDB databases `influxdb_list_databases`: Databases agents may use (buckets on InfluxDB 2.x).
- List measurements of a database `influxdb_list_measurements`: Measurements of one database (tables on InfluxDB 3). Pages with nextCursor.
- Describe a measurement `influxdb_describe`: Tags and fields with their types of one measurement.
- Run an InfluxDB query `influxdb_query`: One read: SQL on InfluxDB 3, or InfluxQL SELECT and SHOW. GRAI reads each statement first and runs only reads; the connection caps rows and size. Flux isn't supported.

### Waits for you (Changes)

- Create an InfluxDB database `influxdb_create_database`: Create one permitted database or bucket with the default retention. Requires approval by default.
- Delete matching points `influxdb_delete`: Delete from one measurement in a fixed time range with optional exact tag matches on InfluxDB 1.x or 2.x. Requires approval by default.
- Write points `influxdb_write`: Line protocol for one database. You approve the exact points; a point with the same measurement, tags and timestamp as an existing one replaces its fields. Never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication (Required) | API token | InfluxDB 3 and 2.x sign in with a token, InfluxDB 1.x with a username and password. No authentication only for a server that checks none, never on prod. Choices: API token (InfluxDB 3 and 2.x), Username and password (InfluxDB 1.x), No authentication |
| API token (Secret) |  | Stored encrypted by GRAI. Prefer a token that may only read the databases agents use. Only if “Authentication” is “API token (InfluxDB 3 and 2.x)” |
| Password (Secret) |  | Stored encrypted by GRAI. Only if “Authentication” is “Username and password (InfluxDB 1.x)” |
| Username |  | Only if “Authentication” is “Username and password (InfluxDB 1.x)” |

Connection (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Databases |  | The databases agents may use (buckets on InfluxDB 2.x); * matches any characters, such as iot_*. Empty: every database the credentials may read. |
| Organization |  | InfluxDB 2.x only: the organization of the buckets. InfluxDB OSS needs it for writes; InfluxDB Cloud takes it from the token. |
| Server URL (Required) |  | The server's address with https:// and its port, optionally with a path prefix. Plain http:// only to this computer, or through an SSH tunnel to the SSH server's own computer. |
| Server (Required) | InfluxDB 3 Core or Enterprise | The API GRAI uses, set from the server's /ping once the form can reach it; Test connection checks it. InfluxDB Cloud Serverless and Cloud Dedicated answer SQL only over Arrow Flight: choose InfluxDB 2.x for their InfluxQL and write APIs. Choices: InfluxDB 3 Core or Enterprise, InfluxDB 2.x or InfluxDB Cloud, InfluxDB 1.x |

Advanced (4)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a server whose certificate comes from a private CA. |
| Response size | 1024 KB | The most data one answer carries; a longer answer is cut and says so. |
| Rows per query | 1000 | The most rows one read returns; the endpoint's row limit applies as well. |
| Points per write | 1000 | The most points one approved write holds. A write is also at most 1 MiB of line protocol. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **InfluxDB Cloud** InfluxDB Cloud with an API token.
