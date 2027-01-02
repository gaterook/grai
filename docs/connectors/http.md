# HTTP API

One base URL with an allowlist. GET reads, and GraphQL queries on the paths you declare; every other request waits for approval.

## What you can ask

- “What does our API return for order 48213?” Runs at once
- “Which fields does the GraphQL type Order have?” Runs at once
- “Create a test order through the API.” Waits for you

## Allow the address first

GRAI calls only addresses that are allowed when it starts, and the connection can only narrow them. Without this list every call is refused. In production the address has to start with https.

```
export GRAI_HTTP_ALLOWED_BASE_URLS='{"dev":["https://api.example.com/v1"]}'
grai stop
grai ui
```

Set the variable for your whole account to keep it, because an AI app can start GRAI too. On Windows you do that in the system settings.

## Connect

1. Ask your AI app: **“Connect HTTP API through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **HTTP API**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- HTTP GET `http_get`: GET or HEAD on the allowed paths of the API. GraphQL to a GraphQL path the connection declares goes through http_graphql.
- GraphQL query `http_graphql`: Runs one GraphQL query, introspection included, on a GraphQL path the connection declares, as a read without approval: the status, data and errors. Mutations go through http_graphql_mutation.
- GraphQL schema `http_graphql_schema`: Summarizes the schema of a GraphQL path the connection declares, by introspection: the query and mutation root fields with their arguments and the names of all types, or one type in full with type. A read without approval.

### Waits for you (Changes)

- HTTP request `http_request`: POST, PUT, PATCH or DELETE on the allowed paths. You approve the exact request. On a GraphQL path the connection declares, http_graphql reads queries without approval.
- GraphQL mutation `http_graphql_mutation`: Runs one GraphQL mutation on a GraphQL path the connection declares. You approve the exact request: the operation, the document and the variables. Sent once, never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Allowed paths | /** | Globs under the base path: /invoices/**, /refunds/* |
| Base URLs (Required) |  | Requests must start with one of these, path included: https://billing.stage.acme.dev/v1. |
| Default headers |  | Not secret, e.g. Accept: application/json |
| GraphQL paths |  | GraphQL endpoints such as /graphql: a query that http_graphql POSTs here runs as a read without approval, a mutation asks a person first. Globs like allowedPaths, and within them. Only you set it: an AI import can't. |
| GET paths that change state |  | GET requests here change state: http_get refuses them, every other tool asks a person first. Globs like allowedPaths. |
| More secret headers |  |  |

Credentials (17)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication (Required) | Bearer token | Choices: None, Bearer token, API key in a header, API key in the query (not on prod), User and password, OAuth client credentials, AWS Signature Version 4 |
| Token (Secret) |  | Only if “Authentication” is “Bearer token” |
| API key (Secret) |  | Only if “Authentication” is “API key in a header”, or if “Authentication” is “API key in the query (not on prod)” |
| Header name | X-API-Key | The header the API reads the key from, such as X-API-Key or api-key. Only if “Authentication” is “API key in a header” |
| Query parameter name | api_key | The query parameter the API reads the key from, such as api_key or key. Only if “Authentication” is “API key in the query (not on prod)” |
| Password (Secret) |  | Only if “Authentication” is “User and password” |
| User |  | Empty sends only the password. Only if “Authentication” is “User and password” |
| Client ID |  | Only if “Authentication” is “OAuth client credentials” |
| Client secret (Secret) |  | Only if “Authentication” is “OAuth client credentials” |
| HTTPS resource origin |  | The exact HTTPS origin allowed to receive these credentials, for example https://api.example.com. Only if “Authentication” is “OAuth client credentials”, or if “Authentication” is “AWS Signature Version 4” |
| OAuth scopes |  | Only if “Authentication” is “OAuth client credentials” |
| HTTPS token URL |  | Only if “Authentication” is “OAuth client credentials” |
| AWS access key ID |  | Only if “Authentication” is “AWS Signature Version 4” |
| AWS signing region |  | Only if “Authentication” is “AWS Signature Version 4” |
| AWS secret access key (Secret) |  | Only if “Authentication” is “AWS Signature Version 4” |
| AWS signing service |  | Only if “Authentication” is “AWS Signature Version 4” |
| AWS session token (optional) (Secret) |  | Only if “Authentication” is “AWS Signature Version 4” |

TLS (3)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificates |  | PEM of an internal CA or of one trusted certificate. Filled by Test connection after you trust it. |
| Minimum TLS version | TLSv1.2 | Choices: TLSv1.2, TLSv1.3 |
| Certificate pins |  |  |

Advanced (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Allow plain HTTP | Off | http:// only for private addresses that you allowed |
| Connect timeout | 5 s |  |
| Follow redirects | off | same-origin: a read follows up to 3 redirects on the same host, each under the base URL and the allowed paths. Never on prod. Choices: off, same-origin |
| Concurrent calls | 4 |  |
| Test request: Method | GET | Choices: GET, HEAD |
| Test request: Path | / | Under the first base URL. A path that needs the credentials shows that they work. |
