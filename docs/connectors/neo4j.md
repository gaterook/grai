# Neo4j

Cypher reads in read-only transactions, query plans, the graph's schema and its nodes and paths. Writes wait for approval.

## What you can ask

- “Which kinds of nodes and relationships are there?” Runs at once
- “How are these two accounts connected?” Runs at once
- “Add the relationship WORKS_AT between Ella and Acme.” Waits for you

## Connect

1. Ask your AI app: **“Connect Neo4j through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Neo4j**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Show the graph's schema `neo4j_schema`: Labels, relationship types, property keys, indexes and constraints of the connection's database; optionally which labels connect through which types.
- Run a Cypher read `neo4j_query`: One Cypher read with $parameters, run in a READ transaction after Neo4j's EXPLAIN calls it read only. Nodes, relationships, paths, temporal and spatial values come back as JSON.
- Explain a Cypher statement `neo4j_explain`: Neo4j's plan of one Cypher statement with $parameters, from EXPLAIN in a READ transaction: nothing runs, so a write's plan shows too. The operators with estimated rows, the indexes, labels and relationship types the plan uses, Neo4j's notifications and totals. profile runs a read that neo4j_query would run, with PROFILE in a READ transaction, and adds rows, db hits and page cache hits per operator; its rows are discarded.
- List executable procedures or functions `neo4j_list_routines`: List procedure names and modes, or function names and categories, visible to the current database user.

### Waits for you (Changes)

- Change the graph `neo4j_execute`: One Cypher write with $parameters. You approve the exact statement with Neo4j's plan of it; it runs once, in one transaction, and reports what it changed.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Authentication (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with (Required) | User and password | Choices: User and password, Bearer token (single sign-on) |
| Password (Secret) |  | Only if “Sign in with” is “User and password” |
| User |  | Use a user with the reader role wherever you can. Test connection shows its roles. Only if “Sign in with” is “User and password” |
| Bearer token (Secret) |  | An access token of the identity provider Neo4j trusts (OIDC). It expires: paste a new one when Test connection says so. Only if “Sign in with” is “Bearer token (single sign-on)” |

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Database | neo4j | Every call runs in this database. Not system. |
| Connection URI (Required) |  | neo4j+s:// for a cluster or Aura, bolt+s:// for one server, with the host and port (7687 by default). neo4j:// and bolt:// without TLS reach only this computer. Typed without a scheme, the one the server needs is added. |

Advanced (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Connect timeout | 5 s |  |
| Rows per query |  | Empty: the environment policy's row limit; with both, the lower applies. |
| Transaction timeout |  | Neo4j stops slower transactions. Empty: the environment policy's statement timeout; with both, the shorter applies. |
| CA certificate (PEM) |  | Only for a server whose certificate comes from a private CA, with neo4j+s:// or bolt+s://. GRAI still checks the host name. Empty: the system trust store. |

## Also works with

- **Neo4j AuraDB** With neo4j+s:// and the instance's credentials.
