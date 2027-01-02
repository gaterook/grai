# Milvus

Collections and entities of Milvus and Zilliz Cloud: filtered pages, vector and full-text search. Upserts, deletes and collection changes wait for approval.

## What you can ask

- “Which images are most similar to image 77?” Runs at once
- “Which fields does the collection photos have?” Runs at once
- “Create a small collection for my test.” Waits for you

## Connect

1. Ask your AI app: **“Connect Milvus through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Milvus**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List vector collections `vector_list_collections`: Collections agents may use (indexes on Pinecone, classes on Weaviate), with their dimension, metric and size where the store says them cheaply.
- Describe a vector collection `vector_describe_collection`: One collection: its vectors (dimension, metric, named vectors), its fields or indexed metadata, its namespaces or tenants, and how many records it holds.
- Get records `vector_get`: Records by id, or a page of the records a metadata filter matches (all of them without a filter). Vectors only when asked for.
- Search nearest records `vector_query`: The records nearest to a vector, to a stored record (id), or to a text where the store embeds or matches it itself. A metadata filter narrows them; topK caps them.

### Waits for you (Changes)

- Upsert records `vector_upsert`: Writes up to 100 records to one collection; a record with an existing id replaces it. You approve the exact records. Never retried.
- Delete records `vector_delete`: Deletes records of one collection: up to 1,000 by id, or every record a metadata filter matches. You approve the exact ids or filter, with how many records match where the store counts them; nothing else is deleted. Never retried.
- Create a vector collection `vector_create_collection`: Creates an empty collection (an index on Pinecone, a class on Weaviate) with a dimension and a metric, for a test or a new set of records. Pinecone needs cloud and region; Weaviate and Chroma take the dimension from the first records. You approve the exact request. Never retried.
- Delete a vector collection `vector_delete_collection`: Deletes one collection with every record it holds. You approve the exact request after seeing how many records go with it; this can't be undone. Never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication (Required) | API key or token | Zilliz Cloud signs in with an API key; Milvus with a user and password when its authorization is on. No authentication only for a server that checks none, never on prod. Choices: API key or token (Zilliz Cloud), Username and password, No authentication |
| API key or token (Secret) |  | Stored encrypted by GRAI. Prefer a key of a user whose role may only read. Only if “Authentication” is “API key or token (Zilliz Cloud)” |
| Password (Secret) |  | Stored encrypted by GRAI. Only if “Authentication” is “Username and password” |
| Username |  | A user whose role may only read the collections agents use, unless agents should write. Only if “Authentication” is “Username and password” |

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Collections |  | The collections agents may use; * matches any characters, such as docs_*. Empty: every collection the credentials see. |
| Database | default | The database of the collections: default unless the server has others. |
| Server URL (Required) |  | Milvus's address with https:// and its port (19530 by default), or the public endpoint of a Zilliz Cloud cluster. Plain http:// only to this computer, or through an SSH tunnel to the SSH server's own computer. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a server whose certificate comes from a private CA. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Zilliz Cloud** Zilliz Cloud's managed Milvus: the cluster's public endpoint and an API key.
