# Meilisearch

Indexes and documents of Meilisearch and Meilisearch Cloud: full-text search with filters, facets and sorting. Writes and deletes of documents, indexes and settings wait for approval.

## What you can ask

- “Which films come up for “space” from the nineties?” Runs at once
- “Which fields of the index movies are searchable?” Runs at once
- “Add these five films to the index.” Waits for you

## Connect

1. Ask your AI app: **“Connect Meilisearch through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Meilisearch**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List search indexes `search_list_indexes`: Indexes agents may use (collections on Typesense), with their size where the engine says it.
- Describe a search index `search_describe_index`: One index: its fields and which may be searched, filtered, sorted and faceted, its ranking settings and how many documents it holds.
- Search an index `search_query`: Full-text search with a metadata filter, facets, sorting and paging; a vector too where the engine has vector search.
- Get documents `search_get_documents`: Documents by id, up to 100.
- Read indexing task status `search_task_status`: Read the status of one task belonging to an allowed index.

### Waits for you (Changes)

- Index documents `search_index_documents`: Adds or replaces up to 100 documents of one index, or merges their fields into existing ones. You approve the exact documents. Never retried.
- Delete documents `search_delete_documents`: Deletes documents by id, up to 1,000 of one index. You approve the exact ids; nothing else is deleted. Never retried.
- Create a search index `search_create_index`: Creates an empty index (a collection on Typesense) with its id field and, on an engine with a schema, its fields: their type and whether each is searched, filtered, faceted or sorted. Algolia creates an index by writing its settings. You approve the exact request. Never retried.
- Delete a search index `search_delete_index`: Deletes one index with every document it holds. You approve the exact request after seeing how many documents go with it; this can't be undone. Never retried.
- Change index settings `search_update_settings`: Changes how an index searches, filters, facets and sorts: Meilisearch's and Algolia's own settings (never keys or credentials), fields added to or dropped from a Typesense collection, fields added to an Azure AI Search index. You approve the exact request and see each setting before and after. Never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication (Required) | API key | No authentication only for a server that checks no key, never on prod. Choices: API key, No authentication |
| API key (Secret) |  | Stored encrypted by GRAI. Prefer the Default Search API Key, or a key with search and documents.get only, unless agents should write. Only if “Authentication” is “API key” |

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Indexes |  | The indexes agents may use; * matches any characters, such as products_*. Empty: every index the credentials see. |
| Server URL (Required) |  | Meilisearch's address with https:// (and its port, 7700 for a server of your own), optionally with a path prefix. Plain http:// only to this computer, or through an SSH tunnel to the SSH server's own computer. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a server whose certificate comes from a private CA. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Meilisearch Cloud** A project's URL and a search key.
