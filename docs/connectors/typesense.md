# Typesense

Collections and documents of Typesense and Typesense Cloud: typo-tolerant search with filters, facets and sorting. Writes and deletes of documents, collections and fields wait for approval.

## What you can ask

- “Do we find the right book if I mistype its title?” Runs at once
- “Which synonyms are set, and where are they used?” Runs at once
- “Delete the books that are out of print.” Waits for you

## Connect

1. Ask your AI app: **“Connect Typesense through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Typesense**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List search indexes `search_list_indexes`: Indexes agents may use (collections on Typesense), with their size where the engine says it.
- Describe a search index `search_describe_index`: One index: its fields and which may be searched, filtered, sorted and faceted, its ranking settings and how many documents it holds.
- Search an index `search_query`: Full-text search with a metadata filter, facets, sorting and paging; a vector too where the engine has vector search.
- Get documents `search_get_documents`: Documents by id, up to 100.
- Get a shared relevance resource `search_get_shared_relevance`: Read a named synonym map or set, or a Typesense curation set, and all indexes using it.

### Waits for you (Changes)

- Index documents `search_index_documents`: Adds or replaces up to 100 documents of one index, or merges their fields into existing ones. You approve the exact documents. Never retried.
- Delete documents `search_delete_documents`: Deletes documents by id, up to 1,000 of one index. You approve the exact ids; nothing else is deleted. Never retried.
- Create a search index `search_create_index`: Creates an empty index (a collection on Typesense) with its id field and, on an engine with a schema, its fields: their type and whether each is searched, filtered, faceted or sorted. Algolia creates an index by writing its settings. You approve the exact request. Never retried.
- Delete a search index `search_delete_index`: Deletes one index with every document it holds. You approve the exact request after seeing how many documents go with it; this can't be undone. Never retried.
- Change index settings `search_update_settings`: Changes how an index searches, filters, facets and sorts: Meilisearch's and Algolia's own settings (never keys or credentials), fields added to or dropped from a Typesense collection, fields added to an Azure AI Search index. You approve the exact request and see each setting before and after. Never retried.
- Change a shared relevance resource `search_change_shared_relevance`: Set or delete one service-wide synonym map or set, or a Typesense curation set. A person reviews the complete change and affected indexes. Requires verified access to all indexes.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| API key (Required) (Secret) |  | Stored encrypted by GRAI. Prefer a key with documents:search, documents:get and collections:get only, unless agents should write. |
| Collections |  | The collections agents may use; * matches any characters, such as products_*. Empty: every collection the credentials see. |
| Server URL (Required) |  | Typesense's address with https:// (and its port, 8108 for a server of your own), optionally with a path prefix. Plain http:// only to this computer, or through an SSH tunnel to the SSH server's own computer. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a server whose certificate comes from a private CA. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Typesense Cloud** A cluster's load-balanced endpoint and a key with documents:search.
