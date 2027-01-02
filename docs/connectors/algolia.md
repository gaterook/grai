# Algolia

Indices and records of Algolia: search with filters and facets, records by objectID. Writes and deletes of records, indices and settings wait for approval.

## What you can ask

- “What do visitors find when they search for “sofa”?” Runs at once
- “Which attributes can be filtered in the index products?” Runs at once
- “Make “couch” a synonym of “sofa”.” Waits for you

## Connect

1. Ask your AI app: **“Connect Algolia through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Algolia**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List search indexes `search_list_indexes`: Indexes agents may use (collections on Typesense), with their size where the engine says it.
- Describe a search index `search_describe_index`: One index: its fields and which may be searched, filtered, sorted and faceted, its ranking settings and how many documents it holds.
- Search an index `search_query`: Full-text search with a metadata filter, facets, sorting and paging; a vector too where the engine has vector search.
- Get documents `search_get_documents`: Documents by id, up to 100.
- Read indexing task status `search_task_status`: Read the status of one task belonging to an allowed index.
- Get a synonym or query rule `search_get_relevance`: Read one named index-local synonym or rule.

### Waits for you (Changes)

- Index documents `search_index_documents`: Adds or replaces up to 100 documents of one index, or merges their fields into existing ones. You approve the exact documents. Never retried.
- Delete documents `search_delete_documents`: Deletes documents by id, up to 1,000 of one index. You approve the exact ids; nothing else is deleted. Never retried.
- Create a search index `search_create_index`: Creates an empty index (a collection on Typesense) with its id field and, on an engine with a schema, its fields: their type and whether each is searched, filtered, faceted or sorted. Algolia creates an index by writing its settings. You approve the exact request. Never retried.
- Delete a search index `search_delete_index`: Deletes one index with every document it holds. You approve the exact request after seeing how many documents go with it; this can't be undone. Never retried.
- Change index settings `search_update_settings`: Changes how an index searches, filters, facets and sorts: Meilisearch's and Algolia's own settings (never keys or credentials), fields added to or dropped from a Typesense collection, fields added to an Azure AI Search index. You approve the exact request and see each setting before and after. Never retried.
- Change a synonym or query rule `search_update_relevance`: Set or delete one synonym or text-matched promote/hide rule on one index. Review the previous value and the exact request.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| API key (Required) (Secret) |  | Stored encrypted by GRAI. Prefer the Search API key, or a key with search, browse and listIndexes only, unless agents should write. |
| Application ID (Required) |  | Your Algolia application's ID (Dashboard › Settings › API Keys). |
| Indices |  | The indexes agents may use; * matches any characters, such as products_*. Empty: every index the credentials see. |
