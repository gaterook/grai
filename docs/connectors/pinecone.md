# Pinecone

Indexes and records of Pinecone: metadata-filtered fetches, nearest-neighbour search by vector, record or text with integrated embedding. Upserts, deletes and index changes wait for approval.

## What you can ask

- “Which records are most similar to this one?” Runs at once
- “Which dimension and metric does the index docs use?” Runs at once
- “Delete the records of the old manual.” Waits for you

## Connect

1. Ask your AI app: **“Connect Pinecone through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Pinecone**. Use an account that can only read if you need no changes.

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
- Update record metadata `vector_update_metadata`: Merge named metadata fields of one existing id. The request contains only those fields and the id. See the exact request before approval.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| API key (Required) (Secret) |  | Stored encrypted by GRAI. The project's key: ControlPlaneViewer finds the indexes, DataPlaneViewer reads them; agents that upsert and delete need DataPlaneEditor. |
| Indexes |  | The indexes agents may use; * matches any characters, such as products_*. Empty: every index the credentials see. |
