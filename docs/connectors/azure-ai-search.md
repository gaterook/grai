# Azure AI Search

Indexes and documents of an Azure AI Search service: full-text, filtered and vector search, documents by key. Writes and deletes of documents and indexes, and new fields, wait for approval.

## What you can ask

- “Which documents mention the notice period?” Runs at once
- “Which fields does the index contracts have?” Runs at once
- “Remove the outdated contract from the index.” Waits for you

## Connect

1. Ask your AI app: **“Connect Azure AI Search through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Azure AI Search**. Use an account that can only read if you need no changes.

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

Connection (10)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with | API key | Entra ID needs role-based access on the service (Keys: Role-based access control, or Both) and roles for the identity: Search Index Data Reader to search, Search Index Data Contributor to write too. Choices: API key, Microsoft Entra ID |
| Service endpoint (Required) |  | The service's URL: https://\<service>.search.windows.net (or.search.azure.us for Azure Government,.search.azure.cn for Azure China). |
| Indexes |  | The indexes agents may use; * matches any characters, such as products_*. Empty: every index the credentials see. |
| Credentials: Application (client) ID |  | Required for a service principal. A device sign-in uses Azure CLI's public client unless you name your organization's app. Only if “Sign in with” is “Microsoft Entra ID” |
| Credentials: Sign in with | Azure CLI sign-in on this computer | Choices: Azure CLI sign-in on this computer (az login), Sign in with a code in the browser, Service principal with a client secret, Service principal with a certificate Only if “Sign in with” is “Microsoft Entra ID” |
| Credentials: Client secret (Secret) |  | Only if “Sign in with” is “Service principal with a client secret” |
| Credentials: Certificate and private key (PEM) (Secret) |  | An RSA private key (unencrypted PKCS#8 or PKCS#1) and its certificate, as az ad sp create-for-rbac --create-cert writes them. Only if “Sign in with” is “Service principal with a certificate” |
| Tenant (directory) ID |  | The directory ID or domain of the service's tenant. Required for a device sign-in or a service principal; with the Azure CLI, empty uses its default tenant. Only if “Sign in with” is “Microsoft Entra ID” |
| Allowed Azure CLI command |  | Set by Test connection when you allow GRAI to run az account get-access-token with your user rights; a changed command needs your approval again. Only if “Sign in with” is “Microsoft Entra ID” |
| API key (Required) (Secret) |  | Stored encrypted by GRAI. A query key searches and reads documents only; listing and describing indexes and writes need an admin key. |
