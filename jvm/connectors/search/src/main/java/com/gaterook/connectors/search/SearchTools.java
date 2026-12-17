package com.gaterook.connectors.search;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;

/**
 * The search_* tools (docs/search-engines.md): four reads, and five changes a person approves: a write and a delete of
 * documents, the creation and deletion of a whole index, and a change of its settings.
 */
final class SearchTools {

  static final String LIST = "search_list_indexes";
  static final String DESCRIBE = "search_describe_index";
  static final String QUERY = "search_query";
  static final String GET = "search_get_documents";
  static final String INDEX = "search_index_documents";
  static final String DELETE = "search_delete_documents";
  static final String CREATE = "search_create_index";
  static final String DROP = "search_delete_index";
  static final String GET_RELEVANCE = "search_get_relevance";
  static final String UPDATE_RELEVANCE = "search_update_relevance";
  static final String GET_SHARED = "search_get_shared_relevance";
  static final String CHANGE_SHARED = "search_change_shared_relevance";
  static final String TASK = "search_task_status";
  static final String SETTINGS = "search_update_settings";

  private SearchTools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas, SearchBackend backend) {
    var tools = new java.util.ArrayList<>(List.of(
        read(schemas, LIST, "List search indexes",
            "Indexes agents may use (collections on Typesense), with their size where the engine says it."),
        read(schemas, DESCRIBE, "Describe a search index",
            "One index: its fields and which may be searched, filtered, sorted and faceted, its ranking settings and "
                + "how many documents it holds."),
        read(schemas, QUERY, "Search an index",
            "Full-text search with a metadata filter, facets, sorting and paging; a vector too where the engine has "
                + "vector search."),
        read(schemas, GET, "Get documents",
            "Documents by id, up to 100."),
        // No outputSchema: the answer may be an approval handle (report 01).
        change(schemas, INDEX, "Index documents (needs approval)",
            "Adds or replaces up to 100 documents of one index, or merges their fields into existing ones. You "
                + "approve the exact documents. Never retried.", false),
        change(schemas, DELETE, "Delete documents (needs approval)",
            "Deletes documents by id, up to 1,000 of one index. You approve the exact ids; nothing else is deleted. "
                + "Never retried.", true),
        change(schemas, CREATE, "Create a search index (needs approval)",
            "Creates an empty index (a collection on Typesense) with its id field and, on an engine with a schema, "
                + "its fields: their type and whether each is searched, filtered, faceted or sorted. Algolia creates "
                + "an index by writing its settings. You approve the exact request. Never retried.", false),
        change(schemas, DROP, "Delete a search index (needs approval)",
            "Deletes one index with every document it holds. You approve the exact request after seeing how many "
                + "documents go with it; this can't be undone. Never retried.", true),
        change(schemas, SETTINGS, "Change index settings (needs approval)",
            "Changes how an index searches, filters, facets and sorts: Meilisearch's and Algolia's own settings "
                + "(never keys or credentials), fields added to or dropped from a Typesense collection, fields "
                + "added to an Azure AI Search index. You approve the exact request and see each setting before and "
                + "after. Never retried.", false)));
    if (backend.hasTaskStatus()) {
      tools.add(read(schemas, TASK, "Read indexing task status", "Read the status of one task belonging to an allowed index."));
    }
    if (backend instanceof AlgoliaBackend) {
      tools.add(read(schemas, GET_RELEVANCE, "Get a synonym or query rule", "Read one named index-local synonym or rule."));
      tools.add(change(schemas, UPDATE_RELEVANCE, "Change a synonym or query rule (needs approval)",
          "Set or delete one synonym or text-matched promote/hide rule on one index. Review the previous value and the exact request.", true));
    }
    if (backend instanceof SharedRelevance) {
      tools.add(read(schemas, GET_SHARED, "Get a shared relevance resource",
          "Read a named synonym map or set, or a Typesense curation set, and all indexes using it."));
      tools.add(change(schemas, CHANGE_SHARED, "Change a shared relevance resource (needs approval)",
          "Set or delete one service-wide synonym map or set, or a Typesense curation set. A person reviews the "
              + "complete change and affected indexes. Requires verified access to all indexes.", true));
    }
    return List.copyOf(tools);
  }

  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description) {
    var tool = ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(ResultShape.JSON);
    if (TASK.equals(name)) {
      tool.outputSchema(schemas.load(name + ".output"));
    }
    return tool.build();
  }

  private static ToolDefinition change(SchemaResources schemas, String name, String title, String description,
      boolean destructive) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.write(destructive))
        .nature(Nature.MUTATION)
        .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON)
        .build();
  }
}
