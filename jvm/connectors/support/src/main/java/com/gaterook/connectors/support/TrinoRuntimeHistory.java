package com.gaterook.connectors.support;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Runtime relations that contain individual queries, tasks or transactions in a Trino system catalog. */
public final class TrinoRuntimeHistory {

  private static final Set<String> RELATIONS = Set.of("queries", "tasks", "transactions");

  private TrinoRuntimeHistory() {}

  private static boolean candidate(String relation) {
    return RELATIONS.contains(relation.toLowerCase(Locale.ROOT));
  }

  /** A missing default cannot establish that a history-shaped table belongs to a user schema. */
  public static boolean restricted(List<String> parts, String defaultCatalog, String defaultSchema) {
    int size = parts.size();
    if (size < 1 || size > 3 || !candidate(parts.getLast())) {
      return false;
    }
    String catalog = size == 3 ? parts.getFirst() : defaultCatalog;
    String schema = size >= 2 ? parts.get(size - 2) : defaultSchema;
    return (catalog == null || "system".equalsIgnoreCase(catalog))
        && (schema == null || "runtime".equalsIgnoreCase(schema));
  }
}
