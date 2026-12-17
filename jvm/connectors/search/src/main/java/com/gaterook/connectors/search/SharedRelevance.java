package com.gaterook.connectors.search;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import java.util.List;
import java.util.Objects;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** A service-wide relevance resource and the indexes that currently reference it. */
interface SharedRelevance {

  record State(JsonNode value, List<String> indexes, String revision) {
    public State {
      Objects.requireNonNull(value);
      indexes = List.copyOf(indexes);
      Objects.requireNonNull(revision);
    }
  }

  void validateShared(String family, String name, JsonNode value) throws Args.Refused;

  /** Establish the credential's visibility independently of the indexes returned by a filtered list. */
  State inspectShared(Call c, String family, String name, boolean mutation) throws ConnectorException;

  /** Reject changes that would discard provider-managed properties omitted from the reviewed definition. */
  default void beforeSharedChange(JsonNode value, State state) throws ConnectorException {}

  ObjectNode writeShared(Call c, String family, String name, JsonNode value, State state) throws ConnectorException;

  static boolean validIndexScope(ConnectionConfig cfg) {
    if (cfg.config() == null || !cfg.config().isObject()) return false;
    JsonNode indexes = cfg.config().path("indexes");
    if (indexes.isMissingNode()) return true;
    if (!indexes.isArray()) return false;
    for (JsonNode pattern : indexes) {
      if (!pattern.isString() || pattern.asString().isBlank()) return false;
    }
    return true;
  }

  /** A new index may acquire a reference between inventory and a service-wide write. */
  static boolean allIndexes(ConnectionConfig cfg) {
    if (!validIndexScope(cfg)) return false;
    JsonNode indexes = cfg.config().path("indexes");
    if (indexes.isMissingNode() || indexes.isEmpty()) return true;
    for (JsonNode pattern : indexes) {
      if (pattern.asString().chars().allMatch(c -> c == '*')) return true;
    }
    return false;
  }
}
