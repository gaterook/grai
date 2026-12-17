package com.gaterook.connectors.support;

/** Checks raw SQL from a client or retained review against the host's direct query-history policy. */
@FunctionalInterface
public interface SqlHistoryPolicy {
  boolean permits(String connectorType, String sql);
}
