/**
 * Prometheus ({@code prometheus}): PromQL instant and range queries, series, label names and values, metric metadata,
 * scrape targets, rules and alerts of Prometheus and servers with its HTTP API (docs/prometheus.md). Every tool reads:
 * the client sends GET requests to fixed paths of {@code /api/v1} under the connection's own URL and never an admin,
 * write or lifecycle endpoint.
 *
 * <p>Alertmanager ({@code alertmanager}, docs/alertmanager.md) shares its settings, credentials, address checks, SSH
 * tunnel and HTTP client: alerts, alert groups, silences and status of the API v2 under {@code /api/v2}, and the two
 * changes a person approves, a new silence and the expiry of one. No alert is posted, no silence updated, and the
 * configuration, which holds the receivers' secrets, is never returned or reloaded.
 */
package com.gaterook.connectors.prometheus;
