# Prometheus

PromQL queries, series, labels, targets, rules and alerts of Prometheus-compatible servers. Read only.

## What you can ask

- “Since when does the checkout answer more slowly?” Runs at once
- “Which targets are down?” Runs at once
- “What is firing right now, and what does the rule say?” Runs at once

## Connect

1. Ask your AI app: **“Connect Prometheus through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Prometheus**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Run an instant PromQL query `prometheus_query`: Evaluates one PromQL expression at one time (default now): an instant vector, a range vector, a scalar or a string. Values stay as the server wrote them (NaN, +Inf), times are ISO 8601 in UTC.
- Run a PromQL range query `prometheus_query_range`: Evaluates one PromQL expression at every step from start to end (default the last hour, about 120 points per series). Each series has its labels and [time, value] points, oldest first.
- Find series `prometheus_series`: Label sets of the series that match series selectors (match[]) within a time window (default the last hour).
- List label names `prometheus_labels`: Label names of the series within a time window (default the last hour), optionally only of series matching selectors.
- List label values `prometheus_label_values`: Values of one label within a time window (default the last hour); __name__ lists metric names.
- Describe metrics `prometheus_metadata`: Type (counter, gauge, histogram, summary), help text and unit of metrics, as their targets expose them.
- List scrape targets `prometheus_targets`: Targets the server scrapes, with their health, last scrape and last error; or the discovered targets relabeling dropped.
- List alerting and recording rules `prometheus_rules`: Rule groups with each rule's PromQL expression, health, last error and, for alerting rules, its state.
- List active alerts `prometheus_alerts`: Pending and firing alerts with their labels, annotations, value and since when they are active.
- Read TSDB cardinality `prometheus_tsdb_status`: Read head statistics and bounded top series or label counts from a single-tenant Prometheus server.
- Read Prometheus server status `prometheus_status`: Read build information or selected runtime indicators.
- Read exemplars `prometheus_exemplars`: Read exemplars associated with matching series in a bounded time window. Exemplar and metric labels are untrusted data.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication | No authentication | Choices: No authentication, Username and password, Bearer token |
| Password (Secret) |  | Stored encrypted by GRAI. Grafana Cloud: an access policy token with metrics:read. Only if “Authentication” is “Username and password” |
| Username |  | Grafana Cloud: the numeric instance ID. Only if “Authentication” is “Username and password” |
| Bearer token (Secret) |  | Stored encrypted by GRAI. Use a token that can only read. Only if “Authentication” is “Bearer token” |

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a server whose certificate a private CA signed. GRAI then trusts this CA as well as the system's. |
| Tenant (X-Scope-OrgID) |  | For Grafana Mimir and Cortex, sent as X-Scope-OrgID. Several: team-a\|team-b. Empty: no tenant header. |
| Server URL (Required) |  | Where the server answers, with any path before /api/v1: https://mimir.example.com/prometheus for Mimir. Plain http:// only to this computer, or through an SSH tunnel to the SSH server's own computer. |

Advanced (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Points per series | 11000 | The most points a range query may ask for per series: (end - start) / step + 1. Prometheus itself stops at 11,000. |
| Server answer size | 16 MB | The most GRAI reads of one answer of the server. A larger answer is cut there and reported as cut. |
| Series per answer | 1000 | The most series one query or series lookup returns; the endpoint's row limit may be lower. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Thanos** Thanos Query's Prometheus API.
- **Grafana Mimir** Set the tenant when the cluster serves several.
- **Cortex** Set the tenant when the cluster serves several.
- **VictoriaMetrics** VictoriaMetrics' Prometheus API.
- **Grafana Cloud Metrics** With the stack's instance ID and an access policy token.
