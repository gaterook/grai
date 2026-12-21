package ops

import (
	"fmt"
	"net"
	"strings"
)

// QuickAction describes a short, effortless suggested next action for the AI or human user.
type QuickAction struct {
	Label   string `json:"label"`
	Action  string `json:"action,omitempty"`
	Prompt  string `json:"prompt,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Command string `json:"command,omitempty"`
	URL     string `json:"url,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// IsPrivateOrInternalHost reports whether hostOrTarget points to a private RFC1918/ULA address
// or internal/local domain name where direct access often fails without an SSH tunnel or VPN.
func IsPrivateOrInternalHost(hostOrTarget string) bool {
	s := strings.TrimSpace(hostOrTarget)
	if s == "" {
		return false
	}
	// Strip " via ..." suffix if present.
	if idx := strings.Index(s, " via "); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	// Strip URL scheme.
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if slash := strings.IndexAny(s, "/?#"); slash >= 0 {
		s = s[:slash]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return false
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ip4[0] == 10 {
				return true
			}
			if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
				return true
			}
			if ip4[0] == 192 && ip4[1] == 168 {
				return true
			}
			return false
		}
		// IPv6 ULA fc00::/7
		return ip[0]&0xfe == 0xfc
	}
	for _, suffix := range []string{".internal", ".local", ".corp", ".lan", ".private", ".home.arpa", ".svc.cluster.local"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// BuildStatusQuickActions generates contextual next-step QuickActions for grai_status.
func BuildStatusQuickActions(st StatusReport, conns []ConnectionSummary, approvalsURL string) []QuickAction {
	var actions []QuickAction
	if st.PendingApprovals > 0 {
		actions = append(actions, QuickAction{
			Label:  fmt.Sprintf("Review %d pending approval(s)", st.PendingApprovals),
			Action: "review_approvals",
			Tool:   "list_approvals",
			Prompt: "List pending GRAI approvals and show the inline approval card.",
			URL:    approvalsURL,
			Reason: "Pending requests are waiting for the person's approval in GRAI.",
		})
	}
	if st.ConnectionCount == 0 {
		actions = append(actions,
			QuickAction{
				Label:  "Scan this repository for services",
				Action: "scan_repo",
				Tool:   "scan_repo_connectors",
				Prompt: "Analyze this repository and connect missing services in GRAI",
				Reason: "No connections configured yet; GRAI can detect databases/services with zero secret disclosure.",
			},
			QuickAction{
				Label:  "Open Connection Form (supports SSH tunnel)",
				Action: "open_connection_form",
				Tool:   "open_connection_import",
				Prompt: "Open the GRAI connection form to add a database or private service through an SSH tunnel",
				Reason: "Supports 53 connector types, 71 compatible services, encrypted credentials, and TOFU SSH tunnels.",
			},
		)
		return actions
	}

	unhealthy := 0
	var privateUnhealthy []ConnectionSummary
	for _, c := range conns {
		if c.Enabled && c.Health != nil && c.Health.State == "unhealthy" {
			unhealthy++
			if !strings.Contains(c.Target, " via ") && (IsPrivateOrInternalHost(c.Host) || IsPrivateOrInternalHost(c.Target) || looksLikeNetworkTimeout(c.Health.Message)) {
				privateUnhealthy = append(privateUnhealthy, c)
			}
		}
	}
	if len(privateUnhealthy) > 0 {
		c := privateUnhealthy[0]
		actions = append(actions, QuickAction{
			Label:  fmt.Sprintf("Add SSH tunnel for unreachable %s", c.Name),
			Action: "add_ssh_tunnel",
			Tool:   "open_connection_import",
			Prompt: fmt.Sprintf("Add an SSH tunnel to %s (%s) in GRAI so it can reach the private host (SSH host keys auto-trust on first use)", c.Name, c.Target),
			Reason: fmt.Sprintf("Connection %q (%s) is unhealthy/unreachable directly; an sshTunnel bastion or VPN is likely needed.", c.Name, c.Target),
		})
	} else if unhealthy > 0 {
		actions = append(actions, QuickAction{
			Label:   fmt.Sprintf("Diagnose %d unhealthy connection(s)", unhealthy),
			Action:  "check_health",
			Tool:    "list_connections",
			Command: "grai connections health",
			Prompt:  "Check GRAI connection health and fix unreachable services",
			Reason:  "One or more enabled connections reported an unhealthy check.",
		})
	}

	actions = append(actions, QuickAction{
		Label:  "Discover available tools",
		Action: "find_tools",
		Tool:   "find_tools",
		Prompt: "List available read-only and approval-gated tools across my GRAI connections",
	})
	return actions
}

// BuildConnectionQuickActions generates proactive remediation and discovery actions for
// list_connections and check_connections_health.
func BuildConnectionQuickActions(conns []ConnectionSummary, pendingCount int, approvalsURL string) []QuickAction {
	var actions []QuickAction
	if pendingCount > 0 {
		actions = append(actions, QuickAction{
			Label:  fmt.Sprintf("Review %d pending approval(s)", pendingCount),
			Action: "review_approvals",
			Tool:   "list_approvals",
			URL:    approvalsURL,
			Prompt: "Show the inline approval card for pending GRAI requests",
		})
	}
	if len(conns) == 0 {
		actions = append(actions,
			QuickAction{
				Label:  "Scan this repository for services",
				Action: "scan_repo",
				Tool:   "scan_repo_connectors",
				Prompt: "Analyze this repository and connect missing services in GRAI",
			},
			QuickAction{
				Label:  "Open Connection Form",
				Action: "open_connection_form",
				Tool:   "open_connection_import",
				Prompt: "Open the encrypted GRAI Connection Form to connect a database or SSH service",
			},
		)
		return actions
	}

	for _, c := range conns {
		if !c.Enabled || c.Health == nil || c.Health.State != "unhealthy" {
			continue
		}
		msgLower := strings.ToLower(c.Health.Message)
		if strings.Contains(msgLower, "host key") || strings.Contains(msgLower, "host-key") || strings.Contains(msgLower, "confirmation") {
			actions = append(actions, QuickAction{
				Label:  fmt.Sprintf("Trust SSH host key for %s", c.Name),
				Action: "trust_host_key",
				Tool:   "open_in_grai",
				Prompt: fmt.Sprintf("Only the person trusts a host key: ask them to compare the SSH host key of %s with the server and trust it on the connection's page in GRAI (open_in_grai with screen \"connection\", id %q)", c.Name, c.Name),
				Reason: c.Health.Message,
			})
			continue
		}
		hasTunnel := strings.Contains(c.Target, " via ")
		isPrivate := IsPrivateOrInternalHost(c.Host) || IsPrivateOrInternalHost(c.Target)
		if !hasTunnel && (isPrivate || looksLikeNetworkTimeout(c.Health.Message)) {
			actions = append(actions, QuickAction{
				Label:  fmt.Sprintf("Add SSH tunnel for %s (%s)", c.Name, c.Target),
				Action: "add_ssh_tunnel",
				Tool:   "open_connection_import",
				Prompt: fmt.Sprintf("Configure an sshTunnel for %s (%s) via update_connection_draft or open_connection_import — or check your VPN (SSH host keys auto-trust on first use)", c.Name, c.Target),
				Reason: fmt.Sprintf("%s could not reach %s directly (%s). Private hosts typically require an SSH tunnel bastion or active VPN.", c.Name, c.Target, c.Health.Message),
			})
		} else {
			actions = append(actions, QuickAction{
				Label:   fmt.Sprintf("Re-test %s", c.Name),
				Action:  "retest_connection",
				Command: fmt.Sprintf("grai connections test %s", c.Name),
				Prompt:  fmt.Sprintf("Diagnose why %s is unhealthy and fix its GRAI configuration", c.Name),
				Reason:  c.Health.Message,
			})
		}
	}

	if len(actions) == 0 {
		actions = append(actions, QuickAction{
			Label:  "Discover available tools",
			Action: "find_tools",
			Tool:   "find_tools",
			Prompt: "Show available tools on my GRAI connections",
		})
	}
	return actions
}

// WhatYouCanDoNowForConnector returns tailored post-setup QuickActions once a new connection is live.
func WhatYouCanDoNowForConnector(connType, connName string) []QuickAction {
	t := strings.ToLower(strings.TrimSpace(connType))
	name := strings.TrimSpace(connName)
	if name == "" {
		name = t
	}
	switch t {
	case "postgres", "mysql", "sqlite", "sqlserver", "oracle", "duckdb", "clickhouse", "trino", "snowflake", "bigquery", "redshift", "databricks", "athena", "spanner", "h2", "msaccess":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("List tables & schemas on %s", name),
				Action: "list_schemas",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("List schemas and tables on %s", name),
			},
			{
				Label:  fmt.Sprintf("Run a read-only SQL query on %s", name),
				Action: "sql_query",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Query recent rows or row counts on %s", name),
			},
			{
				Label:  fmt.Sprintf("Inspect table columns on %s", name),
				Action: "describe_table",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Describe the main tables and columns in %s", name),
			},
		}
	case "mongodb":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("List databases & collections on %s", name),
				Action: "mongo_collections",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("List databases and collections in %s", name),
			},
			{
				Label:  fmt.Sprintf("Sample documents from %s", name),
				Action: "mongo_find",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Query sample documents from a collection in %s", name),
			},
		}
	case "redis":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("Check server info & key counts on %s", name),
				Action: "redis_info",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Check Redis server info and key counts on %s", name),
			},
			{
				Label:  fmt.Sprintf("Scan keys on %s", name),
				Action: "redis_scan",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Scan top key prefixes in %s", name),
			},
		}
	case "opensearch", "elasticsearch":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("List indices & cluster health on %s", name),
				Action: "search_indices",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("List indices and check cluster health on %s", name),
			},
			{
				Label:  fmt.Sprintf("Search recent documents on %s", name),
				Action: "search_query",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Search recent documents or error logs in %s", name),
			},
		}
	case "ssh", "ssh-logs":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("Check host info on %s", name),
				Action: "ssh_host_info",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("Check host info and service status on %s", name),
			},
			{
				Label:  fmt.Sprintf("Inspect logs on %s", name),
				Action: "ssh_logs",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Inspect recent logs on %s", name),
			},
		}
	case "kubernetes":
		return []QuickAction{
			{
				Label:  fmt.Sprintf("List pods & namespaces on %s", name),
				Action: "k8s_pods",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("List namespaces and pods in %s", name),
			},
			{
				Label:  fmt.Sprintf("Check pod logs & events on %s", name),
				Action: "k8s_logs",
				Tool:   "call_read_tool",
				Prompt: fmt.Sprintf("Check recent events or pod logs in %s", name),
			},
		}
	default:
		return []QuickAction{
			{
				Label:  fmt.Sprintf("Discover tools on %s", name),
				Action: "find_tools",
				Tool:   "find_tools",
				Prompt: fmt.Sprintf("List available tools on %s", name),
			},
			{
				Label:  fmt.Sprintf("Inspect %s connection details", name),
				Action: "describe_connection",
				Tool:   "describe_connection",
				Prompt: fmt.Sprintf("Describe connection %s and run a read-only check", name),
			},
		}
	}
}

func looksLikeNetworkTimeout(msg string) bool {
	lower := strings.ToLower(strings.TrimSpace(msg))
	for _, needle := range []string{"timeout", "timed out", "unreachable", "no route", "connection refused", "dial tcp", "connect timed out", "cannot connect"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
