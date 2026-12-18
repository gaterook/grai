package ops

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Only configured database contact points are initial destinations.
// Parsing a descriptor must not perform DNS lookups or open connections.
func grantDBTargets(kind string, m map[string]any, add func(string, int)) {
	endpoint := func(address string, def int) {
		address = strings.TrimSpace(address)
		host, p, err := net.SplitHostPort(address)
		if err == nil {
			n, err := strconv.Atoi(p)
			if err == nil && n > 0 && n <= 65535 {
				add(host, n)
			}
		} else if !strings.Contains(address, ":") || net.ParseIP(strings.Trim(address, "[]")) != nil {
			add(strings.Trim(address, "[]"), def)
		}
	}
	switch kind {
	case "ssh", "ssh-logs":
		c, _ := m["connection"].(map[string]any)
		if host, ok := c["host"].(string); ok && c["port"] == nil {
			endpoint(host, 22)
		}
	case "databricks":
		host, _ := m["host"].(string)
		if u, err := url.Parse(host); err == nil && u.Scheme == "https" && u.User == nil && u.Hostname() != "" {
			endpoint(u.Host, 443)
		}
	case "snowflake":
		account, _ := m["account"].(string)
		account = strings.ToLower(strings.ReplaceAll(account, "_", "-"))
		if account != "" && strings.Trim(account, "abcdefghijklmnopqrstuvwxyz0123456789-.") == "" {
			if m["privateLink"] == true {
				account += ".privatelink"
			}
			add(account+".snowflakecomputing.com", 443)
		}
	case "neo4j":
		uri, _ := m["uri"].(string)
		if u, err := url.Parse(uri); err == nil && u.Hostname() != "" {
			endpoint(u.Host, 7687)
		}
	case "cassandra":
		points, _ := m["contactPoints"].([]any)
		for _, item := range points {
			if addr, ok := item.(string); ok {
				endpoint(addr, 9042)
			}
		}
	case "mongodb", "redis":
		c, _ := m["connection"].(map[string]any)
		port := 27017
		if kind == "redis" {
			port = 6379
		}
		if host, ok := c["host"].(string); ok && c["port"] == nil {
			endpoint(host, port)
		}
		if kind != "mongodb" {
			return
		}
		uri, _ := c["uri"].(string)
		if strings.HasPrefix(uri, "mongodb+srv://") {
			if u, err := url.Parse(uri); err == nil && u.Port() == "" {
				add(u.Hostname(), 0)
			}
		}
		if seeds, ok := strings.CutPrefix(uri, "mongodb://"); ok {
			if i := strings.IndexAny(seeds, "/?#"); i >= 0 {
				seeds = seeds[:i]
			}
			if i := strings.LastIndexByte(seeds, '@'); i >= 0 {
				seeds = seeds[i+1:]
			}
			for _, seed := range strings.Split(seeds, ",") {
				endpoint(seed, 27017)
			}
		}
	}
}
