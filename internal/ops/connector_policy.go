package ops

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/policy"
)

// Connector schemas are part of the verified release index. Import missing
// defaults and narrowing rules, keeping explicit core restrictions intact.
func connectorPolicies(d *RuntimeDiscovery, httpOrigins, sshExecEnvs string) (*policy.StaticPolicySource, error) {
	src := policy.NewStaticPolicySource()
	for connector, mod := range d.ByType {
		section, _ := mod.PolicySchema["x-policy-section"].(string)
		if section == "" {
			continue
		}
		if existing := src.Schema.SectionOfType[connector]; existing != "" {
			section = existing
		} else {
			src.Schema.SectionOfType[connector] = section
		}
		schema := src.Schema.Sections[section]
		if schema.Keys == nil {
			schema.Keys = map[string]policy.KeySpec{}
		}
		props, _ := mod.PolicySchema["properties"].(map[string]any)
		for key, field := range props {
			if _, exists := schema.Keys[key]; exists {
				continue
			}
			spec, _ := field.(map[string]any)
			rule, _ := spec["x-stricter"].(string)
			empty, _ := spec["x-empty"].(string)
			env, _ := spec["x-env-default"].(map[string]any)
			entry := policy.KeySpec{Default: spec["default"], Defaults: map[gpp.Env]any{}, Stricter: rule, Empty: policy.EmptyMeaning(empty)}
			for k, v := range env {
				entry.Defaults[gpp.Env(k)] = v
			}
			schema.Keys[key] = entry
		}
		src.Schema.Sections[section] = schema
	}
	// SSH mutations outside runbooks are disabled by default. Only an
	// operator may opt in, and endpoint and tool policy can still narrow it.
	if sshExecEnvs != "" {
		for _, name := range strings.Split(sshExecEnvs, ",") {
			env := gpp.Env(strings.TrimSpace(name))
			switch env {
			case gpp.EnvDev, gpp.EnvStage, gpp.EnvProd:
				src.Overrides[env] = map[string]map[string]any{"ssh": {"allowExec": true}}
			default:
				return nil, fmt.Errorf("invalid GRAI_SSH_EXEC_ENVS: expected a comma-separated subset of dev,stage,prod")
			}
		}
	}
	if httpOrigins == "" {
		return src, nil
	}
	// The allowlist is an operator setting, independent of each connection's
	// own base URLs. Never infer an environment grant from tool arguments.
	var configured map[string][]string
	invalid := fmt.Errorf("invalid GRAI_HTTP_ALLOWED_BASE_URLS: expected an object of dev, stage or prod URL lists")
	if json.Unmarshal([]byte(httpOrigins), &configured) != nil || configured == nil {
		return nil, invalid
	}
	for environment, list := range configured {
		env := gpp.Env(environment)
		if (env != gpp.EnvDev && env != gpp.EnvStage && env != gpp.EnvProd) || list == nil || len(list) > 100 {
			return nil, invalid
		}
		values := make([]any, 0, len(list))
		for _, s := range list {
			u, err := url.Parse(s)
			if len(s) > 512 || err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(s, "?#@*\\ \n\t\r") || u.Scheme != "https" && (env == gpp.EnvProd || u.Scheme != "http") {
				return nil, invalid
			}
			values = append(values, s)
		}
		if src.Overrides[env] == nil {
			src.Overrides[env] = map[string]map[string]any{}
		}
		src.Overrides[env]["http"] = map[string]any{"allowedBaseUrls": values}
	}
	return src, nil
}
