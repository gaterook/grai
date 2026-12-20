package azure

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

const vaultType = "Microsoft.KeyVault/vaults"

var vaultName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`)
var vaultItem = regexp.MustCompile(`^[0-9a-zA-Z-]{1,127}$`)

func (a *action) parseVault() string {
	if rule := a.ownerID("vault", vaultType, vaultName, ""); rule != "" {
		return rule
	}
	a.op = choose(a.op, "secrets")
	if !oneOf(a.op, "secrets", "secret_versions", "keys", "key_versions", "certificates", "certificate_versions") || !inRange(a.args, "limit", 1, 25) {
		return "bad_input"
	}
	if strings.HasSuffix(a.op, "_versions") {
		a.entity = field(a.args, "name")
		if !vaultItem.MatchString(a.entity) {
			return "bad_input"
		}
	}
	a.limit = min(a.MaxItems, number(a.args["limit"], 25))
	return ""
}

// Only list operations are constructed. The return value copies identifiers
// and lifecycle attributes, never key material or secret values.
func (a *action) runVault() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	vault, e := a.lookup(vaultType, "2023-07-01", "")
	if e != nil {
		return empty, e
	}
	host := a.owner + "." + a.vault
	if reported := str(at(vault, "properties", "vaultUri")); reported != "" && !endpoint(reported, host) {
		return empty, errTarget
	}
	path := "/" + a.op
	if a.entity != "" {
		path = "/" + strings.TrimSuffix(a.op, "_versions") + "s/" + a.entity + "/versions"
	}
	q := version("7.5")
	q.Set("maxresults", strconv.Itoa(a.limit))
	if skip, e := a.open("azure.keyvault"); e != nil {
		return empty, e
	} else if skip != "" {
		q.Set("$skiptoken", skip)
	}
	if e := a.quota(a.sub, "Key Vault", 120); e != nil {
		return empty, e
	}
	r, e := a.http(azureauth.KeyVault, "GET", "https://"+host+path+"?"+q.Encode(), nil, nil, 4<<20)
	if e != nil {
		return empty, e
	}
	reply, e := r.json()
	if e != nil {
		return empty, e
	}
	rows := []any{}
	expires := 0
	for _, v := range list(reply["value"]) {
		item := object(v)
		id, err := url.Parse(choose(field(item, "id"), field(item, "kid")))
		if err != nil {
			continue
		}
		parts := strings.Split(id.Path, "/")
		row := subset(item, "tags", "contentType", "managed")
		if len(parts) > 2 {
			row["name"] = parts[2]
		}
		if len(parts) > 3 {
			row["version"] = parts[3]
		}
		if v := item["x5t"]; v != nil {
			row["thumbprint"] = v
		}
		attr := object(item["attributes"])
		for _, k := range []string{"enabled", "recoveryLevel"} {
			if attr[k] != nil {
				row[k] = attr[k]
			}
		}
		for k, label := range map[string]string{"nbf": "notBefore", "exp": "expires", "created": "created", "updated": "updated"} {
			if n, err := strconv.ParseInt(fmt.Sprint(attr[k]), 10, 64); err == nil {
				t := time.Unix(n, 0).UTC()
				row[label] = t.Format(time.RFC3339)
				if k == "exp" {
					days := int(time.Until(t) / (24 * time.Hour))
					row["expiresInDays"] = days
					if days <= 30 {
						expires++
					}
				}
			}
		}
		rows = append(rows, row)
	}
	var next any
	if u, err := url.Parse(field(reply, "nextLink")); err == nil && strings.EqualFold(host, u.Hostname()) && u.Path == path {
		for k := range u.Query() {
			if strings.EqualFold(k, "$skiptoken") {
				next, e = a.seal("azure.keyvault", u.Query().Get(k))
				if e != nil {
					return empty, e
				}
				break
			}
		}
	}
	notes := []string{"Only identifiers and lifecycle metadata are shown."}
	if expires > 0 {
		notes = append(notes, fmt.Sprintf("%d items have expired or expire within 30 days.", expires))
	}
	out := obj{"provider": "azure", "vault": a.owner, "action": a.op, "masked": redact(a.ctx, rows, ""), "notes": notes}
	if a.entity != "" {
		out["name"] = a.entity
	}
	return a.page(out, "items", rows, next, ""), nil
}
