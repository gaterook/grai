package ops

import (
	"encoding/json"

	"github.com/gaterook/grai/internal/store"
)

// Persist only the non-secret discovery fields consumed by this driver. Never
// copy the whole test response, credentials or arbitrary service properties.
func discoveryMetadata(c store.Connection, update json.RawMessage) json.RawMessage {
	if len(update) > 1<<20 {
		return nil
	}
	var old map[string]json.RawMessage
	if json.Unmarshal(c.MetadataJSON, &old) != nil || old == nil {
		return nil
	}
	var fields map[string]any
	var dest any
	switch c.Type {
	case "kubernetes":
		dest = &struct {
			ServerVersion string `json:"serverVersion"`
			Discovery     struct {
				Resources []struct {
					G  string   `json:"g"`
					V  string   `json:"v"`
					K  string   `json:"k"`
					P  string   `json:"p"`
					S  string   `json:"s"`
					N  bool     `json:"n"`
					SN []string `json:"sn"`
				} `json:"resources"`
			} `json:"discovery"`
		}{}
	case "cloudflare":
		dest = &struct {
			Zones []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"zones"`
		}{}
	case "aws":
		dest = &struct {
			Account string `json:"account"`
		}{}
	case "gcp":
		dest = &struct {
			Projects map[string]string `json:"projects"`
		}{}
	case "azure", "azure-monitor":
		dest = &struct {
			Tenant string `json:"tenant"`
		}{}
	case "postgres":
		dest = &struct {
			Builtins []string `json:"builtinFunctions"`
		}{}
	case "ssh":
		dest = &struct {
			Version string `json:"serverVersion"`
			OS      string `json:"os"`
			User    string `json:"user"`
			Shell   string `json:"shell"`
			Sudo    string `json:"sudo"`
		}{}
	default:
		return nil
	}
	if json.Unmarshal(update, dest) != nil || json.Unmarshal(update, &fields) != nil {
		return nil
	}
	b, err := json.Marshal(dest)
	if err != nil {
		return nil
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(b, &data) != nil {
		return nil
	}
	changed := false
	for key, value := range data {
		if fields[key] != nil && string(old[key]) != string(value) {
			old[key] = value
			changed = true
		}
	}
	if !changed {
		return nil
	}
	b, err = json.Marshal(old)
	if err != nil || len(b) > 1<<20 {
		return nil
	}
	return b
}
