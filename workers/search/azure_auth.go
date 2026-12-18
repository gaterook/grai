package search

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

var azureURL = regexp.MustCompile(`^https://([a-z0-9][a-z0-9-]{0,58}[a-z0-9]?)\.search\.(windows\.net|azure\.us|azure\.cn)/?$`)

type azureAccount = azureauth.Account

func azureConfig(c *call) error {
	endpoint := strings.ToLower(strings.TrimSpace(str(c.cfg["endpoint"])))
	m := azureURL.FindStringSubmatch(endpoint)
	if m == nil {
		return errors.New("Enter the Azure AI Search service endpoint.")
	}
	c.base = strings.TrimSuffix(endpoint, "/")
	switch c.cfg["auth"] {
	case nil, "apiKey":
		return nil
	case "entraId":
		cloud := map[string]string{"windows.net": "AzureCloud", "azure.us": "AzureUSGovernment", "azure.cn": "AzureChinaCloud"}[m[2]]
		var err error
		c.azure, err = azureauth.New(c.conn, cloud, "/credentials")
		return err
	default:
		return errors.New("Choose an API key or Microsoft Entra ID.")
	}
}
func azureHeaders(c *call, shown bool) (http.Header, error) {
	if c.azure == nil {
		return c.header(shown, "api-key", "", "/apiKey")
	}
	token := "‹secret›"
	if !shown {
		if c.token == "" {
			var err error
			c.token, err = c.azure.Token(c.ctx, c.session, azureauth.Search)
			if err != nil {
				return nil, err
			}
		}
		token = c.token
	}
	return http.Header{"Authorization": {"Bearer " + token}}, nil
}
func azureLogin(c *call) *gpp.TestResult {
	if c.azure == nil {
		return nil
	}
	confirmation, err := c.azure.Confirm(c.ctx, c.session)
	if err != nil {
		return &gpp.TestResult{Error: &gpp.TestError{Code: "azure-ai-search.sign-in", Message: err.Error()}}
	}
	if confirmation == nil {
		return nil
	}
	return &gpp.TestResult{NeedsConfirmation: confirmation}
}
func azureLocal(c *call) gpp.Suggestions {
	if c.cfg["auth"] != "entraId" {
		return gpp.Suggestions{}
	}
	return azureauth.Local(c.session, str(obj(c.cfg["credentials"])["source"]))
}
func azureTest(c *call, r *gpp.TestResult) {
	r.MetadataUpdate = raw(object{"serverVersion": c.name, "apiVersion": azureVersion})
	if c.azure == nil {
		if c.limit == 1 {
			r.Identity = "query key"
			r.Permissions.Level = "READ"
			r.Permissions.Read = "Search and read documents."
		} else {
			r.Identity = "admin key"
			r.Permissions.Level = "ADMIN"
			r.Permissions.Admin = []string{"admin key"}
			r.Hints = append(r.Hints, gpp.TestHint{Code: "azure-ai-search.admin-key", Severity: "WARNING", Field: "/apiKey", Text: "An admin key may also write documents and change indexes. Consider a query key for read-only access."})
		}
		return
	}
	r.Identity = "Microsoft Entra ID"
	r.Details = raw(object{"tenant": c.azure.Tenant, "cloud": c.azure.Cloud, "application": c.azure.Client})
	if c.target == "" {
		return
	}
	_, err := c.post(azurePath(c)+"/docs/search"+azureAPI, object{"search": "*", "top": 0, "count": true})
	if err == nil {
		r.Checks = append(r.Checks, gpp.TestCheck{Name: "search " + c.target, OK: true})
		r.Permissions.Read = "Search and read documents."
		_, err = c.fetch(azurePath(c) + azureAPI)
		if errors.Is(err, httpFailure{403}) {
			err = nil
			r.Hints = append(r.Hints, gpp.TestHint{Code: "azure-ai-search.no-definitions", Severity: "INFO", Field: "/credentials", Text: "Reading index definitions needs Reader or Search Service Contributor."})
		} else if err == nil {
			r.Checks = append(r.Checks, gpp.TestCheck{Name: "definition of " + c.target, OK: true})
		}
	}
	if err != nil {
		r.OK = false
		r.Error = &gpp.TestError{Code: "azure-ai-search.read", Message: err.Error()}
	}
}
