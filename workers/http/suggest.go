package httpconn

import (
	"github.com/gaterook/grai/internal/gpp"
	"regexp"
	"slices"
	"strings"
)

type vendor struct{ name, pattern, method, header, query, user, note string }

var vendors = []vendor{
	{"Anthropic", "^api\\.anthropic\\.com$", "apiKeyHeader", "x-api-key", "", "", "The Anthropic API also needs the header anthropic-version: 2023-06-01: add it under Default headers."},
	{"Azure OpenAI", "\\.openai\\.azure\\.com$", "apiKeyHeader", "api-key", "", "", ""},
	{"Azure AI services", "\\.cognitiveservices\\.azure\\.com$|\\.api\\.cognitive\\.microsoft\\.com$", "apiKeyHeader", "Ocp-Apim-Subscription-Key", "", "", ""},
	{"Azure API Management", "\\.azure-api\\.net$", "apiKeyHeader", "Ocp-Apim-Subscription-Key", "", "", ""},
	{"Datadog", "^api\\.([a-z0-9]+\\.)?(datadoghq\\.com|datadoghq\\.eu|ddog-gov\\.com)$", "apiKeyHeader", "DD-API-KEY", "", "", "Most Datadog reads also need DD-APPLICATION-KEY: add it under More secret headers."},
	{"Supabase", "\\.supabase\\.co$", "apiKeyHeader", "apikey", "", "", ""},
	{"Shopify", "\\.myshopify\\.com$", "apiKeyHeader", "X-Shopify-Access-Token", "", "", ""},
	{"RapidAPI", "\\.p\\.rapidapi\\.com$", "apiKeyHeader", "X-RapidAPI-Key", "", "", "RapidAPI also needs X-RapidAPI-Host with the API's host name: add it under Default headers."},
	{"Figma", "^api\\.figma\\.com$", "apiKeyHeader", "X-Figma-Token", "", "", ""},
	{"ElevenLabs", "^api\\.elevenlabs\\.io$", "apiKeyHeader", "xi-api-key", "", "", ""},
	{"Brave Search", "^api\\.search\\.brave\\.com$", "apiKeyHeader", "X-Subscription-Token", "", "", ""},
	{"Gemini", "^generativelanguage\\.googleapis\\.com$", "apiKeyHeader", "x-goog-api-key", "", "", ""},
	{"Mailgun", "^api\\.mailgun\\.net$|^api\\.eu\\.mailgun\\.net$", "basic", "", "", "api", "Mailgun signs in as the user api with an API key as the password."},
	{"Twilio", "\\.twilio\\.com$", "basic", "", "", "", "Twilio signs in with the Account SID (AC\u2026) as the user and its auth token as the password."},
	{"Atlassian Cloud", "\\.atlassian\\.net$", "basic", "", "", "", "Atlassian Cloud signs in with your account email as the user and an API token as the password."},
	{"Notion", "^api\\.notion\\.com$", "", "", "", "", "The Notion API also needs Notion-Version, such as 2022-06-28: add it under Default headers."},
	{"GitLab", "^gitlab\\.com$|^gitlab\\.", "", "PRIVATE-TOKEN", "", "", ""},
	{"Google", "\\.googleapis\\.com$", "", "X-Goog-Api-Key", "key", "", ""},
}
var headers = []string{"X-API-Key", "api-key", "Ocp-Apim-Subscription-Key", "apikey", "Authorization", "X-Auth-Token", "PRIVATE-TOKEN", "X-Goog-Api-Key", "DD-API-KEY", "X-RapidAPI-Key", "X-Shopify-Access-Token", "X-Subscription-Token", "X-Figma-Token", "xi-api-key"}
var queries = []string{"api_key", "apikey", "key", "access_token", "token", "appid"}

func localSuggestions(c gpp.ConnectionConfig, cfg settings) gpp.Suggestions {
	fields := map[string]gpp.SuggestedField{}
	var notes []string
	set := func(key, value, source string, options []string) {
		f := gpp.SuggestedField{Value: value, Source: source}
		for _, opt := range options {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: opt})
		}
		fields[key] = f
	}
	set("/auth/headerName", "", "common API key headers", headers)
	set("/auth/queryName", "", "common API key parameters", queries)
	for i, b := range cfg.BaseURLs {
		if !strings.Contains(b, "://") {
			b = "https://" + b
		}
		u, e := base(b)
		if e != nil {
			continue
		}
		if u.Scheme == "http" {
			if c.Env == gpp.EnvProd {
				notes = append(notes, "Use HTTPS in production.")
			} else {
				if !cfg.Advanced.AllowPlainHTTP {
					set("/advanced/allowPlainHttp", "true", "HTTP base URL", nil)
				}
				notes = append(notes, "Plain HTTP requires a private address allowed by policy.")
			}
		}
		if i > 0 {
			continue
		}
		for _, v := range vendors {
			ok, _ := regexp.MatchString(v.pattern, strings.ToLower(u.Hostname()))
			if !ok {
				continue
			}
			source := "what the " + v.name + " API expects"
			if v.method != "" {
				if !slices.Contains(c.SecretFields, "/auth/token") {
					set("/auth/type", v.method, source, nil)
				} else if v.method != cfg.Auth.Type {
					notes = append(notes, "Check Authentication. The "+v.name+" API expects "+v.method+".")
				}
			}
			for key, value := range map[string]string{"headerName": v.header, "queryName": v.query, "username": v.user} {
				if value != "" {
					set("/auth/"+key, value, source, []string{value})
				}
			}
			if v.note != "" {
				notes = append(notes, v.note)
			}
			break
		}
	}
	return gpp.Suggestions{Fields: fields, Notes: notes}
}
