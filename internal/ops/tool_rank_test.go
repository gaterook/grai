package ops

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestRankTools(t *testing.T) {
	tools := []ToolSummary{
		{ToolName: "atlassian_searchjiraissuesusingjql", Title: "Search Jira issues using JQL",
			Description: "Search Jira and JSM issues with a JQL query. Use getJiraIssue for one known issue."},
		{ToolName: "atlassian_getjiraissue", Title: "Get Jira issue", Description: "Get a Jira or JSM issue by key or ID."},
		{ToolName: "atlassian_createjiraissue", Title: "Create Jira issue", Description: "Create a new Jira issue in a project."},
		{ToolName: "sentry_search_errors", Description: "Search for error events in Sentry."},
		{ToolName: "pb_getprofile", Title: "getProfile", Description: "Fetch one candidate's profile by ID."},
		{ToolName: "sql_query", ConnectionName: "warehouse-prod", ConnectorType: "postgres",
			Title: "Run a read-only SQL query", Description: "Run one validated read query and roll back its transaction."},
		{ToolName: "sql_execute", Description: "Runs INSERT, UPDATE or DELETE statements after approval."},
		{ToolName: "collect", Title: "Résumé", InputSchema: json.RawMessage(`{"properties":{
			"HTTPTraceId":{"description":"Correlation identifier"},"connection":{"description":"ignored"}
		}}`)},
	}
	for query, want := range map[string]string{
		"find jira tickets": "atlassian_searchjiraissuesusingjql",
		"Get Jira issue":    "atlassian_getjiraissue",
		"jiraissues":        "atlassian_searchjiraissuesusingjql",
		"sentry errors":     "sentry_search_errors",
		"candidate profile": "pb_getprofile",
		"getprofile":        "pb_getprofile",
		"delete rows":       "sql_execute",
		"remove":            "sql_execute",
		"slow sql queries":  "sql_query",
		"warehouse":         "sql_query",
		"postgres":          "sql_query",
		"RÉSUMÉ":            "collect",
		"résumé id":         "collect",
		"trace":             "collect",
		"correlation":       "collect",
	} {
		got := RankTools(tools, query)
		if len(got) == 0 || got[0].ToolName != want {
			t.Errorf("search %q: want %s first, got %+v", query, want, got)
		}
	}
	for _, query := range []string{"the", "quantum entanglement", "ignored"} {
		if matches := RankTools(tools, query); len(matches) != 0 {
			t.Errorf("search %q: unexpected matches %+v", query, matches)
		}
	}
}

func TestRankToolsFieldWeights(t *testing.T) {
	tools := []ToolSummary{
		{ToolName: "add_target", Description: "A snapshot of a snapshot with a snapshot."},
		{ToolName: "snapshot_restore"},
		{ToolName: "snapshot"},
	}
	got := RankTools(tools, "snapshot")
	if len(got) != 3 || got[0].ToolName != "snapshot" || got[1].ToolName != "snapshot_restore" {
		t.Errorf("expected exact name, name term, then repeated description, got %+v", got)
	}
}

func TestRankToolsTieBreakAndBrowse(t *testing.T) {
	tools := []ToolSummary{
		{ToolName: "read_beta", ConnectionName: "shop"},
		{ToolName: "read_alpha", ConnectionName: "shop"},
		{ToolName: "read_alpha", ConnectionName: "bank"},
	}
	for query, want := range map[string][]string{
		"read": {"read_alpha/bank", "read_alpha/shop", "read_beta/shop"},
		"   ":  {"read_beta/shop", "read_alpha/shop", "read_alpha/bank"},
	} {
		var got []string
		for _, tool := range RankTools(tools, query) {
			got = append(got, tool.ToolName+"/"+tool.ConnectionName)
		}
		if !slices.Equal(got, want) {
			t.Errorf("search %q: got %v, want %v", query, got, want)
		}
	}
}

func TestToolStem(t *testing.T) {
	for word, want := range map[string]string{
		"update": "updat", "updates": "updat", "updated": "updat", "updating": "updat",
		"queries": "query", "searches": "search", "status": "status", "running": "run", "filled": "fill",
	} {
		if got := toolStem(word); got != want {
			t.Errorf("toolStem(%q) = %q, want %q", word, got, want)
		}
	}
}
