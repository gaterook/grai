package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

func TestConformancePolicyTruthTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "policy-truth-table.json"))
	if err != nil {
		t.Fatalf("read conformance file: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Name                  string `json:"name"`
			Verified              bool   `json:"verified"`
			EndpointEnv           string `json:"endpointEnv"`
			EndpointReadOnly      bool   `json:"endpointReadOnly"`
			ConnectionEnv         string `json:"connectionEnv"`
			Nature                string `json:"nature"`
			RequiresHumanApproval bool   `json:"requiresHumanApproval"`
			Mode                  string `json:"mode"`
			Classification        *struct {
				Kind   string          `json:"kind"`
				RuleID string          `json:"ruleId"`
				Reason string          `json:"reason"`
				Facts  json.RawMessage `json:"facts"`
			} `json:"classification"`
			ExpectedOutcome string `json:"expectedOutcome"`
			ExpectedRuleID  string `json:"expectedRuleId"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse policy-truth-table.json: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("no cases in policy-truth-table.json")
	}

	src := NewStaticPolicySource()
	eng := NewEngine(src)
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			src.Tampered = map[gpp.Env]bool{}
			connEnv := gpp.ParseEnv(tc.ConnectionEnv)
			if !tc.Verified {
				src.Tampered[connEnv] = true
			}
			var schema json.RawMessage
			if tc.RequiresHumanApproval {
				schema = json.RawMessage(`{"type":"object","x-requires-human-approval":true}`)
			}
			var cls *gpp.Classification
			if tc.Classification != nil {
				cls = &gpp.Classification{
					Kind:   gpp.ClassificationKind(tc.Classification.Kind),
					RuleID: tc.Classification.RuleID,
					Reason: tc.Classification.Reason,
					Facts:  tc.Classification.Facts,
				}
			}
			pair := PairView{
				EndpointID:       "ep_1",
				EndpointSlug:     "ep",
				EndpointEnv:      gpp.ParseEndpointEnv(tc.EndpointEnv),
				EndpointReadOnly: tc.EndpointReadOnly,
				ConnectionID:     "cn_1",
				ConnectionName:   "db",
				ConnectionEnv:    connEnv,
				ConnectorType:    "postgres",
				PolicySection:    "sql",
				Tool:             gpp.ToolDefinition{Name: "sql_tool", Nature: gpp.Nature(tc.Nature), InputSchema: schema},
				ToolKey:          "sql_tool",
				Mode:             gpp.Mode(tc.Mode),
			}
			d := eng.Decide(pair, &gpp.ConnectionConfig{ID: "cn_1", Name: "db", Type: "postgres", Env: connEnv}, cls)
			if string(d.Outcome) != tc.ExpectedOutcome {
				t.Fatalf("outcome = %s, want %s", d.Outcome, tc.ExpectedOutcome)
			}
			if d.RuleID != tc.ExpectedRuleID {
				t.Fatalf("ruleId = %q, want %q", d.RuleID, tc.ExpectedRuleID)
			}
		})
	}
}

func TestConformanceStricterMerge(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "stricter-merge.json"))
	if err != nil {
		t.Fatalf("read conformance file: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Name      string          `json:"name"`
			Op        string          `json:"op"`
			Empty     string          `json:"empty"`
			Current   json.RawMessage `json:"current"`
			Candidate json.RawMessage `json:"candidate"`
			Expected  json.RawMessage `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse stricter-merge.json: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("no cases in stricter-merge.json")
	}

	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			cur, _ := canonical.DecodeValue(tc.Current)
			cand, _ := canonical.DecodeValue(tc.Candidate)
			want, _ := canonical.DecodeValue(tc.Expected)

			got := Merge(tc.Op, ParseEmptyMeaning(tc.Empty), cur, cand)
			gotCanon, err := canonical.MarshalString(got)
			if err != nil {
				t.Fatal(err)
			}
			wantCanon, err := canonical.MarshalString(want)
			if err != nil {
				t.Fatal(err)
			}
			if gotCanon != wantCanon {
				t.Fatalf("Merge(%q,%q): got %s, want %s", tc.Op, tc.Empty, gotCanon, wantCanon)
			}
		})
	}
}
