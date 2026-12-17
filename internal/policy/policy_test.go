package policy

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/mask"
)

func TestFullPolicyEngineTruthTable(t *testing.T) {
	// Exhaustive 2 * 3 * 3 * 2 * 3 * 4 * 4 = 1,728 combinations matching PolicyEngineTest.java!
	src := NewStaticPolicySource()
	eng := NewEngine(src)

	envs := []gpp.Env{gpp.EnvDev, gpp.EnvStage, gpp.EnvProd}
	natures := []gpp.Nature{gpp.NatureRead, gpp.NatureMutation, gpp.NatureMixed}
	modes := []gpp.Mode{gpp.ModeOff, gpp.ModeReadOnly, gpp.ModeApproval, gpp.ModeBypass}
	classifications := []*gpp.Classification{
		{Kind: gpp.ClassificationRead},
		{Kind: gpp.ClassificationMutation, Reason: "UPDATE"},
		{Kind: gpp.ClassificationDeny, RuleID: "x.sql.block_ddl", Reason: "DDL blocked", Hint: "Use migration"},
		nil,
	}

	total := 0
	for _, verified := range []bool{true, false} {
		for _, epEnv := range envs {
			for _, connEnv := range envs {
				for _, ro := range []bool{false, true} {
					for _, nat := range natures {
						for _, mode := range modes {
							for _, cls := range classifications {
								total++
								src.Tampered = map[gpp.Env]bool{}
								if !verified {
									src.Tampered[connEnv] = true
								}
								toolName := "sql_query"
								if nat == gpp.NatureMutation {
									toolName = "sql_execute"
								}
								pair := PairView{
									EndpointID:       "ep_1",
									EndpointSlug:     "ep",
									EndpointEnv:      epEnv,
									EndpointReadOnly: ro,
									ConnectionID:     "cn_1",
									ConnectionName:   "db",
									ConnectionEnv:    connEnv,
									ConnectorType:    "postgres",
									PolicySection:    "sql",
									Tool:             gpp.ToolDefinition{Name: toolName, Nature: nat, DefaultMode: gpp.ModeApproval, ProdDefaultMode: gpp.ModeApproval},
									ToolKey:          toolName,
									Mode:             mode,
								}
								d := eng.Decide(pair, &gpp.ConnectionConfig{ID: "cn_1", Name: "db", Type: "postgres", Env: connEnv}, cls)

								wantOut, wantRule := expectedTruthRow(verified, epEnv, ro, connEnv, nat, mode, cls)
								if d.Outcome != wantOut {
									t.Fatalf("case(v=%v ep=%s ro=%v cn=%s nat=%s mode=%s cls=%v): outcome=%s, want %s",
										verified, epEnv, ro, connEnv, nat, mode, cls, d.Outcome, wantOut)
								}
								if d.RuleID != wantRule {
									t.Fatalf("case(v=%v ep=%s ro=%v cn=%s nat=%s mode=%s cls=%v): rule=%q, want %q",
										verified, epEnv, ro, connEnv, nat, mode, cls, d.RuleID, wantRule)
								}
							}
						}
					}
				}
			}
		}
	}
	if total != 1728 {
		t.Fatalf("expected 1728 combinations, tested %d", total)
	}
}

func expectedTruthRow(verified bool, epEnv gpp.Env, ro bool, connEnv gpp.Env, nat gpp.Nature, mode gpp.Mode, cls *gpp.Classification) (Outcome, string) {
	if !verified {
		return OutcomeDeny, IntegrityRule
	}
	if mode == gpp.ModeOff {
		return OutcomeUnknownTool, ""
	}
	if cls == nil {
		return OutcomeDeny, "core.classify-error"
	}
	if cls.Kind == gpp.ClassificationDeny {
		return OutcomeDeny, cls.RuleID
	}
	if (epEnv == gpp.EnvProd) != (connEnv == gpp.EnvProd) {
		return OutcomeDeny, "core.prod-isolation"
	}
	mut := cls.Kind == gpp.ClassificationMutation || nat == gpp.NatureMutation
	if ro && (mut || mode == gpp.ModeBypass) {
		return OutcomeDeny, string(epEnv) + ".endpoint.read-only"
	}
	if mode == gpp.ModeBypass {
		return OutcomeAllow, "core.bypass"
	}
	if mut {
		return OutcomeApproval, string(connEnv) + ".sql.write-approval"
	}
	if mode == gpp.ModeApproval {
		return OutcomeApproval, string(connEnv) + ".sql.approval-mode"
	}
	return OutcomeAllow, ""
}

func TestHumanApprovalOverridesBypassAndTempBypass(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	eng := NewEngine(NewStaticPolicySource()).WithClock(func() time.Time { return now })

	// 1. Classification fact requiresHumanApproval overrides BYPASS.
	pair := PairView{
		EndpointSlug: "ep", EndpointEnv: gpp.EnvDev, ConnectionName: "db", ConnectionEnv: gpp.EnvDev,
		ConnectorType: "postgres", PolicySection: "sql",
		Tool: gpp.ToolDefinition{Name: "sql_execute", Nature: gpp.NatureMutation}, Mode: gpp.ModeBypass,
	}
	cls := &gpp.Classification{Kind: gpp.ClassificationMutation, Facts: json.RawMessage(`{"requiresHumanApproval":true}`)}
	if d := eng.Decide(pair, nil, cls); d.Outcome != OutcomeApproval || d.RuleID != "dev.sql.human-approval" {
		t.Fatalf("expected human approval, got %+v", d)
	}

	// 2. Schema x-requires-human-approval overrides BYPASS.
	pair.Tool.InputSchema = json.RawMessage(`{"type":"object","x-requires-human-approval":true}`)
	if d := eng.Decide(pair, nil, &gpp.Classification{Kind: gpp.ClassificationMutation}); d.Outcome != OutcomeApproval {
		t.Fatalf("expected human approval from schema, got %+v", d)
	}

	// 3. Temporary bypass works while unexpired, reverts to APPROVAL once expired.
	future := now.Add(10 * time.Minute)
	past := now.Add(-1 * time.Minute)
	p2 := PairView{
		EndpointSlug: "ep", EndpointEnv: gpp.EnvDev, ConnectionName: "db", ConnectionEnv: gpp.EnvDev,
		ConnectorType: "postgres", PolicySection: "sql",
		Tool:            gpp.ToolDefinition{Name: "sql_execute", Nature: gpp.NatureMutation},
		Mode:            gpp.ModeApproval,
		TempBypassUntil: &future,
	}
	if d := eng.Decide(p2, nil, &gpp.Classification{Kind: gpp.ClassificationMutation}); d.Outcome != OutcomeAllow || d.RuleID != "core.bypass" {
		t.Fatalf("active temp bypass should allow, got %+v", d)
	}
	p2.TempBypassUntil = &past
	if d := eng.Decide(p2, nil, &gpp.Classification{Kind: gpp.ClassificationMutation}); d.Outcome != OutcomeApproval {
		t.Fatalf("expired temp bypass should require approval, got %+v", d)
	}
}

func TestStricterMergeAllOpsAndEmptyModes(t *testing.T) {
	mustCanon := func(v any) string {
		s, err := canonical.MarshalString(v)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	cases := []struct {
		op    string
		empty EmptyMeaning
		cur   any
		cand  any
		want  string
	}{
		{"min", EmptyAll, 100, 20, "20"},
		{"min", EmptyAll, 100, 2000, "100"},
		{"max", EmptyAll, 3, 5, "5"},
		{"max", EmptyAll, 3, 1, "3"},
		{"min-positive", EmptyAll, 0, 24, "24"},
		{"min-positive", EmptyAll, 24, 0, "24"},
		{"min-positive", EmptyAll, 24, 12, "12"},
		{"min-positive", EmptyAll, 24, -1, "24"},
		{"or", EmptyAll, true, false, "true"},
		{"or", EmptyAll, false, true, "true"},
		{"and", EmptyAll, true, false, "false"},
		{"and", EmptyAll, false, true, "false"},
		{"union", EmptyAll, []any{"a", "b"}, []any{"b", "c"}, `["a","b","c"]`},
		{"intersect", EmptyAll, []any{"a", "b"}, []any{"b", "c"}, `["b"]`},
		{"intersect", EmptyAll, []any{}, []any{"b"}, `["b"]`},
		{"intersect", EmptyAll, []any{"a"}, []any{"z"}, `["\u0000none"]`},
		{"intersect", EmptyNone, []any{}, []any{"https://api.example.com/"}, `[]`},
		{"intersect", EmptyNone, nil, []any{"https://api.example.com/"}, `[]`},
		{"intersect", EmptyNone, []any{"a", "b"}, []any{}, `[]`},
		{"intersect", EmptyConnectorDefault, []any{}, []any{"kube-system"}, `["kube-system","\u0000within-default"]`},
		{"intersect", EmptyConnectorDefault, []any{"a", "b"}, []any{}, `["a","b","\u0000within-default"]`},
		{"intersect", EmptyConnectorDefault, []any{"a", "b", WithinDefaultSentinel}, []any{"b", "c"}, `["b","\u0000within-default"]`},
		{"", EmptyAll, true, false, "true"},
	}

	for _, tc := range cases {
		got := mustCanon(Merge(tc.op, tc.empty, tc.cur, tc.cand))
		if got != tc.want {
			t.Errorf("Merge(%q,%q,%v,%v) = %s, want %s", tc.op, tc.empty, tc.cur, tc.cand, got, tc.want)
		}
	}
}

func TestLimitsAndMaskingNarrowing(t *testing.T) {
	eng := NewEngine(NewStaticPolicySource())
	pair := PairView{
		EndpointSlug: "prod-ep", EndpointEnv: gpp.EnvProd, ConnectionName: "orders", ConnectionEnv: gpp.EnvProd,
		ConnectorType: "postgres", PolicySection: "sql",
		Tool:           gpp.ToolDefinition{Name: "sql_query", Nature: gpp.NatureRead},
		Mode:           gpp.ModeReadOnly,
		EndpointLimits: map[string]any{"rowLimit": 2000, "toolTimeoutSeconds": 4, "denyDdl": false, "pii": []any{}},
		Overrides:      map[string]any{"rowLimit": 20, "fields": []any{"users.ssn"}, "entropy": false},
	}
	d := eng.Decide(pair, nil, &gpp.Classification{Kind: gpp.ClassificationRead})
	if d.Limits.MaxRows != 20 || d.Limits.ToolTimeoutMs != 4000 {
		t.Fatalf("unexpected limits: %+v", d.Limits)
	}
	if !d.Mask.Entropy || !d.Mask.HasPII(mask.PiiEmail) || len(d.Mask.Fields) != 1 || d.Mask.Fields[0] != "users.ssn" {
		t.Fatalf("mask narrowing failed: %+v", d.Mask)
	}
}

func TestUnifiedEndpointServesDevStageAndProdWithConnectionEnvRules(t *testing.T) {
	eng := NewEngine(NewStaticPolicySource())

	for _, epEnv := range []gpp.Env{"", gpp.Env("ALL"), gpp.Env("UNIFIED")} {
		// 1. PROD read on unified endpoint -> ALLOW with PROD limits, PROD PII masking, and View.Env == prod!
		prodReadPair := PairView{
			EndpointID: "ep_default", EndpointSlug: "default", EndpointEnv: epEnv,
			ConnectionID: "cn_prod", ConnectionName: "pb-mongodb-prod", ConnectionEnv: gpp.EnvProd,
			ConnectorType: "postgres", PolicySection: "sql",
			Tool: gpp.ToolDefinition{Name: "sql_query", Nature: gpp.NatureRead},
			Mode: gpp.ModeReadOnly,
		}
		prodRead := eng.Decide(prodReadPair, &gpp.ConnectionConfig{ID: "cn_prod", Name: "pb-mongodb-prod", Type: "postgres", Env: gpp.EnvProd}, &gpp.Classification{Kind: gpp.ClassificationRead})
		if prodRead.Outcome != OutcomeAllow || prodRead.RuleID != "" {
			t.Fatalf("unified epEnv=%q prod read denied: %+v", epEnv, prodRead)
		}
		if prodRead.View.Env != gpp.EnvProd || prodRead.Limits.MaxRows != 100 || prodRead.Limits.ToolTimeoutMs != 5000 || prodRead.RatePerToken != 60 || prodRead.RatePerTool != 20 {
			t.Fatalf("unified epEnv=%q prod read did not get PROD limits/view: view=%+v limits=%+v rate=%d/%d", epEnv, prodRead.View, prodRead.Limits, prodRead.RatePerToken, prodRead.RatePerTool)
		}
		if !prodRead.Mask.HasPII(mask.PiiEmail) || !prodRead.Mask.HasPII(mask.PiiPhone) || !prodRead.Mask.HasPII(mask.PiiCard) {
			t.Fatalf("unified epEnv=%q prod read missing PROD PII masking: %+v", epEnv, prodRead.Mask)
		}

		// 2. PROD mutation on unified endpoint -> APPROVAL with prod rule prefix!
		prodMutPair := prodReadPair
		prodMutPair.Tool = gpp.ToolDefinition{Name: "sql_execute", Nature: gpp.NatureMutation}
		prodMutPair.Mode = gpp.ModeApproval
		prodMut := eng.Decide(prodMutPair, &gpp.ConnectionConfig{ID: "cn_prod", Name: "pb-mongodb-prod", Type: "postgres", Env: gpp.EnvProd}, &gpp.Classification{Kind: gpp.ClassificationMutation, Reason: "DELETE"})
		if prodMut.Outcome != OutcomeApproval || prodMut.RuleID != "prod.sql.write-approval" {
			t.Fatalf("unified epEnv=%q prod mutation unexpected decision: %+v", epEnv, prodMut)
		}

		// 3. DEV read on the exact same unified endpoint -> ALLOW with DEV limits & no default PII!
		devReadPair := PairView{
			EndpointID: "ep_default", EndpointSlug: "default", EndpointEnv: epEnv,
			ConnectionID: "cn_dev", ConnectionName: "pb-mongodb-dev", ConnectionEnv: gpp.EnvDev,
			ConnectorType: "postgres", PolicySection: "sql",
			Tool: gpp.ToolDefinition{Name: "sql_query", Nature: gpp.NatureRead},
			Mode: gpp.ModeReadOnly,
		}
		devRead := eng.Decide(devReadPair, &gpp.ConnectionConfig{ID: "cn_dev", Name: "pb-mongodb-dev", Type: "postgres", Env: gpp.EnvDev}, &gpp.Classification{Kind: gpp.ClassificationRead})
		if devRead.Outcome != OutcomeAllow || devRead.View.Env != gpp.EnvDev || devRead.Limits.MaxRows != 1000 || devRead.Limits.ToolTimeoutMs != 30000 || devRead.RatePerToken != 120 {
			t.Fatalf("unified epEnv=%q dev read unexpected: %+v", epEnv, devRead)
		}
		if devRead.Mask.HasPII(mask.PiiEmail) {
			t.Fatalf("unified epEnv=%q dev read should not have prod default PII: %+v", epEnv, devRead.Mask)
		}

		// 4. STAGE read on unified endpoint -> ALLOW with STAGE view!
		stagePair := devReadPair
		stagePair.ConnectionEnv = gpp.EnvStage
		stageRead := eng.Decide(stagePair, &gpp.ConnectionConfig{ID: "cn_stage", Name: "pb-stage", Type: "postgres", Env: gpp.EnvStage}, &gpp.Classification{Kind: gpp.ClassificationRead})
		if stageRead.Outcome != OutcomeAllow || stageRead.View.Env != gpp.EnvStage {
			t.Fatalf("unified epEnv=%q stage read unexpected: %+v", epEnv, stageRead)
		}

		// 5. Read-only unified endpoint uses connection env for rule ID (never empty prefix).
		roProd := prodMutPair
		roProd.EndpointReadOnly = true
		roDec := eng.Decide(roProd, nil, &gpp.Classification{Kind: gpp.ClassificationMutation})
		if roDec.Outcome != OutcomeDeny || roDec.RuleID != "prod.endpoint.read-only" {
			t.Fatalf("unified read-only epEnv=%q unexpected decision: %+v", epEnv, roDec)
		}
	}
}
