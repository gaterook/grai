package mask

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

// syntheticSecretReplacer expands synthetic secret-prefix placeholders in conformance
// vectors at test runtime so test fixtures never contain literal scanner-triggering tokens.
var syntheticSecretReplacer = strings.NewReplacer(
	"{{STRIPE_LIVE_PREFIX}}", "sk_"+"live_",
	"{{GH_PAT_PREFIX}}", "gh"+"p_",
	"{{SLACK_BOT_PREFIX}}", "xox"+"b-",
	"{{GOOGLE_API_KEY_PREFIX}}", "AI"+"za",
	"{{GCP_OAUTH_PREFIX}}", "ya"+"29.",
	"{{VAULT_TOKEN_PREFIX}}", "hv"+"s.",
)

func TestConformanceMasker(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "masker.json"))
	if err != nil {
		t.Fatalf("read masker.json: %v", err)
	}
	var corpus struct {
		TextCases []struct {
			Name     string   `json:"name"`
			Input    string   `json:"input"`
			Expected string   `json:"expected"`
			Rule     string   `json:"rule"`
			Taint    []string `json:"taint"`
			PII      []string `json:"pii"`
		} `json:"textCases"`
		TreeCases []struct {
			Name     string          `json:"name"`
			Fields   []string        `json:"fields"`
			Input    json.RawMessage `json:"input"`
			Expected json.RawMessage `json:"expected"`
		} `json:"treeCases"`
		BinaryCases []struct {
			Name             string `json:"name"`
			Taint            string `json:"taint"`
			PlainBytesText   string `json:"plainBytesText"`
			MimeType         string `json:"mimeType"`
			ExpectedWithheld bool   `json:"expectedWithheld"`
			ExpectedText     string `json:"expectedText"`
		} `json:"binaryCases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse masker.json: %v", err)
	}

	m := NewMasker(NewSecretFingerprints())

	for _, tc := range corpus.TextCases {
		t.Run("text/"+tc.Name, func(t *testing.T) {
			taint := NewTaint()
			for _, s := range tc.Taint {
				taint.Add(s)
			}
			pol := MaskPolicy{Entropy: true, PII: make(map[Pii]bool)}
			for _, p := range tc.PII {
				pol.PII[Pii(p)] = true
			}
			res := m.Text(syntheticSecretReplacer.Replace(tc.Input), taint, pol)
			if res.Text != tc.Expected {
				t.Fatalf("got  %q\nwant %q", res.Text, tc.Expected)
			}
			if tc.Rule != "" && res.Outcome.ByRule[tc.Rule] == 0 {
				t.Fatalf("expected rule %q in %v", tc.Rule, res.Outcome.ByRule)
			}
		})
	}

	for _, tc := range corpus.TreeCases {
		t.Run("tree/"+tc.Name, func(t *testing.T) {
			inVal, err := canonical.DecodeValue(tc.Input)
			if err != nil {
				t.Fatal(err)
			}
			mt := m.Tree(inVal, NewTaint(), MaskPolicy{Entropy: true, Fields: tc.Fields})
			gotCanon, err := canonical.MarshalString(mt.Tree)
			if err != nil {
				t.Fatal(err)
			}
			wantCanon, err := canonical.MarshalJSONRaw(tc.Expected)
			if err != nil {
				t.Fatal(err)
			}
			if gotCanon != string(wantCanon) {
				t.Fatalf("tree mismatch:\ngot:  %s\nwant: %s", gotCanon, wantCanon)
			}
		})
	}

	for _, tc := range corpus.BinaryCases {
		t.Run("binary/"+tc.Name, func(t *testing.T) {
			taint := NewTaint()
			taint.Add(tc.Taint)
			b64 := base64.StdEncoding.EncodeToString([]byte(tc.PlainBytesText))
			mr := m.Result(gpp.ToolResult{
				Content: []gpp.Content{gpp.ImageContent(b64, tc.MimeType)},
			}, taint, SecretsOnly)
			c := mr.Result.Content[0]
			if tc.ExpectedWithheld {
				if c.Data != nil || c.Text == nil || *c.Text != tc.ExpectedText {
					t.Fatalf("expected withheld block %q, got %+v", tc.ExpectedText, c)
				}
			} else {
				if c.Data == nil || *c.Data != b64 {
					t.Fatalf("expected binary preserved, got %+v", c)
				}
			}
		})
	}
}
