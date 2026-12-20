package azure

import (
	"context"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"testing"
)

func TestMaskPolicy(t *testing.T) {
	const w = weak
	// holes nests a string literal in n interpolated strings; 16 may nest.
	holes := func(n int) string {
		s := `"` + w + `"`
		for range n {
			s = `$"{` + s + `}"`
		}
		return s
	}
	long := strings.Repeat("a", 256)
	for _, tc := range []struct {
		name, text, want string
		masked           int
	}{
		// Code and named values hold no secret and stay readable.
		{"expression", `<set-variable name="token" value="@(context.Request.Headers.GetValueOrDefault(&quot;Authorization&quot;,&quot;&quot;).Split(' ').Last())" />`, "", 0},
		{"raw expression", `<set-variable name="token" value="@(context.Request.Headers.GetValueOrDefault("Authorization","").Split(' ').Last())" />`, "", 0},
		{"variable lookup", `<set-variable name="accessToken" value="@((string)context.Variables[&quot;bearer&quot;])" />`, "", 0},
		{"status code", `<set-variable name="code" value="@(context.Response.StatusCode)" />`, "", 0},
		{"named value", `<set-variable name="apiKey" value="{{backend-api-key}}" />`, "", 0},
		{"named value header", `<set-header name="x-api-key" exists-action="override"><value>{{backend-api-key}}</value></set-header>`, "", 0},
		{"named value key", `<validate-jwt header-name="Authorization"><issuer-signing-keys><key>{{jwt-signing-key}}</key></issuer-signing-keys></validate-jwt>`, "", 0},
		{"blank values", `<set-header name="x-api-key"><value /><value> </value></set-header><set-variable name="token" value="" />`, "", 0},
		{"ordinary names", `<set-variable name="region" value="` + w + `" /><set-header name="x-trace"><value>` + w + `</value></set-header>`, "", 0},
		// Literal values of secret elements are masked, around named values
		// and inside code.
		{"literal", `<set-variable name="apiKey" value="` + w + `" />`, `<set-variable name="apiKey" value="‹masked›" />`, 1},
		{"literal around named values", `<set-variable name="apiKey" value=" {{a}}-` + w + `-{{b}} " />`, `<set-variable name="apiKey" value=" {{a}}‹masked›{{b}} " />`, 1},
		{"header prefix", `<set-header name="Authorization"><value>Bearer {{token}}</value></set-header>`, `<set-header name="Authorization"><value>‹masked› {{token}}</value></set-header>`, 1},
		{"header expression", `<set-header name="Authorization"><value>@(&quot;Bearer &quot; + (string)context.Variables[&quot;token&quot;])</value></set-header>`,
			`<set-header name="Authorization"><value>@(&quot;‹masked› &quot; + (string)context.Variables[&quot;token&quot;])</value></set-header>`, 1},
		{"default of a lookup", `<set-variable name="clientSecret" value="@(context.Variables.GetValueOrDefault&lt;string&gt;(&quot;fallback&quot;, &quot;` + w + `&quot;))" />`,
			`<set-variable name="clientSecret" value="@(context.Variables.GetValueOrDefault&lt;string&gt;(&quot;fallback&quot;, &quot;‹masked›&quot;))" />`, 1},
		{"compared literal", `<set-variable name="token" value="@(context.Variables[&quot;k&quot;] == &quot;` + w + `&quot;)" />`,
			`<set-variable name="token" value="@(context.Variables[&quot;k&quot;] == &quot;‹masked›&quot;)" />`, 1},
		{"statement block and comment", `<set-variable name="apiKey" value="@{ var s = &quot;` + w + `&quot;; /* ` + w + ` */ return s; }" />`,
			`<set-variable name="apiKey" value="@{ var s = &quot;‹masked›&quot;; /* ‹masked› */ return s; }" />`, 1},
		{"escaped braces", `<set-variable name="apiKey" value="@($"{{{x}}}` + w + `")" />`, `<set-variable name="apiKey" value="@($"‹masked›{x}‹masked›")" />`, 1},
		{"verbatim and interpolated strings", `<set-variable name="apiKey" value="@(@"Sup3r""Weak" + $"{context.Variables["k"]}:` + w + `")" />`,
			`<set-variable name="apiKey" value="@(@"‹masked›" + $"{context.Variables["k"]}‹masked›")" />`, 1},
		{"character literals", `<set-variable name='token' value='@(context.Request.Headers.GetValueOrDefault("X-Key", "").Trim(' ', '"') + "` + w + `")' />`,
			`<set-variable name='token' value='@(context.Request.Headers.GetValueOrDefault("X-Key", "").Trim(' ', '"') + "‹masked›")' />`, 1},
		{"escaped quotes", `<set-variable name="apiKey" value="@("\"` + w + `\"")" />`, `<set-variable name="apiKey" value="@("‹masked›")" />`, 1},
		{"space around an expression", `<set-variable name="apiKey" value=" @("` + w + `") " />`, `<set-variable name="apiKey" value=" @("‹masked›") " />`, 1},
		{"signing key", `<issuer-signing-keys><key id="a>b">` + w + `</key><key certificate-id="c1" /></issuer-signing-keys>`,
			`<issuer-signing-keys><key id="a>b">‹masked›</key><key certificate-id="c1" /></issuer-signing-keys>`, 1},
		{"value before an escaped name", `<set-variable value="` + w + `" name="api&#75;ey" />`, `<set-variable value="‹masked›" name="api&#75;ey" />`, 1},
		{"hexadecimal reference in a name", `<set-variable name="api&#x4B;ey" value="` + w + `" />`, `<set-variable name="api&#x4B;ey" value="‹masked›" />`, 1},
		{"value without quotes", `<set-variable name="password" value=` + w + ` />`, `<set-variable name="password" value=‹masked› />`, 1},
		{"value without quotes before />", `<set-variable name="password" value=` + w + `/>`, `<set-variable name="password" value=‹masked›/>`, 1},
		{"commented out", `<!-- <set-header name="x-api-key"><value>` + w + `</value></set-header> -->`, `<!-- <set-header name="x-api-key"><value>‹masked›</value></set-header> -->`, 1},
		{"letters written as references", `<set-variable name="apiKey" value="@(&#97;bc + &#x47;etValueOrDefault(&quot;` + w + `&quot;))" />`,
			`<set-variable name="apiKey" value="@(&#97;bc + &#x47;etValueOrDefault(&quot;‹masked›&quot;))" />`, 1},
		{"nested holes", `<set-variable name="apiKey" value="@(` + holes(16) + `)" />`,
			`<set-variable name="apiKey" value="@(` + strings.Replace(holes(16), w, masked, 1) + `)" />`, 1},
		{"long escape in a character literal", `<set-variable name="apiKey" value="@(x.Trim('\U00000041') + &quot;` + w + `&quot;)" />`,
			`<set-variable name="apiKey" value="@(x.Trim('\U00000041') + &quot;‹masked›&quot;)" />`, 1},
		{"value tag at the end", `<set-header name="x-api-key"><value>` + w + `</value><value>`, `<set-header name="x-api-key"><value>‹masked›</value><value>`, 1},
		{"long named value", `<set-variable name="apiKey" value="{{` + long + `}}" />`, "", 0},
		{"single argument", `<set-variable name="token" value="@(context.Variables.ContainsKey(&quot;token&quot;))" />`, "", 0},
		{"line comment", `<set-variable name="apiKey" value="@{ // ` + w + `&#10;return &quot;` + w + `&quot;; }" />`,
			`<set-variable name="apiKey" value="@{ // ‹masked›&#10;return &quot;‹masked›&quot;; }" />`, 1},
		// In rawxml a reference to a line end is text, and a raw line comment
		// that holds one runs on to the next plain line end: the code up to
		// it is comment there, so the rest of the value is masked.
		{"reference to a line end in a raw line comment", "<set-variable name=\"apiKey\" value=\"@{ // note&#10;return " + w + ";\nreturn \"\"; }\" />",
			`<set-variable name="apiKey" value="@{ // ‹masked›" />`, 1},
		{"reference to a line end in a raw line comment of a header", "<set-header name=\"x-api-key\"><value>@{ // note&#10;var k = " + w + ";\nreturn k; }</value></set-header>",
			`<set-header name="x-api-key"><value>@{ // ‹masked›</value></set-header>`, 1},
		{"references to line ends in raw line comments of two values", `<set-variable name="apiKey" value="@{ // a&#10;return 1; }" />` + "<set-variable name=\"apiKey\" value=\"@{ // b&#10;return " + w + ";\nreturn 2; }\" />",
			`<set-variable name="apiKey" value="@{ // ‹masked›&#10;return 1; }" /><set-variable name="apiKey" value="@{ // ‹masked›" />`, 2},
		{"plain line end in a raw line comment", "<set-variable name=\"apiKey\" value=\"@{ // note\nreturn &quot;" + w + "&quot;;\n}\" />",
			"<set-variable name=\"apiKey\" value=\"@{ // ‹masked›\nreturn &quot;‹masked›&quot;;\n}\" />", 1},
		{"reference to a line end in a line comment written with references", "<set-variable name=\"apiKey\" value=\"@{ &#47;&#47; note&#10;return &quot;" + w + "&quot;;\n}\" />",
			"<set-variable name=\"apiKey\" value=\"@{ &#47;&#47; ‹masked›&#10;return &quot;‹masked›&quot;;\n}\" />", 1},
		{"closing tag lookalike", `<set-header name="x-api-key"><value>a</values>` + w + `</value></set-header>`, `<set-header name="x-api-key"><value>‹masked›</value></set-header>`, 1},
		{"unclosed closing tag", `<set-header name="x-api-key"></set-header x><value>` + w + `</value>`, `<set-header name="x-api-key"></set-header x><value>‹masked›</value>`, 1},
		// In rawxml a reference inside a string is text, in xml the character
		// it stands for. A string that holds a quote written the other way
		// from its opening quote ends elsewhere in the other format, and is
		// masked to the end of its value.
		{"reference to a quote in a string", `<set-variable name="apiKey" value="@("key=&quot;` + w + `&quot;")" />`, `<set-variable name="apiKey" value="@("‹masked›" />`, 1},
		{"numeric reference to a quote in a string", `<set-variable name="apiKey" value="@("key=&#34;` + w + `&#34;")" />`, `<set-variable name="apiKey" value="@("‹masked›" />`, 1},
		{"references to quotes in a header value", `<set-header name="Authorization" exists-action="override"><value>@("Digest username=&quot;svc&quot;, response=&quot;` + w + `&quot;")</value></set-header>`,
			`<set-header name="Authorization" exists-action="override"><value>@("‹masked›</value></set-header>`, 1},
		{"markup with references in a header value", `<set-header name="x-api-key" exists-action="override"><value>@("<Auth key=&quot;` + w + `&quot;/>")</value></set-header>`,
			`<set-header name="x-api-key" exists-action="override"><value>@("‹masked›</value></set-header>`, 1},
		{"reference to a backslash in a string", `<set-variable name="apiKey" value="@("C:&#92;" + "` + w + `" + "x")" />`, `<set-variable name="apiKey" value="@("‹masked›" />`, 1},
		{"quote in a string opened by a reference", `<set-header name="x-api-key"><value>@(&quot;a"` + w + `&quot;)</value></set-header>`, `<set-header name="x-api-key"><value>@(&quot;‹masked›</value></set-header>`, 1},
		{"reference to a quote after a verbatim string", `<set-variable name="apiKey" value="@(@"` + w + `"&quot;&quot;)" />`, `<set-variable name="apiKey" value="@(@"‹masked›" />`, 1},
		{"references to braces in an interpolated string", `<set-variable name="apiKey" value="@($"a&#123;` + w + `&#125;")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"reference to a star in a comment", `<set-variable name="apiKey" value="@{ /* a &#42;/ ` + w + ` */ return 1; }" />`, `<set-variable name="apiKey" value="@{ /* ‹masked›" />`, 1},
		{"reference to a quote in a name", `<set-variable name="apiKey" value="@(context.Variables["k&quot;"] + "` + w + `")" />`, `<set-variable name="apiKey" value="@(context.Variables["‹masked›" />`, 1},
		{"references to other characters in a string", `<set-variable name="apiKey" value="@("a&lt;b" + "` + w + `")" />`, `<set-variable name="apiKey" value="@("‹masked›" + "‹masked›")" />`, 1},
		{"verbatim string written with references", `<set-variable name="apiKey" value="@(@&quot;a&quot;&quot;b&quot; + &quot;` + w + `&quot;)" />`,
			`<set-variable name="apiKey" value="@(@&quot;‹masked›&quot; + &quot;‹masked›&quot;)" />`, 1},
		{"verbatim string closed by a reference and a quote", `<set-variable name="apiKey" value="@(@&quot;a&quot;"` + w + `")" />`, `<set-variable name="apiKey" value="@(@&quot;‹masked›" />`, 1},
		// Every quote after a verbatim string that never closes is one of a
		// pair, and a regular string can still close at the second.
		{"strings after a verbatim string that never closes", `<set-variable name="region" value='@(@"x' /><set-variable name=apiKey value='@("" + "")' />`, "", 0},
		{"quote in an interpolated string opened by a reference", `<set-header name="x-api-key"><value>@($&quot;a"` + w + `&quot;)</value></set-header>`, `<set-header name="x-api-key"><value>@($&quot;‹masked›</value></set-header>`, 1},
		{"quotes written two ways in an interpolated string", `<set-header name="x-api-key"><value>@($@&quot;a&quot;"` + w + `")</value></set-header>`, `<set-header name="x-api-key"><value>@($@&quot;‹masked›</value></set-header>`, 1},
		{"references to braces after holes", `<set-variable name="apiKey" value="@($"a{x}b{y}c&#123;` + w + `")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"reference to a closing brace in an interpolated string", `<set-variable name="apiKey" value="@($"a&#125;` + w + `")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"reference to a quote in an interpolated string", `<set-variable name="apiKey" value="@($"a&quot;` + w + `")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"reference to a backslash in an interpolated string", `<set-variable name="apiKey" value="@($"a&#92;" + "` + w + `")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"braces written two ways in an interpolated string", `<set-variable name="apiKey" value="@($"{&#123;` + w + `}}")" />`, `<set-variable name="apiKey" value="@($"‹masked›" />`, 1},
		{"comment written with references", `<set-variable name="apiKey" value="@{ &#47;&#42; ` + w + ` &#42;&#47; return 1; }" />`, `<set-variable name="apiKey" value="@{ &#47;&#42; ‹masked› &#42;&#47; return 1; }" />`, 1},
		{"reference to a slash in a comment", `<set-variable name="apiKey" value="@{ /* a *&#47; ` + w + ` */ return 1; }" />`, `<set-variable name="apiKey" value="@{ /* ‹masked›" />`, 1},
		// Each part of a value is masked on its own, so the code and named
		// values between them stay readable. A value with more parts than
		// are kept is masked once, from its first part to its last.
		{"many parts", `<set-variable name="apiKey" value="@("` + strings.Repeat(`abcdefghijkl" + "`, 8) + `abcdefghijkl")" />`,
			`<set-variable name="apiKey" value="@("` + strings.Repeat(masked+`" + "`, 8) + masked + `")" />`, 1},
		{"short parts", `<set-variable name="apiKey" value="@("a" + "b" + "c")" />`, `<set-variable name="apiKey" value="@("‹masked›" + "‹masked›" + "‹masked›")" />`, 1},
		{"parts as long as a mask", `<set-variable name="apiKey" value="@("abcdef" + "ghijkl")" />`, `<set-variable name="apiKey" value="@("‹masked›" + "‹masked›")" />`, 1},
		{"short parts around named values", `<set-header name="Authorization" exists-action="override"><value>@("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("{{api-user}}:{{api-password}}")))</value></set-header>`,
			`<set-header name="Authorization" exists-action="override"><value>@("‹masked› " + Convert.ToBase64String(Encoding.UTF8.GetBytes("{{api-user}}‹masked›{{api-password}}")))</value></set-header>`, 1},
		{"short parts around a lookup", `<set-header name="Cookie" exists-action="override"><value>@("a=" + (string)context.Variables["sid"] + "; b=1")</value></set-header>`,
			`<set-header name="Cookie" exists-action="override"><value>@("‹masked›" + (string)context.Variables["sid"] + "‹masked›")</value></set-header>`, 1},
		{"more parts than are kept", `<set-variable name="apiKey" value="@("` + strings.Repeat(`a" + "`, maxParts) + `a")" />`, `<set-variable name="apiKey" value="@("‹masked›")" />`, 1},
		// A secret value that never closes ends with its line or at the next
		// tag, as one cut off or in prose that names the elements does, and
		// a key, which tools wrap over lines, at the next tag.
		{"value cut off", `<set-header name="x-api-key"><value>` + w, `<set-header name="x-api-key"><value>‹masked›`, 1},
		{"unclosed value ends with its line", `<set-header name="x-api-key"><value>` + w + "\n<base />", "<set-header name=\"x-api-key\"><value>‹masked›\n<base />", 1},
		{"unclosed value ends at the next tag", `<set-header name="x-api-key"><value>` + w + ` <forward-request timeout="60" />`, `<set-header name="x-api-key"><value>‹masked› <forward-request timeout="60" />`, 1},
		{"unclosed value after an expression", `<set-header name="Authorization"><value>@("Bearer " + x)` + "\nnext", "<set-header name=\"Authorization\"><value>@(\"‹masked› \" + x)\nnext", 1},
		{"unclosed value after an expression with a bracket", `<set-header name="Authorization"><value>@(n < 1 ? "Bearer " : x) tail text` + "\nnext",
			"<set-header name=\"Authorization\"><value>@(n < 1 ? \"‹masked› \" : x) ‹masked›\nnext", 1},
		{"unclosed value before a key", `<set-header name="x-api-key"><value>` + w + "\n<issuer-signing-keys><key>a<b>" + w + "</b></key></issuer-signing-keys>",
			"<set-header name=\"x-api-key\"><value>‹masked›\n<issuer-signing-keys><key>‹masked›</key></issuer-signing-keys>", 2},
		{"prose naming the elements", "Use <set-header name=\"Ocp-Apim-Subscription-Key\"> with a <value> child.\nRate limits: 100 calls per minute.",
			"Use <set-header name=\"Ocp-Apim-Subscription-Key\"> with a <value> ‹masked›\nRate limits: 100 calls per minute.", 1},
		{"unclosed values without text", `<set-header name="x-api-key"><value><set-header name="x-api-key"><value>`, "", 0},
		{"unclosed key over lines", "<issuer-signing-keys><key>\n  MIIBIjANBgkqhkiG9w0B\n  AQEFAAOCAQ8AMIIBCgKC\n<x/>", "<issuer-signing-keys><key>\n  ‹masked›\n<x/>", 1},
		{"unclosed key to the end", "<issuer-signing-keys><key>\n  MIIBIjANBgkqhkiG9w0B\n  AQEFAAOCAQ8AMIIBCgKC", "<issuer-signing-keys><key>\n  ‹masked›", 1},
		// A tag cut off by the end of the text is masked only when it is a
		// policy element whose name it never reached or that was cut.
		{"tag cut off", `<set-variable value="` + w + `" na`, `<set-variable value="‹masked›" na`, 1},
		{"name cut off", `<set-variable value="` + w + `" name="apiK`, `<set-variable value="‹masked›" name="apiK`, 1},
		{"ordinary name cut off", `<set-variable value="westeurope" name="regi`, `<set-variable value="‹masked›" name="regi`, 1},
		{"ordinary tag cut off", `<set-variable name="region" value="westeurope" `, "", 0},
		{"html input cut off", `<form><label>Find</label><input type="text" value="Search orders`, "", 0},
		{"html option cut off", `<select><option value="westeurope">West Europe</option><option value="northeurope`, "", 0},
		// What breaks off where it would hold a secret is masked to the end.
		{"holes nested too deep", `<set-variable name="apiKey" value="@(` + holes(17) + `)" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"character literal too long", `<set-variable name="apiKey" value="@(x.Trim('abcdefghij') + &quot;` + w + `&quot;)" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"named value too long", `<set-variable name="apiKey" value="{{` + long + `a}}" />`, `<set-variable name="apiKey" value="‹masked›" />`, 1},
		// A tag with more names that may name a secret than are tested, or a
		// name too long to test, is taken as secret.
		{"three names", `<set-variable name="tokenName" name="keyId" name="apiKey" value="westeurope" />`, `<set-variable name="tokenName" name="keyId" name="apiKey" value="‹masked›" />`, 1},
		{"name too long to test", `<set-variable name="` + long + `KeyName" value="westeurope" />`, `<set-variable name="` + long + `KeyName" value="‹masked›" />`, 1},
		{"value cut off with a named value", `<set-variable name="apiKey" value="{{a}} ` + w, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"broken expression", `<set-variable name="apiKey" value="@("` + w + `" + @("x"))" /><set-variable name="region" value="westeurope" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"mismatched bracket", `<set-variable name="apiKey" value="@(&quot;` + w + `&quot;}" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"text after an expression", `<set-variable name="apiKey" value="@(&quot;a&quot;)` + w + `" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"broken value before another", `<set-variable name="apiKey" value="@(x" value="` + w + `" />`, `<set-variable name="apiKey" value="‹masked›`, 1},
		{"broken expression in a value", `<set-header name="x-api-key"><value>@("` + w + `" + @("x"))</value></set-header>`, `<set-header name="x-api-key"><value>‹masked›`, 1},
		{"value tag cut off", `<set-header name="x-api-key"><value data-x="` + w, `<set-header name="x-api-key"><value ‹masked›`, 1},
		{"value tag broken", `<set-header name="x-api-key"><value <b>` + w + `</b></value></set-header>`, `<set-header name="x-api-key"><value ‹masked›</value></set-header>`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.text
			}
			if got, n := maskPolicy(context.Background(), tc.text, false); got != want || n != tc.masked {
				t.Errorf("got %d %s\nwant %d %s", n, got, tc.masked, want)
			}
		})
	}
}

// Each byte is read a few times at most however tags, expressions, strings
// and comments break off, so twice the text takes twice the work, well
// within the budget.
func TestMaskPolicyWorkGrowsLinearly(t *testing.T) {
	const (
		none = iota // nothing is masked
		each        // each copy masks one value
		rest        // the first copy masks the rest of the text
	)
	for _, tc := range []struct {
		unit string
		want int
	}{
		// Shapes that made a search start again from every tag.
		{`<a b="@(<x c="d">`, none},
		{`<a b="@{<x c="d">`, none},
		{`<a b='@(<x c='d'>`, none},
		{`<key><set-header name="x">`, none},
		{`<value><set-header name="x">`, none},
		{`<a b='@(" `, none},
		// Strings and comments that never close, each read once.
		{`<a b='@(\"`, none},
		{`<a b='@(\&quot;`, none},
		{`<a b="@(/* `, none},
		{`<a b="@(&#47;&#42; `, none},
		{`<a b="@(// `, none},
		// Names that may name a secret, in tags that never close.
		{`<a name="apiKey" `, none},
		// In secret elements.
		{`<set-header name="x-api-key"><value>`, none},
		{`<set-header name="x-api-key"><value>a`, each},
		{`<set-variable name="apiKey" value="{{x}}a{{y}}" />`, each},
		{`<issuer-signing-keys><key>@(`, rest},
		{`<set-variable name="apiKey" value="@(<x c="d">`, rest},
	} {
		last := 0
		for _, count := range []int{2048, 4096, 8192} {
			text := strings.Repeat(tc.unit, count)
			s := newPolicyScan(text)
			s.run()
			out, n := s.result()
			if s.steps > 6*len(text) || last > 0 && s.steps > 2*last+64 || s.fallback {
				t.Errorf("%q, %d bytes: %d steps after %d, fallback %v", tc.unit, len(text), s.steps, last, s.fallback)
			}
			last = s.steps
			switch tc.want {
			case none:
				if n != 0 || out != text {
					t.Errorf("%q, %d bytes: masked %d", tc.unit, len(text), n)
				}
			case each:
				if n != count || strings.Count(out, masked) != n || strings.Contains(out, "}}a{{") || strings.Contains(out, ">a<") {
					t.Errorf("%q, %d bytes: masked %d", tc.unit, len(text), n)
				}
			case rest:
				if n != 1 || !strings.HasSuffix(out, masked) || !strings.HasPrefix(text, strings.TrimSuffix(out, masked)) {
					t.Errorf("%q, %d bytes: masked %d, %.200s", tc.unit, len(text), n, out)
				}
			}
		}
	}
	// Many strings and comments in one secret value, the first of which the
	// formats read differently.
	for _, unit := range []string{`// a&#10;`, `/* a */ `, `"a" + `, `&quot;a&quot; + `} {
		last := 0
		for _, count := range []int{2048, 4096, 8192} {
			text := `<set-variable name="apiKey" value="@{` + strings.Repeat(unit, count) + "\nreturn 1; }\" />"
			s := newPolicyScan(text)
			s.run()
			if _, n := s.result(); n != 1 || s.steps > 6*len(text) || last > 0 && s.steps > 2*last+64 || s.fallback {
				t.Errorf("%q in one value, %d bytes: masked %d, %d steps after %d", unit, len(text), n, s.steps, last)
			}
			last = s.steps
		}
	}
}

// ordinaryLog is log text that holds no '<', no secret and no end of a
// comment.
func ordinaryLog(size int) string {
	line := `2026-12-19T10:00:00Z INFO GET /api/orders/123 200 12ms user=alice agent="Mozilla/5.0 (X11; Linux x86_64)"` + "\n"
	return strings.Repeat(line, size/len(line))
}

// Comments that never end are each read once, so a few of them, or
// thousands, leave the rest of a text readable and its secrets masked.
func TestMaskPolicyUnclosedComments(t *testing.T) {
	log := ordinaryLog(64 << 10)
	secret := `<set-variable name="apiKey" value="` + weak + `" />`
	for _, copies := range []int{9, 4096} {
		text := strings.Repeat(`<a b="@(/* `, copies) + log + secret
		s := newPolicyScan(text)
		s.run()
		out, n := s.result()
		if n != 1 || out != strings.Replace(text, weak, masked, 1) || s.fallback || s.steps > 2*len(text)+1<<10 {
			t.Errorf("%d copies: masked %d, fallback %v, %d steps for %d bytes", copies, n, s.fallback, s.steps, len(text))
		}
	}
}

// farShapes are tags that open a string or comment that closes far ahead,
// each followed by what closes it: every such tag that opens inside one
// reads to the same close.
var farShapes = []struct{ name, unit, closer string }{
	{"block comment", `<set-variable b="@(/* `, `*/)" <`},
	{"string", `<set-variable b='@(\"`, `")' <`},
	// The short string after the far one does not take the far one's place.
	{"string with a short one after it", `<set-variable b='@(\"`, `" + "a")' <`},
	// Every tag reads a short string or comment, then the far one, after
	// which the code goes on far: where it went on is remembered after the
	// far one.
	{"string after a short one, with code far after it", `<set-variable b='@(&quot;s&quot; + \"`, `" + ` + strings.Repeat("x + ", 256) + `y)' <`},
	{"comment after a short one, with code far after it", `<set-variable b="@(&#47;&#42;s&#42;&#47; /* `, `*/ + ` + strings.Repeat("x + ", 256) + `y)" <`},
	{"set-header", `<set-header b="@(/* `, `*/)" <`},
	{"check-header", `<check-header b="@(/* `, `*/)" <`},
	{"set-query-parameter", `<set-query-parameter b="@(/* `, `*/)" <`},
	{"other element with a name that may name a secret", `<a name="key" value=v b="@(/* `, `*/)" <`},
}

// farText is units copies of a far shape, filler of fill, its closer and a
// policy after it.
func farText(unit, closer, fill string, units, filler int, policy string) string {
	return strings.Repeat(unit, units) + strings.Repeat(fill, filler) + closer + policy
}

// A string or comment that closes far ahead is read once: a tag that opens
// one inside it goes on where it closed, and so does the code after it. So a
// text full of such tags stays well within the budget, and the policy after
// them is masked as it is alone.
func TestMaskPolicyBudget(t *testing.T) {
	policy := `<set-variable name="apiKey" value="@(&quot;` + weak + `&quot;)" /><set-header name="Authorization"><value>Bearer ` + weak + `</value></set-header><set-variable name="region" value="westeurope" />`
	alone, n := maskPolicy(context.Background(), policy, false)
	for _, shape := range farShapes {
		for _, fill := range []string{"x", "&"} {
			last := 0
			for _, units := range []int{1024, 2048} {
				text := farText(shape.unit, shape.closer, fill, units, 64<<10, policy)
				s := newPolicyScan(text)
				s.run()
				out, m := s.result()
				if s.fallback || s.steps > 3*len(text) || last > 0 && s.steps > 2*last || m != n || out != strings.TrimSuffix(text, policy)+alone {
					t.Errorf("%s, filler %q, %d units: masked %d, fallback %v, %d steps after %d for %d bytes\n%.300s", shape.name, fill, units, m, s.fallback, s.steps, last, len(text), out[max(len(out)-300, 0):])
				}
				last = s.steps
			}
		}
	}
}

// In the fallback a tag is read as plain XML, and as code only when it may
// hold a secret or breaks off; its names are tested by the patterns. The
// final reading masks the values of a tag with a name that may name a
// secret, or that breaks off holding a value or as a policy element, and
// reads each tag once, where the last one ended. It reads the code of an
// expression once, to find where it ends, and masks it whole. A value whose
// end it cannot find is masked to the end of the text where the full scan
// masks it so, and where the full scan would read a tag that broke off
// again, or an expression starts in code read before, the rest of the text
// is masked.
func TestMaskPolicyFallback(t *testing.T) {
	const w = weak
	for _, tc := range []struct{ name, text, fallback, final string }{
		{"value before the name", `<set-variable value="@(&quot;` + w + `&quot;)" name="apiKey" /><base />`,
			`<set-variable value="@(&quot;‹masked›&quot;)" name="apiKey" /><base />`, `<set-variable value="‹masked›" name="apiKey" /><base />`},
		{"comment in a value", `<set-variable name="apiKey" value="@{ /* note */ return &quot;` + w + `&quot;; }" /><base />`,
			`<set-variable name="apiKey" value="@{ /* ‹masked› */ return &quot;‹masked›&quot;; }" /><base />`, `<set-variable name="apiKey" value="‹masked›" /><base />`},
		{"literal value", `<set-variable name="apiKey" value="` + w + `" /><set-variable name="region" value="westeurope" />`,
			`<set-variable name="apiKey" value="‹masked›" /><set-variable name="region" value="westeurope" />`, ""},
		{"ordinary name", `<set-variable name="region" value="westeurope" />`, "", ""},
		{"name that may name a secret", `<set-variable name="tokenName" value="westeurope" />`, "", `<set-variable name="tokenName" value="‹masked›" />`},
		{"ordinary element", `<a b="@(" c="d" />`, "", ""},
		{"header", `<set-header name="Authorization"><value>@(&quot;Bearer &quot; + x)</value></set-header><base />`,
			`<set-header name="Authorization"><value>@(&quot;‹masked› &quot; + x)</value></set-header><base />`, `<set-header name="Authorization"><value>‹masked›</value></set-header><base />`},
		{"key", `<issuer-signing-keys><key>` + w + `</key></issuer-signing-keys>`, `<issuer-signing-keys><key>‹masked›</key></issuer-signing-keys>`, ""},
		{"quotes in an expression", `<set-variable name="region" value="@(x["a"])" /><set-variable name="apiKey" value="` + w + `" />`,
			`<set-variable name="region" value="@(x["a"])" /><set-variable name="apiKey" value="‹masked›" />`,
			`<set-variable name="region" value="‹masked›" /><set-variable name="apiKey" value="‹masked›" />`},
		// A plain reading takes the strings of the expression for attributes,
		// and the name it sees there for the name of the tag.
		{"name inside an expression", `<set-variable value="@(F(" name="apiKey" x="))" />`, "", `<set-variable value="‹masked›" />`},
		{"name after quotes in an expression of another element", `<a value="@(x["a"] + "` + w + `")" name="apiKey" /><base />`,
			`<a value="@(x["a"] + "‹masked›")" name="apiKey" /><base />`, `<a value="‹masked›" name="apiKey" /><base />`},
		{"tag inside an expression", `<set-variable name="region" value="@(a < b ? x["a"] : y)" /><set-variable name="apiKey" value="` + w + `" />`,
			`<set-variable name="region" value="@(a < b ? x["a"] : y)" /><set-variable name="apiKey" value="‹masked›" />`,
			`<set-variable name="region" value="‹masked›" /><set-variable name="apiKey" value="‹masked›" />`},
		// A string of an expression may hold what ends a tag and starts one,
		// or the closing tag of its value: the expression ends after it.
		{"'>' and '<' in a string", `<set-variable name="apiKey" value="@("pw> <` + w + `")" /><base />`,
			`<set-variable name="apiKey" value="@("‹masked›")" /><base />`, `<set-variable name="apiKey" value="‹masked›" /><base />`},
		{"'>' right before '<' in a string", `<set-variable name="clientSecret" value="@("a&gt;b" + "x><` + w + `")" /><base />`,
			`<set-variable name="clientSecret" value="@("‹masked›" + "‹masked›")" /><base />`, `<set-variable name="clientSecret" value="‹masked›" /><base />`},
		{"closing tag in a string", `<set-header name="Authorization" exists-action="override"><value>@("Basic " + "x</value>` + w + `")</value></set-header><base />`,
			`<set-header name="Authorization" exists-action="override"><value>@("‹masked› " + "‹masked›")</value></set-header><base />`,
			`<set-header name="Authorization" exists-action="override"><value>‹masked›</value></set-header><base />`},
		// An expression that breaks off reads the rest of the text, and the
		// final reading reads no byte as code twice: an expression in what it
		// read is not read, and the rest of the text is masked from it, as it
		// may hold '<' and quotes before the names that follow it. The full
		// scan reads the tag that broke off again.
		{"expression that breaks off before a secret", `<set-variable value="@(x <set-variable name="apiKey" value="@("pw> <` + w + `")" /><base />`,
			`<set-variable value="@(x <set-variable name="apiKey" value="@("‹masked›")" /><base />`, `<set-variable value="‹masked› <set-variable name="apiKey" value="‹masked›`},
		{"value before the name in code read before", `<set-variable x="@(<set-variable value="@(context.Variables.GetValueOrDefault<string>("k", "` + w + `"))" name="clientSecret" /><base />`,
			`<set-variable x="@(<set-variable value="@(context.Variables.GetValueOrDefault<string>("k", "‹masked›"))" name="clientSecret" /><base />`,
			`<set-variable x="@(<set-variable value="‹masked›`},
		{"'<' in an expression before the name in code read before", `<set-variable x="@(<set-variable a="@(b < c)" name="apiKey" value="` + w + `" /><base y="1" />`,
			`<set-variable x="@(<set-variable a="@(b < c)" name="apiKey" value="‹masked›" /><base y="1" />`, `<set-variable x="@(<set-variable a="‹masked›`},
		// The text of a comment or string that never closes is not read as
		// code, so an expression in it is read.
		{"expression after a comment that never closes", `<set-variable value="@(/* <set-variable name="apiKey" value="@("pw> <` + w + `")" /><base />`,
			`<set-variable value="@(/* <set-variable name="apiKey" value="@("‹masked›")" /><base />`, `<set-variable value="‹masked› <set-variable name="apiKey" value="‹masked›" /><base />`},
		// Only the first time: after a second one, no code is read.
		{"expression after a second comment that never closes", `<set-variable value="@(/* <set-variable b="@(// <set-variable name="apiKey" value="@("pw> <` + w + `")" /><base />`,
			`<set-variable value="@(/* <set-variable b="@(// <set-variable name="apiKey" value="@("‹masked›")" /><base />`,
			`<set-variable value="‹masked› <set-variable b="@(// <set-variable name="apiKey" value="‹masked›`},
		{"value that never closes", `<set-variable name="apiKey" value="` + w + ` <base />`, `<set-variable name="apiKey" value="‹masked›`, ""},
		// The full scan takes the name of a policy element without one to
		// follow a value that no quote closes.
		{"value of an element without a name that never closes", `<set-variable value="pw> <` + w + ` <base />`, `<set-variable value="‹masked›`, ""},
		{"expression of an element without a name that no quote closes", `<set-variable value="@(x < y ` + w + ` <base />`, `<set-variable value="‹masked›`, ""},
		{"the same in single quotes, with a string", `<set-variable value='@(x < "y" ` + w + ` <base />`, `<set-variable value='‹masked›`, ""},
		{"the same after a double quote was looked for", `<set-variable value="@(x < y" /><set-variable value='@(x < "y" ` + w + ` <base />`,
			`<set-variable value="@(x < y" /><set-variable value='‹masked›`, `<set-variable value="‹masked› < y" /><set-variable value='‹masked›`},
		// The full scan reads what a tag that breaks off held again, and may
		// find a tag at a '<' in one of its values, or after a quote or a '<'
		// that comes before the next tag.
		{"tag in a value of a tag that breaks off", `<set-variable name="region" value="a<set-variable value="b c<` + w + ` <base />`,
			`<set-variable name="region" value="a<set-variable value="‹masked›`, `<set-variable name="region" value="‹masked›`},
		{"quote before the next tag in what breaks off", `<set-variable value="@(<set-variable value=" name="apiKey"x*/GetValue<` + w,
			`<set-variable value="‹masked›`, `<set-variable value="‹masked›<set-variable value=" ‹masked›"‹masked›`},
		{"'<' before the next tag in what breaks off", `<set-variable name="apiKey" value="v"a<issuer-signing-keys><key>` + w + `</key></issuer-signing-keys><base />`,
			`<set-variable name="apiKey" value="‹masked›"a<issuer-signing-keys><key>‹masked›</key></issuer-signing-keys><base />`, `<set-variable name="apiKey" value="‹masked›"‹masked›`},
		// The text of a secret element that starts inside code that an
		// expression that broke off read is taken to break off too; one
		// inside a string that never closes is read.
		{"secret text inside code read before", `<set-header name="x-api-key" a="@(x"><value>@(&quot;` + w + `&quot;)</value></set-header><base y="1" />`,
			`<set-header name="x-api-key" a="@(x"><value>@(&quot;‹masked›&quot;)</value></set-header><base y="1" />`, `<set-header name="x-api-key" a="@(x"><value>‹masked›`},
		{"secret text inside a string that never closes", `<set-header name="x-api-key" a="@(x"><value>@(&quot;` + w + `&quot;)</value></set-header><base />`,
			`<set-header name="x-api-key" a="@(x"><value>@(&quot;‹masked›&quot;)</value></set-header><base />`, `<set-header name="x-api-key" a="@(x"><value>‹masked›</value></set-header><base />`},
		// An expression ends its value only where the value's quote follows
		// it, after spaces.
		{"spaces around an expression", `<set-variable name="apiKey" value=" @(&quot;` + w + `&quot;) " /><base />`,
			`<set-variable name="apiKey" value=" @(&quot;‹masked›&quot;) " /><base />`, `<set-variable name="apiKey" value=" ‹masked› " /><base />`},
		{"text after an expression", `<set-variable name="apiKey" value="@(&quot;a&quot;)` + w + `" /><base />`, `<set-variable name="apiKey" value="‹masked›`, ""},
		{"value that runs into a tag", `<a b="x <set-variable name="apiKey" value="` + w + `" />`, `<a b="x <set-variable name="apiKey" value="‹masked›" />`, ""},
		{"tag right after a value", `<set-variable name="apiKey" value="` + w + `"<base /><base />`, `<set-variable name="apiKey" value="‹masked›"<base /><base />`, ""},
	} {
		fallback, final := tc.fallback, tc.final
		if fallback == "" {
			fallback = tc.text
		}
		if final == "" {
			final = fallback
		}
		s := newPolicyScan(tc.text)
		s.budget = 0
		s.run()
		if out, _ := s.result(); out != fallback || !s.fallback || s.final {
			t.Errorf("%s: fallback %v, final %v: %s", tc.name, s.fallback, s.final, out)
		}
		s = newPolicyScan(tc.text)
		s.budget, s.limit = 0, 0
		s.run()
		if out, _ := s.result(); out != final || !s.final {
			t.Errorf("%s, final reading: %s", tc.name, out)
		}
	}
	// Tags that open strings or comments far ahead, or that break where
	// they are read again, in each way of reading: the steps stay within
	// maxSteps and grow with the text, and the policy after them is masked.
	policies := []struct{ text, end string }{
		{`<set-variable name="apiKey" value="` + w + `" /><base />`, "<base />"},
		// No '>' followed by '<' is left after the tags.
		{`<set-variable name="apiKey" value="` + w + `" />`, `value="‹masked›" />`},
	}
	type shape struct{ name, unit, closer string }
	shapes := []shape{}
	for _, f := range farShapes {
		shapes = append(shapes, shape(f))
	}
	for _, unit := range []string{`<a b="@(<x c="d">`, `<a b="x <a b='y `, `<set-variable value="@(/* `, `<set-variable name="apiKey" value="@(1)" <x `, `<set-header name="x-api-key"><value>@(1) `} {
		shapes = append(shapes, shape{unit, unit, ""})
	}
	for _, sh := range shapes {
		for _, policy := range policies {
			for _, fill := range []string{"x", "&"} {
				for way := range 3 {
					last := 0
					for _, units := range []int{512, 1024} {
						text := farText(sh.unit, sh.closer, fill, units, 16<<10, policy.text)
						s := newPolicyScan(text)
						if way > 0 {
							s.budget = 0
						}
						if way > 1 {
							s.limit = 0
						}
						s.run()
						out, _ := s.result()
						if s.steps > s.maxSteps() || last > 0 && s.steps > 2*last+len(policy.text) || strings.Contains(out, w) || !strings.HasSuffix(out, policy.end) || s.fallback != (way > 0) || s.final != (way > 1) {
							t.Errorf("%s, filler %q, way %d, %d units: %d steps after %d, at most %d, fallback %v, final %v\n%.200s", sh.name, fill, way, units, s.steps, last, s.maxSteps(), s.fallback, s.final, out[max(len(out)-200, 0):])
						}
						last = s.steps
					}
				}
			}
		}
	}
}

// A crafted tag before a policy can make the scan reach the final reading,
// and the code of a crafted expression can then run on through the policy:
// the final reading does not read the policy's expressions again, so it
// cannot tell where they end, and the full scan, which can, finds the names
// that follow them. Whatever attribute holds one, no secret after it is
// readable, and without such an expression the policy stays.
func TestMaskPolicyAfterCodeReadBefore(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<a`)
	for range 16 {
		// The depths take turns, so the code after the comment is read again
		// for each value, and the limit runs out.
		b.WriteString(` a="@(/*" b="@((/*"`)
	}
	b.WriteString(` ! x*/` + strings.Repeat("x+", 200) + "x;\n")
	plant := b.String()
	const end = `<base /></inbound></policies>`
	for _, tc := range []struct{ name, tag string }{
		{"value before the name", `<set-variable value="@(context.Variables.GetValueOrDefault<string>("k", "` + weak + `"))" name="clientSecret" />`},
		{"comparison before the name", `<set-variable value="@(context.Response.StatusCode < 400 ? "` + weak + `" : "")" name="apiKey" />`},
		{"block before the name", `<set-variable value="@{ if (x < 1) { return "` + weak + `"; } return ""; }" name="apiKey" />`},
		{"'<' in another attribute before the name", `<set-variable x="@(a < b)" name="apiKey" value="` + weak + `" />`},
		{"'<' in another attribute before the value", `<set-variable name="apiKey" x="@(a<b)" value="` + weak + `" />`},
		{"other element", `<a value="@(GetValueOrDefault<string>("k", "` + weak + `"))" name="apiKey" />`},
	} {
		policy := `<policies><inbound><set-variable name="region" value="westeurope" />` + tc.tag + end
		for _, prefix := range []string{"", `<set-variable x="@(`} {
			s := newPolicyScan(plant + prefix + policy)
			s.run()
			out, n := s.result()
			if !s.final || strings.Contains(out, weak) || n == 0 || prefix == "" && !strings.HasSuffix(out, end) {
				t.Errorf("%s, prefix %q: final %v, masked %d\n%s", tc.name, prefix, s.final, n, out[min(len(plant), len(out)):])
			}
		}
	}
}

// Wherever the budget runs out, the fallback masks what the scan would have
// masked: these policies come out the same with any budget.
func TestMaskPolicyAnyBudget(t *testing.T) {
	for _, text := range []string{
		`<policies><inbound><set-variable name="region" value="westeurope" /><set-header name="x-api-key" exists-action="override"><value>@(/* note */ "Zq1SECRETx")</value></set-header>` +
			`<set-variable name="apiKey" value="@{ return "Zq2SECRETx"; }" /><issuer-signing-keys><key>Zq3SECRETx</key></issuer-signing-keys><set-header name="x-trace"><value>trace</value></set-header></inbound></policies>`,
		`<set-variable value="@(&quot;Zq4SECRETx&quot; + x[&quot;k&quot;])" name="clientSecret" /><set-header name="Authorization"><value>Bearer {{token}}</value></set-header>` +
			`<set-variable name="count" value="@(context.Variables.GetValueOrDefault&lt;int&gt;(&quot;n&quot;, 1))" /><set-query-parameter name="code"><value>@($"{x}:Zq5SECRETx")</value></set-query-parameter>`,
		`<set-variable name="clientSecret" value="@(context.Variables.GetValueOrDefault<string>("fallback", "Zq6SECRETx"))" />` +
			`<set-variable name="password" value="@(@"Zq7""SECRETx" + $"{context.Variables["k"]}:Zq8SECRETx")" /><set-variable name="apiKey" value="@("key=&quot;Zq9SECRETx&quot;")" />` +
			`<set-header name="x-functions-key"><value>@{ /* a &#42;/ Zq10SECRETx */ return 1; }</value></set-header><set-variable name="token" value="@(x.Trim(' ', '"') + "Zq11SECRETx")" />` +
			`<set-variable name="region" value="westeurope" /><set-header name="Authorization"><value>@(&quot;Bearer &quot; + (string)context.Variables[&quot;token&quot;])</value></set-header>`,
		`<set-header name="x-api-key" exists-action="delete" /><set-body><value>visible</value></set-body><issuer-signing-keys /><key>visible</key><set-variable name="apiKey" value=Zq12SECRETx/>` +
			`<set-header name="x-api-key"><value>Zq13SECRETx</value></set-header><value>visible</value><issuer-signing-keys><key>Zq14SECRETx</key></issuer-signing-keys><key>visible</key>`,
		// A tag that breaks off is read again from just after its '<', in
		// the fallback too, even where it read code.
		`<set-variable name="apiKey" value="@(F(<set-variable name=apiKey value=Zq15SECRETx/>))" <x ><set-variable name="region" value="westeurope" />`,
	} {
		full := newPolicyScan(text)
		full.run()
		want, n := full.result()
		if full.fallback || n == 0 || strings.Contains(want, "SECRET") {
			t.Fatalf("masked %d, fallback %v: %s", n, full.fallback, want)
		}
		for budget := 0; budget <= full.steps; budget++ {
			s := newPolicyScan(text)
			s.budget = budget
			s.run()
			if got, m := s.result(); got != want || m != n {
				t.Fatalf("budget %d of %d steps: masked %d\n%s\nwant %d\n%s", budget, full.steps, m, got, n, want)
			}
		}
		// Wherever the limit runs out, the final reading leaves no secret
		// readable, and keeps the last tag, which holds none.
		tail := text[strings.LastIndexByte(text, '<'):]
		for limit := 0; limit <= full.steps; limit++ {
			s := newPolicyScan(text)
			s.budget, s.limit = 0, limit
			s.run()
			if got, _ := s.result(); strings.Contains(got, "SECRET") || !strings.HasSuffix(got, tail) {
				t.Fatalf("limit %d of %d steps:\n%s", limit, full.steps, got)
			}
		}
	}
}

// A text cut short, as a clipped answer is, may end inside a secret <value>
// or <key>: what follows its opening tag is masked to the end. Otherwise a
// value that never closes ends with its line, and a key at the next tag.
func TestMaskPolicyClipped(t *testing.T) {
	value := `<set-header name="x-api-key"><value>` + weak + "\n  " + weak
	key := "<issuer-signing-keys><key>\n  MIIBIjANBgkqhkiG9w0B\n  AQEFAA<b>OCAQ8AMIIBCgKC"
	for _, tc := range []struct {
		text    string
		clipped bool
		want    string
	}{
		{value, true, `<set-header name="x-api-key"><value>‹masked›`},
		{value, false, `<set-header name="x-api-key"><value>‹masked›` + "\n  " + weak},
		{key, true, "<issuer-signing-keys><key>\n  ‹masked›"},
		{key, false, "<issuer-signing-keys><key>\n  ‹masked›<b>OCAQ8AMIIBCgKC"},
		{`<set-variable name="region" value="westeurope" />`, true, ""},
	} {
		want := tc.want
		if want == "" {
			want = tc.text
		}
		if got, _ := maskPolicy(context.Background(), tc.text, tc.clipped); got != want {
			t.Errorf("%q, clipped %v: %q", tc.text, tc.clipped, got)
		}
	}
}

// A scan stops when the call it masks for ends: it masks the text it has not
// read, and notes the stop, so that the caller reports the end of the call
// (see execute). It asks before each reading of code and between tags, every
// 64 KiB of steps. A text with no tag left to read holds nothing to mask, so
// a scan that gets there is complete, however late.
func TestMaskPolicyStopsWhenTheCallEnds(t *testing.T) {
	unit := `<set-variable name="region" value="@(context.Variables[&quot;r&quot;])" />`
	text := strings.Repeat(unit, 20000)
	ctx, cancel := context.WithCancel(context.Background())
	s := newPolicyScan(text)
	s.ctx = watchMasking(ctx)
	s.run()
	if out, n := s.result(); out != text || n != 0 || s.steps < 1<<17 || maskingStopped(s.ctx) {
		t.Fatalf("masked %d in %d steps, stopped %v", n, s.steps, maskingStopped(s.ctx))
	}
	// The scan asks every 64 KiB of steps: the call ends between its second
	// and third question.
	asked := 0
	watched := watchMasking(ctx)
	s = newPolicyScan(text)
	s.ctx = endsAfter{watched, &asked, 2}
	s.run()
	if out, n := s.result(); n != 1 || asked != 3 || s.steps < 2<<16 || s.steps > 2<<16+4*len(unit) || !strings.HasPrefix(text, strings.TrimSuffix(out, masked)) || !maskingStopped(watched) {
		t.Fatalf("asked %d times, %d steps, masked %d, stopped %v", asked, s.steps, n, maskingStopped(watched))
	}
	cancel()
	// After the last tag, or with none, there is nothing to stop.
	log := ordinaryLog(1 << 20)
	for _, tc := range []struct {
		text  string
		after int // steps after which the scan asks first
	}{{"<base />" + log, 1}, {log, 0}} {
		watched := watchMasking(ctx)
		s := newPolicyScan(tc.text)
		s.ctx, s.check = watched, tc.after
		s.run()
		if out, n := s.result(); out != tc.text || n != 0 || maskingStopped(watched) {
			t.Errorf("%d bytes: masked %d, stopped %v", len(tc.text), n, maskingStopped(watched))
		}
	}
	if out, n := maskPolicy(watchMasking(ctx), log, false); out != log || n != 0 {
		t.Errorf("masked %d", n)
	}
	code := `@(` + strings.Repeat("x", 16<<10) + `)`
	for _, tc := range []struct {
		name  string
		text  string
		after int // steps after which the scan asks first
		most  int // steps it may take
		kept  int // bytes it keeps at least
	}{
		{"ended before", text, 0, 0, 0},
		{"tags", text, 1 << 16, 1<<16 + 4*len(unit), 1 << 14},
		// One reading of code runs to its end, and the scan asks before the
		// next.
		{"reading far ahead", farText(farShapes[0].unit, farShapes[0].closer, "x", 4096, 1<<20, text), 1 << 16, 1<<16 + 2<<20, 1},
		{"values of a tag", `<a` + strings.Repeat(` b="`+code+`"`, 64) + `>` + text, 1 << 16, 1<<16 + 2*len(code), 0},
		{"text of a value", `<set-header name="x-api-key"><value a="` + strings.Repeat(code, 4) + `">` + strings.Repeat(code, 64) + `</value></set-header>`, 1 << 16, 1<<16 + 2*len(code), 1},
	} {
		s := newPolicyScan(tc.text)
		s.ctx, s.check = watchMasking(ctx), tc.after
		s.run()
		out, n := s.result()
		kept := strings.TrimSuffix(out, masked)
		if n != 1 || kept == out || !strings.HasPrefix(tc.text, kept) || s.steps < tc.after || s.steps > tc.most || len(kept) < tc.kept || !maskingStopped(s.ctx) {
			t.Errorf("%s: %d steps, masked %d, %d bytes kept, stopped %v", tc.name, s.steps, n, len(kept), maskingStopped(s.ctx))
		}
	}
}

// endsAfter is a call that ends after it was asked n times.
type endsAfter struct {
	context.Context
	asked *int
	n     int
}

func (c endsAfter) Err() error {
	if *c.asked++; *c.asked > c.n {
		return context.Canceled
	}
	return nil
}

// A tag whose values break and read far ahead costs as much to mask as to
// read, so the reading that masks checks the steps too: wherever the bound
// runs out, the steps stay within maxSteps.
func TestMaskPolicyMaskingChecksTheSteps(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<set-variable name="apiKey"`)
	for range 16 {
		// The depths take turns, so the code after the comment is read again
		// for each value.
		b.WriteString(` a="@(/*" b="@((/*"`)
	}
	b.WriteString(` value="` + weak + `">` + strings.Repeat("x", 4096) + `*/` + strings.Repeat("x+", 16<<10))
	text := b.String()
	free := newPolicyScan(text)
	free.budget, free.limit = 1<<40, 1<<40
	free.run()
	if out, _ := free.result(); free.steps < 48*len(text) || strings.Contains(out, weak) {
		t.Fatalf("%d steps for %d bytes", free.steps, len(text))
	}
	for bound := 0; bound <= free.steps; bound += len(text) / 4 {
		s := newPolicyScan(text)
		s.budget, s.limit = bound, bound
		s.run()
		if out, _ := s.result(); s.steps > s.maxSteps() || strings.Contains(out, weak) {
			t.Fatalf("bound %d: %d steps, at most %d", bound, s.steps, s.maxSteps())
		}
	}
}

// The steps stay within maxSteps wherever the budget and the limit run out,
// for texts that cost the most in each way of reading: chains of lookup
// names before secret values, in the shapes that a search for the most steps
// found, tags whose names, broken values or texts are read far, and code in
// a comment that never closes, which the final reading searches and then
// reads. They pass the larger bound by 16 for each byte and 5 KiB at most
// (see maxSteps).
func TestMaskPolicyStaysWithinMaxSteps(t *testing.T) {
	chain := func(units int) string { return strings.Repeat("Value<", units) }
	plant := func(units int) string { return `<set-variable name="apiKey" value="@(` + chain(units) + `)" />` }
	header := `<set-header name="x-api-key"><value>@("a")</value></set-header>`
	names := strings.Repeat(` name="apiKey`+strings.Repeat("A", 200)+`"`, 32)
	long := `<set-variable name="` + strings.Repeat("k", 250) + `" value="v" />`
	for _, tc := range []struct{ name, text string }{
		{"chains before secret values", `<a b="@(` + chain(339) + `)" x ` + plant(1550) + plant(4986) + strings.Repeat(header, 36)},
		{"plants before a secret value", `<a b="@(` + chain(1) + `)" x ` + plant(931) + plant(822) + plant(793) + plant(728) + plant(5714)},
		{"two secret values", plant(690) + plant(976) + `<set-variable name="apiKey" value="@(` + chain(1837) + `)" value="@(` + chain(1909) + `)" />`},
		{"names", `<set-variable` + names + ` value="v" /><base />`},
		{"names and a broken value", `<set-variable` + names + ` value="@(` + strings.Repeat("x+", 4096)},
		{"text to the end", `<set-header name="x-api-key"><value>@(` + strings.Repeat("x+", 4096) + `)` + strings.Repeat(" y", 4096)},
		{"far reads before names", `<set-variable name=apiKey a="x <b c='d<set-variable name=apiKey value='abc` + strings.Repeat(`<issuer-signing-keys><key>abc`, 2) +
			`<set-header name="x-api-key"><value>abc<set-variable value="@(` + chain(8) + `" "` + strings.Repeat(long, 150)},
		{"code in a comment that never closes", `<set-variable value="@(/* ` + strings.Repeat(`<set-variable name='apiKey' value='@(`+chain(1000)+`)' />`, 8) +
			`<set-variable value='@(&quot;` + strings.Repeat(long, 50)},
	} {
		n := len(tc.text)
		free := newPolicyScan(tc.text)
		free.budget, free.limit = 1<<40, 1<<40
		free.run()
		for k := 0; k <= 24; k++ {
			bound := free.steps * k / 24
			for way := range 3 {
				s := newPolicyScan(tc.text)
				switch way {
				case 0:
					s.budget = bound
				case 1:
					s.budget, s.limit = bound, bound
				default:
					s.budget, s.limit = 0, bound
				}
				s.run()
				if s.steps > s.maxSteps() || s.steps > max(s.budget, s.limit)+16*n+5<<10 {
					t.Fatalf("%s, way %d, bound %d: %d steps for %d bytes, at most %d", tc.name, way, bound, s.steps, n, s.maxSteps())
				}
			}
		}
	}
}

// Method names each followed by a '<' that opens no type arguments cost one
// lookahead for each 64 characters, and only in the first reading of their
// code: a value of them, even a secret one, which is read three times, stays
// far within the budget, and the policy after it is masked as it is alone.
func TestMaskPolicyLookaheadChains(t *testing.T) {
	policy := `<policies><inbound><set-variable name="region" value="@(context.Request.Headers.GetValueOrDefault("x-region", "westeurope"))" />` +
		`<set-header name="Authorization" exists-action="override"><value>@("Bearer " + (string)context.Variables["token"])</value></set-header>` +
		`<set-variable name="apiKey" value="@("pw> <` + weak + `")" /></inbound></policies>`
	alone, n := maskPolicy(context.Background(), policy, false)
	for _, unit := range []string{"Value<", "Value&lt;", "GetValue<"} {
		for _, secret := range []bool{false, true} {
			// The code is read once, and looked ahead at; a secret value is
			// read again to mask it, and masked.
			name, readings := "b", 2
			if secret {
				name, readings = `name="apiKey" value`, 4
			}
			for _, units := range []int{1000, 16000} {
				plant := `<set-variable ` + name + `="@(` + strings.Repeat(unit, units) + `)" />`
				s := newPolicyScan(plant + policy)
				s.run()
				if out, m := s.result(); out != plant+alone || m != n || s.fallback || s.steps > readings*len(plant)+4*len(policy) {
					t.Errorf("%q, secret %v, %d units: %d steps for %d bytes, fallback %v, masked %d\n%s", unit, secret, units, s.steps, len(plant), s.fallback, m, out[min(len(plant), len(out)):])
				}
			}
		}
	}
}

// Secrets with symbols, as password generators make them, may hold '>', '<'
// and the closing tag of their value. Written as strings of expressions in
// rawxml, no part of six characters of them is readable in any way of
// reading, and the tags after them stay.
func TestMaskPolicySymbolSecrets(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const symbols = `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%()*+,-./:;<=>?@[]^_|~`
	shapes := []func(s string) string{
		func(s string) string { return `<set-variable name="apiKey" value="@("` + s + `")" />` },
		func(s string) string { return `<set-variable name="dbPassword" value="@{ return "` + s + `"; }" />` },
		func(s string) string {
			return `<set-header name="Authorization" exists-action="override"><value>@("Basic " + "` + s + `")</value></set-header>`
		},
	}
	const end = `<base /></inbound></policies>`
	for k, shape := range shapes {
		for c := range 4000 {
			b := make([]byte, 20)
			for i := range b {
				b[i] = symbols[r.Intn(len(symbols))]
			}
			if c%8 == 0 {
				copy(b[6:], "</value>")
			}
			secret := string(b)
			text := `<policies><inbound>` + shape(secret) + end
			for way := range 3 {
				s := newPolicyScan(text)
				if way > 0 {
					s.budget = 0
				}
				if way > 1 {
					s.limit = 0
				}
				s.run()
				out, _ := s.result()
				around := strings.Replace(text, secret, "\n", 1)
				for i := 0; i+6 <= len(secret); i++ {
					if part := secret[i : i+6]; strings.Contains(out, part) && !strings.Contains(around, part) {
						t.Fatalf("shape %d, way %d: %q of %q is readable\n%s", k, way, part, secret, out)
					}
				}
				if !strings.HasSuffix(out, end) {
					t.Fatalf("shape %d, way %d: the end is masked\n%s", k, way, out)
				}
			}
		}
	}
}

// A few tags that open strings which never close, before a policy, leave the
// policy masked as it is alone.
func TestMaskPolicyAfterUnclosedStrings(t *testing.T) {
	policy := `<set-variable name="region" value="@(context.Request.Headers.GetValueOrDefault(&quot;x-region&quot;, &quot;westeurope&quot;))" /><set-variable name="tokenUrl" value="https://login.microsoftonline.com/{{tenant}}/oauth2/v2.0/token" />` +
		`<set-variable name="metadata" value="orders-v2" /><set-header name="Authorization" exists-action="override"><value>@(&quot;Bearer &quot; + (string)context.Variables[&quot;token&quot;])</value></set-header>`
	alone, n := maskPolicy(context.Background(), policy, false)
	log := ordinaryLog(64 << 10)
	for _, plant := range []string{`<a b='@($\"`, `<a b='@($"{{`, `<a b='@(@""`, `<a b="@(/* `, `<a b='@(\"`} {
		for _, copies := range []int{9, 16, 4096} {
			text := strings.Repeat(plant, copies) + log + policy
			s := newPolicyScan(text)
			s.run()
			if out, m := s.result(); out != strings.TrimSuffix(text, policy)+alone || m != n || s.fallback {
				t.Errorf("%q x %d: masked %d, fallback %v\n%s", plant, copies, m, s.fallback, out[max(len(out)-len(policy)-64, 0):])
			}
		}
	}
}

// The masks of a value's parts may add a quarter of the text and 4 KiB
// beyond one mask for each value: values masked part by part while that
// lasts, and once from their first part to their last after it.
func TestMaskPolicyPartsAllowance(t *testing.T) {
	unit := `<set-variable name="apiKey" value="@(&quot;a&quot; + x + &quot;b&quot; + y + &quot;c&quot; + z + &quot;d&quot;)" />`
	text := strings.Repeat(unit, 4096)
	out, n := maskPolicy(context.Background(), text, false)
	parts := `<set-variable name="apiKey" value="@(&quot;‹masked›&quot; + x + &quot;‹masked›&quot; + y + &quot;‹masked›&quot; + z + &quot;‹masked›&quot;)" />`
	once := `<set-variable name="apiKey" value="@(&quot;‹masked›&quot;)" />`
	if n != 4096 || !strings.HasPrefix(out, parts) || !strings.HasSuffix(out, once) || len(out) > len(text)+len(text)/4+1<<12+n*len(masked) {
		t.Fatalf("masked %d, %d bytes for %d", n, len(out), len(text))
	}
	// The allowance is spent as values come: each value is masked part by
	// part until it runs out. Four masks for four bytes add three masks less
	// four bytes beyond one mask.
	kept := strings.Count(out, parts)
	if want := (len(text)/4 + 1<<12) / (3*len(masked) - 4); kept != want || kept+strings.Count(out, once) != n || !strings.HasPrefix(out, strings.Repeat(parts, kept)) {
		t.Fatalf("%d of %d values masked part by part, want %d", kept, n, want)
	}
}

// The steps count every reading of a byte, so that their bound bounds the
// work: the text of a secret value is read to find where it ends and again
// to mask it, a secret value attribute once more because a name may follow
// it, a broken value as code and again as XML, and what looked like type
// arguments of a lookup again as code.
func TestMaskPolicyCountsEachReading(t *testing.T) {
	x := strings.Repeat("x", 1<<14)
	notTypes := strings.Repeat("Value<"+strings.Repeat("y", 56)+";", 256)
	for _, tc := range []struct {
		name     string
		text     string
		code     int // bytes of code
		readings int // readings of the code, of which a tenth may be spared
	}{
		{"text of a secret value", `<set-header name="x-api-key"><value>@(` + x + `)</value></set-header>`, len(x), 2},
		{"secret value attribute", `<set-variable name="apiKey" value="@(` + x + `)" />`, len(x), 3},
		{"broken value", `<set-variable b="@(` + x + `)x" c="d" />`, len(x), 2},
		{"type arguments that are not", `<a b="@(` + notTypes + `)" />`, len(notTypes), 2},
		{"ordinary value", `<a b="@(` + x + `)" />`, len(x), 1},
	} {
		s := newPolicyScan(tc.text)
		s.run()
		if s.steps < tc.readings*tc.code*9/10 || s.steps > (tc.readings+1)*len(tc.text) {
			t.Errorf("%s: %d steps for %d bytes of code", tc.name, s.steps, tc.code)
		}
	}
}

// The patterns of secret names cost far more per byte than reading the
// text. They run only on the names of a tag that holds a value or opens one,
// on each name once, and within an allowance past which a name that may
// name a secret is taken as secret.
func TestMaskPolicyTestsNamesSparingly(t *testing.T) {
	rep := func(unit string) string { return strings.Repeat(unit, (1<<20)/len(unit)) }
	var distinct strings.Builder
	for i := range 1 << 14 {
		fmt.Fprintf(&distinct, `<set-variable name="token%dName" value="a" />`, i)
	}
	for _, tc := range []struct {
		name, text string
		regex      int  // bytes the patterns may read
		all        bool // every value is masked, else none
		readings   int  // readings of each byte at most
	}{
		{"names in tags that never close", rep(`<a name="xapikeyx" `), 0, false, 4},
		{"names in closed tags", rep(`<a name="xapikeyx">`), 0, false, 4},
		{"ordinary names", rep(`<set-variable name="region" value="a" />`), 0, false, 4},
		// A name too long to test is not decoded either.
		{"long name", `<a name="` + strings.Repeat("apiKey", 1<<16) + `">`, 0, false, 1},
		{"long name with a value", `<a name="` + strings.Repeat("apiKey", 1<<16) + `" value="a" />`, 0, true, 2},
		{"one secret name", rep(`<set-variable name="apiKey" value="a" />`), len("apiKey") + 16, true, 4},
		{"one name that is not secret", rep(`<set-variable name="tokenName" value="a" />`), len("tokenName") + 16, false, 4},
		{"one header", rep(`<set-header name="Authorization"><value>a</value></set-header>`), len("Authorization") + 16, true, 4},
	} {
		s := newPolicyScan(tc.text)
		allowance := s.regex
		s.run()
		out, n := s.result()
		values := strings.Count(tc.text, `value="a"`) + strings.Count(tc.text, "<value>")
		if used := allowance - s.regex; used != tc.regex || tc.all != (n > 0) || tc.all && n != values || s.steps > tc.readings*len(tc.text)+64 {
			t.Errorf("%s: patterns read %d, masked %d of %d, %d steps for %d bytes\n%.200s", tc.name, used, n, values, s.steps, len(tc.text), out)
		}
	}
	// Distinct names that are not secret are tested until the allowance is
	// spent, and taken as secret after that.
	text := distinct.String()
	s := newPolicyScan(text)
	allowance := s.regex
	s.run()
	out, n := s.result()
	kept := strings.Index(out, masked)
	if s.regex < 0 || allowance-s.regex < allowance-64 || n == 0 || kept < 0 || strings.Count(text[:kept], `value="a"`) < allowance/(len("token1000Name")+16) || n+strings.Count(text[:kept], `value="a"`) != 1<<14 {
		t.Errorf("patterns read %d of %d, masked %d of %d, first mask at %d", allowance-s.regex, allowance, n, 1<<14, kept)
	}
}

// mayNameSecret may report names that are not secret, but never misses one:
// the patterns run only on the names it reports.
func TestMayNameSecret(t *testing.T) {
	words := []string{"password", "passwd", "passphrase", "pwd", "secret", "token", "private-key", "client.key", "credential", "connection_string", "sas", "account-key", "access.key", "shared_key", "primary-key", "secondary.key", "master_key", "admin-key", "api-key", "authorization-key", "auth.key", "storage-key", "system-key", "validation.key", "decryption-key", "encryption_key", "integrity-key", "subscription-key", "function-key", "functions.key", "certificate-key", "signing_key", "send-key-value", "value-in-current-slot", "value_in_target_slot", "psk", "bsl", "custom-data", "user.data", "pfx", "authorization", "proxy-authorization", "cookie", "set-cookie", "code", "sig"}
	affixes := []string{"", "x", "my", "Name", "Url", "Id", "Count", "-", "_", ".", ":", "Kelvin"}
	spell := func(r *rand.Rand, w string) string {
		var b strings.Builder
		for _, c := range w {
			switch {
			case c == 'k' && r.Intn(4) == 0:
				b.WriteString("\u212a") // Kelvin sign, which (?i) matches with k
			case c == 's' && r.Intn(4) == 0:
				b.WriteString("\u017f") // long s, which (?i) matches with s
			case c == 'i' && r.Intn(8) == 0:
				b.WriteString("\u0130") // dotted capital I, which strings.ToLower makes i
			case r.Intn(2) == 0:
				b.WriteString(strings.ToUpper(string(c)))
			default:
				b.WriteRune(c)
			}
		}
		return b.String()
	}
	r := rand.New(rand.NewSource(1))
	secrets, filtered := 0, 0
	for range 50000 {
		name := affixes[r.Intn(len(affixes))] + spell(r, words[r.Intn(len(words))]) + affixes[r.Intn(len(affixes))]
		if r.Intn(4) == 0 {
			name = spell(r, words[r.Intn(len(words))])
		}
		if r.Intn(8) == 0 {
			name = strings.Map(func(c rune) rune { return c + rune(r.Intn(3)) - 1 }, name)
		}
		secret := secretParam(name)
		if secret && !mayNameSecret(name) {
			t.Fatalf("%q is secret but not reported", name)
		}
		if secret {
			secrets++
		} else if !mayNameSecret(name) {
			filtered++
		}
	}
	if secrets == 0 || filtered == 0 {
		t.Fatalf("%d secret, %d filtered", secrets, filtered)
	}
}

// Masking makes a text at most a little longer for each value it masks, and
// a value with many parts is masked once.
func TestMaskPolicyGrowth(t *testing.T) {
	const size = 1 << 20
	fill := func(prefix, unit, suffix string) string {
		return prefix + strings.Repeat(unit, (size-len(prefix)-len(suffix))/len(unit)) + suffix
	}
	for _, tc := range []struct {
		name, text string
		most       float64 // the longest output, in lengths of the input
	}{
		{"holes", fill(`<set-variable name="apiKey" value="@($"`, "a{}", `")" />`), 0.01},
		{"adjacent strings", fill(`<set-variable name="apiKey" value="@(`, `"a"`, `)" />`), 0.01},
		{"named values", fill(`<set-variable name="apiKey" value="`, "{{x}}a", `" />`), 0.01},
		{"comments", fill(`<set-variable name="apiKey" value="@{`, "/*a*/", `}" />`), 0.01},
		{"short values", fill(`<set-variable name="apiKey"`, ` value=a`, ` />`), 2.4},
		{"short secret elements", fill("", `<set-variable name="apiKey" value="a"/>`, ""), 1.3},
		{"short header values", fill(`<set-header name="x-api-key">`, `<value>a</value>`, ""), 1.7},
	} {
		out, n := maskPolicy(context.Background(), tc.text, false)
		if n == 0 || float64(len(out)) > tc.most*float64(len(tc.text)) {
			t.Errorf("%s: masked %d, %d bytes for %d", tc.name, n, len(out), len(tc.text))
		}
	}
}

// The parts kept for a value never overlap, so each is masked once: a part
// that overlaps or touches the last one joins it, and one that starts
// before the last one covers it.
func TestMaskPolicyPartsJoin(t *testing.T) {
	s := newPolicyScan(strings.Repeat("abcdefghij", 10))
	s.addPart(10, 30)
	s.addPart(20, 40)
	s.addPart(40, 50)
	s.addPart(60, 70)
	if v := s.value; v.n != 2 || v.kept[0] != (span{10, 50}) || v.kept[1] != (span{60, 70}) || v.size != 50 {
		t.Fatalf("parts %+v", v)
	}
	s.addPart(55, 90)
	if v := s.value; v.n != 2 || v.kept[1] != (span{55, 90}) || v.size != 75 {
		t.Fatalf("parts %+v", v)
	}
	s.flush()
	if out, _ := s.result(); out != "abcdefghij"+masked+"abcde"+masked+"abcdefghij" {
		t.Fatalf("got %s", out)
	}
}

// One masking allocates a few times the text at most, however many values
// it masks.
func TestMaskTextAllocations(t *testing.T) {
	const size = 4 << 20
	fill := func(prefix, unit, suffix string) string {
		return prefix + strings.Repeat(unit, (size-len(prefix)-len(suffix))/len(unit)) + suffix
	}
	for _, text := range []string{
		fill(`<set-variable name="apiKey" value="@($"`, "a{}", `")" />`),
		fill(`<set-variable name="apiKey"`, ` value=a`, ` />`),
		fill(`<a name="`, "apiKey", `" value="a" />`),
		fill("", `<a name="x0123456789secret" `, ""),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		maskText(context.Background(), text, false)
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 12*size {
			t.Errorf("%.40q: allocated %d MiB for %d MiB", text, got>>20, size>>20)
		}
	}
}

// policyGen builds random well-formed policies, in xml or in rawxml, and
// puts secrets only where the scan masks them: literal values of secret
// elements, string literals and comments of their expressions that are not
// lookup names, <value> text of secret headers and <key> text.
type policyGen struct {
	r       *rand.Rand
	raw     bool // rawxml: expressions are not escaped
	refs    bool // strings in expressions hold the text &quot;
	secrets []string
}

func (g *policyGen) secret() string {
	s := fmt.Sprintf("Zq%dSECRETx", len(g.secrets)+1000)
	g.secrets = append(g.secrets, s)
	return s
}

func (g *policyGen) pick(xs ...string) string { return xs[g.r.Intn(len(xs))] }

// attr writes a value of a double-quoted attribute, and text the text of an
// element; rawxml leaves expressions as they are.
func (g *policyGen) attr(v string, expr bool) string {
	if expr && g.raw {
		return v
	}
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(v)
}

func (g *policyGen) text(v string, expr bool) string {
	if expr && g.raw {
		return v
	}
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(v)
}

func (g *policyGen) ordinaryExpr() string {
	return g.pick(
		`@(context.Variables.GetValueOrDefault<string>("a", "b"))`,
		`@(context.Request.Headers.GetValueOrDefault("Authorization","").Split(' ').Last())`,
		`@{ var s = "it's \"q\""; return s.Length > 0 ? "a" : "b"; }`,
		`@($"{context.Request.Url.Query.GetValueOrDefault("q", "")}/{context.RequestId}")`,
		`@(context.Request.Headers.GetValueOrDefault("X-Key","").Trim('"'))`,
		`@((string)((IResponse)context.Variables["r"]).Body.As<JObject>()["access_token"])`,
		`@(context.Response.StatusCode >= 400 && context.Response.StatusCode < 500)`,
		`@{ /* "comment" with 'quotes' */ return @"C:\path\""x"""; }`,
	)
}

// secretValue returns a value with a secret where the scan masks it, and
// whether it is an expression.
func (g *policyGen) secretValue() (string, bool) {
	s := g.secret()
	switch g.r.Intn(10) {
	case 0:
		return s, false
	case 1:
		return "{{nv-" + fmt.Sprint(g.r.Intn(9)) + "}}" + s, false
	case 2:
		return `@("` + s + `")`, true
	case 3:
		return `@{ return "` + s + `"; }`, true
	case 4:
		return `@(context.Variables.GetValueOrDefault<string>("name", "` + s + `"))`, true
	case 5:
		return `@($"{context.Variables["k"]}:` + s + `")`, true
	case 6:
		return `@(@"` + s + `" + x.Trim(' '))`, true
	case 7:
		return `@(/* ` + s + ` */ context.Variables["k"])`, true
	case 8:
		if g.refs {
			return `@("key=&quot;` + s + `&quot;")`, true
		}
		return `@("Basic " + "` + s + `")`, true
	default:
		return `@{ var t = context.Request.Headers.GetValueOrDefault("X-A", "d"); return t + "` + s + `"; }`, true
	}
}

func (g *policyGen) element(depth int) string {
	switch g.r.Intn(12) {
	case 0:
		return `<base />`
	case 1:
		return `<cache-lookup-value key="backend-token" variable-name="token" />`
	case 2:
		return `<!-- note: "quoted" and 'single' and <tag a="b"> -->`
	case 3:
		return `<set-variable name="` + g.pick("region", "tokenUrl", "secretName", "count") + `" value="` + g.attr(g.ordinaryExpr(), true) + `" />`
	case 4:
		return `<set-body>` + g.text(g.ordinaryExpr(), true) + `</set-body>`
	case 5:
		if depth > 2 {
			return `<base />`
		}
		return `<choose><when condition="` + g.attr(g.ordinaryExpr(), true) + `">` + g.element(depth+1) + g.element(depth+1) + `</when><otherwise>` + g.element(depth+1) + `</otherwise></choose>`
	case 6, 7:
		v, expr := g.secretValue()
		name := g.pick("apiKey", "clientSecret", "token", "password", "code", "x-functions-key")
		if g.r.Intn(2) == 0 {
			return `<set-variable name="` + name + `" value="` + g.attr(v, expr) + `" />`
		}
		return `<set-variable value="` + g.attr(v, expr) + `" name="` + name + `"/>`
	case 8, 9:
		v, expr := g.secretValue()
		el, name := g.pick("set-header", "check-header", "set-query-parameter"), g.pick("Authorization", "x-api-key", "Ocp-Apim-Subscription-Key", "code")
		return `<` + el + ` name="` + name + `" exists-action="override"><value>` + g.text(v, expr) + `</value></` + el + `>`
	case 10:
		v, expr := g.secretValue()
		return `<validate-jwt header-name="Authorization"><issuer-signing-keys><key>` + g.text(v, expr) + `</key></issuer-signing-keys><required-claims><claim name="aud"><value>api://x</value></claim></required-claims></validate-jwt>`
	default:
		return `<set-header name="x-trace" exists-action="override"><value>` + g.text(g.ordinaryExpr(), true) + `</value></set-header>`
	}
}

// No secret of a generated policy is left readable, in either format, with
// or without references inside its strings, wherever the budget or the limit
// runs out, before the first tag included, and the end of the policy, which
// holds none, stays.
func TestMaskPolicyGeneratedPolicies(t *testing.T) {
	for _, mode := range []struct {
		name      string
		raw, refs bool
	}{{"xml", false, false}, {"rawxml", true, false}, {"xml with references", false, true}, {"rawxml with references", true, true}} {
		for seed := range int64(4000) {
			g := &policyGen{r: rand.New(rand.NewSource(seed)), raw: mode.raw, refs: mode.refs}
			var b strings.Builder
			b.WriteString("<policies><inbound>")
			for range 1 + g.r.Intn(8) {
				b.WriteString(g.element(0))
			}
			b.WriteString("</inbound></policies>")
			text := b.String()
			out, _ := maskPolicy(context.Background(), text, false)
			s := newPolicyScan(text)
			s.budget = g.r.Intn(4 * len(text))
			s.run()
			cut, _ := s.result()
			f := newPolicyScan(text)
			f.budget, f.limit = 0, g.r.Intn(4*len(text))
			f.run()
			final, _ := f.result()
			z := newPolicyScan(text)
			z.budget, z.limit = 0, 0
			z.run()
			whole, _ := z.result()
			for _, secret := range g.secrets {
				if strings.Contains(out, secret) || strings.Contains(cut, secret) || strings.Contains(final, secret) || strings.Contains(whole, secret) {
					t.Fatalf("%s, seed %d, budget %d, limit %d: %s is readable in\n%s\n%s\n%s\n%s", mode.name, seed, s.budget, f.limit, secret, out, cut, final, whole)
				}
			}
			for _, v := range []string{out, cut, final, whole} {
				if !strings.HasSuffix(v, "</inbound></policies>") {
					t.Fatalf("%s, seed %d, limit %d: the end is masked\n%s", mode.name, seed, f.limit, v)
				}
			}
		}
	}
}

// FuzzMaskPolicy checks, in each way of reading and where the budget and the
// limit run out inside the text, that the scan never panics, counts exactly
// when it changes the text, stays within maxSteps, and grows a text by its
// allowance and one mask for each value at most.
func FuzzMaskPolicy(f *testing.F) {
	for _, s := range []string{
		`<set-variable name="apiKey" value="@(&quot;a&quot; + x[&quot;k&quot;])" />`,
		`<set-header name="Authorization"><value>@("Bearer " + (string)context.Variables["token"])</value></set-header>`,
		`<set-variable value="v" name="api&#75;ey"/><issuer-signing-keys><key>k</key></issuer-signing-keys>`,
		`<a b="@(/* <a b='@(" <value><key x='@{ $"{$"{"a"}"}" }'>`,
		`<set-variable name='token' value='@(x.Trim(' ', '"') + "s" + @"v""w" + $@"{y}z")' />`,
		`<set-header name="x-api-key"><value>{{a}}b{{c}}</value><value>@(GetValueOrDefault&lt;string&gt;("k", "d"))</value></set-header>`,
		`<set-variable name="apiKey" value="@{ // c&#10; return '\U00000041' + &#x22;q&#x22;; }" />`,
		`<set-variable name="apiKey" value="@("key=&quot;s&quot;" + $"a&#123;b" + @"c"&quot;&quot; + /* &#42;/ */ 1)" />`,
		`</set-header x><value <b>`,
		`<set-variable value="s" na`,
		strings.Repeat(`<a b="@(/* `, 16) + `*/ <set-variable name="apiKey" value="@(&quot;s&quot;)" />`,
		"<set-variable name=\"apiKey\" value=\"@{ // a&#10;return b;\nreturn \"c\"; }\" /><issuer-signing-keys><key>\nk\nl",
		`<set-variable name="apiKey" value="@(` + strings.Repeat(`"a" + `, 70) + `"b")" />`,
		`<a b="@(Value<Value<Value&lt;string&gt;(" <a b='@($"{{`,
	} {
		f.Add(s)
	}
	for _, shape := range farShapes {
		for _, fill := range []string{"x", "&"} {
			f.Add(farText(shape.unit, shape.closer, fill, 32, 512, `<set-variable name="apiKey" value="s" />`))
		}
	}
	// The shapes of TestMaskPolicyStaysWithinMaxSteps, smaller.
	chain := func(units int) string { return strings.Repeat("Value<", units) }
	plant := func(units int) string { return `<set-variable name="apiKey" value="@(` + chain(units) + `)" />` }
	header := `<set-header name="x-api-key"><value>@("a")</value></set-header>`
	f.Add(`<a b="@(` + chain(34) + `)" x ` + plant(155) + plant(499) + strings.Repeat(header, 4))
	f.Add(`<a b="@(` + chain(1) + `)" x ` + plant(93) + plant(82) + plant(79) + plant(73) + plant(571))
	f.Add(plant(69) + plant(98) + `<set-variable name="apiKey" value="@(` + chain(184) + `)" value="@(` + chain(191) + `)" />`)
	f.Add(`<set-variable` + strings.Repeat(` name="apiKey`+strings.Repeat("A", 20)+`"`, 8) + ` value="@(` + strings.Repeat("x+", 64))
	f.Add(`<set-variable name=apiKey a="x <b c='d<set-variable name=apiKey value='abc<issuer-signing-keys><key>abc<set-header name="x-api-key"><value>abc` +
		`<set-variable value="@(` + chain(8) + `" "` + strings.Repeat(`<set-variable name="kkkkkkkkkkkkkkkkkkkk" value="v" />`, 8))
	f.Fuzz(func(t *testing.T, text string) {
		for way := range 4 {
			s := newPolicyScan(text)
			switch way {
			case 1:
				s.budget = 0
			case 2:
				s.budget, s.limit = 0, 0
			case 3:
				// The budget and the limit run out inside the text.
				s.budget, s.limit = len(text), 2*len(text)
			}
			s.run()
			out, n := s.result()
			if (n > 0) != (out != text) || n > 0 && !strings.Contains(out, masked) {
				t.Fatalf("way %d: count %d but changed=%v: %q -> %q", way, n, out != text, text, out)
			}
			if s.steps > s.maxSteps() {
				t.Fatalf("way %d: %d steps for %d bytes, at most %d: %q", way, s.steps, len(text), s.maxSteps(), text)
			}
			if len(out) > len(text)+len(text)/4+1<<12+n*len(masked) {
				t.Fatalf("way %d: output %d for %d bytes, masked %d", way, len(out), len(text), n)
			}
		}
		out, n := maskPolicy(context.Background(), text, false)
		if got, m := maskPolicy(context.Background(), text, false); got != out || m != n {
			t.Fatalf("not deterministic")
		}
	})
}
