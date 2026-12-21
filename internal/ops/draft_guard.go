package ops

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/extmcp"
	"github.com/gaterook/grai/internal/mask"
)

// Requests that reach GRAI over MCP may come from the model, and so may those of the grai
// CLI: a program in a terminal can run it. Only GRAI's own signed-in page proves the
// person, so only the page decides for them. The CLI decides nothing, but it already has
// this computer. This file holds the two rules that keep a connection draft from acting for
// the person before they see it:
//
//   - Trust anchors and grants are person-only settings (isPersonOnlyField). A request
//     over MCP or from the CLI cannot set, change or remove them.
//   - GRAI does not test, for an MCP caller, a draft that would use this computer:
//     start a program, read a file with the person's credentials or sign in with an
//     identity the person is signed in with (localAccessOf). Committing such a draft
//     asks the person's approval, which lists what it uses. A caller that already has
//     this computer, the CLI, may test it first (DraftTestOptions.UsesThisComputer).

// LocalAccess is something a connection makes GRAI use on this computer besides the
// connection's own encrypted secrets.
type LocalAccess struct {
	// Field is the JSON pointer of the setting that asks for it.
	Field string `json:"field"`
	// What says in plain words what GRAI would do.
	What string `json:"what"`
}

// LocalAccessError reports that GRAI did not test a connection for an MCP caller
// because its configuration uses this computer.
type LocalAccessError struct {
	DraftID string
	Access  []LocalAccess
}

func (e *LocalAccessError) Error() string {
	what := make([]string, 0, len(e.Access))
	for _, a := range e.Access {
		what = append(what, a.What)
	}
	return "GRAI did not test this connection, because it uses this computer: " + strings.Join(what, "; ") +
		". Only the person can allow that"
}

func (e *LocalAccessError) Unwrap() error { return ErrAccessDenied }

// DraftTestOptions says who asks for a draft test.
type DraftTestOptions struct {
	// ByPerson says the person decides: only a caller that proves the person, GRAI's
	// own signed-in page, sets it. It allows ForceTrust, tests a draft whose approval
	// is open (pinning a host key then declines that approval), and uses the person's
	// share of the draft workers. MCP and the CLI leave it false.
	ByPerson bool
	// UsesThisComputer says the caller already has this computer, as the CLI does: GRAI
	// then tests a draft that would use it (localAccessOf) instead of refusing. It
	// decides nothing for the person. ByPerson implies it.
	UsesThisComputer bool
	// ForceTrust pins an SSH host key that GRAI would not trust on its own, for
	// example one that differs from a pinned key. Only the person may ask for it: it
	// is ignored unless ByPerson is set.
	ForceTrust bool
}

// isPersonOnlyField reports whether the setting at path is a trust anchor or a grant:
// pinned SSH host keys and known_hosts lines, a pinned Kubernetes cluster and the proxy
// GRAI reaches a cluster through, HTTP CA certificates and certificate pins,
// permission to run a kubeconfig credential command or an Azure CLI command,
// the services SSH may restart and data folders DuckDB queries may read.
// GRAI's page fills most of them in when the person accepts a test's confirmation.
// Names match whatever their letter case, the way Go's JSON decoder matches them
// to a worker's settings.
func isPersonOnlyField(path []string) bool {
	n := len(path)
	if n == 0 {
		return false
	}
	switch foldKey(path[n-1]) {
	case foldKey("hostKeys"), foldKey("pinnedCluster"), foldKey("trustedExec"), foldKey("allowExecPlugin"),
		foldKey("trustedCli"), foldKey("restartableUnits"), foldKey("dataFolders"):
		return true
	case foldKey("proxy"):
		// The Kubernetes connector's proxy, a top-level setting; a header or variable
		// of that name elsewhere is not one.
		return n == 1
	case foldKey("caCertificates"), foldKey("pins"):
		return n >= 2 && foldKey(path[n-2]) == foldKey("tls")
	}
	return false
}

// foldKey returns a form of a setting name that two names share exactly when Go's JSON
// decoder would read one for the other: every letter becomes the smallest letter of its
// Unicode case-folding set, so "HostKeys", "hostkeys" and a "hostKeys" written with
// the Kelvin sign all fold alike.
func foldKey(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		b.WriteRune(least)
	}
	return b.String()
}

// nonCanonicalKeys walks a configuration together with its connector schema and lists,
// as JSON pointers, the keys spelled differently from a setting the schema declares at
// that place but matching it when letter case is ignored. Some workers read settings
// into Go structures, whose decoder ignores letter case, and others read exact keys, so
// such a key could mean one thing to GRAI's checks and another to the worker. A
// configuration too deep or a schema too large to check completely is reported too, so
// the check never passes what it did not see.
func nonCanonicalKeys(schema map[string]any, cfg map[string]any) []string {
	if len(schema) == 0 {
		return []string{"(the connector's schema is missing)"}
	}
	var out []string
	patterns := map[string][2]*regexp.Regexp{}
	pattern := func(p string) (exact, folded *regexp.Regexp) {
		if re, ok := patterns[p]; ok {
			return re[0], re[1]
		}
		exact, err1 := regexp.Compile(p)
		folded, err2 := regexp.Compile("(?i)" + p)
		if err1 != nil || err2 != nil {
			exact, folded = nil, nil
		}
		patterns[p] = [2]*regexp.Regexp{exact, folded}
		return exact, folded
	}
	var walk func(nodes []map[string]any, v any, path []string, depth int)
	walk = func(nodes []map[string]any, v any, path []string, depth int) {
		if len(out) >= 16 {
			return
		}
		if depth > 32 {
			out = append(out, jsonPointer(path)+" (nested too deeply to check)")
			return
		}
		nodes, complete := expandSchemaNodes(schema, nodes)
		if !complete {
			out = append(out, jsonPointer(path)+" (too many schema branches to check)")
			return
		}
		if len(nodes) == 0 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			declared := map[string]map[string]bool{}
			for _, n := range nodes {
				if props, ok := n["properties"].(map[string]any); ok {
					for name := range props {
						f := foldKey(name)
						if declared[f] == nil {
							declared[f] = map[string]bool{}
						}
						declared[f][name] = true
					}
				}
			}
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				childPath := append(path[:len(path):len(path)], k)
				if names := declared[foldKey(k)]; len(names) > 0 && !names[k] {
					out = append(out, jsonPointer(childPath))
					continue
				}
				var child []map[string]any
				misspelled, unverifiable := false, false
				for _, n := range nodes {
					if props, ok := n["properties"].(map[string]any); ok {
						if c, ok := props[k].(map[string]any); ok {
							child = append(child, c)
							continue
						}
					}
					matched := false
					if pats, ok := n["patternProperties"].(map[string]any); ok {
						for p, c := range pats {
							exact, folded := pattern(p)
							switch {
							case exact == nil:
								unverifiable = true
							case exact.MatchString(k):
								matched = true
								if cm, ok := c.(map[string]any); ok {
									child = append(child, cm)
								}
							case folded.MatchString(k):
								misspelled = true
							}
						}
					}
					if extra, ok := n["additionalProperties"].(map[string]any); ok && !matched {
						child = append(child, extra)
					}
				}
				if unverifiable {
					out = append(out, jsonPointer(childPath)+" (the schema has a pattern GRAI cannot check)")
					continue
				}
				if misspelled && len(child) == 0 {
					out = append(out, jsonPointer(childPath))
					continue
				}
				walk(child, t[k], childPath, depth+1)
			}
		case []any:
			var child []map[string]any
			for _, n := range nodes {
				if items, ok := n["items"].(map[string]any); ok {
					child = append(child, items)
				}
			}
			for i, item := range t {
				walk(child, item, append(path[:len(path):len(path)], strconv.Itoa(i)), depth+1)
			}
		}
	}
	walk([]map[string]any{schema}, cfg, nil, 0)
	return out
}

// expandSchemaNodes adds to schema nodes everything that applies at the same place:
// local $ref targets and the branches of allOf, anyOf, oneOf, then and else. It
// reports false if it stopped before the end.
func expandSchemaNodes(root map[string]any, nodes []map[string]any) ([]map[string]any, bool) {
	seen := map[uintptr]bool{}
	var out []map[string]any
	queue := append([]map[string]any(nil), nodes...)
	for len(queue) > 0 {
		if len(out) >= 4096 {
			return out, false
		}
		n := queue[0]
		queue = queue[1:]
		if n == nil {
			continue
		}
		id := reflect.ValueOf(n).Pointer()
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, n)
		if ref, ok := n["$ref"].(string); ok {
			if target := resolveLocalSchemaRef(root, ref); target != nil {
				queue = append(queue, target)
			}
		}
		for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
			if list, ok := n[comb].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						queue = append(queue, m)
					}
				}
			}
		}
		for _, branch := range []string{"then", "else"} {
			if m, ok := n[branch].(map[string]any); ok {
				queue = append(queue, m)
			}
		}
	}
	return out, true
}

// refuseNonCanonicalKeys returns an error naming the keys of a configuration written
// over MCP that are not spelled the way the connector's schema spells them.
func (e *Engine) refuseNonCanonicalKeys(connType string, cfg map[string]any) error {
	resp, err := e.GetConnectorSchema(connType)
	if err != nil {
		return fmt.Errorf("%w: GRAI could not read the %s connector's schema to check the settings: %v", ErrInvalidInput, connType, err)
	}
	bad := nonCanonicalKeys(resp.Schema, cfg)
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("%w: GRAI refuses these settings of the %s connector: %s. Spell every setting name exactly as its schema does "+
		"(get_connector_schema shows it); GRAI refuses names that differ only in letter case", ErrInvalidInput, connType, strings.Join(bad, ", "))
}

// personOnlyChanges lists, as JSON pointers, the person-only settings whose values
// differ between two configurations. A missing, null, false, empty string, empty list
// or empty object value counts as unset.
func personOnlyChanges(before, after map[string]any) []string {
	var out []string
	var walk func(b, a any, path []string)
	walk = func(b, a any, path []string) {
		if isPersonOnlyField(path) {
			if !reflect.DeepEqual(normalizeSetting(b), normalizeSetting(a)) {
				out = append(out, jsonPointer(path))
			}
			return
		}
		switch {
		case isMap(b) || isMap(a):
			bm, _ := b.(map[string]any)
			am, _ := a.(map[string]any)
			keys := make(map[string]struct{}, len(bm)+len(am))
			for k := range bm {
				keys[k] = struct{}{}
			}
			for k := range am {
				keys[k] = struct{}{}
			}
			sorted := make([]string, 0, len(keys))
			for k := range keys {
				sorted = append(sorted, k)
			}
			sort.Strings(sorted)
			for _, k := range sorted {
				walk(bm[k], am[k], append(path[:len(path):len(path)], k))
			}
		case isList(b) || isList(a):
			bl, _ := b.([]any)
			al, _ := a.([]any)
			for i := 0; i < max(len(bl), len(al)); i++ {
				var bv, av any
				if i < len(bl) {
					bv = bl[i]
				}
				if i < len(al) {
					av = al[i]
				}
				walk(bv, av, append(path[:len(path):len(path)], fmt.Sprint(i)))
			}
		}
	}
	walk(before, after, nil)
	return out
}

func isMap(v any) bool {
	_, ok := v.(map[string]any)
	return ok
}

func isList(v any) bool {
	_, ok := v.([]any)
	return ok
}

// normalizeSetting maps every empty value to nil and returns the rest as JSON values.
func normalizeSetting(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case bool:
		if !t {
			return nil
		}
		return t
	case string:
		if t == "" {
			return nil
		}
		return t
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			if n := normalizeSetting(val); n != nil {
				out[k] = n
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, val := range t {
			out = append(out, normalizeSetting(val))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		// Numbers and anything else: compare their JSON form.
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		var back any
		_ = json.Unmarshal(b, &back)
		return back
	}
}

func jsonPointer(path []string) string {
	var b strings.Builder
	for _, seg := range path {
		b.WriteByte('/')
		b.WriteString(escapeJSONPointer(seg))
	}
	return b.String()
}

// refusePersonOnlyChanges returns an ErrNeedsPerson refusal naming the person-only
// settings that a request over MCP or from the CLI tried to set, change or remove.
func refusePersonOnlyChanges(before, after map[string]any) error {
	changed := personOnlyChanges(before, after)
	if len(changed) == 0 {
		return nil
	}
	return NeedsPersonf("%v: only the person can set, change or remove %s, in GRAI's page. "+
		"These settings decide whom GRAI trusts and what it may run; GRAI's page fills them in when the person accepts a test's confirmation",
		ErrAccessDenied, strings.Join(changed, ", "))
}

// localAccessOf lists what a configuration makes GRAI use on this computer.
func (e *Engine) localAccessOf(connType string, cfg map[string]any) []LocalAccess {
	var out []LocalAccess
	add := func(ptr, what string) {
		if e.masker != nil {
			what = e.masker.Text(what, nil, mask.SecretsOnly).Text
		}
		out = append(out, LocalAccess{Field: ptr, What: what})
	}

	if connType == "mcp-server" {
		raw, _ := json.Marshal(cfg)
		if mc, err := parseExtMCPConfig("", raw, nil); err == nil && mc.NormalizedTransport() == extmcp.TransportStdio {
			field := "/command"
			if conn, ok := cfg["connection"].(map[string]any); ok && conn["command"] != nil && cfg["command"] == nil {
				field = "/connection/command"
			}
			what := "starts " + quoteCommandLine(mc.Command, mc.Args) + " on this computer with your permissions"
			if mc.Cwd != "" {
				what += ", in " + quoteSetting(mc.Cwd)
			}
			if names := sortedKeys(mc.Env, mc.SecretEnv); len(names) > 0 {
				what += ", with the environment variables " + strings.Join(names, ", ")
			}
			if len(mc.InheritEnv) > 0 {
				what += ", passing it GRAI's environment variables " + strings.Join(boundList(mc.InheritEnv), ", ")
			}
			add(field, what)
		}
	}

	if connType == "kubernetes" && containsText(foldTexts(cfg, "auth"), "kubeconfig-file") {
		path := foldText(cfg, "kubeconfigPath")
		if path == "" {
			path = "~/.kube/config"
		}
		what := "reads the kubeconfig file " + quoteSetting(path) + " on this computer and signs in with the credentials of its context"
		if ctxName := foldText(cfg, "context"); ctxName != "" {
			what += " " + quoteSetting(ctxName)
		}
		add("/kubeconfigPath", what)
	}

	var schema map[string]any
	if resp, err := e.GetConnectorSchema(connType); err == nil {
		schema = resp.Schema
	}
	sources := credentialSourceOptions(schema)
	foldedSources := make(map[string]map[string]bool, len(sources))
	for ptr, options := range sources {
		foldedSources[foldKey(ptr)] = options
	}
	walkConfigObjects(cfg, nil, func(path []string, m map[string]any) {
		ptr := jsonPointer(path)
		// SSH sign-in, for SSH connections, jump hosts and the SSH tunnels of other
		// connectors. Workers compare the values exactly but read the names whatever
		// their letter case, so every spelling of a name counts.
		methods := foldTexts(m, "method")
		var vault map[string]any
		vaultStore := false
		for _, v := range foldValues(m, "vault") {
			if vm, ok := v.(map[string]any); ok {
				if vault == nil {
					vault = vm
				}
				if foldText(vm, "store") != "" {
					vault, vaultStore = vm, true
				}
			}
		}
		if containsText(methods, "privateKeyFile") {
			add(ptr+"/privateKeyPath", "signs in with the SSH key file "+quoteSetting(orText(foldText(m, "privateKeyPath"), "(not chosen yet)"))+" on this computer")
		}
		if containsText(methods, "vaultSshCa") || len(methods) == 0 && vaultStore {
			add(ptr+"/vault", fmt.Sprintf("gets an SSH certificate from Vault with this computer's VAULT_TOKEN (mount %s, role %s, principal %s)",
				quoteSetting(orText(foldText(vault, "mount"), "ssh-client-signer")),
				quoteSetting(orText(foldText(vault, "role"), "gw-runbooks")),
				orText(quoteSettingIfSet(foldText(vault, "principal")), "the user name")))
		}

		// Cloud sign-in.
		last := ""
		if len(path) > 0 {
			last = foldKey(path[len(path)-1])
		}
		options, known := foldedSources[foldKey(ptr)]
		if !known && last != foldKey("credentials") && last != foldKey("awsCredentials") {
			return
		}
		candidates := foldTexts(m, "source")
		if len(candidates) == 0 {
			candidates = defaultCredentialSources(options)
		}
		var google, azureCLI bool
		for _, src := range candidates {
			switch src {
			case "profile":
				what := "signs in with the AWS profile " + quoteSetting(orText(foldText(m, "profile"), "(not chosen yet)")) +
					" of this computer (~/.aws), which may run the profile's credential_process"
				if role := foldText(m, "roleArn"); role != "" {
					what += ", and assumes the role " + quoteSetting(role)
				}
				add(ptr+"/source", what)
			case "adc":
				google = true
			case "cli":
				azureCLI = true
			case "deviceCode":
				add(ptr+"/source", "asks you to sign in to Microsoft with a device code")
			}
		}
		switch {
		case google && azureCLI:
			add(ptr+"/source", "signs in with this computer's Google or Azure CLI sign-in")
		case google:
			add(ptr+"/source", googleSignIn(foldText(m, "impersonate")))
		case azureCLI:
			add(ptr+"/source", "signs in with this computer's Azure CLI sign-in")
		}
	})

	// GRAI's Google connectors read the credentials object by its exact name and use
	// the application default credentials when it is missing or null.
	ptrs := make([]string, 0, len(sources))
	for ptr := range sources {
		ptrs = append(ptrs, ptr)
	}
	sort.Strings(ptrs)
	for _, ptr := range ptrs {
		options := sources[ptr]
		if options["adc"] && !options["cli"] && !options["accessKey"] && valueAtPointer(cfg, ptr) == nil {
			add(ptr+"/source", googleSignIn(""))
		}
	}
	return out
}

func googleSignIn(serviceAccount string) string {
	what := "signs in with this computer's Google sign-in (application default credentials)"
	if serviceAccount != "" {
		what += " and acts as the service account " + quoteSetting(serviceAccount)
	}
	return what
}

// foldValues returns the values of the keys of m that match name whatever their letter
// case, the exact key first.
func foldValues(m map[string]any, name string) []any {
	if m == nil {
		return nil
	}
	var out []any
	if v, ok := m[name]; ok {
		out = append(out, v)
	}
	f := foldKey(name)
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != name && foldKey(k) == f {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

// foldTexts returns the non-empty text values of the keys of m that match name.
func foldTexts(m map[string]any, name string) []string {
	var out []string
	for _, v := range foldValues(m, name) {
		if s := settingText(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// foldText returns the first non-empty text value of a key of m that matches name.
func foldText(m map[string]any, name string) string {
	if texts := foldTexts(m, name); len(texts) > 0 {
		return texts[0]
	}
	return ""
}

func containsText(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// valueAtPointer returns the value at an exact JSON pointer, or nil.
func valueAtPointer(root map[string]any, ptr string) any {
	if !strings.HasPrefix(ptr, "/") {
		return nil
	}
	var cur any = root
	for _, part := range strings.Split(ptr[1:], "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
	}
	return cur
}

// defaultCredentialSources returns the sources the cloud sign-in helpers use when a
// credentials object names none: Google uses the application default credentials and
// Azure the Azure CLI. AWS uses the access key stored with the connection.
func defaultCredentialSources(options map[string]bool) []string {
	var out []string
	if options["adc"] {
		out = append(out, "adc")
	}
	if options["cli"] || options["deviceCode"] || options["clientSecret"] || options["clientCertificate"] {
		out = append(out, "cli")
	}
	return out
}

// credentialSourceOptions maps the JSON pointer of every object in a connector schema
// that has a "source" property to the values that property allows or defaults to.
func credentialSourceOptions(schema map[string]any) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	if len(schema) == 0 {
		return out
	}
	var walk func(node map[string]any, path []string, depth int, refs map[string]bool)
	walk = func(node map[string]any, path []string, depth int, refs map[string]bool) {
		if node == nil || depth > 24 {
			return
		}
		if ref, ok := node["$ref"].(string); ok && !refs[ref] {
			if target := resolveLocalSchemaRef(schema, ref); target != nil {
				refs[ref] = true
				walk(target, path, depth+1, refs)
				delete(refs, ref)
			}
		}
		if props, ok := node["properties"].(map[string]any); ok {
			if src, ok := props["source"].(map[string]any); ok {
				ptr := jsonPointer(path)
				if out[ptr] == nil {
					out[ptr] = map[string]bool{}
				}
				if list, ok := src["enum"].([]any); ok {
					for _, v := range list {
						if s, ok := v.(string); ok {
							out[ptr][s] = true
						}
					}
				}
				if d, ok := src["default"].(string); ok {
					out[ptr][d] = true
				}
			}
			for k, raw := range props {
				if child, ok := raw.(map[string]any); ok {
					walk(child, append(path[:len(path):len(path)], k), depth+1, refs)
				}
			}
		}
		for _, comb := range []string{"allOf", "anyOf", "oneOf"} {
			if list, ok := node[comb].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						walk(m, path, depth+1, refs)
					}
				}
			}
		}
		for _, branch := range []string{"then", "else"} {
			if m, ok := node[branch].(map[string]any); ok {
				walk(m, path, depth+1, refs)
			}
		}
	}
	walk(schema, nil, 0, map[string]bool{})
	return out
}

// walkConfigObjects calls fn for every object in a configuration, outermost first.
func walkConfigObjects(node any, path []string, fn func(path []string, m map[string]any)) {
	switch t := node.(type) {
	case map[string]any:
		fn(path, t)
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkConfigObjects(t[k], append(path[:len(path):len(path)], k), fn)
		}
	case []any:
		for i, v := range t {
			walkConfigObjects(v, append(path[:len(path):len(path)], fmt.Sprint(i)), fn)
		}
	}
}

// settingText returns a configuration value as text if it is a string.
func settingText(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func orText(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// maxSettingText bounds a configuration value quoted in a description.
const maxSettingText = 300

// quoteSetting quotes a configuration value for a description a person reads: control
// characters are escaped and long values are shortened.
func quoteSetting(s string) string {
	if len(s) > maxSettingText {
		s = s[:maxSettingText] + "…"
	}
	return fmt.Sprintf("%q", s)
}

func quoteSettingIfSet(s string) string {
	if s == "" {
		return ""
	}
	return quoteSetting(s)
}

// quoteCommandLine shows a command and its arguments the way a person would read them.
// A part with anything but plain ASCII letters, digits and path punctuation is quoted
// with every other character escaped, so look-alike letters, direction marks and
// invisible characters show up. A long line ends with the number of parts left out.
func quoteCommandLine(command string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, command)
	parts = append(parts, args...)
	var b strings.Builder
	b.WriteByte('`')
	for i, p := range parts {
		if !plainCommandPart(p) {
			p = strconv.QuoteToASCII(p)
		}
		if i > 0 {
			if b.Len()+1+len(p) > maxSettingText {
				fmt.Fprintf(&b, " … (%d more)", len(parts)-i)
				break
			}
			b.WriteByte(' ')
		}
		b.WriteString(p)
	}
	b.WriteByte('`')
	return b.String()
}

func plainCommandPart(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./:=@%+,-~", c) >= 0) {
			return false
		}
	}
	return true
}

func sortedKeys(maps ...map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range maps {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return boundList(out)
}

// boundList keeps a list of names short enough for a description.
func boundList(names []string) []string {
	const limit = 12
	out := make([]string, 0, min(len(names), limit+1))
	for i, n := range names {
		if i == limit {
			out = append(out, fmt.Sprintf("and %d more", len(names)-limit))
			break
		}
		out = append(out, quoteSetting(n))
	}
	return out
}
