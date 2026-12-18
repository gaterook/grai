package azureauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

type command struct {
	Program     string   `json:"program"`
	Args        []string `json:"args"`
	Env         []string `json:"env"`
	Cloud       string   `json:"cloud"`
	fingerprint string
	values      map[string]string
}

func (a *Account) command(s worker.Session) (command, error) {
	var c command
	unavailable := errors.New("Install the Azure CLI to use CLI sign-in.")
	if !filepath.IsAbs(s.UserHome) {
		return c, unavailable
	}
	path, err := exec.LookPath("az")
	if err != nil {
		for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
			path, err = exec.LookPath(filepath.Join(dir, "az"))
			if err == nil {
				break
			}
		}
	}
	if err != nil || !filepath.IsAbs(path) {
		return c, unavailable
	}
	c.Program = filepath.Clean(path)
	c.Cloud = a.Cloud
	c.Args = []string{"account", "get-access-token", "--output", "json", "--resource", "<resource>"}
	if a.Tenant != "" {
		c.Args = append(c.Args, "--tenant", a.Tenant)
	}
	keys := []string{"PATH", "AZURE_CONFIG_DIR", "TMPDIR", "LANG"}
	if runtime.GOOS == "windows" {
		keys = append(keys, "SystemRoot", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PATHEXT", "ComSpec", "HOMEDRIVE", "HOMEPATH")
	}
	c.values = map[string]string{"HOME": s.UserHome}
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			c.values[key] = v
		}
	}
	c.Env = slices.Sorted(maps.Keys(c.values))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(c) != nil {
		return c, unavailable
	}
	c.fingerprint = fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSpace(buf.Bytes())))
	return c, nil
}
func (c command) confirm() *gpp.TestConfirmation {
	return &gpp.TestConfirmation{Kind: "azure-cli", Text: "Allow this command to run on your computer to obtain Azure tokens? " + c.Program + " " + strings.Join(c.Args, " "), Data: raw(map[string]any{"command": c.Program, "args": c.Args, "env": c.Env, "fingerprint": c.fingerprint}), ConfigPatch: raw(map[string]string{"trustedCli": c.fingerprint})}
}
func (a *Account) cli(ctx context.Context, s worker.Session, aud Audience) (string, error) {
	c, err := a.command(s)
	if err != nil {
		return "", err
	}
	if c.fingerprint != a.trust {
		return "", signIn
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c.Args[5] = a.hosts.resources[aud]
	cmd := exec.CommandContext(ctx, c.Program, c.Args...)
	cmd.Dir = s.UserHome
	if runtime.GOOS != "windows" {
		c.values["PATH"] = filepath.Dir(c.Program) + ":" + c.values["PATH"]
	}
	for _, key := range c.Env {
		cmd.Env = append(cmd.Env, key+"="+c.values[key])
	}
	cmd.WaitDelay = time.Second
	var out cappedBuffer
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", denied
	}
	var response struct{ AccessToken, Tenant string }
	if json.Unmarshal(out.Bytes(), &response) != nil || !a.checkTenant(response.Tenant) {
		return "", denied
	}
	return response.AccessToken, nil
}

type cappedBuffer struct{ b bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.b.Len()+len(p) > 1<<20 {
		return 0, denied
	}
	return b.b.Write(p)
}
func (b *cappedBuffer) Bytes() []byte                       { return b.b.Bytes() }
func Local(s worker.Session, source string) gpp.Suggestions { return local(s, source, nil, false) }

// LocalSubscriptions reads subscription choices from the profile without running az.
func LocalSubscriptions(s worker.Session, source string, chosen []string) gpp.Suggestions {
	return local(s, source, chosen, true)
}

func local(s worker.Session, source string, chosen []string, subscriptions bool) gpp.Suggestions {
	var result gpp.Suggestions
	dir := os.Getenv("AZURE_CONFIG_DIR")
	if dir == "" {
		dir = filepath.Join(s.UserHome, ".azure")
	}
	if !filepath.IsAbs(dir) {
		return result
	}
	file, err := os.Open(filepath.Join(dir, "azureProfile.json"))
	if err != nil {
		return result
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return result
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return result
	}
	var profile struct {
		Subscriptions []struct {
			TenantID, Name, ID, EnvironmentName string
			IsDefault                           bool
		}
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &profile) != nil {
		return result
	}
	field := gpp.SuggestedField{Source: "the Azure CLI's sign-in"}
	seen := map[string]bool{}
	for _, sub := range profile.Subscriptions {
		if guid.MatchString(sub.TenantID) && !seen[sub.TenantID] {
			seen[sub.TenantID] = true
			field.Options = append(field.Options, gpp.SuggestedOption{Value: sub.TenantID, Detail: sub.Name})
		}
	}
	if source != "" && source != "cli" && len(field.Options) == 1 {
		field.Value = field.Options[0].Value
	}
	result.Fields = map[string]gpp.SuggestedField{"/tenantId": field}
	if subscriptions {
		choices := gpp.SuggestedField{Source: field.Source}
		selected := map[string]bool{}
		for _, id := range chosen {
			selected[strings.ToLower(id)] = true
		}
		for _, sub := range profile.Subscriptions {
			if !guid.MatchString(sub.ID) {
				continue
			}
			choices.Options = append(choices.Options, gpp.SuggestedOption{Value: sub.ID, Label: sub.Name, Detail: sub.EnvironmentName})
			if len(chosen) == 0 && sub.IsDefault {
				choices.Value = sub.ID
				selected[strings.ToLower(sub.ID)] = true
			}
		}
		if len(choices.Options) > 0 {
			result.Fields["/subscriptions"] = choices
		}
		tenants, envs := map[string]bool{}, map[string]bool{}
		for _, sub := range profile.Subscriptions {
			if !selected[strings.ToLower(sub.ID)] {
				continue
			}
			if guid.MatchString(sub.TenantID) {
				tenants[sub.TenantID] = true
			}
			if _, ok := clouds[sub.EnvironmentName]; ok {
				envs[sub.EnvironmentName] = true
			}
		}
		if len(tenants) == 1 {
			for id := range tenants {
				field.Value = id
			}
			result.Fields["/tenantId"] = field
		}
		if len(envs) == 1 {
			for name := range envs {
				result.Fields["/cloud"] = gpp.SuggestedField{Value: name, Source: field.Source, Options: []gpp.SuggestedOption{{Value: name}}}
			}
		}
	}
	return result
}
