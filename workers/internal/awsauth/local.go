package awsauth

import (
	"bufio"
	"cmp"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
)

type localProfile struct {
	name, region, warning string
	process               bool
}

// Read only names, regions and the presence of sign-in methods. Never retain
// keys, tokens or command text in a suggestion, or run a profile's command.
func localProfiles(home string) []*localProfile {
	if !filepath.IsAbs(home) {
		return nil
	}
	var profiles []*localProfile
	names := map[string]*localProfile{}
	for _, file := range []string{"config", "credentials"} {
		f, e := os.Open(filepath.Join(home, ".aws", file))
		if e != nil {
			continue
		}
		var p *localProfile
		scanner := bufio.NewScanner(io.LimitReader(f, 2<<20))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "[") {
				p = nil
				if len(line) < 3 || !strings.HasSuffix(line, "]") {
					continue
				}
				name := strings.TrimSpace(line[1 : len(line)-1])
				if file == "config" && name != "default" {
					var ok bool
					name, ok = strings.CutPrefix(name, "profile ")
					if !ok {
						continue
					}
					name = strings.TrimSpace(name)
				}
				if name == "" || len(name) > 256 || strings.ContainsAny(name, "\t\r\n") {
					continue
				}
				p = names[name]
				if p == nil {
					p = &localProfile{name: name}
					names[name] = p
					profiles = append(profiles, p)
				}
				continue
			}
			if p == nil {
				continue
			}
			key, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "region":
				region := strings.TrimSpace(v)
				if regionName.MatchString(region) {
					p.region = region
				}
			case "credential_process":
				p.process = true
			case "role_arn", "source_profile":
				p.warning = "This profile assumes a role itself. Select a profile with keys and set Role ARN on the connection."
			case "credential_source", "web_identity_token_file", "sso_session", "sso_start_url", "sso_account_id", "sso_role_name":
				p.warning = "This profile requires an unsupported credential source. Choose a profile with local keys."
			}
		}
		f.Close()
	}
	preferred := cmp.Or(os.Getenv("AWS_PROFILE"), "default")
	if i := slices.IndexFunc(profiles, func(p *localProfile) bool { return p.name == preferred }); i > 0 {
		p := profiles[i]
		copy(profiles[1:i+1], profiles[:i])
		profiles[0] = p
	}
	return profiles
}

// Profiles is used before signed account suggestions. The SDK's own parsing
// also checks for a credential process, even for less common INI formatting.
func Profiles(ctx context.Context, home, selected string) ([]string, string, bool) {
	var names []string
	var process bool
	for _, profile := range localProfiles(home) {
		names = append(names, profile.name)
		if profile.name == selected {
			process = profile.process
		}
	}
	slices.Sort(names)
	cfg, _ := load(ctx, home, selected)
	return names, cfg.Region, process || cfg.CredentialProcess != ""
}

// RegionOptions displays nearby enabled regions first, then the other known
// regions in console order. Unknown regions are retained and can be typed.
func RegionOptions(enabled []string, first string) []gpp.SuggestedOption {
	available := map[string]bool{}
	for _, name := range enabled {
		if regionName.MatchString(name) {
			available[name] = true
		}
	}
	var options []gpp.SuggestedOption
	for _, o := range regions {
		if available[o.Value] {
			options = append(options, o)
			delete(available, o.Value)
		}
	}
	var extra []string
	for name := range available {
		extra = append(extra, name)
	}
	slices.Sort(extra)
	for _, name := range extra {
		options = append(options, gpp.SuggestedOption{Value: name})
	}
	if area, _, ok := strings.Cut(first, "-"); ok {
		slices.SortStableFunc(options, func(a, b gpp.SuggestedOption) int {
			nearA, nearB := strings.HasPrefix(a.Value, area+"-"), strings.HasPrefix(b.Value, area+"-")
			if nearA == nearB {
				return 0
			}
			if nearA {
				return -1
			}
			return 1
		})
	}
	return options
}

// Local returns only hints for the form. A recommendation is never used to
// authenticate a call until the user saves the selected source and profile.
func Local(home string, credentials map[string]any, regionPointer string, alwaysProfiles bool) gpp.Suggestions {
	profiles := localProfiles(home)
	fields := map[string]gpp.SuggestedField{}
	out := gpp.Suggestions{Fields: fields}
	prefix := "/credentials"
	if regionPointer == "/auth/awsRegion" {
		prefix = "/auth/awsCredentials"
	}
	selected, _ := credentials["profile"].(string)
	source, _ := credentials["source"].(string)
	key, _ := credentials["accessKeyId"].(string)
	if !alwaysProfiles && source != "profile" {
		selected = ""
	}
	if prefix == "/credentials" {
		if source != "profile" && strings.TrimSpace(key) == "" && len(profiles) > 0 {
			fields[prefix+"/source"] = gpp.SuggestedField{Value: "profile", Source: "~/.aws/config"}
		}
	}
	preferred := cmp.Or(selected, os.Getenv("AWS_PROFILE"), "default")
	chosen, first := "", ""
	labels := map[string]string{}
	for _, o := range regions {
		labels[o.Value] = o.Detail
	}
	options := gpp.SuggestedField{Source: "~/.aws/config", Complete: true}
	regionField := gpp.SuggestedField{Source: "the AWS regions"}
	used := map[string]bool{}
	found := false
	for _, p := range profiles {
		options.Options = append(options.Options, gpp.SuggestedOption{Value: p.name, Detail: p.region})
		if p.name == preferred {
			chosen = p.region
		}
		if p.name == selected {
			found = true
			if p.warning != "" {
				out.Notes = append(out.Notes, p.warning)
			}
			if p.process {
				out.Notes = append(out.Notes, "The selected profile runs a local credential_process when connecting.")
			}
		}
		if p.region != "" && !used[p.region] {
			first = cmp.Or(first, p.region)
			regionField.Options = append(regionField.Options, gpp.SuggestedOption{Value: p.region, Detail: cmp.Or(labels[p.region], "used by a profile")})
			used[p.region] = true
		}
	}
	if source == "profile" {
		if len(profiles) == 0 {
			out.Notes = append(out.Notes, "No AWS profiles found. Run aws configure or use an access key.")
		} else if selected != "" && !found {
			out.Notes = append(out.Notes, "The selected AWS profile is missing on this computer.")
		}
	}
	if (alwaysProfiles || source == "profile") && len(profiles) > 0 {
		if selected == "" {
			options.Value = profiles[0].name
		}
		fields[prefix+"/profile"] = options
	}
	for _, o := range regions {
		if !used[o.Value] {
			regionField.Options = append(regionField.Options, o)
		}
	}
	if chosen == "" {
		for _, key := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
			if v := strings.TrimSpace(os.Getenv(key)); regionName.MatchString(v) {
				chosen = v
				break
			}
		}
	}
	if chosen == "" && selected == "" {
		chosen = first
	}
	if chosen != "" {
		regionField.Source = "~/.aws/config"
		regionField.Value = chosen
	}
	fields[regionPointer] = regionField
	return out
}
