package logs

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

var indexDate = regexp.MustCompile(`^(.+?[-_.])(?:\d{4}[.\-_]?\d{2}(?:[.\-_]?\d{2})?(?:[.\-_t]?\d{2}(?:[.\-_]?\d{2})?)?|\d{6})(?:[-_.]\d{1,6})?$`)

func (c client) usesProfileCommand(ctx context.Context) bool {
	if c.auth != "awsSigV4" || c.search.credentials.Source != "profile" {
		return false
	}
	_, _, external := awsauth.Profiles(ctx, c.s.UserHome, c.search.credentials.Profile)
	return external
}
func (c client) suggestMappings(ctx context.Context, out *gpp.Suggestions, indices obj, named []string) {
	groups := map[string]string{}
	counts := map[string]int{}
	for _, kind := range []string{"indices", "aliases", "data_streams"} {
		for _, v := range array(indices[kind]) {
			item := object(v)
			name := field(item, "name")
			if !logIndex.MatchString(name) || item["data_stream"] != nil {
				continue
			}
			if kind == "indices" {
				name = indexDate.ReplaceAllString(name, "$1*")
				counts[name]++
				groups[name] = fmt.Sprintf("%d matching indices", counts[name])
			} else if groups[name] == "" {
				groups[name] = kind
				counts[name] = 1
			}
		}
	}
	keys := slices.Collect(maps.Keys(groups))
	slices.SortFunc(keys, func(a, b string) int {
		if strings.Contains(a, "log") != strings.Contains(b, "log") {
			if strings.Contains(a, "log") {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b))
	})
	f := gpp.SuggestedField{Source: "the cluster", Complete: len(keys) <= 200}
	for _, k := range keys[:min(200, len(keys))] {
		f.Options = append(f.Options, gpp.SuggestedOption{Value: k, Detail: groups[k]})
		if len(named) == 0 && strings.Contains(k, "log") {
			named = []string{k}
		}
	}
	out.Fields["/indices"] = f
	if len(named) == 0 {
		return
	}
	target := strings.Join(named, ",")
	r, e := c.get(ctx, "/"+target+"/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true&filter_path=fields.*.*.type")
	if e != nil {
		return
	}
	fields := object(r["fields"])
	ordered := slices.Sorted(maps.Keys(fields))
	mapping := func(pointer, current string, usual, kinds []string) {
		choices := gpp.SuggestedField{Source: "the mappings of " + target, Complete: true}
		seen := map[string]bool{}
		candidates := slices.Clone(usual)
		if pointer != "/labelFields" {
			candidates = append(candidates, ordered...)
		}
		for _, name := range candidates {
			types := object(fields[name])
			if !logField.MatchString(name) || seen[name] || !slices.ContainsFunc(kinds, func(k string) bool { return types[k] != nil }) {
				continue
			}
			if len(choices.Options) >= 200 {
				choices.Complete = false
				break
			}
			seen[name] = true
			choices.Options = append(choices.Options, gpp.SuggestedOption{Value: name, Detail: strings.Join(slices.Sorted(maps.Keys(types)), ", ")})
			if pointer != "/labelFields" && (name == current || choices.Value == "" && slices.Contains(usual, name)) {
				choices.Value = name
			}
		}
		if len(choices.Options) > 0 {
			if pointer == "/timestampField" && len(choices.Options) == 1 {
				choices.Value = choices.Options[0].Value
			}
			out.Fields[pointer] = choices
		}
	}
	text := []string{"text", "keyword", "constant_keyword", "match_only_text", "wildcard"}
	mapping("/timestampField", c.search.timestamp, []string{"@timestamp", "timestamp", "time", "ts", "date", "datetime", "event.created", "event.ingested", "eventTime", "logTime"}, []string{"date", "date_nanos"})
	mapping("/messageField", c.search.message, []string{"message", "msg", "log", "log.message", "event.original", "log.original", "text", "body", "short_message", "full_message", "line"}, text)
	mapping("/severityField", c.search.severity, []string{"log.level", "level", "severity", "severity_text", "severityText", "loglevel", "log_level", "levelname", "level_name", "lvl", "syslog.severity_label"}, text)
	mapping("/labelFields", "", []string{"service.name", "kubernetes.namespace", "kubernetes.namespace_name", "kubernetes.pod.name", "kubernetes.pod_name", "kubernetes.container.name", "kubernetes.container_name", "container.name", "host.name", "hostname", "app", "application", "service", "environment", "env", "cloud.region"}, []string{"keyword", "constant_keyword", "wildcard"})
}
