package ssh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

var containerID = regexp.MustCompile("^[0-9a-f]{64}$")
var sensitive = regexp.MustCompile("(?i)(pass(word|wd)?|secret|token|api.?key|credential|auth|private.?key|access.?key)")

func object(v any) obj { o, _ := v.(obj); return o }
func list(v any) []any { a, _ := v.([]any); return a }

// Docker is contacted through a fixed Engine API route over the verified
// SSH session. No container names, filters or flags reach a shell command.
func (r request) engine(ctx context.Context, x *session, method, route string) ([]byte, int, error) {
	var rd io.Reader
	var wr io.Writer
	if r.Docker.Access == "api" {
		host, port, e := net.SplitHostPort(r.Docker.APIAddress)
		n, err := strconv.Atoi(port)
		if e != nil || err != nil || n < 1 || n > 65535 || !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, host) {
			return nil, 0, configError
		}
		c, e := x.DialContext(ctx, "tcp", r.Docker.APIAddress)
		if e != nil {
			return nil, 0, refused
		}
		defer c.Close()
		rd, wr = c, c
	} else {
		ch, e := x.NewSession()
		if e != nil {
			return nil, 0, refused
		}
		defer ch.Close()
		in, e := ch.StdinPipe()
		if e != nil {
			return nil, 0, refused
		}
		out, e := ch.StdoutPipe()
		if e != nil {
			return nil, 0, refused
		}
		cmd := "docker system dial-stdio"
		if r.Docker.Access == "sudo" {
			cmd = "sudo -n " + cmd
		}
		if ch.Start(cmd) != nil {
			return nil, 0, refused
		}
		rd, wr = out, in
	}
	req, e := http.NewRequestWithContext(ctx, method, "http://docker"+route, nil)
	if e != nil {
		return nil, 0, invalid
	}
	req.Close = true
	if req.Write(wr) != nil {
		return nil, 0, refused
	}
	reply, e := http.ReadResponse(bufio.NewReader(rd), req)
	if e != nil {
		return nil, 0, refused
	}
	defer reply.Body.Close()
	b, e := io.ReadAll(io.LimitReader(reply.Body, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		return nil, reply.StatusCode, refused
	}
	return b, reply.StatusCode, nil
}
func (r request) container(ctx context.Context, x *session) (obj, error) {
	b, code, e := r.engine(ctx, x, "GET", "/containers/"+url.PathEscape(r.Container)+"/json")
	var v obj
	if e != nil || code != 200 || decode(b, &v) != nil || !containerID.MatchString(text(v["Id"])) {
		return nil, refused
	}
	if name := strings.TrimPrefix(text(v["Name"]), "/"); r.Container != name && !strings.HasPrefix(text(v["Id"]), r.Container) {
		return nil, denied
	}
	return v, nil
}
func (r request) prepareDocker(ctx context.Context, s worker.Session, x *session) (gpp.PreparedAction, error) {
	c, e := r.container(ctx, x)
	if e != nil {
		return gpp.PreparedAction{}, e
	}
	id := text(c["Id"])
	name := strings.TrimPrefix(text(c["Name"]), "/")
	r.payload["id"] = id
	r.payload["request"] = "POST /containers/" + id + "/" + r.Action
	view := r.action()
	view.Text = text(r.payload["request"])
	view.Language = "http"
	view.Kind = "TEXT"
	view.Fields = []gpp.ActionField{{Label: "Container", Value: name}, {Label: "State", Value: text(object(c["State"])["Status"])}}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view, PreparedState: raw(obj{"id": id, "name": name})}, nil
}
func cleanArgs(v any) []string {
	fields := []string{}
	hide := false
	for _, word := range list(v) {
		val := text(word)
		if hide {
			fields = append(fields, "‹masked›")
			hide = false
			continue
		}
		if sensitive.MatchString(val) {
			key, _, ok := strings.Cut(val, "=")
			if ok {
				val = key + "=‹masked›"
			} else if strings.HasPrefix(val, "-") {
				hide = true
			} else {
				val = "‹masked›"
			}
		}
		fields = append(fields, sanitized(val))
	}
	return fields
}
func dockerInspect(c obj) obj {
	cfg, state, networks, host := object(c["Config"]), object(c["State"]), object(c["NetworkSettings"]), object(c["HostConfig"])
	env := []string{}
	for _, entry := range list(cfg["Env"]) {
		k, _, _ := strings.Cut(text(entry), "=")
		env = append(env, k)
	}
	labels := obj{}
	for k, v := range object(cfg["Labels"]) {
		if sensitive.MatchString(k) {
			v = "‹masked›"
		}
		labels[k] = v
	}
	cmd := obj{"path": c["Path"], "args": cleanArgs(c["Args"]), "entrypoint": cleanArgs(cfg["Entrypoint"]), "cmd": cleanArgs(cfg["Cmd"]), "workingDir": cfg["WorkingDir"], "user": cfg["User"]}
	mounts := []obj{}
	for _, v := range list(c["Mounts"]) {
		m := object(v)
		mounts = append(mounts, obj{"type": m["Type"], "source": m["Source"], "destination": m["Destination"], "readOnly": m["RW"] == false})
	}
	attached := []obj{}
	networksMap := object(networks["Networks"])
	for _, k := range slices.Sorted(maps.Keys(networksMap)) {
		n := object(networksMap[k])
		attached = append(attached, obj{"name": k, "ip": n["IPAddress"], "gateway": n["Gateway"]})
	}
	ports := []obj{}
	bindings := object(networks["Ports"])
	for _, k := range slices.Sorted(maps.Keys(bindings)) {
		if len(list(bindings[k])) == 0 {
			ports = append(ports, obj{"container": k, "host": nil})
		}
		for _, v := range list(bindings[k]) {
			m := object(v)
			ports = append(ports, obj{"container": k, "host": net.JoinHostPort(text(m["HostIp"]), text(m["HostPort"]))})
		}
	}
	restart := object(host["RestartPolicy"])
	status := obj{"status": state["Status"], "running": state["Running"], "paused": state["Paused"], "restarting": state["Restarting"], "oomKilled": state["OOMKilled"], "exitCode": state["ExitCode"], "error": state["Error"], "startedAt": state["StartedAt"], "finishedAt": state["FinishedAt"], "restartCount": c["RestartCount"], "health": nil}
	if h := object(state["Health"]); h != nil {
		checks := []obj{}
		for _, v := range list(h["Log"]) {
			item := object(v)
			checks = append(checks, obj{"start": item["Start"], "end": item["End"], "exitCode": item["ExitCode"], "output": item["Output"]})
		}
		status["health"] = obj{"status": h["Status"], "failingStreak": h["FailingStreak"], "checks": checks}
	}
	return obj{"id": text(c["Id"])[:12], "name": strings.TrimPrefix(text(c["Name"]), "/"), "created": c["Created"], "image": cfg["Image"], "imageId": c["Image"], "state": status, "command": cmd, "environment": env, "mounts": mounts, "networks": attached, "ports": ports, "restartPolicy": obj{"name": restart["Name"], "maximumRetryCount": restart["MaximumRetryCount"]}, "labels": labels, "tty": cfg["Tty"]}
}
func (r request) dockerPS(ctx context.Context, x *session) (obj, error) {
	q := url.Values{}
	if r.All {
		q.Set("all", "1")
	}
	if r.Label != "" {
		q.Set("filters", string(raw(obj{"label": []string{r.Label}})))
	}
	b, status, e := r.engine(ctx, x, "GET", "/containers/json?"+q.Encode())
	var items []obj
	if e != nil || status != 200 || decode(b, &items) != nil {
		return nil, refused
	}
	rows := []obj{}
	total := 0
	for _, c := range items {
		names := list(c["Names"])
		if len(names) == 0 || !containerID.MatchString(text(c["Id"])) {
			continue
		}
		name := strings.TrimPrefix(text(names[0]), "/")
		if !strings.Contains(name, r.Name) {
			continue
		}
		total++
		if r.limits.MaxRows > 0 && len(rows) >= r.limits.MaxRows {
			continue
		}
		row := obj{"id": text(c["Id"])[:12], "name": name, "image": c["Image"], "state": c["State"], "status": c["Status"], "ports": []string{}}
		if t, e := strconv.ParseInt(fmt.Sprint(c["Created"]), 10, 64); e == nil {
			row["created"] = time.Unix(t, 0).UTC().Format(time.RFC3339)
		}
		ports := []string{}
		for _, v := range list(c["Ports"]) {
			p := object(v)
			label := fmt.Sprint(p["PrivatePort"], "/", p["Type"])
			if p["PublicPort"] != nil {
				label = fmt.Sprint(p["PublicPort"], "->", label)
			}
			ports = append(ports, label)
		}
		row["ports"] = ports
		labels := object(c["Labels"])
		if project := text(labels["com.docker.compose.project"]); project != "" {
			row["project"] = project
			row["service"] = labels["com.docker.compose.service"]
		}
		rows = append(rows, row)
	}
	out := obj{"containers": rows, "total": total, "truncated": total > len(rows), "truncatedReason": nil}
	if total > len(rows) {
		out["truncatedReason"] = "row_limit"
	}
	return out, nil
}
func (r request) dockerLogs(ctx context.Context, x *session, c obj) (obj, error) {
	id := text(c["Id"])
	tty := object(c["Config"])["Tty"] == true
	tail := r.Tail
	if r.limits.MaxLines > 0 {
		tail = min(tail, r.limits.MaxLines)
	}
	q := url.Values{"tail": {strconv.Itoa(tail)}, "stdout": {"1"}, "stderr": {"1"}}
	var since any
	if r.Since != "" {
		t, e := logTime(r.Since, time.Now())
		if e != nil {
			return nil, e
		}
		q.Set("since", fmt.Sprint(t.Unix()))
		since = t.UTC().Format(time.RFC3339)
	}
	if r.Timestamps {
		q.Set("timestamps", "1")
	}
	b, status, e := r.engine(ctx, x, "GET", "/containers/"+id+"/logs?"+q.Encode())
	if e != nil || status != 200 {
		return nil, refused
	}
	entries := []obj{}
	budget := int64(1 << 20)
	if r.limits.MaxOutputBytes > 0 {
		budget = min(budget, r.limits.MaxOutputBytes)
	}
	for len(b) > 0 {
		stream := "stdout"
		payload := b
		if !tty {
			if len(b) < 8 {
				return nil, refused
			}
			n := int(binary.BigEndian.Uint32(b[4:8]))
			if n > len(b)-8 {
				return nil, refused
			}
			if b[0] == 2 {
				stream = "stderr"
			}
			payload = b[8 : 8+n]
			b = b[8+n:]
		} else {
			b = nil
		}
		for _, line := range strings.Split(string(bytes.TrimSuffix(payload, []byte{'\n'})), "\n") {
			item := obj{"stream": stream}
			if r.Timestamps {
				if stamp, s, ok := strings.Cut(line, " "); ok {
					item["time"] = stamp
					line = s
				}
			}
			item["text"] = sanitized(line)
			entries = append(entries, item)
		}
	}
	start := len(entries)
	for start > 0 && len(entries)-start < tail {
		budget -= int64(len(raw(entries[start-1])) + 1)
		if budget < 0 {
			break
		}
		start--
	}
	out := obj{"container": strings.TrimPrefix(text(c["Name"]), "/"), "id": id[:12], "tail": tail, "since": since, "tty": tty, "entries": entries[start:], "truncated": start > 0, "truncatedReason": nil, "notes": []string{}}
	if start > 0 {
		out["truncatedReason"] = "output_limit"
	}
	return out, nil
}
func (r request) docker(ctx context.Context, s worker.Session, x *session, approved obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	var out obj
	var e error
	if r.tool == psTool {
		out, e = r.dockerPS(ctx, x)
	} else {
		c, err := r.container(ctx, x)
		if err != nil {
			return empty, err
		}
		switch r.tool {
		case inspectTool:
			out = dockerInspect(c)
		case logsTool:
			out, e = r.dockerLogs(ctx, x, c)
		case actionTool:
			id := text(c["Id"])
			route := "/containers/" + id + "/" + r.Action
			if approved["id"] != id || approved["request"] != "POST "+route {
				return empty, denied
			}
			_, status, e := r.engine(ctx, x, "POST", route)
			if e != nil || status >= 500 {
				return empty, worker.PublicError("Docker did not confirm the action. Check container state before retrying.")
			}
			outcome := "done"
			if status == 304 {
				outcome = "unchanged"
			} else if status != 204 {
				return empty, refused
			}
			out = obj{"container": strings.TrimPrefix(text(c["Name"]), "/"), "id": id[:12], "action": r.Action, "result": outcome}
			if after, e := r.container(ctx, x); e == nil && after["Id"] == id {
				st := object(after["State"])
				out["state"] = obj{"status": st["Status"], "running": st["Running"], "startedAt": st["StartedAt"]}
			}
		}
	}
	if e != nil {
		return empty, e
	}
	b, e := s.Mask(ctx, raw(out))
	if e != nil {
		return empty, refused
	}
	v := result(b)
	v.Truncated = out["truncated"] == true
	v.TruncatedReason = text(out["truncatedReason"])
	return v, nil
}
