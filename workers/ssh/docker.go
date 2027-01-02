package ssh

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
)

var containerID = regexp.MustCompile("^[0-9a-f]{64}$")
var sensitive = regexp.MustCompile("(?i)(pass(word|wd)?|secret|token|api.?key|credential|auth|private.?key|access.?key)")

// portName is how Docker names a container port: a port or a range of ports,
// and a protocol.
var portName = regexp.MustCompile("^[0-9]{1,5}(-[0-9]{1,5})?/(tcp|udp|sctp)$")

func object(v any) obj { o, _ := v.(obj); return o }
func list(v any) []any { a, _ := v.([]any); return a }

// The JSON budget prices an answer's decoded tree, not what is built from it,
// and a host chooses how long its lists are: three bytes of {} become a map of
// four entries here, and every binding of a port repeats the port's name.
// Each list therefore stops at its cap before it allocates and skips elements
// of the wrong kind, a port binding is taken only when its port's name and
// host are in the short form Docker writes, and the entries built from one
// answer share a byte budget. Docker keeps five health checks. The other caps
// can be reached on real hosts, by a container that publishes a long range of
// ports for one, so a cut answer says that it was cut. ssh_docker_ps joins a
// container's ports into ranges, as docker ps does. Each row's port list
// keeps to psRowPorts bytes of its own and the lists of all rows to
// psListingPorts, while they share the byte budget with the rows.
const (
	inspectItems  = 1000    // mounts, networks, port bindings, environment variables and labels
	inspectChecks = 50      // health checks
	dockerBuilt   = 1 << 20 // bytes of the entries built from one answer
	hostAddress   = 64      // bytes of a binding's host address; an IPv6 address with a zone fits
	hostPort      = 11      // bytes of a binding's host port; a range such as 65535-65535 fits
	// Bytes of the port labels of one ssh_docker_ps row. When a result passes
	// the core's response limit, 256 KiB by default in production, the core
	// keeps the rows before the first that does not fit, so a row longer than
	// the limit would hide itself and every container after it. 32 KiB holds
	// 1,365 labels such as 10000->45678/udp, of ports that do not join into
	// ranges.
	psRowPorts = 32 << 10
	// Bytes of the port labels of all rows of one ssh_docker_ps listing,
	// priced as a row's are: four rows' shares, or about 5,700 labels such as
	// 20000->8000/tcp. A host with dozens of containers that publish a few
	// ports or ranges each lists a few KiB of them. The core counts each label
	// about twice, in the text and in the structured copy, so its default
	// limit in production, 256 KiB, holds about as many: it shows 100
	// containers with 50 such ports each whole. Thirty containers that each
	// filled their share returned about 1 MB of labels, and building, masking
	// and returning them cost 10 to 16 MiB a call more than when a container
	// kept 100 ports: 16 concurrent calls passed the worker's 1 GiB soft
	// limit. With 128 KiB such a call costs up to about 1.6 MiB more than
	// then. The rows past this cap are still listed.
	psListingPorts = 128 << 10
	// Bytes of the values copied from an answer once, such as a container's
	// name, image, command path and state. Docker writes them short: a quarter
	// of a MiB leaves room for a long error message.
	dockerFields = 256 << 10
	// Bytes of a whole result: the entries and the values copied once. A
	// longer one could only come from values Docker does not write, and the
	// worker's frame to the core holds 8 MiB.
	dockerResult = dockerBuilt + dockerFields
)

// tooLarge says that a result would pass dockerResult, or the values shown
// for an approval would pass dockerFields.
const tooLarge = worker.PublicError("Docker's answer holds a value too large to return.")

// jsonFloor is a lower bound of the size of v as JSON, found without encoding
// it: its strings and names as jsonString prices them, its numbers and
// literals, and its brackets and separators. An entry is encoded only once
// its floor fits. It stops once the bound passes limit, so pricing a value
// costs no more than the limit.
func jsonFloor(v any, limit int) int {
	n := 0
	switch v := v.(type) {
	case nil, bool:
		return 4
	case string:
		return jsonString(v, limit)
	case json.Number:
		return len(v)
	case int:
		return 1
	case []string:
		n = 2 + max(len(v)-1, 0)
		for _, s := range v {
			if n > limit {
				break
			}
			n += jsonString(s, limit-n)
		}
	case []any:
		n = 2 + max(len(v)-1, 0)
		for _, e := range v {
			if n > limit {
				break
			}
			n += jsonFloor(e, limit-n)
		}
	case []obj:
		n = 2 + max(len(v)-1, 0)
		for _, e := range v {
			if n > limit {
				break
			}
			n += jsonFloor(e, limit-n)
		}
	case obj:
		n = 2 + max(len(v)-1, 0)
		for k, e := range v {
			if n > limit {
				break
			}
			n += jsonString(k, limit-n) + 1
			n += jsonFloor(e, limit-n)
		}
	}
	return n
}

// jsonString is a lower bound of the size of s as JSON: its quotes, and for
// each byte what JSON must write for it. A quote, a backslash, \b, \f, \n,
// \r and \t take two bytes, other control characters six, and json.Marshal
// writes <, > and & in six, so that the JSON is safe in HTML, as it does the
// line and paragraph separators, and an invalid byte as the three of U+FFFD.
// Counting these keeps a string of < from passing for a sixth of its size. It
// stops once the bound passes limit.
func jsonString(s string, limit int) int {
	n := 2
	for i := 0; i < len(s) && n <= limit; {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			switch {
			case c == '<' || c == '>' || c == '&':
				n += 6
			case c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < ' ':
				n += 6
			default:
				n++
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '\u2028' || r == '\u2029':
			n += 6
		case r == utf8.RuneError && size == 1:
			n += 3
		default:
			n += size
		}
	}
	return n
}

// limited keeps what is built from one answer within the caps of its lists
// and the bytes left of dockerBuilt, and records why the answer was cut:
// row_limit when a list reached its cap, size_limit when the bytes ran out,
// whichever came first.
type limited struct {
	reason string
	left   int
}

// full reports whether a list of n elements has reached max, and records the
// cut: it is asked only when another element would be added.
func (l *limited) full(n, max int) bool {
	if n < max {
		return false
	}
	l.cut("row_limit")
	return true
}

// fits reports whether an entry made of parts, such as a label's name and
// value, fits the bytes left, takes its size from them, and records the cut
// when it does not. Once an entry does not fit nothing more does, so a cut
// answer keeps what came first.
func (l *limited) fits(parts ...any) bool {
	if l.take(parts...) {
		return true
	}
	l.cut("size_limit")
	return false
}

// take is fits without recording a cut: it charges each part's size as JSON
// with a separator after it. A part whose floor is over what is left is
// turned down unencoded: encoding 4 MiB of < to find that it does not fit
// took about 150 MiB.
func (l *limited) take(parts ...any) bool {
	n := 0
	for _, p := range parts {
		if n += jsonFloor(p, l.left-n) + 1; n > l.left {
			l.left = 0
			return false
		}
	}
	n = 0
	for _, p := range parts {
		n += len(raw(p)) + 1
	}
	return l.spend(n)
}

// spend takes n bytes from what is left, for an entry whose size is known
// without encoding it. As with take, once an entry does not fit nothing more
// does.
func (l *limited) spend(n int) bool {
	if n > l.left {
		l.left = 0
		return false
	}
	l.left -= n
	return true
}

func (l *limited) cut(reason string) {
	if l.reason == "" {
		l.reason = reason
	}
}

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
	// The status line and headers must fit in dockerHead, as in the shared
	// Docker tunnel. Then the body may take dockerBody decoded bytes; the wire
	// allowance adds dockerFraming for chunk sizes and line ends, since Docker
	// sends every log line as a chunk of its own.
	source := &io.LimitedReader{R: rd, N: dockerHead}
	reply, e := http.ReadResponse(bufio.NewReader(source), req)
	if e != nil {
		return nil, 0, refused
	}
	defer reply.Body.Close()
	if reply.ContentLength > dockerBody {
		return nil, reply.StatusCode, answerTooLarge
	}
	source.N = dockerBody + 1 + dockerFraming
	b, e := io.ReadAll(io.LimitReader(reply.Body, dockerBody+1))
	if len(b) > dockerBody {
		return nil, reply.StatusCode, answerTooLarge
	}
	if e != nil {
		// The wire allowance ran out before the answer ended, so the framing
		// of its chunks passed dockerFraming.
		if source.N == 0 {
			return nil, reply.StatusCode, framingTooLarge
		}
		return nil, reply.StatusCode, refused
	}
	return b, reply.StatusCode, nil
}

const (
	dockerHead    = 64 << 10 // status line and headers
	dockerBody    = 4 << 20  // decoded body
	dockerFraming = 1 << 20  // chunk framing around the body on the wire
)

// answerTooLarge says that Docker's answer is longer than dockerBody and was
// not read. Such an answer was refused with the error for a failed SSH
// operation, which sent the reader to check the host key and credentials.
// ssh_docker_ps also says what shortens Docker's list: Docker applies the
// label filter, and all adds stopped containers. The name filter is applied
// once the list is read, so it does not shorten the answer. ssh_docker_logs
// says the same of tail and since, which Docker applies: 10,000 lines of a
// few hundred bytes pass 4 MiB.
const (
	answerTooLarge = worker.PublicError("Docker's answer is larger than 4 MiB, more than GRAI reads.")
	logsTooLarge   = worker.PublicError("Docker's answer with the logs is larger than 4 MiB, more than GRAI reads. A smaller tail narrows it, and so does a later since.")
	psTooLarge     = worker.PublicError("Docker's list of containers is larger than 4 MiB, more than GRAI reads. A label filter narrows it.")
	psAllTooLarge  = worker.PublicError("Docker's list of containers is larger than 4 MiB, more than GRAI reads. A label filter narrows it, and so does leaving out all, which lists stopped containers too.")
)

// framingTooLarge says that the framing of a chunked answer passed
// dockerFraming before the answer ended, however little its body held. Such
// an answer was refused with the error for a failed SSH operation too.
// Docker writes JSON in large chunks, and a log answer in a chunk a line for
// at most 10,000 lines, far from 1 MiB of framing.
const framingTooLarge = worker.PublicError("Docker's answer is larger than GRAI reads: the framing of its chunks passes 1 MiB.")

// decodeAnswer reads a Docker answer. The JSON budget's refusal says what went
// wrong and names no data, so it is passed on; anything else is refused.
func decodeAnswer(b []byte, v any) error {
	if e := decode(b, v); e != nil {
		if jsonbudget.Refused(e) {
			return e
		}
		return refused
	}
	return nil
}
func (r request) container(ctx context.Context, x *session) (obj, error) {
	b, code, e := r.engine(ctx, x, "GET", "/containers/"+url.PathEscape(r.Container)+"/json")
	if e == answerTooLarge || e == framingTooLarge {
		return nil, e
	}
	if e != nil || code != 200 {
		return nil, refused
	}
	var v obj
	if e := decodeAnswer(b, &v); e != nil {
		return nil, e
	}
	if !containerID.MatchString(text(v["Id"])) {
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
	state := text(object(c["State"])["Status"])
	// The card shows the name and state as the host wrote them. A container
	// named by an ID prefix may carry any name, and the prepared action
	// repeats it.
	if fields := (limited{left: dockerFields}); !fields.take(name, state) {
		return gpp.PreparedAction{}, tooLarge
	}
	r.payload["id"] = id
	r.payload["request"] = "POST /containers/" + id + "/" + r.Action
	view := r.action()
	view.Text = text(r.payload["request"])
	view.Language = "http"
	view.Kind = "TEXT"
	view.Fields = []gpp.ActionField{{Label: "Container", Value: name}, {Label: "State", Value: state}}
	return gpp.PreparedAction{Outcome: gpp.PreparedApproval, Preview: &view, PreparedState: raw(obj{"id": id, "name": name})}, nil
}
func cleanArgs(v any, lists *limited) []string {
	fields := []string{}
	hide := false
	for _, word := range list(v) {
		val := text(word)
		if hide {
			val, hide = "‹masked›", false
		} else if sensitive.MatchString(val) {
			key, _, ok := strings.Cut(val, "=")
			if ok {
				val = key + "=‹masked›"
			} else if strings.HasPrefix(val, "-") {
				hide = true
			} else {
				val = "‹masked›"
			}
		}
		val = sanitized(val)
		if !lists.fits(val) {
			break
		}
		fields = append(fields, val)
	}
	return fields
}
func dockerInspect(c obj) obj {
	cfg, state, networks, host := object(c["Config"]), object(c["State"]), object(c["NetworkSettings"]), object(c["HostConfig"])
	lists := limited{left: dockerBuilt}
	env := []string{}
	for _, entry := range list(cfg["Env"]) {
		if lists.full(len(env), inspectItems) {
			break
		}
		k, _, _ := strings.Cut(text(entry), "=")
		if !lists.fits(k) {
			break
		}
		env = append(env, k)
	}
	// Labels are taken in the order of their names, so a cut keeps the same ones.
	labels := obj{}
	given := object(cfg["Labels"])
	for _, k := range slices.Sorted(maps.Keys(given)) {
		if lists.full(len(labels), inspectItems) {
			break
		}
		v := given[k]
		if sensitive.MatchString(k) {
			v = "‹masked›"
		}
		if !lists.fits(k, v) {
			break
		}
		labels[k] = v
	}
	cmd := obj{"path": c["Path"], "args": cleanArgs(c["Args"], &lists), "entrypoint": cleanArgs(cfg["Entrypoint"], &lists), "cmd": cleanArgs(cfg["Cmd"], &lists), "workingDir": cfg["WorkingDir"], "user": cfg["User"]}
	mounts := []obj{}
	for _, v := range list(c["Mounts"]) {
		m := object(v)
		if m == nil {
			continue
		}
		if lists.full(len(mounts), inspectItems) {
			break
		}
		mount := obj{"type": m["Type"], "source": m["Source"], "destination": m["Destination"], "readOnly": m["RW"] == false}
		if !lists.fits(mount) {
			break
		}
		mounts = append(mounts, mount)
	}
	attached := []obj{}
	networksMap := object(networks["Networks"])
	for _, k := range slices.Sorted(maps.Keys(networksMap)) {
		n := object(networksMap[k])
		if n == nil {
			continue
		}
		if lists.full(len(attached), inspectItems) {
			break
		}
		network := obj{"name": k, "ip": n["IPAddress"], "gateway": n["Gateway"]}
		if !lists.fits(network) {
			break
		}
		attached = append(attached, network)
	}
	ports := []obj{}
	odd := false
	bindings := object(networks["Ports"])
bound:
	for _, k := range slices.Sorted(maps.Keys(bindings)) {
		if !portName.MatchString(k) {
			odd = true
			continue
		}
		hosts := list(bindings[k])
		if len(hosts) == 0 {
			if lists.full(len(ports), inspectItems) {
				break
			}
			port := obj{"container": k, "host": nil}
			if !lists.fits(port) {
				break
			}
			ports = append(ports, port)
		}
		for _, v := range hosts {
			m := object(v)
			if m == nil {
				continue
			}
			ip, at := text(m["HostIp"]), text(m["HostPort"])
			if len(ip) > hostAddress || len(at) > hostPort {
				odd = true
				continue
			}
			if lists.full(len(ports), inspectItems) {
				break bound
			}
			port := obj{"container": k, "host": net.JoinHostPort(ip, at)}
			if !lists.fits(port) {
				break bound
			}
			ports = append(ports, port)
		}
	}
	restart := object(host["RestartPolicy"])
	status := obj{"status": state["Status"], "running": state["Running"], "paused": state["Paused"], "restarting": state["Restarting"], "oomKilled": state["OOMKilled"], "exitCode": state["ExitCode"], "error": state["Error"], "startedAt": state["StartedAt"], "finishedAt": state["FinishedAt"], "restartCount": c["RestartCount"], "health": nil}
	if h := object(state["Health"]); h != nil {
		checks := []obj{}
		for _, v := range list(h["Log"]) {
			item := object(v)
			if item == nil {
				continue
			}
			if lists.full(len(checks), inspectChecks) {
				break
			}
			check := obj{"start": item["Start"], "end": item["End"], "exitCode": item["ExitCode"], "output": item["Output"]}
			if !lists.fits(check) {
				break
			}
			checks = append(checks, check)
		}
		status["health"] = obj{"status": h["Status"], "failingStreak": h["FailingStreak"], "checks": checks}
	}
	out := obj{"id": text(c["Id"])[:12], "name": strings.TrimPrefix(text(c["Name"]), "/"), "created": c["Created"], "image": cfg["Image"], "imageId": c["Image"], "state": status, "command": cmd, "environment": env, "mounts": mounts, "networks": attached, "ports": ports, "restartPolicy": obj{"name": restart["Name"], "maximumRetryCount": restart["MaximumRetryCount"]}, "labels": labels, "tty": cfg["Tty"]}
	// Only a cut answer says so, and docker passes it on as the result's own.
	if lists.reason != "" {
		out["truncated"], out["truncatedReason"] = true, lists.reason
	}
	// Docker writes no other ports, so leaving these out is not a cut.
	if odd {
		out["notes"] = []string{"Port entries whose container port or host is not in the form Docker writes were left out."}
	}
	return out
}

// labelled keeps the containers whose label has the value as ssh_docker_inspect
// would show it, so that a guess cannot find a value that the masking hides.
func labelled(ctx context.Context, s worker.Session, items []obj, key, value string) ([]obj, error) {
	labels := make([]obj, len(items))
	for i, c := range items {
		labels[i] = obj{key: object(c["Labels"])[key]}
	}
	b, e := s.Mask(ctx, raw(obj{"labels": labels}))
	var shown struct{ Labels []obj }
	if e != nil || decode(b, &shown) != nil || len(shown.Labels) != len(items) {
		return nil, refused
	}
	kept := []obj{}
	for i, c := range items {
		if v, ok := shown.Labels[i][key].(string); ok && v == value {
			kept = append(kept, c)
		}
	}
	return kept, nil
}
func (r request) dockerPS(ctx context.Context, s worker.Session, x *session) (obj, error) {
	q := url.Values{}
	if r.All {
		q.Set("all", "1")
	}
	// Docker gets only the label's key: neither its answer nor the time that it
	// takes then depends on a value that the masking may hide.
	key, value, valued := strings.Cut(r.Label, "=")
	if r.Label != "" {
		q.Set("filters", string(raw(obj{"label": []string{key}})))
	}
	b, status, e := r.engine(ctx, x, "GET", "/containers/json?"+q.Encode())
	if e == answerTooLarge && r.All {
		return nil, psAllTooLarge
	}
	if e == answerTooLarge {
		return nil, psTooLarge
	}
	if e == framingTooLarge {
		return nil, e
	}
	if e != nil || status != 200 {
		return nil, refused
	}
	var items []obj
	if e := decodeAnswer(b, &items); e != nil {
		return nil, e
	}
	if valued {
		if items, e = labelled(ctx, s, items, key, value); e != nil {
			return nil, e
		}
	}
	return r.psListing(items), nil
}

// oddPSPorts is the note of a listing that left out port entries.
const oddPSPorts = "Port entries whose port numbers or protocol are not in the form Docker writes were left out."

// psListing is what ssh_docker_ps makes of the containers Docker listed. The
// listing says it was cut only when it left out containers: size_limit when
// the bytes ran out, row_limit for the call's row limit. A row whose ports
// did not all fit says so itself with portsTruncated. Its ports stop at
// psRowPorts bytes, or where the rows' ports reach psListingPorts, and the
// containers after it are still listed; or they stop when the budget runs
// out, and since nothing fits after that, the containers after it are left
// out. A row past psListingPorts pays for its portsTruncated from the
// budget; the rows cut in their labels are at most a few.
func (r request) psListing(items []obj) obj {
	rows := []obj{}
	total := 0
	odd := false
	lists := limited{left: dockerBuilt}
	// Once a label does not fit the listing's labels, no later one does: each
	// later row that has ports lists none and says portsTruncated.
	listingPorts := limited{left: psListingPorts}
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
		labels := object(c["Labels"])
		if project := text(labels["com.docker.compose.project"]); project != "" {
			row["project"] = project
			row["service"] = labels["com.docker.compose.service"]
		}
		if !lists.fits(row) {
			continue
		}
		entries := list(c["Ports"])
		held, skipped := psPortCount(entries)
		// Once the listing's labels have run out, no label of this row fits:
		// its ranges are not built, and a row with ports says that it lost
		// them. Such rows can be thousands, so the row pays for saying so,
		// and only a row that is listed says it: the mark is the ninth entry
		// of a row of eight, and it grew the maps of rows the budget left out.
		if listingPorts.left == 0 && held > 0 {
			if !lists.spend(len(`,"portsTruncated":true`)) {
				lists.cut("size_limit")
				continue
			}
			row["portsTruncated"] = true
		}
		odd = odd || skipped
		var ranges []psPort
		if listingPorts.left > 0 {
			ranges = psRanges(entries, held)
		}
		ports := []string{}
		room := psRowPorts
		for _, p := range ranges {
			label := p.label()
			n := labelSize(label)
			// Past the row's share or the listing's labels the budget is left
			// as it was, for the containers after it.
			if n > room || !listingPorts.spend(n) || !lists.spend(n) {
				row["portsTruncated"] = true
				break
			}
			room -= n
			ports = append(ports, label)
		}
		row["ports"] = ports
		rows = append(rows, row)
	}
	reason := lists.reason
	if reason == "" && total > len(rows) {
		reason = "row_limit"
	}
	out := obj{"containers": rows, "total": total, "truncated": reason != "", "truncatedReason": nil}
	if reason != "" {
		out["truncatedReason"] = reason
	}
	// Docker writes no other entries, so leaving these out is not a cut.
	if odd {
		out["notes"] = []string{oddPSPorts}
	}
	return out
}

// psPort is a range of a container's ports in ssh_docker_ps: the container
// ports first to last, published from host on, or not published when host
// is 0. It takes eight bytes, since a host may list a port tens of thousands
// of times.
type psPort struct {
	first, last, host uint16
	proto             uint8 // in protocols
}

// protocols are the protocols Docker writes, in the order of their names.
var protocols = [...]string{"sctp", "tcp", "udp"}

// label writes the range as docker ps does, without the host address:
// 8080->80/tcp, 49152-65535->49152-65535/udp, or 80/tcp and 8000-8010/tcp when
// nothing is published. Host ports a fixed distance from their container
// ports are written as two ranges, as docker run -p 9000-9010:8000-8010 takes
// them: 9000-9010->8000-8010/tcp.
func (p psPort) label() string {
	span := func(from int) string {
		s := strconv.Itoa(from)
		if p.last > p.first {
			s += "-" + strconv.Itoa(from+int(p.last-p.first))
		}
		return s
	}
	label := span(int(p.first)) + "/" + protocols[p.proto]
	if p.host != 0 {
		label = span(int(p.host)) + "->" + label
	}
	return label
}

// labelSize is what a port label takes in a list as JSON, found without
// encoding it: the label, its quotes and a separator, and five bytes more for
// each >, which encoding/json writes as \u003e. A label holds only digits, -,
// /, > and the letters of a protocol's name, and > is the only one of them
// JSON writes longer, so the size is exact.
func labelSize(label string) int {
	return len(label) + 3 + 5*strings.Count(label, ">")
}

// publishedPorts reads the ports Docker lists for a container. Docker lists a
// port once for each host address it is published on, such as 0.0.0.0 and ::,
// and in no set order, so a relay that publishes 49152-65535 lists 32768
// entries in any order, its listening ports among them. Each port is listed
// once, in the order of the port numbers, and consecutive ports with the same
// protocol join a range when they are not published, or are published on
// consecutive host ports. It reports whether it left out entries whose port
// numbers or protocol are not in the form Docker writes.
func publishedPorts(v any) ([]psPort, bool) {
	entries := list(v)
	n, odd := psPortCount(entries)
	return psRanges(entries, n), odd
}

// psPortCount counts the entries of a container's Ports that are in the form
// Docker writes, and reports whether it met others. It allocates nothing. The
// entries are counted first, so that psRanges holds them in one allocation of
// their size: grown by appends, the list took about five times that, and
// sized to every element, a list of two million zeros took 16 MiB.
func psPortCount(entries []any) (int, bool) {
	n, odd := 0, false
	for _, e := range entries {
		if p := object(e); p != nil {
			if _, ok := psPortOf(p); ok {
				n++
			} else {
				odd = true
			}
		}
	}
	return n, odd
}

// psRanges is the ranges of the n entries of a container's Ports that are in
// the form Docker writes, as publishedPorts gives them.
func psRanges(entries []any, n int) []psPort {
	all := make([]psPort, 0, n)
	for _, e := range entries {
		if p, ok := psPortOf(object(e)); ok {
			all = append(all, p)
		}
	}
	// Ports that can join a range sort next to each other: the same protocol,
	// and the same distance to their host ports, or not published.
	distance := func(p psPort) int {
		if p.host == 0 {
			return math.MinInt
		}
		return int(p.host) - int(p.first)
	}
	slices.SortFunc(all, func(a, b psPort) int {
		return cmp.Or(cmp.Compare(a.proto, b.proto), cmp.Compare(distance(a), distance(b)), cmp.Compare(a.first, b.first))
	})
	// The ranges are joined in place: each is written at or before the entry
	// it starts from, which has been read by then.
	ranges := all[:0]
	for _, p := range all {
		if n := len(ranges); n > 0 {
			// The same port on another host address, or the next port.
			if last := &ranges[n-1]; last.proto == p.proto && distance(*last) == distance(p) && int(p.first) <= int(last.last)+1 {
				last.last = p.first
				continue
			}
		}
		ranges = append(ranges, p)
	}
	slices.SortFunc(ranges, func(a, b psPort) int {
		return cmp.Or(cmp.Compare(a.first, b.first), cmp.Compare(a.host, b.host), cmp.Compare(a.proto, b.proto))
	})
	return ranges
}

// psPortOf reads one of the entries Docker lists in a container's Ports, and
// reports false for nil and for an entry whose port numbers or protocol are
// not in the form Docker writes.
func psPortOf(p obj) (psPort, bool) {
	proto := slices.Index(protocols[:], text(p["Type"]))
	port, ok := portNumber(p["PrivatePort"])
	host := 0
	if ok && p["PublicPort"] != nil {
		host, ok = portNumber(p["PublicPort"])
	}
	if !ok || port == 0 || proto < 0 {
		return psPort{}, false
	}
	return psPort{first: uint16(port), last: uint16(port), host: uint16(host), proto: uint8(proto)}, true
}

// portNumber reads a port number as Docker writes it: 0 to 65535, in at most
// five digits. Docker leaves out PublicPort for a port that is not published;
// a compatible engine may write 0. The digits are read here, since strconv
// allocates an error for each number that is not an integer, and every entry
// is read twice.
func portNumber(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok || len(n) == 0 || len(n) > 5 {
		return 0, false
	}
	p := 0
	for _, c := range []byte(n) {
		if c < '0' || c > '9' {
			return 0, false
		}
		p = p*10 + int(c-'0')
	}
	return p, p <= 65535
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
	if e == answerTooLarge {
		return nil, logsTooLarge
	}
	if e == framingTooLarge {
		return nil, e
	}
	if e != nil || status != 200 {
		return nil, refused
	}
	budget := int64(1 << 20)
	if r.limits.MaxOutputBytes > 0 {
		budget = min(budget, r.limits.MaxOutputBytes)
	}
	entries, truncated, e := logEntries(b, tty, r.Timestamps, tail, budget)
	if e != nil {
		return nil, e
	}
	out := obj{"container": strings.TrimPrefix(text(c["Name"]), "/"), "id": id[:12], "tail": tail, "since": since, "tty": tty, "entries": entries, "truncated": truncated, "truncatedReason": nil, "notes": []string{}}
	if truncated {
		out["truncatedReason"] = "output_limit"
	}
	return out, nil
}

// logLine is where one line of a log answer lies in the body, and its stream.
type logLine struct {
	stream   string
	from, to int
}

// logEntries reads Docker's log answer: one stream for a container with a TTY,
// frames of stdout and stderr otherwise. It returns the newest tail lines
// whose entries fit budget, oldest first, and whether any line was left out.
// Docker sends only the last tail lines, but a host may send millions of short
// ones, so only the last tail are held while the body is walked, and only
// those become entries. The arguments hold tail to at least one.
func logEntries(b []byte, tty, timestamps bool, tail int, budget int64) ([]obj, bool, error) {
	last := []logLine{}
	lines := 0
	keep := func(stream string, from, to int) {
		l := logLine{stream, from, to}
		if len(last) < tail {
			last = append(last, l)
		} else {
			last[lines%tail] = l
		}
		lines++
	}
	for at := 0; at < len(b); {
		stream, from, to := "stdout", at, len(b)
		if !tty {
			if len(b)-at < 8 {
				return nil, false, refused
			}
			n := binary.BigEndian.Uint32(b[at+4 : at+8])
			if uint64(n) > uint64(len(b)-at-8) {
				return nil, false, refused
			}
			if b[at] == 2 {
				stream = "stderr"
			}
			from, to = at+8, at+8+int(n)
		}
		at = to
		// The lines of a payload are those strings.Split gives once one final
		// line break is dropped: an empty payload is one empty line.
		to = from + len(bytes.TrimSuffix(b[from:to], []byte{'\n'}))
		for {
			i := bytes.IndexByte(b[from:to], '\n')
			if i < 0 {
				keep(stream, from, to)
				break
			}
			keep(stream, from, from+i)
			from += i + 1
		}
	}
	// The newest line is at (lines-1)%tail once the ring has wrapped, and at
	// lines-1 before.
	entries := []obj{}
	for i := range last {
		l := last[(lines-1-i)%tail]
		line := string(b[l.from:l.to])
		item := obj{"stream": l.stream}
		if timestamps {
			if stamp, s, ok := strings.Cut(line, " "); ok {
				item["time"] = stamp
				line = s
			}
		}
		item["text"] = sanitized(line)
		// A line whose floor is over the budget is turned down unencoded.
		if int64(jsonFloor(item, int(budget))+1) > budget {
			break
		}
		if budget -= int64(len(raw(item)) + 1); budget < 0 {
			break
		}
		entries = append(entries, item)
	}
	slices.Reverse(entries)
	return entries, lines > len(entries), nil
}
func (r request) docker(ctx context.Context, s worker.Session, x *session, approved obj) (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	var out obj
	var e error
	if r.tool == psTool {
		out, e = r.dockerPS(ctx, s, x)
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
	b, e := built(out)
	if e != nil && r.tool == actionTool {
		return empty, actionTooLarge
	}
	if e != nil {
		return empty, e
	}
	b, e = s.Mask(ctx, b)
	if e != nil {
		return empty, refused
	}
	v := result(b)
	v.Truncated = out["truncated"] == true
	v.TruncatedReason = text(out["truncatedReason"])
	return v, nil
}

// actionTooLarge is tooLarge for an action Docker has answered.
const actionTooLarge = worker.PublicError("Docker answered the action, but its description of the container holds a value too large to return. Check the container's state before retrying.")

// built is out as JSON, refused past dockerResult. The lists built from an
// answer keep to dockerBuilt, but the values copied from it once are as long
// as the host wrote them, and JSON writes a < in six bytes: a 4 MiB name
// became 24 MiB, which the frame to the core refused with a message about the
// host key. An answer whose floor is over the bound is refused unencoded.
func built(out obj) (json.RawMessage, error) {
	if jsonFloor(out, dockerResult) > dockerResult {
		return nil, tooLarge
	}
	if b := raw(out); len(b) <= dockerResult {
		return b, nil
	}
	return nil, tooLarge
}
