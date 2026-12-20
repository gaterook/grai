package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/azureauth"
)

const busType = "Microsoft.ServiceBus/namespaces"

var namespace = regexp.MustCompile(`^[a-z][a-z0-9-]{4,48}[a-z0-9]$`)
var busEntity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,259}$`)

func (a *action) busChild() string {
	if q := field(a.args, "queue"); q != "" {
		return "/queues/" + q
	}
	return "/topics/" + field(a.args, "topic") + "/subscriptions/" + field(a.args, "topicSubscription")
}
func (a *action) parseBus() string {
	q, t, sub := field(a.args, "queue"), field(a.args, "topic"), field(a.args, "topicSubscription")
	if q != "" {
		if t != "" || sub != "" || !busEntity.MatchString(q) {
			return "bad_input"
		}
		a.entity = q
	} else {
		if !busEntity.MatchString(t) || !busEntity.MatchString(sub) || len(sub) > 50 {
			return "bad_input"
		}
		a.entity = t + "/subscriptions/" + sub
	}
	if r := a.ownerID("namespace", busType, namespace, a.busChild()); r != "" {
		return r
	}
	if !a.mutable {
		if !inRange(a.args, "count", 1, 32) || !inRange(a.args, "maxBytes", 1, 64<<10) {
			return "bad_input"
		}
		a.limit = number(a.args["count"], 10)
		return ""
	}
	if !inRange(a.args, "scan", 1, 200) {
		return "bad_input"
	}
	a.limit = number(a.args["scan"], 100)
	seq := []int64{}
	for _, v := range list(a.args["sequenceNumbers"]) {
		n, ok := v.(json.Number)
		x, err := n.Int64()
		if !ok || err != nil || x < 0 {
			return "bad_input"
		}
		if !slices.Contains(seq, x) {
			seq = append(seq, x)
		}
	}
	if len(seq) < 1 || len(seq) > 32 {
		return "bad_input"
	}
	a.facts = obj{"azure.servicebus.namespace": a.owner, "azure.servicebus.entity": a.owner + "/" + strings.ReplaceAll(a.entity, "/subscriptions/", "/"), "azure.subscription": a.sub}
	return ""
}

var nonProperties = strings.Fields("content-type content-length date server transfer-encoding location brokerproperties strict-transport-security connection keep-alive vary cache-control pragma expires etag x-powered-by via set-cookie deadletterreason deadlettererrordescription authorization host trailer te proxy-authorization upgrade cookie proxy-authenticate")

type locked struct {
	url        string
	sequence   int64
	broker     obj
	properties map[string]string
	reply      response
}

func (a *action) lock(base string) (*locked, error) {
	path := base + "/" + a.entity + "/$DeadLetterQueue/messages/"
	r, e := a.http(azureauth.ServiceBus, "POST", path+"head?timeout=1", nil, []byte{}, 1<<20)
	if e != nil {
		return nil, e
	}
	if r.status == 204 {
		return nil, nil
	}
	if !r.ok() {
		return nil, errAPI
	}
	b := object(decode([]byte(r.headers.Get("BrokerProperties"))))
	token, id := str(b["LockToken"]), str(b["MessageId"])
	n, e := strconv.ParseInt(fmt.Sprint(b["SequenceNumber"]), 10, 64)
	if e != nil || oneOf(token, "", ".", "..") || oneOf(id, "", ".", "..") {
		return nil, errAPI
	}
	m := &locked{url: path + url.PathEscape(id) + "/" + url.PathEscape(token), sequence: n, broker: b, reply: r, properties: map[string]string{}}
	for k, values := range r.headers {
		lower := strings.ToLower(k)
		if len(values) == 0 || slices.Contains(nonProperties, lower) || strings.HasPrefix(lower, "x-ms-") || strings.HasPrefix(lower, "x-azure") || strings.HasPrefix(lower, ":") {
			continue
		}
		m.properties[k] = values[0]
	}
	return m, nil
}
func unquote(s string) string {
	if v, e := strconv.Unquote(s); e == nil {
		return v
	}
	return s
}

// show returns the message as a read shows it, masked, and how many values
// it masked.
func (m *locked) show(ctx context.Context, maxBytes int) (obj, int) {
	props := obj{}
	for k, v := range m.properties {
		props[k] = unquote(v)
	}
	body := m.reply.body
	bin := !utf8.Valid(body) || binary(string(body))
	text := ""
	if !bin {
		text = whole(body, maxBytes)
	}
	cut := len(text) != len(body) || m.reply.cut
	row := obj{"sequenceNumber": m.sequence, "properties": props, "size": len(body), "binary": bin, "truncated": bin || cut}
	for key, label := range map[string]string{"MessageId": "messageId", "EnqueuedTimeUtc": "enqueuedTime", "DeliveryCount": "deliveryCount", "DeadLetterSource": "deadLetterSource", "Label": "label", "CorrelationId": "correlationId"} {
		if v := m.broker[key]; v != nil {
			row[label] = v
		}
	}
	for key, label := range map[string]string{"DeadLetterReason": "deadLetterReason", "DeadLetterErrorDescription": "deadLetterErrorDescription", "Content-Type": "contentType"} {
		if v := m.reply.headers.Get(key); v != "" {
			row[label] = unquote(v)
		}
	}
	n := redact(ctx, row, "")
	// A text cut short may end inside a secret value, which then runs to the
	// cut.
	var k int
	row["text"], k = maskText(ctx, text, cut)
	return row, n + k
}
func (a *action) resubmit(base string, m *locked) (bool, string) {
	if m.reply.cut {
		return false, "The message exceeds 1 MiB."
	}
	broker := subset(m.broker, "MessageId", "CorrelationId", "SessionId", "Label", "ReplyTo", "ReplyToSessionId", "To", "PartitionKey", "TimeToLive")
	h := maps.Clone(m.properties)
	h["BrokerProperties"] = string(raw(broker))
	h["Content-Type"] = choose(m.reply.headers.Get("Content-Type"), "application/octet-stream")
	entity, _, _ := strings.Cut(a.entity, "/")
	sent, e := a.http(azureauth.ServiceBus, "POST", base+"/"+entity+"/messages", h, m.reply.body, 64<<10)
	if e != nil || !sent.ok() {
		return false, "Delivery was not confirmed. Check the destination before retrying."
	}
	done, e := a.http(azureauth.ServiceBus, "DELETE", m.url, nil, nil, 64<<10)
	if e != nil || !done.ok() {
		return true, "Sent, but could not confirm removal of the dead letter. Retrying may duplicate it."
	}
	return true, ""
}
func (c *client) timeLeft() bool {
	deadline, ok := c.ctx.Deadline()
	return !ok || time.Until(deadline) > 1500*time.Millisecond
}
func (a *action) runBus() (gpp.ToolResult, error) {
	var empty gpp.ToolResult
	ns, e := a.lookup(busType, "2021-11-01", a.busChild())
	if e != nil {
		return empty, e
	}
	host := a.owner + "." + a.bus
	if reported := str(at(ns, "properties", "serviceBusEndpoint")); reported != "" && !endpoint(reported, host) {
		return empty, errTarget
	}
	info, e := a.readARM(a.path.path+a.busChild(), "2021-11-01")
	if e != nil {
		return empty, e
	}
	if e := a.quota(a.sub, "Service Bus", 600); e != nil {
		return empty, e
	}
	out := subset(a.args, "queue", "topic", "topicSubscription")
	out["provider"] = "azure"
	out["namespace"] = a.owner
	if counts := object(at(info, "properties", "countDetails")); len(counts) > 0 {
		out["counts"] = counts
	}
	base := "https://" + host
	var locks []string
	release := func() int {
		failed := 0
		for _, u := range locks {
			r, e := a.http(azureauth.ServiceBus, http.MethodPut, u, nil, []byte{}, 64<<10)
			if e != nil || !r.ok() {
				failed++
			}
		}
		locks = nil
		return failed
	}
	defer release()
	wanted := []int64{}
	for _, v := range list(a.args["sequenceNumbers"]) {
		n := int64(number(v, 0))
		if !slices.Contains(wanted, n) {
			wanted = append(wanted, n)
		}
	}
	scanned, masked := 0, 0
	done := []int64{}
	failed := []obj{}
	messages := []any{}
	for scanned < a.limit && a.timeLeft() && (!a.mutable || len(wanted) > 0) {
		m, e := a.lock(base)
		if e != nil {
			return empty, e
		}
		if m == nil {
			break
		}
		scanned++
		if !a.mutable {
			// Each message is masked while its lock is held: releasing the
			// locks may outlast the call, and masking that the end of the
			// call cut short would cost the read its answer (see execute).
			row, n := m.show(a.ctx, number(a.args["maxBytes"], 4096))
			messages = append(messages, row)
			masked += n
		}
		if pos := slices.Index(wanted, m.sequence); a.mutable && pos >= 0 {
			wanted = slices.Delete(wanted, pos, pos+1)
			sent, why := a.resubmit(base, m)
			if why == "" {
				done = append(done, m.sequence)
			} else {
				failed = append(failed, obj{"sequenceNumber": m.sequence, "reason": why})
			}
			if sent {
				continue
			}
		}
		locks = append(locks, m.url)
	}
	notes := []string{}
	if n := release(); n > 0 {
		notes = append(notes, fmt.Sprintf("%d message locks will expire automatically.", n))
	}
	if a.mutable {
		out["resubmitted"], out["failed"], out["notFound"], out["scanned"] = done, failed, wanted, scanned
	} else {
		notes = append(notes, "Messages were locked and released. Their delivery counts increased by one.")
		out["masked"] = masked
		for len(messages) > 0 && len(raw(messages)) > a.budget()-1024 {
			messages = messages[:len(messages)-1]
		}
		out["messages"] = messages
	}
	out["notes"] = notes
	return a.result(out, ""), nil
}
