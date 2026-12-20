package ssh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/limit"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	crypto "golang.org/x/crypto/ssh"
)

// dockerAnswers serves each docker system dial-stdio session with answer.
func dockerAnswers(t *testing.T, answer func(*http.Request, crypto.Channel)) *fixture {
	t.Helper()
	f := server(t, func(command string, ch crypto.Channel) uint32 {
		if command != "docker system dial-stdio" {
			return 1
		}
		req, e := http.ReadRequest(bufio.NewReader(ch))
		if e != nil {
			return 1
		}
		answer(req, ch)
		return 0
	})
	f.conn.Type = "ssh"
	f.conn.Name = "test"
	return f
}

var testContainer = obj{"Id": strings.Repeat("a", 64), "Name": "/test", "Config": obj{"Tty": false}, "State": obj{"Running": true}}

func writeBody(ch io.Writer, b []byte) {
	fmt.Fprintf(ch, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(b))
	ch.Write(b)
}

// writeFrames sends Docker's multiplexed log stream with one chunk per frame,
// as the Engine does for every log line.
func writeFrames(ch io.Writer, frames [][]byte) {
	io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
	w := bufio.NewWriterSize(ch, 64<<10)
	for _, line := range frames {
		head := make([]byte, 8)
		head[0] = 1
		binary.BigEndian.PutUint32(head[4:], uint32(len(line)))
		fmt.Fprintf(w, "%x\r\n", len(head)+len(line))
		w.Write(head)
		w.Write(line)
		w.WriteString("\r\n")
	}
	w.WriteString("0\r\n\r\n")
	w.Flush()
}

func TestDockerAnswerHeadIsBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var sent atomic.Int64
	done := make(chan struct{}, 1)
	f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) {
		defer func() { done <- struct{}{} }()
		// One header line that never ends: 32 MiB without a line break.
		filler := bytes.Repeat([]byte("a"), 32<<10)
		n, e := io.WriteString(ch, "HTTP/1.1 200 OK\r\nX-Filler: ")
		sent.Add(int64(n))
		for e == nil && sent.Load() < 32<<20 {
			n, e = ch.Write(filler)
			sent.Add(int64(n))
		}
	})
	if _, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{})}); e != refused {
		t.Fatalf("an endless answer head: %v", e)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the server is still writing")
	}
	// 64 KiB of head, the SSH channel window (2 MiB) and one packet at most.
	if n := sent.Load(); n > 8<<20 {
		t.Fatalf("the worker read %d bytes of an answer head", n)
	}
}

func TestDockerAnswerBodyLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	logs := func(t *testing.T, answer func(crypto.Channel)) (gpp.ToolResult, error) {
		f := dockerAnswers(t, func(req *http.Request, ch crypto.Channel) {
			if strings.HasSuffix(req.URL.Path, "/logs") {
				answer(ch)
				return
			}
			writeBody(ch, raw(testContainer))
		})
		return Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logsTool, Arguments: raw(obj{"container": "test", "tail": 10000})})
	}
	t.Run("a chunked answer just under 4 MiB is read", func(t *testing.T) {
		// 20750 frames of 200 bytes: 4150000 bytes of body and 124505 bytes
		// of chunk framing, more than a 64 KiB allowance for framing.
		frames := make([][]byte, 20750)
		for i := range frames {
			frames[i] = fmt.Appendf(nil, "%05d %s\n", i, strings.Repeat("x", 185))
		}
		v, e := logs(t, func(ch crypto.Channel) { writeFrames(ch, frames) })
		if e != nil || !strings.Contains(string(v.StructuredContent), `"text":"20749 xxx`) {
			t.Fatalf("a body within the limit: %v", e)
		}
	})
	t.Run("a chunked body over 4 MiB is refused", func(t *testing.T) {
		frames := make([][]byte, 65)
		for i := range frames {
			frames[i] = bytes.Repeat([]byte("y"), 64<<10-8)
		}
		if _, e := logs(t, func(ch crypto.Channel) { writeFrames(ch, frames) }); e != logsTooLarge {
			t.Fatalf("a body over 4 MiB: %v", e)
		}
	})
	t.Run("a body over 4 MiB with a bad chunk end is refused as too large", func(t *testing.T) {
		// net/http returns the bytes of a last chunk together with the error
		// of a bad end after it, here in one read that takes the body past 4
		// MiB: the size is what the reader is told.
		for _, last := range []int{1, 100} {
			_, e := logs(t, func(ch crypto.Channel) {
				first := dockerBody + 1 - last
				io.WriteString(ch, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
				fmt.Fprintf(ch, "%x\r\n", first)
				ch.Write(bytes.Repeat([]byte("y"), first))
				// The first chunk's end, the last chunk and a bad end, in one write.
				fmt.Fprintf(ch, "\r\n%x\r\n%sXX", last, bytes.Repeat([]byte("z"), last))
			})
			if e != logsTooLarge {
				t.Fatalf("a last chunk of %d bytes: %v", last, e)
			}
		}
	})
	// tinyChunks sends b a byte a chunk: six bytes on the wire for each.
	tinyChunks := func(ch io.Writer, b []byte) {
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		w := bufio.NewWriterSize(ch, 64<<10)
		for _, c := range b {
			w.WriteString("1\r\n")
			w.WriteByte(c)
			w.WriteString("\r\n")
		}
		w.WriteString("0\r\n\r\n")
		w.Flush()
	}
	t.Run("a body within the limit past its wire allowance says so", func(t *testing.T) {
		// 1 MiB of log frames sent a byte a chunk: 6 MiB on the wire, of
		// which 5 MiB are framing. It was refused as a failed SSH operation.
		var stream bytes.Buffer
		for i := 0; stream.Len() < 1<<20; i++ {
			line := fmt.Appendf(nil, "%05d %s\n", i, strings.Repeat("w", 185))
			head := make([]byte, 8)
			head[0] = 1
			binary.BigEndian.PutUint32(head[4:], uint32(len(line)))
			stream.Write(head)
			stream.Write(line)
		}
		if _, e := logs(t, func(ch crypto.Channel) { tinyChunks(ch, stream.Bytes()) }); e != framingTooLarge {
			t.Fatalf("6 MiB on the wire: %v", e)
		}
		// ssh_docker_ps and ssh_docker_inspect say the same: 900 KiB sent a
		// byte a chunk pass the allowance, and 600 KiB do not.
		list := func(n int) []byte {
			row := obj{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Status": "Up", "Ports": []any{}}
			all := raw(slices.Repeat([]obj{row}, (n-2)/(len(raw(row))+1)))
			return append(all, bytes.Repeat([]byte(" "), n-len(all))...)
		}
		one := func(n int) []byte {
			b := raw(testContainer)
			return append(b, bytes.Repeat([]byte(" "), n-len(b))...)
		}
		for _, tc := range []struct {
			tool   string
			answer []byte
			args   obj
			want   error
		}{
			{psTool, list(900 << 10), obj{}, framingTooLarge},
			{psTool, list(600 << 10), obj{}, nil},
			{inspectTool, one(900 << 10), obj{"container": "test"}, framingTooLarge},
			{inspectTool, one(600 << 10), obj{"container": "test"}, nil},
		} {
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { tinyChunks(ch, tc.answer) })
			if _, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tc.tool, Arguments: raw(tc.args)}); e != tc.want {
				t.Fatalf("%s, %d bytes a byte a chunk: %v", tc.tool, len(tc.answer), e)
			}
		}
	})
	t.Run("an answer that ends at its wire allowance is read", func(t *testing.T) {
		// One container padded with spaces, its first 220,000 bytes sent a
		// byte a chunk and the rest in one chunk, so that the answer ends
		// where the allowance does, with 1,100,015 bytes of framing.
		const tiny = 220000
		allowance := dockerBody + 1 + dockerFraming
		rest := allowance - 6*tiny - 15 // the rest's size in six hex digits, two line ends and the last chunk
		answer := raw(testContainer)
		answer = append(answer, bytes.Repeat([]byte(" "), tiny+rest-len(answer))...)
		var wire bytes.Buffer
		for _, c := range answer[:tiny] {
			fmt.Fprintf(&wire, "1\r\n%c\r\n", c)
		}
		fmt.Fprintf(&wire, "%x\r\n%s\r\n0\r\n\r\n", rest, answer[tiny:])
		if wire.Len() != allowance {
			t.Fatalf("the answer takes %d bytes on the wire", wire.Len())
		}
		f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) {
			io.WriteString(ch, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
			// The head goes first and on its own: bytes of the body read
			// with it count against the head's allowance, and the answer
			// would end before the wire allowance did.
			time.Sleep(100 * time.Millisecond)
			ch.Write(wire.Bytes())
		})
		if _, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: inspectTool, Arguments: raw(obj{"container": "test"})}); e != nil {
			t.Fatalf("an answer that ends at its allowance: %v", e)
		}
	})
	t.Run("a declared length over 4 MiB is refused unread", func(t *testing.T) {
		var sent atomic.Int64
		done := make(chan struct{}, 1)
		_, e := logs(t, func(ch crypto.Channel) {
			defer func() { done <- struct{}{} }()
			io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Length: 5242880\r\n\r\n")
			block := bytes.Repeat([]byte("z"), 32<<10)
			for sent.Load() < 5<<20 {
				n, e := ch.Write(block)
				sent.Add(int64(n))
				if e != nil {
					break
				}
			}
		})
		if e != logsTooLarge {
			t.Fatalf("a declared length over 4 MiB: %v", e)
		}
		<-done
		if n := sent.Load(); n > 3<<20 {
			t.Fatalf("the worker read %d bytes of a body it had to refuse", n)
		}
	})
	t.Run("an answer that ends before its last chunk is refused", func(t *testing.T) {
		// The JSON is whole, but the body ends before its last chunk, as when
		// the connection closes early: the answer is not taken for whole.
		for _, end := range []string{"0\r\n\r\n", ""} {
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) {
				io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
				fmt.Fprintf(ch, "%x\r\n%s\r\n%s", len(ordinaryList), ordinaryList, end)
			})
			_, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{})})
			want := error(nil)
			if end == "" {
				want = refused
			}
			if e != want {
				t.Fatalf("last chunk %q: %v", end, e)
			}
		}
	})
}

// A Docker answer longer than 4 MiB is refused with an error that says so. It
// was refused with the error for a failed SSH operation, which sent the
// reader to check the host key and credentials. ssh_docker_ps and
// ssh_docker_logs add what shortens Docker's answer. The errors are fixed
// text: nothing of the answer reaches them.
func TestDockerAnswersOverTheBodyLimitSaySo(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	const body = 4 << 20 // written out, so that a change shows here
	if dockerBody != body {
		t.Fatalf("Docker's answers are read up to %d bytes", dockerBody)
	}
	// Each names the limit and what narrows Docker's answer: Docker applies
	// the label filter, all, tail and since. It never sees the name filter,
	// which is applied once the list is read.
	for e, advice := range map[error]string{
		answerTooLarge: "",
		psTooLarge:     " A label filter narrows it.",
		psAllTooLarge:  " A label filter narrows it, and so does leaving out all, which lists stopped containers too.",
		logsTooLarge:   " A smaller tail narrows it, and so does a later since.",
	} {
		if !strings.HasSuffix(e.Error(), "larger than 4 MiB, more than GRAI reads."+advice) || strings.Contains(e.Error(), "name") {
			t.Fatalf("%q does not name the limit and what narrows the answer", e)
		}
	}
	// An answer whose chunks' framing passes the wire allowance may hold
	// less than 4 MiB of body, so its error names the framing and gives no
	// advice.
	if framingTooLarge.Error() != "Docker's answer is larger than GRAI reads: the framing of its chunks passes 1 MiB." || dockerFraming != 1<<20 {
		t.Fatalf("%q, %d bytes of framing", framingTooLarge, dockerFraming)
	}
	// The host's text, in each container's name, image and labels.
	const planted = "host-text-7f3a"
	// Exited containers, padded with spaces to exactly n bytes.
	containers := func(n int) ([]byte, int) {
		ctr := func(i int) obj {
			return obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []string{fmt.Sprintf("/%s-%05d", planted, i)}, "Image": "registry.example.com/" + planted + ":1.2.3", "State": "exited", "Status": "Exited (0) 2 weeks ago", "Created": 1764579600, "Labels": obj{"com.docker.compose.project": planted, "com.docker.compose.service": fmt.Sprintf("job-%05d", i)}, "Ports": []any{}}
		}
		all := []obj{}
		for i := range (n - 2) / (len(raw(ctr(0))) + 1) {
			all = append(all, ctr(i))
		}
		b := raw(all)
		return append(b, bytes.Repeat([]byte(" "), n-len(b))...), len(all)
	}
	// chunked sends b without a length, in chunks.
	chunked := func(ch io.Writer, b []byte) {
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
		w := bufio.NewWriterSize(ch, 64<<10)
		for c := range slices.Chunk(b, 32<<10) {
			fmt.Fprintf(w, "%x\r\n%s\r\n", len(c), c)
		}
		w.WriteString("0\r\n\r\n")
		w.Flush()
	}
	for _, tc := range []struct {
		name string
		size int
		send func(io.Writer, []byte)
		args obj
		want error
	}{
		{"4 MiB are listed", body, writeBody, obj{"all": true}, nil},
		{"4 MiB in chunks are listed", body, chunked, obj{"all": true}, nil},
		{"a byte more", body + 1, writeBody, obj{"all": true}, psAllTooLarge},
		{"a byte more in chunks", body + 1, chunked, obj{"all": true}, psAllTooLarge},
		{"a byte more of running containers", body + 1, writeBody, obj{}, psTooLarge},
		{"a byte more with a label filter", body + 1, writeBody, obj{"label": "com.docker.compose.project=" + planted}, psTooLarge},
	} {
		t.Run("ssh_docker_ps: "+tc.name, func(t *testing.T) {
			answer, n := containers(tc.size)
			if len(answer) != tc.size {
				t.Fatalf("the answer takes %d bytes", len(answer))
			}
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { tc.send(ch, answer) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(tc.args)})
			if e != tc.want || e != nil && strings.Contains(e.Error(), planted) {
				t.Fatalf("%d bytes: %v", len(answer), e)
			}
			var out obj
			if e == nil && (decode(v.StructuredContent, &out) != nil || fmt.Sprint(out["total"]) != fmt.Sprint(n) || len(list(out["containers"])) == 0) {
				t.Fatalf("%d bytes: %v of %d containers", len(answer), out["total"], n)
			}
		})
	}
	// One container, padded with spaces to exactly n bytes.
	container := func(n int) []byte {
		b := raw(obj{"Id": strings.Repeat("a", 64), "Name": "/test", "State": obj{"Status": "running", "Running": true}, "Config": obj{"Image": planted, "Labels": obj{planted: planted}}})
		return append(b, bytes.Repeat([]byte(" "), n-len(b))...)
	}
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"4 MiB", body, nil},
		{"a byte more", body + 1, answerTooLarge},
	} {
		t.Run("one container: "+tc.name, func(t *testing.T) {
			answer := container(tc.size)
			if len(answer) != tc.size {
				t.Fatalf("the answer takes %d bytes", len(answer))
			}
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: inspectTool, Arguments: raw(obj{"container": "test"})})
			if e != tc.want || e == nil && !strings.Contains(string(v.StructuredContent), `"image":"`+planted+`"`) {
				t.Fatalf("inspect, %d bytes: %v", len(answer), e)
			}
			// An action's card describes the container first.
			_, e = Drivers()["ssh"].Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: actionTool, Arguments: raw(obj{"container": "test", "action": "restart"})}})
			if e != tc.want || e != nil && strings.Contains(e.Error(), planted) {
				t.Fatalf("an action's card, %d bytes: %v", len(answer), e)
			}
		})
	}
	// Log frames of 256 bytes, their heads included, and a last one of what
	// is left, so that the answer takes exactly n bytes.
	frames := func(n int) []byte {
		var b bytes.Buffer
		for i := 0; b.Len() < n; i++ {
			size := 256
			if left := n - b.Len(); left < 2*size {
				size = left
			}
			line := fmt.Appendf(nil, "%05d %s ", i, planted)
			line = append(line, bytes.Repeat([]byte("x"), size-8-len(line)-1)...)
			line = append(line, '\n')
			head := make([]byte, 8)
			head[0] = 1
			binary.BigEndian.PutUint32(head[4:], uint32(len(line)))
			b.Write(head)
			b.Write(line)
		}
		return b.Bytes()
	}
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"4 MiB", body, nil},
		{"a byte more", body + 1, logsTooLarge},
	} {
		t.Run("ssh_docker_logs: "+tc.name, func(t *testing.T) {
			answer := frames(tc.size)
			if len(answer) != tc.size {
				t.Fatalf("the answer takes %d bytes", len(answer))
			}
			f := dockerAnswers(t, func(req *http.Request, ch crypto.Channel) {
				if strings.HasSuffix(req.URL.Path, "/logs") {
					writeBody(ch, answer)
					return
				}
				writeBody(ch, raw(testContainer))
			})
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logsTool, Arguments: raw(obj{"container": "test", "tail": 10000})})
			if e != tc.want || e != nil && strings.Contains(e.Error(), planted) || e == nil && !strings.Contains(string(v.StructuredContent), planted) {
				t.Fatalf("%d bytes: %v", len(answer), e)
			}
		})
	}
}

// Small JSON values decode to many times their size: an answer within the
// body limit is priced before it is decoded.
func TestDockerAnswersArePricedBeforeDecoding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	chain := strings.Repeat(`{"":`, 500) + "0" + strings.Repeat("}", 500)
	var dense bytes.Buffer
	dense.WriteString("[" + chain)
	for dense.Len() < 3900<<10 {
		dense.WriteString("," + chain)
	}
	dense.WriteString("]")
	deep := strings.Repeat(`{"a":`, 600) + "0" + strings.Repeat("}", 600)
	for _, tc := range []struct {
		name, tool string
		args       obj
		body       []byte
		want       error
	}{
		{"3.9 MiB of nested objects", psTool, obj{}, dense.Bytes(), jsonbudget.ErrTooLarge},
		{"600 levels of nesting", inspectTool, obj{"container": "test"}, []byte(deep), jsonbudget.ErrTooDeep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, tc.body) })
			if _, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tc.tool, Arguments: raw(tc.args)}); e != tc.want {
				t.Fatalf("%s: %v", tc.tool, e)
			}
		})
	}
}

// zeros is a JSON array of about size bytes of zeros between prefix and suffix.
func zeros(prefix, suffix string, size int) []byte {
	var b bytes.Buffer
	b.WriteString(prefix + "0")
	for b.Len() < size {
		b.WriteString(",0")
	}
	b.WriteString(suffix)
	return b.Bytes()
}

// An ordinary container, as Docker describes it.
const ordinaryContainer = `{"Id":"3f4e5d6c7b8a99887766554433221100ffeeddccbbaa00998877665544332211","Created":"2026-12-01T09:00:00.123456789Z","Path":"docker-entrypoint.sh","Args":["node","server.js","--password=hunter2"],"Name":"/shop-web-1","RestartCount":2,"Image":"sha256:0123456789abcdef","State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":4242,"ExitCode":0,"Error":"","StartedAt":"2026-12-18T08:00:00Z","FinishedAt":"0001-01-01T00:00:00Z","Health":{"Status":"healthy","FailingStreak":0,"Log":[{"Start":"2026-12-19T10:00:00Z","End":"2026-12-19T10:00:01Z","ExitCode":0,"Output":"ok\n"},{"Start":"2026-12-19T10:00:30Z","End":"2026-12-19T10:00:31Z","ExitCode":1,"Output":"connection refused\n"},{"Start":"2026-12-19T10:01:00Z","End":"2026-12-19T10:01:01Z","ExitCode":0,"Output":"ok\n"}]}},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0}},"Mounts":[{"Type":"bind","Source":"/srv/shop/config","Destination":"/app/config","Mode":"ro","RW":false,"Propagation":"rprivate"},{"Type":"volume","Name":"shop_data","Source":"/var/lib/docker/volumes/shop_data/_data","Destination":"/app/data","Driver":"local","Mode":"z","RW":true,"Propagation":""}],"Config":{"Hostname":"3f4e5d6c7b8a","User":"node","Tty":false,"Env":["PATH=/usr/local/bin:/usr/bin:/bin","NODE_ENV=production","DB_PASSWORD=hunter2","EMPTY"],"Cmd":["node","server.js"],"Image":"shop/web:1.4.2","WorkingDir":"/app","Entrypoint":["docker-entrypoint.sh"],"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","traefik.http.routers.web.rule":"Host(` + "`shop.example`" + `)","app.api_key":"abc"}},"NetworkSettings":{"Networks":{"shop_default":{"IPAddress":"172.20.0.5","Gateway":"172.20.0.1","MacAddress":"02:42:ac:14:00:05"},"bridge":{"IPAddress":"172.17.0.3","Gateway":"172.17.0.1"}},"Ports":{"3000/tcp":[{"HostIp":"0.0.0.0","HostPort":"3000"},{"HostIp":"::","HostPort":"3000"}],"9229/tcp":null,"53/udp":[]}}}`

// Ordinary containers, as Docker lists them.
const ordinaryList = `[{"Id":"3f4e5d6c7b8a99887766554433221100ffeeddccbbaa00998877665544332211","Names":["/shop-web-1"],"Image":"shop/web:1.4.2","ImageID":"sha256:0123","Command":"docker-entrypoint.sh node server.js","Created":1764579600,"Ports":[{"IP":"0.0.0.0","PrivatePort":3000,"PublicPort":3000,"Type":"tcp"},{"IP":"::","PrivatePort":3000,"PublicPort":3000,"Type":"tcp"},{"PrivatePort":9229,"Type":"tcp"}],"Labels":{"com.docker.compose.project":"shop"},"State":"running","Status":"Up 26 hours (healthy)"},{"Id":"aa4e5d6c7b8a99887766554433221100ffeeddccbbaa00998877665544332211","Names":["/shop-db-1"],"Image":"postgres:17","Command":"docker-entrypoint.sh postgres","Created":1764579500,"Ports":[{"PrivatePort":5432,"Type":"tcp"}],"State":"running","Status":"Up 26 hours"},{"Id":"bb4e5d6c7b8a99887766554433221100ffeeddccbbaa00998877665544332211","Names":["/old-job"],"Image":"busybox","Command":"sh","Created":1764000000,"Ports":[],"State":"exited","Status":"Exited (0) 3 days ago"}]`

// Ordinary answers, well within the caps, come back whole and as they did
// before the caps, except that ssh_docker_ps lists a port Docker publishes on
// both 0.0.0.0 and :: once.
func TestDockerOrdinaryAnswersAreWhole(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct {
		tool, body string
		args       obj
		want       string
	}{
		{inspectTool, ordinaryContainer, obj{"container": "shop-web-1"}, `{"command":{"args":["node","server.js","--password=‹masked›"],"cmd":["node","server.js"],"entrypoint":["docker-entrypoint.sh"],"path":"docker-entrypoint.sh","user":"node","workingDir":"/app"},"created":"2026-12-01T09:00:00.123456789Z","environment":["PATH","NODE_ENV","DB_PASSWORD","EMPTY"],"id":"3f4e5d6c7b8a","image":"shop/web:1.4.2","imageId":"sha256:0123456789abcdef","labels":{"app.api_key":"‹masked›","com.docker.compose.project":"shop","com.docker.compose.service":"web","traefik.http.routers.web.rule":"Host(` + "`" + `shop.example` + "`" + `)"},"mounts":[{"destination":"/app/config","readOnly":true,"source":"/srv/shop/config","type":"bind"},{"destination":"/app/data","readOnly":false,"source":"/var/lib/docker/volumes/shop_data/_data","type":"volume"}],"name":"shop-web-1","networks":[{"gateway":"172.17.0.1","ip":"172.17.0.3","name":"bridge"},{"gateway":"172.20.0.1","ip":"172.20.0.5","name":"shop_default"}],"ports":[{"container":"3000/tcp","host":"0.0.0.0:3000"},{"container":"3000/tcp","host":"[::]:3000"},{"container":"53/udp","host":null},{"container":"9229/tcp","host":null}],"restartPolicy":{"maximumRetryCount":0,"name":"unless-stopped"},"state":{"error":"","exitCode":0,"finishedAt":"0001-01-01T00:00:00Z","health":{"checks":[{"end":"2026-12-19T10:00:01Z","exitCode":0,"output":"ok\n","start":"2026-12-19T10:00:00Z"},{"end":"2026-12-19T10:00:31Z","exitCode":1,"output":"connection refused\n","start":"2026-12-19T10:00:30Z"},{"end":"2026-12-19T10:01:01Z","exitCode":0,"output":"ok\n","start":"2026-12-19T10:01:00Z"}],"failingStreak":0,"status":"healthy"},"oomKilled":false,"paused":false,"restartCount":2,"restarting":false,"running":true,"startedAt":"2026-12-18T08:00:00Z","status":"running"},"tty":false}`},
		{psTool, ordinaryList, obj{"all": true}, `{"containers":[{"created":"2025-12-01T09:00:00Z","id":"3f4e5d6c7b8a","image":"shop/web:1.4.2","name":"shop-web-1","ports":["3000-\u003e3000/tcp","9229/tcp"],"project":"shop","service":null,"state":"running","status":"Up 26 hours (healthy)"},{"created":"2025-12-01T08:58:20Z","id":"aa4e5d6c7b8a","image":"postgres:17","name":"shop-db-1","ports":["5432/tcp"],"state":"running","status":"Up 26 hours"},{"created":"2025-11-24T16:00:00Z","id":"bb4e5d6c7b8a","image":"busybox","name":"old-job","ports":[],"state":"exited","status":"Exited (0) 3 days ago"}],"total":3,"truncated":false,"truncatedReason":null}`},
	} {
		f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, []byte(tc.body)) })
		v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tc.tool, Arguments: raw(tc.args)})
		if e != nil {
			t.Fatal(e)
		}
		if string(v.StructuredContent) != tc.want || v.Truncated || v.TruncatedReason != "" {
			t.Errorf("%s, truncated %v %q:\ngot  %s\nwant %s", tc.tool, v.Truncated, v.TruncatedReason, v.StructuredContent, tc.want)
		}
	}
}

// The JSON budget admits a list of millions of zeros, and each zero would
// become a map of its own: elements that are not objects are skipped.
func TestDockerListsOfTinyValuesAreSkipped(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	id := strings.Repeat("a", 64)
	head := `{"Id":"` + id + `","Name":"/test","Config":{"Tty":false},"State":{"Running":true`
	for _, tc := range []struct {
		name, tool string
		args       obj
		body       []byte
		items      func(obj) any
	}{
		{"inspect, 3.9 MiB of mounts", inspectTool, obj{"container": "test"}, zeros(head+`},"Mounts":[`, "]}", 3900<<10), func(v obj) any { return v["mounts"] }},
		{"inspect, 3.9 MiB of health checks", inspectTool, obj{"container": "test"}, zeros(head+`,"Health":{"Status":"healthy","Log":[`, "]}}}", 3900<<10), func(v obj) any { return object(object(v["state"])["health"])["checks"] }},
		{"ps, 3.9 MiB of ports", psTool, obj{}, zeros(`[{"Id":"`+id+`","Names":["/test"],"Ports":[`, "]}]", 3900<<10), func(v obj) any { return object(list(v["containers"])[0])["ports"] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := jsonbudget.Check(tc.body); e != nil {
				t.Fatalf("the budget refuses the answer: %v", e)
			}
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, tc.body) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tc.tool, Arguments: raw(tc.args)})
			if e != nil {
				t.Fatal(e)
			}
			var out obj
			if decode(v.StructuredContent, &out) != nil {
				t.Fatalf("the result: %.200s", v.StructuredContent)
			}
			// Each element used to come back as an entry: about 100 MB of result.
			if items := tc.items(out); items == nil || len(list(items)) != 0 || v.Truncated || len(v.StructuredContent) > 4<<10 {
				t.Fatalf("%d bytes of result, truncated %v: %.300s", len(v.StructuredContent), v.Truncated, v.StructuredContent)
			}
		})
	}
}

// containerAnswer is an inspect answer whose lists hold n of each kind, and
// checks health checks.
func containerAnswer(t *testing.T, n map[string]int, checks int) obj {
	t.Helper()
	mounts, env, log := []any{}, []any{}, []any{}
	networks, labels, ports := obj{}, obj{}, obj{}
	for i := range n["mounts"] {
		mounts = append(mounts, obj{"Type": "bind", "Source": fmt.Sprintf("/srv/%04d", i), "Destination": fmt.Sprintf("/data/%04d", i), "RW": i%2 == 0})
	}
	for i := range n["networks"] {
		networks[fmt.Sprintf("net%04d", i)] = obj{"IPAddress": fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), "Gateway": "10.0.0.254"}
	}
	for i := range n["ports"] {
		ports[fmt.Sprintf("%d/tcp", 10000+i)] = []any{obj{"HostIp": "0.0.0.0", "HostPort": fmt.Sprint(20000 + i)}}
	}
	for i := range n["environment"] {
		env = append(env, fmt.Sprintf("VAR%04d=value", i))
	}
	for i := range n["labels"] {
		labels[fmt.Sprintf("label%04d", i)] = "v"
	}
	for i := range checks {
		log = append(log, obj{"Start": "2026-12-19T10:00:00Z", "End": "2026-12-19T10:00:01Z", "ExitCode": 0, "Output": fmt.Sprint("check ", i)})
	}
	return decoded(t, raw(obj{"Id": strings.Repeat("a", 64), "Name": "/test", "Mounts": mounts, "Config": obj{"Env": env, "Labels": labels}, "NetworkSettings": obj{"Networks": networks, "Ports": ports}, "State": obj{"Status": "running", "Health": obj{"Status": "healthy", "Log": log}}}))
}

// decoded is the answer b as the worker decodes it.
func decoded(t *testing.T, b []byte) obj {
	t.Helper()
	var v obj
	if e := decode(b, &v); e != nil {
		t.Fatal(e)
	}
	return v
}

// Each list of an inspect answer stops at its cap and the result says that
// something was left out. An answer within the caps comes back whole and
// without the truncated fields, as before.
func TestDockerInspectListsStopAtTheirCaps(t *testing.T) {
	// The caps are written out, so that a change to them shows here.
	const items, maxChecks = 1000, 50
	kinds := []string{"mounts", "networks", "ports", "environment", "labels"}
	full := map[string]int{}
	for _, k := range kinds {
		full[k] = items
	}
	checks := func(v obj) []any { return list(object(object(v["state"])["health"])["checks"]) }
	// count gives the length of a list of the result, labels being an object.
	count := func(v obj, k string) int {
		if k == "labels" {
			return len(labelsOf(v))
		}
		return len(list(v[k]))
	}
	v := inspected(t, containerAnswer(t, full, maxChecks))
	for _, k := range kinds {
		if n := count(v, k); n != items {
			t.Errorf("%s at the cap: %d", k, n)
		}
	}
	if _, ok := v["truncated"]; ok || len(checks(v)) != maxChecks || v["truncatedReason"] != nil {
		t.Fatalf("an answer within the caps: truncated %v, %d checks", v["truncated"], len(checks(v)))
	}
	cut := func(t *testing.T, v obj) {
		t.Helper()
		if v["truncated"] != true || v["truncatedReason"] != "row_limit" {
			t.Fatalf("a cut answer: truncated %v, %v", v["truncated"], v["truncatedReason"])
		}
	}
	for _, k := range kinds {
		t.Run("one "+k+" too many", func(t *testing.T) {
			n := maps.Clone(full)
			n[k]++
			v := inspected(t, containerAnswer(t, n, maxChecks))
			cut(t, v)
			for _, other := range kinds {
				if got := count(v, other); got != items {
					t.Errorf("%s: %d", other, got)
				}
			}
		})
	}
	t.Run("one health check too many", func(t *testing.T) {
		v := inspected(t, containerAnswer(t, full, maxChecks+1))
		cut(t, v)
		if n := len(checks(v)); n != maxChecks || text(object(checks(v)[maxChecks-1])["output"]) != fmt.Sprint("check ", maxChecks-1) {
			t.Fatalf("health checks: %d", n)
		}
	})
	t.Run("labels are kept in the order of their names", func(t *testing.T) {
		n := maps.Clone(full)
		n["labels"]++
		labels := labelsOf(inspected(t, containerAnswer(t, n, 0)))
		if _, ok := labels[fmt.Sprintf("label%04d", items)]; ok || labels["label0000"] != "v" || labels[fmt.Sprintf("label%04d", items-1)] != "v" {
			t.Fatalf("%d labels, the last name kept: %v", len(labels), labels[fmt.Sprintf("label%04d", items)])
		}
	})
	t.Run("ports without bindings stop at the cap", func(t *testing.T) {
		bindings := obj{}
		for i := range items + 1 {
			bindings[fmt.Sprintf("%d/tcp", 10000+i)] = []any{}
		}
		v := inspected(t, decoded(t, raw(obj{"Id": strings.Repeat("a", 64), "NetworkSettings": obj{"Ports": bindings}})))
		cut(t, v)
		if ports := list(v["ports"]); len(ports) != items || fmt.Sprint(ports[items-1]) != fmt.Sprint(obj{"container": fmt.Sprintf("%d/tcp", 10000+items-1), "host": nil}) {
			t.Fatalf("%d ports, the last %v", len(ports), ports[len(ports)-1])
		}
	})
	t.Run("port bindings stop within a port's hosts", func(t *testing.T) {
		bindings := obj{"9999/tcp": []any{obj{"HostIp": "0.0.0.0", "HostPort": "1"}, obj{"HostIp": "::", "HostPort": "1"}}, "99999/tcp": nil}
		for i := range items - 1 {
			bindings[fmt.Sprintf("%d/udp", 1000+i)] = []any{}
		}
		v := inspected(t, decoded(t, raw(obj{"Id": strings.Repeat("a", 64), "NetworkSettings": obj{"Ports": bindings}})))
		cut(t, v)
		ports := list(v["ports"])
		if len(ports) != items || fmt.Sprint(ports[items-1]) != fmt.Sprint(obj{"container": "9999/tcp", "host": "0.0.0.0:1"}) {
			t.Fatalf("%d ports, the last %v", len(ports), ports[len(ports)-1])
		}
	})
	t.Run("elements that are not objects are skipped", func(t *testing.T) {
		v := inspected(t, decoded(t, []byte(`{"Id":"`+strings.Repeat("a", 64)+`",
			"Mounts":[0,"x",null,[],true,{"Type":"volume","Source":"/var/lib/docker/volumes/v","Destination":"/data","RW":false}],
			"NetworkSettings":{"Networks":{"a":0,"b":null,"c":{"IPAddress":"172.17.0.2","Gateway":"172.17.0.1"}},
				"Ports":{"80/tcp":[0,"x",{"HostIp":"0.0.0.0","HostPort":"8080"}],"81/tcp":[],"82/tcp":null,"83/tcp":[0]}},
			"State":{"Health":{"Status":"healthy","Log":[0,null,{"Start":"s","End":"e","ExitCode":0,"Output":"ok"}]}}}`)))
		want := `{"checks":[{"end":"e","exitCode":0,"output":"ok","start":"s"}],"mounts":[{"destination":"/data","readOnly":true,"source":"/var/lib/docker/volumes/v","type":"volume"}],"networks":[{"gateway":"172.17.0.1","ip":"172.17.0.2","name":"c"}],"ports":[{"container":"80/tcp","host":"0.0.0.0:8080"},{"container":"81/tcp","host":null},{"container":"82/tcp","host":null}]}`
		if got := string(raw(obj{"mounts": v["mounts"], "networks": v["networks"], "ports": v["ports"], "checks": checks(v)})); got != want {
			t.Fatalf("got  %s\nwant %s", got, want)
		}
		if _, ok := v["truncated"]; ok {
			t.Fatal("skipped elements are not a cut")
		}
	})
}

// labelsOf gives the labels of an inspect result.
func labelsOf(v obj) obj { l, _ := v["labels"].(obj); return l }

// inspected is what ssh_docker_inspect makes of the answer c, read back as
// JSON.
func inspected(t *testing.T, c obj) obj {
	t.Helper()
	var v obj
	if e := decode(raw(dockerInspect(c)), &v); e != nil {
		t.Fatal(e)
	}
	return v
}

// listed is what ssh_docker_ps makes of the containers Docker listed, read
// back as JSON.
func listed(t *testing.T, containers any, limits gpp.Limits) obj {
	t.Helper()
	var items []obj
	if e := decode(raw(containers), &items); e != nil {
		t.Fatal(e)
	}
	var out obj
	if e := decode(raw(request{limits: limits}.psListing(items)), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

// portsOf gives the port labels of each row of a listing.
func portsOf(out obj) [][]string {
	rows := [][]string{}
	for _, row := range list(out["containers"]) {
		labels := []string{}
		for _, p := range list(object(row)["ports"]) {
			labels = append(labels, text(p))
		}
		rows = append(rows, labels)
	}
	return rows
}

// published is a port entry as Docker lists it in /containers/json; host 0
// leaves PublicPort out, as Docker does for a port it does not publish.
func published(ip string, port, host int, proto string) obj {
	p := obj{"PrivatePort": port, "Type": proto}
	if host != 0 {
		p["IP"], p["PublicPort"] = ip, host
	}
	return p
}

// dualStack is a port published on 0.0.0.0 and ::, as Docker lists it.
func dualStack(port, host int, proto string) []any {
	return []any{published("0.0.0.0", port, host, proto), published("::", port, host, proto)}
}

// ssh_docker_ps joins consecutive ports into ranges, as docker ps does, and
// lists each port once and in the order of the numbers, whatever order
// Docker lists them in.
func TestDockerPSJoinsPortsIntoRanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports []any
		want  []string
	}{
		{"one port on two addresses", dualStack(3000, 3000, "tcp"), []string{"3000->3000/tcp"}},
		{"consecutive ports on two addresses", slices.Concat(dualStack(10001, 10001, "udp"), dualStack(10000, 10000, "udp"), dualStack(10002, 10002, "udp")), []string{"10000-10002->10000-10002/udp"}},
		{"ports not published", []any{published("", 8001, 0, "tcp"), published("", 8000, 0, "tcp"), published("", 8002, 0, "tcp")}, []string{"8000-8002/tcp"}},
		{"host ports a fixed distance away", []any{published("0.0.0.0", 8000, 9000, "tcp"), published("0.0.0.0", 8001, 9001, "tcp"), published("0.0.0.0", 8002, 9002, "tcp")}, []string{"9000-9002->8000-8002/tcp"}},
		{"a gap starts a new range", slices.Concat(dualStack(80, 80, "tcp"), dualStack(81, 81, "tcp"), dualStack(83, 83, "tcp")), []string{"80-81->80-81/tcp", "83->83/tcp"}},
		{"protocols stay apart", []any{published("::", 53, 53, "udp"), published("::", 53, 53, "tcp"), published("::", 54, 54, "sctp")}, []string{"53->53/tcp", "53->53/udp", "54->54/sctp"}},
		{"consecutive ports of two protocols", []any{published("::", 81, 81, "udp"), published("::", 80, 80, "tcp")}, []string{"80->80/tcp", "81->81/udp"}},
		{"a range of one protocol amid another", slices.Concat(dualStack(54, 54, "tcp"), dualStack(53, 53, "udp"), dualStack(53, 53, "tcp")), []string{"53-54->53-54/tcp", "53->53/udp"}},
		{"a port published twice amid a range", []any{published("0.0.0.0", 82, 82, "tcp"), published("0.0.0.0", 81, 9081, "tcp"), published("0.0.0.0", 81, 81, "tcp"), published("0.0.0.0", 80, 80, "tcp")}, []string{"80-82->80-82/tcp", "9081->81/tcp"}},
		{"one port on two host ports", []any{published("0.0.0.0", 80, 8081, "tcp"), published("0.0.0.0", 80, 8080, "tcp")}, []string{"8080->80/tcp", "8081->80/tcp"}},
		{"consecutive ports on host ports apart", []any{published("0.0.0.0", 80, 8080, "tcp"), published("0.0.0.0", 81, 9090, "tcp")}, []string{"8080->80/tcp", "9090->81/tcp"}},
		{"published and not published stay apart", []any{published("", 80, 0, "tcp"), published("0.0.0.0", 81, 81, "tcp"), published("", 82, 0, "tcp")}, []string{"80/tcp", "81->81/tcp", "82/tcp"}},
		{"a port not published before the same port published", []any{published("::", 80, 80, "tcp"), published("", 80, 0, "udp")}, []string{"80/udp", "80->80/tcp"}},
		{"a PublicPort of 0 is not published", []any{published("", 80, 0, "udp"), obj{"PrivatePort": 81, "PublicPort": 0, "Type": "udp"}}, []string{"80-81/udp"}},
		{"in the order of the container ports", []any{published("0.0.0.0", 90, 8000, "tcp"), published("0.0.0.0", 80, 9000, "tcp")}, []string{"9000->80/tcp", "8000->90/tcp"}},
		{"the first and last port numbers", []any{published("", 1, 0, "tcp"), published("0.0.0.0", 65535, 65535, "udp"), published("0.0.0.0", 2, 1, "tcp")}, []string{"1/tcp", "1->2/tcp", "65535->65535/udp"}},
		{"ports apart on two protocols", apart(), apartLabels()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := listed(t, []obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Status": "Up", "Ports": tc.ports}}, gpp.Limits{})
			if got := portsOf(out); len(got) != 1 || !slices.Equal(got[0], tc.want) || out["truncated"] != false || out["notes"] != nil {
				t.Fatalf("got %v, want %v: %v", got, tc.want, out)
			}
		})
	}
}

// apart is 25 ports two apart, each on udp and tcp, the udp ones listed
// first; apartLabels is how ssh_docker_ps lists them.
func apart() []any {
	var ports []any
	for _, proto := range []string{"udp", "tcp"} {
		for p := 1; p < 50; p += 2 {
			ports = append(ports, published("0.0.0.0", p, p, proto))
		}
	}
	return ports
}

func apartLabels() []string {
	var labels []string
	for p := 1; p < 50; p += 2 {
		labels = append(labels, fmt.Sprintf("%d->%d/tcp", p, p), fmt.Sprintf("%d->%d/udp", p, p))
	}
	return labels
}

// A TURN relay publishes thousands of relay ports and a few listening ports,
// on two addresses, and Docker lists them in no set order. Every one of them
// is listed, and nothing says the listing was cut.
func TestDockerPSKeepsARelaysPorts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	listening := slices.Concat(dualStack(3478, 3478, "udp"), dualStack(3478, 3478, "tcp"), dualStack(5349, 5349, "tcp"))
	for _, tc := range []struct {
		name    string
		relay   int
		shuffle bool
	}{
		{"100 relay ports, then the listening ports", 100, false},
		{"101 relay ports", 101, false},
		{"1000 relay ports", 1000, false},
		{"49152-65535, then the listening ports", 16384, false},
		{"49152-65535 with the listening ports among them", 16384, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ports := []any{}
			for p := 49152; p < 49152+tc.relay; p++ {
				ports = append(ports, dualStack(p, p, "udp")...)
			}
			ports = append(ports, listening...)
			if tc.shuffle {
				rand.New(rand.NewPCG(3478, 5349)).Shuffle(len(ports), func(i, j int) { ports[i], ports[j] = ports[j], ports[i] })
			}
			answer := raw([]obj{
				{"Id": strings.Repeat("a", 64), "Names": []string{"/turn"}, "Image": "coturn/coturn", "State": "running", "Status": "Up 2 hours", "Created": 1764579600, "Ports": ports},
				{"Id": strings.Repeat("b", 64), "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Status": "Up 2 hours", "Ports": []any{}},
			})
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{})})
			var out obj
			if e != nil || decode(v.StructuredContent, &out) != nil {
				t.Fatal(e)
			}
			want := [][]string{{"3478->3478/tcp", "3478->3478/udp", "5349->5349/tcp", fmt.Sprintf("49152-%d->49152-%[1]d/udp", 49151+tc.relay)}, {}}
			rows := list(out["containers"])
			if got := portsOf(out); fmt.Sprint(got) != fmt.Sprint(want) || fmt.Sprint(out["total"]) != "2" || object(rows[0])["portsTruncated"] != nil {
				t.Fatalf("ports %v of %v: %v", got, out["total"], rows)
			}
			if v.Truncated || out["truncated"] != false || out["truncatedReason"] != nil || out["notes"] != nil {
				t.Fatalf("truncated %v %v, %v, notes %v", v.Truncated, out["truncated"], out["truncatedReason"], out["notes"])
			}
		})
	}
	t.Run("a port listed 65536 times", func(t *testing.T) {
		var items []obj
		if e := decode(raw([]obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Ports": slices.Repeat([]any{published("0.0.0.0", 80, 8080, "tcp")}, 65536)}}), &items); e != nil {
			t.Fatal(e)
		}
		var ranges []psPort
		// Eight bytes an entry while they are sorted: a list grows by a
		// quarter at a time, so about 2.5 MiB in all. With a string for the
		// protocol, an entry took 40 bytes.
		if n := allocated(func() { ranges, _ = publishedPorts(items[0]["Ports"]) }); len(ranges) != 1 || ranges[0].label() != "8080->80/tcp" || n > 8<<20 {
			t.Fatalf("%d ranges, %d KiB allocated", len(ranges), n>>10)
		}
	})
	t.Run("1000 ports apart from each other", func(t *testing.T) {
		ports, want := []any{}, []string{}
		for p := 10000; p < 12000; p += 2 {
			ports = append(ports, dualStack(p, p, "udp")...)
			want = append(want, fmt.Sprint(p, "->", p, "/udp"))
		}
		out := listed(t, []obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/media"}, "Image": "media", "State": "running", "Status": "Up", "Ports": ports}}, gpp.Limits{})
		if got := portsOf(out); len(got) != 1 || !slices.Equal(got[0], want) || out["truncated"] != false || object(list(out["containers"])[0])["portsTruncated"] != nil {
			t.Fatalf("%d labels, truncated %v", len(got[0]), out["truncated"])
		}
	})
}

// The port lists share the byte budget with the rows, and each keeps to its
// row's share of it. A list that does not fit is cut on its own row, which
// says so, and the listing says it was cut only when it left out a
// container: after a row cut at its share the containers after it are still
// listed, and once the budget ran out none of them is.
func TestDockerPSMarksACutPortListOnItsRow(t *testing.T) {
	const budget, share = 1 << 20, 32 << 10 // written out, so that a change shows here
	// 1000 ports two apart, on two addresses: 24,000 bytes of labels, within
	// a row's share.
	ports, labels := []any{}, []string{}
	for p := 10000; p < 12000; p += 2 {
		ports = append(ports, dualStack(p, p, "tcp")...)
		labels = append(labels, fmt.Sprint(p, "->", p, "/tcp"))
	}
	// Each label takes its JSON and a separator, after the row with no ports.
	spent := 0
	for _, l := range labels {
		spent += len(raw(l)) + 1
	}
	row := func(name string) obj {
		return obj{"Id": strings.Repeat("a", 64), "Names": []string{"/" + name}, "Image": "nginx", "State": "running", "Status": "Up", "Ports": ports}
	}
	empty := len(raw(obj{"id": "aaaaaaaaaaaa", "image": "nginx", "name": "", "ports": []string{}, "state": "running", "status": "Up"})) + 1
	// A name this long leaves the labels exactly the bytes they take.
	whole := strings.Repeat("n", budget-empty-spent)
	other := obj{"Id": strings.Repeat("b", 64), "Names": []string{"/db"}, "Image": "postgres", "State": "running", "Status": "Up", "Ports": dualStack(5432, 5432, "tcp")}
	// Port 1 and 1365 ports two apart fill a row's share exactly: 8 bytes and
	// 1365 labels of 24.
	full, fullLabels := []any{published("", 1, 0, "tcp")}, []string{"1/tcp"}
	for p := 20000; p < 20000+2*1365; p += 2 {
		full = append(full, dualStack(p, p, "udp")...)
		fullLabels = append(fullLabels, fmt.Sprint(p, "->", p, "/udp"))
	}
	if n := len(raw(fullLabels)) + 1 - 2; n != share {
		t.Fatalf("the labels take %d bytes, not a row's share", n)
	}
	more := append(slices.Clone(full), dualStack(20000+2*1365, 20000+2*1365, "udp")...)
	relay := func(ports []any) obj {
		return obj{"Id": strings.Repeat("c", 64), "Names": []string{"/turn"}, "Image": "coturn", "State": "running", "Status": "Up", "Ports": ports}
	}
	// After the relay's row and its share, a name this long leaves the next
	// container's one label exactly the bytes it takes.
	relayRow := len(raw(obj{"id": "cccccccccccc", "image": "coturn", "name": "turn", "ports": []string{}, "state": "running", "status": "Up"})) + 1
	dbRow := len(raw(obj{"id": "bbbbbbbbbbbb", "image": "postgres", "name": "", "ports": []string{}, "state": "running", "status": "Up"})) + 1
	rest := strings.Repeat("n", budget-relayRow-share-dbRow-len(raw("5432->5432/tcp"))-1)
	db := func(name string) obj {
		return obj{"Id": strings.Repeat("b", 64), "Names": []string{"/" + name}, "Image": "postgres", "State": "running", "Status": "Up", "Ports": dualStack(5432, 5432, "tcp")}
	}
	for _, tc := range []struct {
		name       string
		containers []obj
		ports      [][]string
		cut        []any
		reason     any
	}{
		{"ports that fill the budget", []obj{row(whole)}, [][]string{labels}, []any{nil}, nil},
		{"one byte more cuts the last port", []obj{row(whole + "n")}, [][]string{labels[:len(labels)-1]}, []any{true}, nil},
		{"the container after a full row is left out", []obj{row(whole), other}, [][]string{labels}, []any{nil}, "size_limit"},
		{"the container after a cut row is left out", []obj{row(whole + "n"), other}, [][]string{labels[:len(labels)-1]}, []any{true}, "size_limit"},
		{"ports that fill a row's share", []obj{relay(full)}, [][]string{fullLabels}, []any{nil}, nil},
		{"a port more is cut at the share", []obj{relay(more)}, [][]string{fullLabels}, []any{true}, nil},
		{"the container after a row cut at its share is listed", []obj{relay(more), other}, [][]string{fullLabels, {"5432->5432/tcp"}}, []any{true, nil}, nil},
		{"a port cut at the share takes nothing from the budget", []obj{relay(more), db(rest)}, [][]string{fullLabels, {"5432->5432/tcp"}}, []any{true, nil}, nil},
		{"one byte more cuts the next container's port", []obj{relay(more), db(rest + "n")}, [][]string{fullLabels, {}}, []any{true, true}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := listed(t, tc.containers, gpp.Limits{})
			rows := list(out["containers"])
			got := portsOf(out)
			if len(got) != len(tc.ports) {
				t.Fatalf("%d rows of %v, truncated %v %v", len(got), out["total"], out["truncated"], out["truncatedReason"])
			}
			for i := range got {
				if !slices.Equal(got[i], tc.ports[i]) || object(rows[i])["portsTruncated"] != tc.cut[i] {
					t.Fatalf("row %d: %d labels of %d, portsTruncated %v", i, len(got[i]), len(tc.ports[i]), object(rows[i])["portsTruncated"])
				}
			}
			if fmt.Sprint(out["total"]) != fmt.Sprint(len(tc.containers)) || out["truncated"] != (tc.reason != nil) || out["truncatedReason"] != tc.reason {
				t.Fatalf("total %v, truncated %v %v", out["total"], out["truncated"], out["truncatedReason"])
			}
		})
	}
	t.Run("the call's row limit leaves out containers, not ports", func(t *testing.T) {
		out := listed(t, []obj{row("web"), other}, gpp.Limits{MaxRows: 1})
		if got := portsOf(out); len(got) != 1 || !slices.Equal(got[0], labels) || out["truncatedReason"] != "row_limit" || fmt.Sprint(out["total"]) != "2" {
			t.Fatalf("%d rows, truncated %v %v", len(got), out["truncated"], out["truncatedReason"])
		}
	})
}

// Each row's port list keeps to its share, and the lists of all rows share
// psListingPorts. A label that does not fit the listing's is cut on its own
// row, which says so, and no later label fits: each later row that has ports
// lists none and says portsTruncated, and is still listed, and its ports take
// nothing from the budget. A row whose entries are all in forms Docker does
// not write loses no label, so it does not say portsTruncated; the listing's
// note says that entries were left out.
func TestDockerPSKeepsTheListingsPortsToItsCap(t *testing.T) {
	const budget, share, listing = 1 << 20, 32 << 10, 128 << 10 // written out, so that a change shows here
	size := func(labels []string) int { return len(raw(labels)) + 1 - 2 }
	container := func(id byte, name, image string, ports []any) obj {
		return obj{"Id": strings.Repeat(string(id), 64), "Names": []string{"/" + name}, "Image": image, "State": "running", "Status": "Up", "Ports": ports}
	}
	rowSize := func(id byte, name, image string) int {
		return len(raw(obj{"id": strings.Repeat(string(id), 12), "image": image, "name": name, "ports": []string{}, "state": "running", "status": "Up"})) + 1
	}
	// Port 1 and 1365 ports two apart fill a row's share: 8 bytes and 1365
	// labels of 24.
	full, fullLabels := []any{published("", 1, 0, "tcp")}, []string{"1/tcp"}
	for p := 20000; p < 20000+2*1365; p += 2 {
		full = append(full, dualStack(p, p, "udp")...)
		fullLabels = append(fullLabels, fmt.Sprint(p, "->", p, "/udp"))
	}
	// Two relays ahead of each listing below fill two rows' shares of the
	// listing's labels, and its own rows take the other two.
	ahead := []obj{container('1', "turn-1", "coturn", full), container('2', "turn-2", "coturn", full)}
	// A fourth row whose labels leave the listing's exactly the 22 bytes of
	// 5432->5432/tcp, or one byte less: a port of three or four digits that
	// is not published, and 1364 labels of 24.
	fourth := func(small int) ([]any, []string) {
		ports, labels := []any{published("", small, 0, "udp")}, []string{fmt.Sprint(small, "/udp")}
		for p := 30000; p < 30000+2*1364; p += 2 {
			ports = append(ports, dualStack(p, p, "udp")...)
			labels = append(labels, fmt.Sprint(p, "->", p, "/udp"))
		}
		return ports, labels
	}
	fits, fitsLabels := fourth(100)
	over, overLabels := fourth(1000)
	db := []string{"5432->5432/tcp"}
	if size(fullLabels) != share || 3*share+size(fitsLabels)+size(db) != listing || size(overLabels) != size(fitsLabels)+1 {
		t.Fatalf("the labels take %d, %d and %d bytes", size(fullLabels), size(fitsLabels), size(overLabels))
	}
	// Ports not published, two apart so that none join, whose labels take
	// exactly n bytes: those from 1001/tcp take 11 bytes, those from
	// 10001/tcp 12.
	unpublished := func(n int) ([]any, []string) {
		ports, labels := []any{}, []string{}
		short := (12 - n%12) % 12
		for i := range short + (n-11*short)/12 {
			p := 1001 + 2*i
			if i >= short {
				p = 10001 + 2*(i-short)
			}
			ports = append(ports, published("", p, 0, "tcp"))
			labels = append(labels, fmt.Sprint(p, "/tcp"))
		}
		return ports, labels
	}
	relay := container('c', "turn", "coturn", full)
	cutRelay := container('c', "turn", "coturn", append(slices.Clone(full), dualStack(20000+2*1365, 20000+2*1365, "udp")...))
	media := func(ports []any) obj { return container('d', "media", "media", ports) }
	postgres := container('b', "db", "postgres", dualStack(5432, 5432, "tcp"))
	web := container('a', "web", "nginx", []any{published("0.0.0.0", 80, 8080, "tcp")})
	job := container('f', "job", "busybox", []any{})
	odd := container('e', "odd", "busybox", []any{obj{"PrivatePort": 0, "Type": "tcp"}, obj{"PrivatePort": 81, "Type": "http"}})
	// After the relays ahead, the three rows and the labels the listing took,
	// a name this long leaves a row without ports exactly the bytes it takes.
	spent := rowSize('1', "turn-1", "coturn") + rowSize('2', "turn-2", "coturn") + 2*share + rowSize('c', "turn", "coturn") + share + rowSize('d', "media", "media") + size(overLabels) + rowSize('b', "db", "postgres")
	rest := strings.Repeat("n", budget-spent-rowSize('f', "", "busybox"))
	// web, past the listing's labels, pays for saying portsTruncated. The
	// container after it has one entry Docker does not write: it loses no
	// label, and the listing notes the entry only when it lists the row.
	mark := len(`,"portsTruncated":true`)
	marked := rowSize('a', "web", "nginx") + mark
	after := strings.Repeat("n", budget-spent-marked-rowSize('f', "", "busybox"))
	oddJob := func(name string) obj {
		return container('f', name, "busybox", []any{obj{"PrivatePort": 0, "Type": "tcp"}})
	}
	// A row past the listing's labels with a name this long fits the budget
	// without its mark but not with it. It is left out, so its entry Docker
	// does not write is not noted either.
	unmarked := container('a', strings.Repeat("n", budget-spent-rowSize('a', "", "nginx")-mark+1), "nginx", []any{published("0.0.0.0", 80, 8080, "tcp"), obj{"PrivatePort": 0, "Type": "tcp"}})
	type listingCase struct {
		name       string
		containers []obj
		ports      [][]string
		cut        []any
		reason     any
		note       bool
	}
	cases := []listingCase{
		{"ports that fill the listing's labels", []obj{relay, media(fits), postgres}, [][]string{fullLabels, fitsLabels, db}, []any{nil, nil, nil}, nil, false},
		{"one byte more cuts the next row's port", []obj{relay, media(over), postgres}, [][]string{fullLabels, overLabels, {}}, []any{nil, nil, true}, nil, false},
		{"a port cut at its row's share takes nothing from the listing's labels", []obj{cutRelay, media(fits), postgres}, [][]string{fullLabels, fitsLabels, db}, []any{true, nil, nil}, nil, false},
		{"rows after the listing's labels lose their ports and are listed", []obj{relay, media(over), postgres, web, job, odd}, [][]string{fullLabels, overLabels, {}, {}, {}, {}}, []any{nil, nil, true, true, nil, nil}, nil, true},
		{"a port past the listing's labels takes nothing from the budget", []obj{relay, media(over), postgres, container('f', rest, "busybox", []any{})}, [][]string{fullLabels, overLabels, {}, {}}, []any{nil, nil, true, nil}, nil, false},
		{"one byte more leaves out the container", []obj{relay, media(over), postgres, container('f', rest+"n", "busybox", []any{})}, [][]string{fullLabels, overLabels, {}}, []any{nil, nil, true}, "size_limit", false},
		{"a row past the listing's labels pays for saying so", []obj{relay, media(over), postgres, web, oddJob(after)}, [][]string{fullLabels, overLabels, {}, {}, {}}, []any{nil, nil, true, true, nil}, nil, true},
		{"one byte more leaves out the container after it", []obj{relay, media(over), postgres, web, oddJob(after + "n")}, [][]string{fullLabels, overLabels, {}, {}}, []any{nil, nil, true, true}, "size_limit", false},
		{"a row past the listing's labels is left out when its mark does not fit", []obj{relay, media(over), postgres, unmarked}, [][]string{fullLabels, overLabels, {}}, []any{nil, nil, true}, "size_limit", false},
	}
	// Fewer bytes left than the smallest label takes, 8 for 1/tcp, still cut
	// the next row's port, which says so, and every later row's.
	for left := 1; left < 8; left++ {
		ports, labels := unpublished(share - left)
		if size(labels) != share-left {
			t.Fatalf("the labels take %d bytes", size(labels))
		}
		name := fmt.Sprint(left, " bytes left cut the next row's port")
		if left == 1 {
			name = "1 byte left cuts the next row's port"
		}
		cases = append(cases, listingCase{name, []obj{relay, media(ports), postgres, web}, [][]string{fullLabels, labels, {}, {}}, []any{nil, nil, true, true}, nil, false})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := listed(t, slices.Concat(ahead, tc.containers), gpp.Limits{})
			rows := list(out["containers"])
			got := portsOf(out)
			ports, cut := slices.Concat([][]string{fullLabels, fullLabels}, tc.ports), slices.Concat([]any{nil, nil}, tc.cut)
			if len(got) != len(ports) {
				t.Fatalf("%d rows of %v, truncated %v %v", len(got), out["total"], out["truncated"], out["truncatedReason"])
			}
			for i := range got {
				if !slices.Equal(got[i], ports[i]) || object(rows[i])["portsTruncated"] != cut[i] {
					t.Fatalf("row %d: %d labels of %d, portsTruncated %v", i, len(got[i]), len(ports[i]), object(rows[i])["portsTruncated"])
				}
			}
			if fmt.Sprint(out["total"]) != fmt.Sprint(len(ahead)+len(tc.containers)) || out["truncated"] != (tc.reason != nil) || out["truncatedReason"] != tc.reason {
				t.Fatalf("total %v, truncated %v %v", out["total"], out["truncated"], out["truncatedReason"])
			}
			if note := out["notes"] != nil; note != tc.note {
				t.Fatalf("notes %v", out["notes"])
			}
		})
	}
	// The rows ahead and the three of a listing take the listing's labels.
	capped := slices.Concat(ahead, []obj{relay, media(over), postgres})
	t.Run("rows past the listing's labels keep the result to the budget", func(t *testing.T) {
		// After them, 20,000 containers with a port each, in rows as short as
		// an answer makes them, say portsTruncated until the budget runs out.
		// When the budget did not pay for the marks, they made a result of
		// 1,291,671 bytes; paid for, it takes 1,048,596.
		items := slices.Clone(capped)
		for i := range 20000 {
			items = append(items, obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []any{"/"}, "Ports": []any{obj{"PrivatePort": 1, "Type": "tcp"}}})
		}
		out := listed(t, items, gpp.Limits{})
		rows := list(out["containers"])
		past := rows[min(len(capped), len(rows)):]
		cut := 0
		for _, row := range past {
			if object(row)["portsTruncated"] == true {
				cut++
			}
		}
		if n := len(raw(out)); n > budget+1<<10 || cut == 0 || cut != len(past) || out["truncatedReason"] != "size_limit" {
			t.Fatalf("%d bytes, %d rows of which %d of %d past the labels say portsTruncated, %v", n, len(rows), cut, len(past), out["truncatedReason"])
		}
	})
	t.Run("rows the budget leaves out take no mark", func(t *testing.T) {
		// A row of a compose service holds eight entries, and the mark is a
		// ninth that grows the map. Set before a row was priced, it took 2.3
		// MiB more for 4,000 rows the budget left out. Now a row left out
		// costs the same with ports as without.
		cost := func(ports []any) uint64 {
			items := slices.Concat(capped, []obj{container('f', "job", strings.Repeat("i", budget), []any{})})
			for i := range 4000 {
				items = append(items, obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []any{fmt.Sprintf("/s%04d", i)}, "Image": "i", "State": "running", "Status": "Up", "Labels": obj{"com.docker.compose.project": "p", "com.docker.compose.service": "s"}, "Ports": ports})
			}
			var decoded []obj
			if e := decode(raw(items), &decoded); e != nil {
				t.Fatal(e)
			}
			runtime.GC()
			var out obj
			n := allocated(func() { out = request{}.psListing(decoded) })
			if len(out["containers"].([]obj)) != len(capped) || out["truncatedReason"] != "size_limit" {
				t.Fatalf("%d rows, %v", len(out["containers"].([]obj)), out["truncatedReason"])
			}
			return n
		}
		if with, without := cost([]any{obj{"PrivatePort": 1, "Type": "tcp"}}), cost([]any{}); with > without+256<<10 {
			t.Fatalf("%d KiB allocated with ports, %d KiB without", with>>10, without>>10)
		}
	})
	t.Run("rows past the listing's labels build no ranges", func(t *testing.T) {
		// 202 containers of 4,000 ports two apart. The first four rows stop 4
		// bytes short of their shares, which leaves the listing's labels the
		// 16 bytes of the fifth row's 1/tcp and 3/tcp. Building the ranges of
		// the 197 after it would take 8 bytes an entry, 6.3 MB.
		entries := make([]any, 4000)
		for i := range entries {
			entries[i] = obj{"PrivatePort": json.Number(fmt.Sprint(1 + 2*i)), "Type": "tcp"}
		}
		items := make([]obj, 202)
		for i := range items {
			items[i] = obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []any{fmt.Sprintf("/c%03d", i)}, "Image": "i", "State": "running", "Status": "Up", "Ports": entries}
		}
		runtime.GC()
		var out obj
		n := allocated(func() { out = request{}.psListing(items) })
		rows := out["containers"].([]obj)
		if len(rows) != len(items) || out["truncated"] != false || n > 3<<20 {
			t.Fatalf("%d rows, truncated %v, %d KiB allocated", len(rows), out["truncated"], n>>10)
		}
		// A share holds the 500 labels of ports of one to three digits and
		// 2,529 of four.
		want := slices.Concat([]int{3029, 3029, 3029, 3029, 2}, make([]int, len(items)-5))
		for i, row := range rows {
			if len(row["ports"].([]string)) != want[i] || row["portsTruncated"] != true {
				t.Fatalf("row %d: %d labels, portsTruncated %v", i, len(row["ports"].([]string)), row["portsTruncated"])
			}
		}
	})
}

// A host with dozens of containers that publish a few ports and ranges
// each, a relay among them, lists every one of them.
func TestDockerPSListsAHostsPortsWhole(t *testing.T) {
	containers, want := []obj{}, [][]string{}
	for i := range 80 {
		web, admin := 8000+10*i, 9000+10*i
		ports := slices.Concat(dualStack(80, web, "tcp"), dualStack(443, web+1, "tcp"), []any{published("", 9229, 0, "tcp")})
		labels := []string{fmt.Sprint(web, "->80/tcp"), fmt.Sprint(web+1, "->443/tcp")}
		for p := 7000; p < 7010; p++ {
			ports = append(ports, published("127.0.0.1", p, admin+p-7000, "tcp"))
		}
		labels = append(labels, fmt.Sprintf("%d-%d->7000-7009/tcp", admin, admin+9), "9229/tcp")
		containers = append(containers, obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []string{fmt.Sprintf("/shop-%02d", i)}, "Image": "shop/web:1.4.2", "State": "running", "Status": "Up 26 hours (healthy)", "Created": 1764579600, "Ports": ports})
		want = append(want, labels)
	}
	relay := []any{}
	for p := 49152; p <= 65535; p++ {
		relay = append(relay, dualStack(p, p, "udp")...)
	}
	containers = append(containers, obj{"Id": strings.Repeat("c", 64), "Names": []string{"/turn"}, "Image": "coturn/coturn", "State": "running", "Status": "Up 2 hours", "Ports": slices.Concat(relay, dualStack(3478, 3478, "udp"))})
	want = append(want, []string{"3478->3478/udp", "49152-65535->49152-65535/udp"})
	out := listed(t, containers, gpp.Limits{})
	got := portsOf(out)
	if fmt.Sprint(got) != fmt.Sprint(want) || out["truncated"] != false || out["notes"] != nil {
		t.Fatalf("ports %v, truncated %v, notes %v", got, out["truncated"], out["notes"])
	}
	for i, row := range list(out["containers"]) {
		if object(row)["portsTruncated"] != nil {
			t.Fatalf("row %d says its ports were cut", i)
		}
	}
}

// Thirty containers whose 4 MiB of Ports hold ports apart from each other,
// each filling its row's share, returned about 1 MB of labels: building,
// masking and returning them cost 10 to 16 MiB a call more than when a
// container kept 100 ports, and 16 concurrent calls passed the worker's 1 GiB
// soft limit. The listing's labels now keep to their cap, and every
// container is still listed.
func TestDockerPSManyPortHeavyContainersCostLittle(t *testing.T) {
	for _, shape := range []struct {
		name  string
		per   int // port entries of each container
		entry func(k int) string
	}{
		{"ports apart", 4000, func(k int) string { return fmt.Sprintf(`{"PrivatePort":%d,"Type":"tcp"}`, 1+(2*k)%65534) }},
		{"published ports apart", 3000, func(k int) string {
			p := 1 + (2*k)%65534
			return fmt.Sprintf(`{"IP":"::","PrivatePort":%d,"PublicPort":%d,"Type":"udp"}`, p, 65535-p)
		}},
	} {
		t.Run(shape.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`[`)
			n := 0
			for {
				var c strings.Builder
				fmt.Fprintf(&c, `{"Id":"%064x","Names":["/c%05d"],"Image":"i","State":"running","Status":"Up","Ports":[`, n+1, n)
				for k := range shape.per {
					if k > 0 {
						c.WriteByte(',')
					}
					c.WriteString(shape.entry(k))
				}
				c.WriteString(`]}`)
				if b.Len()+c.Len()+2 >= dockerBody {
					break
				}
				if n > 0 {
					b.WriteByte(',')
				}
				b.WriteString(c.String())
				n++
			}
			b.WriteString(`]`)
			var items []obj
			if e := decode([]byte(b.String()), &items); e != nil {
				t.Fatal(e)
			}
			runtime.GC()
			var out obj
			var result json.RawMessage
			var e error
			// The listing and its JSON. With every row's share they took 13
			// MiB for ports apart.
			alloc := allocated(func() {
				out = request{}.psListing(items)
				result, e = built(out)
			})
			rows := out["containers"].([]obj)
			if e != nil || len(rows) != n || out["total"] != n || out["truncated"] != false || alloc > 3<<20 {
				t.Fatalf("%d of %d rows, truncated %v, %v, %d KiB allocated", len(rows), n, out["truncated"], e, alloc>>10)
			}
			spent := 0
			for i, row := range rows {
				for _, l := range row["ports"].([]string) {
					spent += labelSize(l)
				}
				if row["portsTruncated"] != true {
					t.Fatalf("row %d keeps all its ports", i)
				}
			}
			if spent > psListingPorts || len(result) > psListingPorts+n*256 {
				t.Fatalf("%d bytes of labels, %d bytes of result", spent, len(result))
			}
		})
	}
}

// When a result passes the core's response limit, the core keeps the rows
// before the first that does not fit. One container that publishes thousands
// of ports that do not join into ranges keeps its row to a share of the
// bytes, well under the core's default limits, and says that its ports were
// cut, so every container after it is still shown. A row of 20,000 such ports took
// 480 KB, and the core showed none of the six containers.
func TestDockerPSRowsStayUnderTheResponseLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for _, n := range []int{5000, 12000, 20000} {
		t.Run(fmt.Sprint(n, " ports"), func(t *testing.T) {
			// docker run -P on an image that exposes n udp ports: each is
			// published on 0.0.0.0 and :: to a port of the ephemeral range, in
			// an order that keeps no fixed distance.
			hosts := rand.New(rand.NewPCG(uint64(n), 7)).Perm(60999 - 32768 + 1)
			ports := []any{}
			for i := range n {
				ports = append(ports, dualStack(10000+i, 32768+hosts[i], "udp")...)
			}
			containers := []obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/media"}, "Image": "media", "State": "running", "Status": "Up", "Created": 1764579600, "Ports": ports}}
			for i := range 5 {
				containers = append(containers, obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []string{fmt.Sprintf("/web-%d", i)}, "Image": "nginx", "State": "running", "Status": "Up", "Created": 1764579600, "Ports": []any{published("0.0.0.0", 80, 8080+i, "tcp")}})
			}
			// The first row holds the labels that fit its share, in order, as
			// encoding/json writes them.
			var items []obj
			if e := decode(raw(containers), &items); e != nil {
				t.Fatal(e)
			}
			ranges, _ := publishedPorts(items[0]["Ports"])
			want, spent := []string{}, 0
			for _, p := range ranges {
				if spent += len(raw(p.label())) + 1; spent > psRowPorts {
					break
				}
				want = append(want, p.label())
			}
			if len(want) == len(ranges) {
				t.Fatalf("all %d labels fit a row's share", len(ranges))
			}
			answer := raw(containers)
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{})})
			if e != nil {
				t.Fatal(e)
			}
			// As the core applies its limit, at its defaults in production and
			// in development.
			for _, kb := range []int64{256, 512} {
				cut := limit.Limit(v, gpp.Limits{MaxResponseBytes: kb << 10}, 0)
				var out obj
				if e := decode(cut.StructuredContent, &out); e != nil {
					t.Fatal(e)
				}
				rows := list(out["containers"])
				got := portsOf(out)
				if cut.Truncated || len(rows) != 6 || fmt.Sprint(out["total"]) != "6" || out["truncated"] != false {
					t.Fatalf("%d KB: %d of %v containers, truncated %v %q", kb, len(rows), out["total"], cut.Truncated, cut.TruncatedReason)
				}
				if !slices.Equal(got[0], want) || object(rows[0])["portsTruncated"] != true {
					t.Fatalf("%d KB: %d labels of %d, portsTruncated %v", kb, len(got[0]), len(want), object(rows[0])["portsTruncated"])
				}
				for i, labels := range got[1:] {
					if !slices.Equal(labels, []string{fmt.Sprint(8080+i, "->80/tcp")}) || object(rows[i+1])["portsTruncated"] != nil {
						t.Fatalf("%d KB, row %d: %v", kb, i+1, rows[i+1])
					}
				}
			}
		})
	}
}

// A port label is priced without encoding it, and its price is what
// encoding/json writes for it in a list, so the budget stays exact.
func TestDockerPSPricesLabelsAsJSONWritesThem(t *testing.T) {
	// Every character a label can hold: the digits, -, /, > and the letters
	// of the protocols' names.
	alphabet := "0123456789-/>" + strings.Join(protocols[:], "")
	for _, c := range alphabet {
		if got, want := labelSize(string(c)), len(raw(string(c)))+1; got != want {
			t.Errorf("%q: priced %d, JSON and a separator %d", c, got, want)
		}
	}
	// Labels hold no other character: every port number in each place of a
	// label, for each protocol.
	other := func(r rune) bool { return !strings.ContainsRune(alphabet, r) }
	for port := 1; port <= 65535; port++ {
		proto := uint8(port % len(protocols))
		n, m := uint16(port), uint16(65536-port)
		for _, p := range []psPort{
			{first: n, last: n, proto: proto},
			{first: n, last: n, host: n, proto: proto},
			{first: n, last: 65535, proto: proto},
			{first: 1, last: n, proto: proto},
			{first: 1, last: m, host: n, proto: proto},
		} {
			label := p.label()
			if got, want := labelSize(label), len(raw(label))+1; strings.ContainsFunc(label, other) || got != want {
				t.Fatalf("%q: priced %d, JSON and a separator %d", label, got, want)
			}
		}
	}
}

// The worst answers for ports, one container whose 4 MiB of Ports hold
// ports apart from each other, cost the listing little: the entries in
// Docker's form are held once, in an allocation of their size, ranges are
// joined in place, and labels are priced without encoding them. Grown by
// appends and priced by encoding, the listing allocated 10.6 MiB for ports
// apart and 9 MiB for published ports apart, and 16 concurrent calls passed
// the worker's 1 GiB soft limit.
func TestDockerPSWorstPortAnswersCostLittle(t *testing.T) {
	for _, shape := range []string{"apart", "published apart", "two protocols"} {
		t.Run(shape, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`[{"Id":"` + strings.Repeat("a", 64) + `","Names":["/x"],"Image":"i","State":"running","Status":"Up","Ports":[`)
			k := 0
			for b.Len()+60 < dockerBody {
				if k > 0 {
					b.WriteByte(',')
				}
				p := 1 + (2*k)%65534
				switch shape {
				case "apart":
					fmt.Fprintf(&b, `{"PrivatePort":%d,"Type":"tcp"}`, p)
				case "published apart":
					fmt.Fprintf(&b, `{"IP":"::","PrivatePort":%d,"PublicPort":%d,"Type":"udp"}`, p, 65535-p)
				default:
					fmt.Fprintf(&b, `{"PrivatePort":%d,"Type":"%s"}`, 1+k%65535, []string{"tcp", "udp", "sctp"}[(k/65535)%3])
				}
				k++
			}
			b.WriteString(`]}]`)
			var items []obj
			if e := decode([]byte(b.String()), &items); e != nil {
				t.Fatal(e)
			}
			runtime.GC()
			var out obj
			// Eight bytes an entry, and a row's share of labels.
			if n := allocated(func() { out = request{}.psListing(items) }); n > uint64(8*k)+512<<10 {
				t.Fatalf("%d entries: %d KiB allocated", k, n>>10)
			}
			row := out["containers"].([]obj)[0]
			labels := len(row["ports"].([]string))
			if size := len(raw(row["ports"])) + 1 - 2; size > psRowPorts || out["truncated"] != false {
				t.Fatalf("%d labels in %d bytes, truncated %v", labels, size, out["truncated"])
			}
			// Beyond building its labels, the listing allocates nothing for
			// each label: pricing one by encoding it took two allocations.
			ranges, _ := publishedPorts(items[0]["Ports"])
			var sink string
			build := testing.AllocsPerRun(1, func() {
				for _, p := range ranges[:min(labels+1, len(ranges))] {
					sink = p.label()
				}
			})
			listing := testing.AllocsPerRun(1, func() { request{}.psListing(items) })
			if listing-build > float64(labels)/2+100 {
				t.Fatalf("%d labels: %v allocations, %v of them to build the labels (%s)", labels, listing, build, sink)
			}
		})
	}
	// The entries are read twice rather than held in a list sized to every
	// element, and reading one allocates nothing: elements not in Docker's
	// form take no room.
	valid := []any{obj{"PrivatePort": json.Number("80"), "PublicPort": json.Number("8080"), "Type": "tcp"}, obj{"PrivatePort": json.Number("53"), "Type": "udp"}}
	for _, tc := range []struct {
		name    string
		entries []any
		held    int // entries in Docker's form
		ranges  int
	}{
		{"empty objects", slices.Repeat([]any{obj{}}, 200000), 0, 0},
		{"zeros", slices.Repeat([]any{json.Number("0")}, 200000), 0, 0},
		{"port numbers of 1.5", slices.Repeat([]any{obj{"PrivatePort": json.Number("1.5"), "Type": "tcp"}}, 200000), 0, 0},
		{"two entries, then zeros", slices.Concat(valid, slices.Repeat([]any{json.Number("0")}, 200000)), 2, 2},
		{"one entry many times", slices.Repeat(valid[:1], 200000), 200000, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ranges []psPort
			if n := allocated(func() { ranges, _ = publishedPorts(tc.entries) }); len(ranges) != tc.ranges || n > uint64(8*tc.held)+64<<10 {
				t.Fatalf("%d ranges, %d bytes allocated for %d entries", len(ranges), n, tc.held)
			}
		})
	}
}

// Port entries Docker does not write are left out of ssh_docker_ps, and the
// listing says so; elements that are not objects are skipped, as everywhere.
func TestDockerPSTakesPortsInDockersFormOnly(t *testing.T) {
	odd := []any{
		obj{"PrivatePort": "81", "Type": "tcp"},
		obj{"PrivatePort": 65536, "Type": "tcp"},
		obj{"PrivatePort": 65536, "PublicPort": 8080, "Type": "tcp"},
		obj{"PrivatePort": 123456, "Type": "tcp"},
		obj{"PrivatePort": 0, "Type": "tcp"},
		obj{"PrivatePort": -1, "Type": "tcp"},
		obj{"PrivatePort": 1.5, "Type": "tcp"},
		obj{"PrivatePort": json.Number("8e1"), "Type": "tcp"},
		// 2^64 + 80, which wraps around to 80 when read into an int.
		obj{"PrivatePort": json.Number("18446744073709551696"), "Type": "tcp"},
		obj{"PrivatePort": 82, "Type": "http"},
		obj{"PrivatePort": 83, "Type": "TCP"},
		obj{"PrivatePort": 84},
		obj{"PrivatePort": 85, "PublicPort": "8085", "Type": "tcp"},
		obj{"PrivatePort": 86, "PublicPort": 65536, "Type": "tcp"},
		obj{"PrivatePort": 87, "PublicPort": 1.5, "Type": "tcp"},
		obj{"PrivatePort": 88, "PublicPort": json.Number("8e1"), "Type": "tcp"},
		obj{},
	}
	valid := []any{obj{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}, obj{"PrivatePort": 10000, "Type": "udp"}}
	for _, tc := range []struct {
		name  string
		ports []any
		note  bool
	}{
		{"entries not in Docker's form", slices.Concat(valid, odd), true},
		{"elements that are not objects", slices.Concat([]any{0, "x", nil, []any{}}, valid), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The entries are a first container's; the one after it is Docker's.
			out := listed(t, []obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Image": "nginx", "State": "running", "Status": "Up", "Ports": tc.ports}, {"Id": strings.Repeat("b", 64), "Names": []string{"/db"}, "Image": "postgres", "State": "running", "Status": "Up", "Ports": dualStack(5432, 0, "tcp")}}, gpp.Limits{})
			if got := portsOf(out); len(got) != 2 || !slices.Equal(got[0], []string{"8080->80/tcp", "10000/udp"}) || !slices.Equal(got[1], []string{"5432/tcp"}) || out["truncated"] != false {
				t.Fatalf("ports %v, truncated %v", got, out["truncated"])
			}
			if note := string(raw(out["notes"])) == string(raw([]string{oddPSPorts})); note != tc.note || !tc.note && out["notes"] != nil {
				t.Fatalf("notes %v", out["notes"])
			}
		})
	}
	t.Run("an over-long number is turned down unread", func(t *testing.T) {
		long := json.Number(strings.Repeat("9", 1<<20))
		var ok bool
		if n := allocated(func() { _, ok = portNumber(long) }); ok || n > 64<<10 {
			t.Fatalf("a number of 1 MiB: taken %v, %d bytes allocated", ok, n)
		}
		if _, ok := portNumber(json.Number("")); ok {
			t.Fatal("an empty number is taken")
		}
	})
}

// oddPorts is the note of an inspect result that left out port entries.
const oddPorts = "Port entries whose container port or host is not in the form Docker writes were left out."

// Every binding of a port repeats the port's name, so one name of 64 KiB
// bound 1000 times came back as 64 MB. Only names and hosts in the form
// Docker writes are taken; the others are left out, and the result says so.
func TestDockerInspectTakesPortsInDockersFormOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, name := range []string{strings.Repeat("a", 64<<10), strings.Repeat("<", 8<<10)} {
		hosts := make([]any, 1000)
		for i := range hosts {
			hosts[i] = obj{}
		}
		answer := raw(obj{"Id": strings.Repeat("a", 64), "Name": "/test", "Config": obj{"Tty": false}, "State": obj{"Running": true}, "NetworkSettings": obj{"Ports": obj{name: hosts}}})
		f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
		masked := 0
		mask := f.session.Mask
		f.session.Mask = func(ctx context.Context, b json.RawMessage) (json.RawMessage, error) {
			masked += len(b)
			return mask(ctx, b)
		}
		v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: inspectTool, Arguments: raw(obj{"container": "test"})})
		var out obj
		if e != nil || decode(v.StructuredContent, &out) != nil {
			t.Fatal(e)
		}
		if masked > 4<<10 || len(list(out["ports"])) != 0 || string(raw(out["notes"])) != string(raw([]string{oddPorts})) || v.Truncated {
			t.Fatalf("a name of %d bytes bound 1000 times: %d bytes to mask, truncated %v: %.300s", len(name), masked, v.Truncated, v.StructuredContent)
		}
	}
	// The longest host address taken, 64 bytes, written out so that a change shows here.
	ip := "fe80::1%" + strings.Repeat("e", 64-8)
	for _, tc := range []struct {
		name     string
		bindings obj
		want     string
		odd      bool
	}{
		{"names and hosts in Docker's form, the longest included", obj{
			"80/tcp":        []any{obj{"HostIp": "0.0.0.0", "HostPort": "8080"}},
			"8000-8010/tcp": nil,
			"5060/sctp":     []any{},
			"65535/udp":     []any{obj{"HostIp": ip, "HostPort": "65535-65535"}},
		}, `[{"container":"5060/sctp","host":null},{"container":"65535/udp","host":"[` + ip + `]:65535-65535"},{"container":"80/tcp","host":"0.0.0.0:8080"},{"container":"8000-8010/tcp","host":null}]`, false},
		{"names not in Docker's form", obj{
			"80/tcp": nil, "80": nil, "80/TCP": nil, "http/tcp": nil, "123456/tcp": nil, "80/tcp\n": nil, "80/tcp/udp": nil, "-80/tcp": nil, "80-/tcp": nil, "/tcp": nil, "80-123456/udp": nil, "80/http": nil,
		}, `[{"container":"80/tcp","host":null}]`, true},
		{"a host address one byte too long", obj{
			"80/tcp": []any{obj{"HostIp": ip + "e", "HostPort": "80"}},
		}, `[]`, true},
		{"a host port one byte too long", obj{
			"80/tcp": []any{obj{"HostIp": "::", "HostPort": "65535-655350"}, obj{"HostIp": "::", "HostPort": "80"}},
		}, `[{"container":"80/tcp","host":"[::]:80"}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := inspected(t, decoded(t, raw(obj{"Id": strings.Repeat("a", 64), "NetworkSettings": obj{"Ports": tc.bindings}})))
			if got := string(raw(v["ports"])); got != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
			if _, cut := v["truncated"]; cut || tc.odd != (string(raw(v["notes"])) == string(raw([]string{oddPorts}))) || !tc.odd && v["notes"] != nil {
				t.Fatalf("truncated %v, notes %v", v["truncated"], v["notes"])
			}
		})
	}
}

// Everything built from one inspect answer shares a budget of 1 MiB of JSON:
// a list that would pass it is cut there, the lists after it get nothing
// more, and the result says size_limit. The answer's own price can't bound
// this: an entry may be several times the size of what it is built from, as
// a string of < is in JSON.
func TestDockerInspectKeepsToItsByteBudget(t *testing.T) {
	const budget = 1 << 20 // written out, so that a change shows here
	answer := func(fields obj) obj {
		c := obj{"Id": strings.Repeat("a", 64), "Name": "/test", "State": obj{"Status": "running"}}
		maps.Copy(c, fields)
		return inspected(t, decoded(t, raw(c)))
	}
	// filler is 1000 environment variables whose names take all but 25576
	// bytes of the budget.
	filler := make([]any, 1000)
	for i := range filler {
		filler[i] = fmt.Sprintf("V%04d%s=value", i, strings.Repeat("x", 1015))
	}
	within := func(t *testing.T, v obj) {
		t.Helper()
		if n := len(raw(v)); n > budget+1024 {
			t.Fatalf("%d bytes of result", n)
		}
	}
	t.Run("an entry that takes the whole budget fits, one byte more does not", func(t *testing.T) {
		v := answer(obj{"Config": obj{"Env": []any{strings.Repeat("A", budget-3)}}})
		if len(list(v["environment"])) != 1 || v["truncated"] != nil {
			t.Fatalf("an entry of the whole budget: %d names, truncated %v", len(list(v["environment"])), v["truncated"])
		}
		v = answer(obj{"Config": obj{"Env": []any{strings.Repeat("A", budget-2)}}})
		if len(list(v["environment"])) != 0 || v["truncated"] != true || v["truncatedReason"] != "size_limit" {
			t.Fatalf("an entry one byte over: %d names, truncated %v %v", len(list(v["environment"])), v["truncated"], v["truncatedReason"])
		}
	})
	t.Run("JSON's own escapes count", func(t *testing.T) {
		env := make([]any, 1000)
		for i := range env {
			env[i] = strings.Repeat("<", 1000)
		}
		v := answer(obj{"Config": obj{"Env": env}})
		if n := len(list(v["environment"])); n == 0 || n >= 1000 || v["truncatedReason"] != "size_limit" {
			t.Fatalf("names of <: %d kept, %v", n, v["truncatedReason"])
		}
		within(t, v)
	})
	labels, args, mounts, networks, ports, unbound, checks := obj{}, []any{}, []any{}, obj{}, obj{}, obj{}, []any{}
	for i := range 100 {
		labels[fmt.Sprintf("label%03d", i)] = strings.Repeat("v", 1000)
		args = append(args, strings.Repeat("w", 1000))
		mounts = append(mounts, obj{"Type": "bind", "Source": fmt.Sprintf("/srv/%03d/%s", i, strings.Repeat("s", 1000)), "Destination": "/data", "RW": true})
		networks[fmt.Sprintf("net%03d%s", i, strings.Repeat("n", 1000))] = obj{"IPAddress": "10.0.0.2", "Gateway": "10.0.0.1"}
	}
	for i := range 1000 {
		ports[fmt.Sprintf("%d/tcp", 10000+i)] = []any{obj{"HostIp": "2001:db8::1", "HostPort": "65535"}}
		unbound[fmt.Sprintf("%d/tcp", 10000+i)] = nil
	}
	for range 50 {
		checks = append(checks, obj{"Start": "s", "End": "e", "ExitCode": 0, "Output": strings.Repeat("o", 1000)})
	}
	for _, tc := range []struct {
		name   string
		fields obj
		sent   int
		count  func(obj) int
	}{
		{"labels", obj{"Config": obj{"Env": filler, "Labels": labels}}, len(labels), func(v obj) int { return len(labelsOf(v)) }},
		{"command arguments", obj{"Config": obj{"Env": filler}, "Args": args}, len(args), func(v obj) int { return len(list(object(v["command"])["args"])) }},
		{"mounts", obj{"Config": obj{"Env": filler}, "Mounts": mounts}, len(mounts), func(v obj) int { return len(list(v["mounts"])) }},
		{"networks", obj{"Config": obj{"Env": filler}, "NetworkSettings": obj{"Networks": networks}}, len(networks), func(v obj) int { return len(list(v["networks"])) }},
		{"port bindings", obj{"Config": obj{"Env": filler}, "NetworkSettings": obj{"Ports": ports}}, len(ports), func(v obj) int { return len(list(v["ports"])) }},
		{"ports without bindings", obj{"Config": obj{"Env": filler}, "NetworkSettings": obj{"Ports": unbound}}, len(unbound), func(v obj) int { return len(list(v["ports"])) }},
		{"health checks", obj{"Config": obj{"Env": filler}, "State": obj{"Health": obj{"Status": "healthy", "Log": checks}}}, len(checks), func(v obj) int { return len(list(object(object(v["state"])["health"])["checks"])) }},
	} {
		t.Run(tc.name+" are cut where the budget runs out", func(t *testing.T) {
			v := answer(tc.fields)
			if n := tc.count(v); n == 0 || n >= tc.sent || len(list(v["environment"])) != len(filler) || v["truncated"] != true || v["truncatedReason"] != "size_limit" {
				t.Fatalf("%d of %d kept after %d names, truncated %v %v", n, tc.sent, len(list(v["environment"])), v["truncated"], v["truncatedReason"])
			}
			within(t, v)
		})
	}
	t.Run("environment variables are cut where the budget runs out", func(t *testing.T) {
		env := make([]any, 1000)
		for i := range env {
			env[i] = fmt.Sprintf("V%04d%s", i, strings.Repeat("x", 2000))
		}
		v := answer(obj{"Config": obj{"Env": env}})
		if n := len(list(v["environment"])); n == 0 || n >= 1000 || v["truncatedReason"] != "size_limit" {
			t.Fatalf("%d names kept, %v", n, v["truncatedReason"])
		}
		within(t, v)
	})
	t.Run("once an entry does not fit, nothing after it is added", func(t *testing.T) {
		v := answer(obj{"Config": obj{"Env": filler, "Labels": obj{"a": strings.Repeat("v", 30000), "b": "v"}}, "Mounts": []any{obj{"Type": "volume", "Source": "s", "Destination": "d", "RW": true}}})
		if len(labelsOf(v)) != 0 || len(list(v["mounts"])) != 0 || v["truncatedReason"] != "size_limit" {
			t.Fatalf("labels %v, mounts %v, %v", labelsOf(v), v["mounts"], v["truncatedReason"])
		}
	})
	t.Run("the first cut gives the reason", func(t *testing.T) {
		env := append(slices.Clone(filler), "ONE_TOO_MANY=1")
		v := answer(obj{"Config": obj{"Env": env, "Labels": labels}})
		if n := len(labelsOf(v)); len(list(v["environment"])) != 1000 || n == 0 || n >= len(labels) || v["truncatedReason"] != "row_limit" {
			t.Fatalf("%d names, %d labels, %v", len(list(v["environment"])), n, v["truncatedReason"])
		}
	})
}

// The rows of ssh_docker_ps share a budget of 1 MiB of JSON too, and total
// still counts every container that matched.
func TestDockerPSKeepsToItsByteBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	container := func(i int, name string) obj {
		return obj{"Id": fmt.Sprintf("%064x", i+1), "Names": []string{"/" + name}, "Image": "nginx", "State": "running", "Status": "Up 1 hour", "Ports": []any{}}
	}
	long := []obj{}
	for i := range 1000 {
		long = append(long, container(i, fmt.Sprintf("c%04d%s", i, strings.Repeat("n", 2000))))
	}
	for _, tc := range []struct {
		name       string
		containers []obj
		limits     gpp.Limits
		rows       func(int) bool
		reason     string
	}{
		{"1000 rows of 2 KiB", long, gpp.Limits{}, func(n int) bool { return n > 0 && n < 1000 }, "size_limit"},
		{"a row over the budget, then small ones", []obj{container(0, strings.Repeat("n", 1<<20)), container(1, "web"), container(2, "db")}, gpp.Limits{}, func(n int) bool { return n == 0 }, "size_limit"},
		{"the call's row limit", []obj{container(0, "a"), container(1, "b"), container(2, "c")}, gpp.Limits{MaxRows: 2}, func(n int) bool { return n == 2 }, "row_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := raw(tc.containers)
			f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{}), Limits: tc.limits})
			var out obj
			if e != nil || decode(v.StructuredContent, &out) != nil {
				t.Fatal(e)
			}
			n := len(list(out["containers"]))
			if !tc.rows(n) || fmt.Sprint(out["total"]) != fmt.Sprint(len(tc.containers)) || !v.Truncated || v.TruncatedReason != tc.reason || out["truncatedReason"] != tc.reason || len(v.StructuredContent) > 1<<20+1024 {
				t.Fatalf("%d rows of %v, truncated %v %q, %d bytes", n, out["total"], v.Truncated, v.TruncatedReason, len(v.StructuredContent))
			}
		})
	}
}

// allocated is how many bytes f allocated.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// randomJSON is a JSON document of strings with escapes and broken UTF-8,
// numbers, literals, arrays and objects.
func randomJSON(r *rand.Rand, depth int) string {
	pieces := []string{"a", "<", ">", "&", `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u0001`, `\u001f`, `\u007f`, `\u2028`, `\u2029`, "é", "日", "😀", `\ud800`, "\xff", "\xf0\x9f\x98", " ", "/"}
	str := func() string {
		var b strings.Builder
		b.WriteByte('"')
		for range r.IntN(6) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		b.WriteByte('"')
		return b.String()
	}
	k := r.IntN(10)
	switch {
	case depth > 3 || k < 2:
		return []string{"null", "true", "false", "0", "-1", "12", "1.5", "-2e10", "123456789012345678901234567890", "1E-7"}[r.IntN(10)]
	case k < 5:
		return str()
	case k < 7:
		items := []string{}
		for range r.IntN(5) {
			items = append(items, randomJSON(r, depth+1))
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	members := []string{}
	for range r.IntN(5) {
		members = append(members, str()+":"+randomJSON(r, depth+1))
	}
	return "{" + strings.Join(members, ",") + "}"
}

// jsonFloor never passes the size of a value as JSON, is that size for a value
// with nothing to escape, and gives the same answer as the full floor to
// whether a value passes a limit, while stopping soon after it.
func TestJSONFloor(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		doc := randomJSON(r, 0)
		var v any
		if e := decode([]byte(doc), &v); e != nil {
			t.Fatalf("%q: %v", doc, e)
		}
		size, full := len(raw(v)), jsonFloor(v, math.MaxInt)
		if full > size {
			t.Fatalf("case %d %q: floor %d, JSON %d bytes", i, doc, full, size)
		}
		for _, limit := range []int{0, 1, full - 1, full, full + 1, r.IntN(full + 1)} {
			if got := jsonFloor(v, limit); full > limit && got <= limit || full <= limit && got != full {
				t.Fatalf("case %d %q, limit %d: %d, full floor %d", i, doc, limit, got, full)
			}
		}
	}
	plain := obj{"s": "text", "n": json.Number("-12.5e3"), "none": nil, "yes": true, "i": 7, "names": []string{"a", "bc"}, "empty": []string{}, "rows": []obj{{"k": "v"}, {}}, "any": []any{"x", json.Number("1"), nil, obj{"deep": []any{}}}}
	if floor, size := jsonFloor(plain, math.MaxInt), len(raw(plain)); floor != size {
		t.Fatalf("nothing to escape: floor %d, JSON %d bytes", floor, size)
	}
	// Each kind of byte JSON writes longer, priced as raw writes it.
	for _, s := range []string{"", "<", ">", "&", `"`, `\`, "\b", "\f", "\n", "\r", "\t", "\x00", "\x01", "\x1f", "\x7f", "/", "\u2028", "\u2029", "\xff", "\xf0\x9f\x98", "\xed\xa0\x80", "\uFFFD", "é", "日", "😀"} {
		if floor, size := jsonString(s, math.MaxInt), len(raw(s)); floor != size {
			t.Errorf("%q: floor %d, JSON %d bytes", s, floor, size)
		}
		if floor, size := jsonFloor(obj{s: []string{s}}, math.MaxInt), len(raw(obj{s: []string{s}})); floor != size {
			t.Errorf("%q as a name and in a list: floor %d, JSON %d bytes", s, floor, size)
		}
	}
	for i := range 20000 {
		b := make([]byte, r.IntN(16))
		for j := range b {
			b[j] = byte(r.IntN(256))
		}
		s := string(b)
		size, full := len(raw(s)), jsonString(s, math.MaxInt)
		if full > size {
			t.Fatalf("case %d %q: floor %d, JSON %d bytes", i, s, full, size)
		}
		for _, limit := range []int{full - 1, r.IntN(full + 1)} {
			if got := jsonString(s, limit); full > limit && got <= limit || full <= limit && got != full {
				t.Fatalf("case %d %q, limit %d: %d, full floor %d", i, s, limit, got, full)
			}
		}
	}
	if got := jsonString(strings.Repeat("x", 100000), 1000); got > 1006 {
		t.Fatalf("a string of 100000 bytes at a limit of 1000: %d", got)
	}
	// Built values with more to write than their floor: false, numbers of
	// several digits, nil lists.
	built := obj{"no": false, "count": 12345, "list": []string(nil), "rows": []obj(nil), "health": obj(nil)}
	if floor, size := jsonFloor(built, math.MaxInt), len(raw(built)); floor > size {
		t.Fatalf("built values: floor %d, JSON %d bytes", floor, size)
	}
	long := strings.Repeat("x", 500)
	keyed := obj{}
	for i := range 100 {
		keyed[fmt.Sprint(i)] = long
	}
	for name, v := range map[string]any{"strings": slices.Repeat([]string{long}, 100), "values": slices.Repeat([]any{long}, 100), "objects": slices.Repeat([]obj{{"v": long}}, 100), "members": keyed} {
		// It stops one step of a string past the limit: six bytes at most.
		if got, full := jsonFloor(v, 1000), jsonFloor(v, math.MaxInt); got <= 1000 || got > 1006 || full < 50000 {
			t.Errorf("%s: %d at a limit of 1000, %d in full", name, got, full)
		}
	}
}

// A rejected entry used to be encoded first: one of 4 MiB of < cost about
// 150 MiB, since JSON writes 24 MiB for it. An entry whose floor is over what
// is left is now turned down unencoded.
func TestDockerBudgetTurnsDownLongEntriesUnencoded(t *testing.T) {
	long := strings.Repeat("<", 4<<20)
	t.Run("an entry", func(t *testing.T) {
		l := limited{left: 1 << 20}
		var ok bool
		if n := allocated(func() { ok = l.fits("name", long) }); ok || l.left != 0 || l.reason != "size_limit" || n > 64<<10 {
			t.Fatalf("fits %v, %d left, %q, %d bytes allocated", ok, l.left, l.reason, n)
		}
	})
	t.Run("an entry shorter than the bytes left that its escapes make longer", func(t *testing.T) {
		// 512 KiB of < are 3 MiB of JSON.
		l := limited{left: 1 << 20}
		var ok bool
		if n := allocated(func() { ok = l.fits(long[:512<<10]) }); ok || l.left != 0 || n > 64<<10 {
			t.Fatalf("fits %v, %d left, %d bytes allocated", ok, l.left, n)
		}
	})
	t.Run("an entry whose floor fits is measured", func(t *testing.T) {
		// false takes five bytes and its floor four: 19 of them take 115
		// bytes, and 97 with the separator are their floor.
		l := limited{left: 100}
		if l.take(slices.Repeat([]any{false}, 19)) || l.left != 0 {
			t.Fatalf("19 false: %d left", l.left)
		}
		l = limited{left: 6}
		if !l.take(false) || l.left != 0 {
			t.Fatalf("false and a separator in 6 bytes: %d left", l.left)
		}
	})
	t.Run("a label of an inspect answer", func(t *testing.T) {
		c := decoded(t, raw(obj{"Id": strings.Repeat("a", 64), "Name": "/test", "Config": obj{"Labels": obj{"a": long}}}))
		var out obj
		if n := allocated(func() { out = dockerInspect(c) }); len(out["labels"].(obj)) != 0 || out["truncatedReason"] != "size_limit" || n > 256<<10 {
			t.Fatalf("labels %d, %v, %d bytes allocated", len(out["labels"].(obj)), out["truncatedReason"], n)
		}
	})
	t.Run("a row of a listing", func(t *testing.T) {
		var items []obj
		if e := decode(raw([]obj{{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Image": long, "State": "running"}}), &items); e != nil {
			t.Fatal(e)
		}
		var out obj
		if n := allocated(func() { out = request{}.psListing(items) }); len(out["containers"].([]obj)) != 0 || out["total"] != 1 || out["truncatedReason"] != "size_limit" || n > 256<<10 {
			t.Fatalf("rows %d of %v, %v, %d bytes allocated", len(out["containers"].([]obj)), out["total"], out["truncatedReason"], n)
		}
	})
	t.Run("a log line", func(t *testing.T) {
		b := []byte(long)
		var entries []obj
		var cut bool
		var e error
		// The line is read once, as a string.
		if n := allocated(func() { entries, cut, e = logEntries(b, true, false, 10, 1<<20) }); e != nil || len(entries) != 0 || !cut || n > 16<<20 {
			t.Fatalf("%d entries, cut %v, %v, %d MiB allocated", len(entries), cut, e, n>>20)
		}
	})
}

// A result keeps to 1.25 MiB of JSON. The lists keep to the byte budget, so
// only values copied once, which Docker writes short, can pass it: the
// answer is refused with an error that says why, before anything is masked
// and, when the floor already passes the bound, before anything is encoded.
func TestDockerResultsKeepToTheirBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	const bound = 1<<20 + 256<<10 // written out, so that a change shows here
	t.Run("a result of the bound is returned, one byte more is refused", func(t *testing.T) {
		pad := bound - len(`{"v":""}`)
		if b, e := built(obj{"v": strings.Repeat("a", pad)}); e != nil || len(b) != bound {
			t.Fatalf("%d bytes: %v", len(b), e)
		}
		if _, e := built(obj{"v": strings.Repeat("a", pad+1)}); e != tooLarge {
			t.Fatalf("one byte over: %v", e)
		}
	})
	t.Run("JSON's own escapes count", func(t *testing.T) {
		// 300 KiB of < are 1.8 MiB of JSON, and turned down unencoded.
		v := obj{"v": strings.Repeat("<", 300<<10)}
		var e error
		if n := allocated(func() { _, e = built(v) }); e != tooLarge || n > 64<<10 {
			t.Fatalf("escapes: %v, %d bytes allocated", e, n)
		}
	})
	t.Run("a result whose floor is within the bound is measured", func(t *testing.T) {
		// false takes five bytes and its floor four.
		v := obj{"v": slices.Repeat([]any{false}, bound/11*2)}
		if jsonFloor(v, math.MaxInt) > bound || len(raw(v)) <= bound {
			t.Fatalf("floor %d, JSON %d bytes", jsonFloor(v, math.MaxInt), len(raw(v)))
		}
		if _, e := built(v); e != tooLarge {
			t.Fatalf("JSON over the bound: %v", e)
		}
	})
	id := strings.Repeat("a", 64)
	fill := func(prefix, suffix string) []byte {
		return []byte(prefix + strings.Repeat("<", dockerBody-len(prefix)-len(suffix)) + suffix)
	}
	for _, tc := range []struct {
		name, tool string
		args       obj
		body       []byte
	}{
		{"an inspect answer's creation time", inspectTool, obj{"container": "test"}, fill(`{"Id":"`+id+`","Name":"/test","State":{"Running":true},"Created":"`, `"}`)},
		{"an inspect answer's error", inspectTool, obj{"container": "test"}, fill(`{"Id":"`+id+`","Name":"/test","State":{"Running":true,"Error":"`, `"}}`)},
		{"an inspect answer's image", inspectTool, obj{"container": "test"}, fill(`{"Id":"`+id+`","Name":"/test","State":{"Running":true},"Config":{"Image":"`, `"}}`)},
		{"the name of a container inspected by an ID prefix", inspectTool, obj{"container": "aaaaaaaaaaaa"}, fill(`{"Id":"`+id+`","State":{"Running":true},"Name":"`, `"}`)},
		{"the name of a container whose logs are read by an ID prefix", logsTool, obj{"container": "aaaaaaaaaaaa"}, fill(`{"Id":"`+id+`","Config":{"Tty":true},"State":{"Running":true},"Name":"`, `"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := dockerAnswers(t, func(req *http.Request, ch crypto.Channel) {
				if strings.HasSuffix(req.URL.Path, "/logs") {
					writeBody(ch, []byte("hello\n"))
					return
				}
				writeBody(ch, tc.body)
			})
			masked := false
			f.session.Mask = func(_ context.Context, b json.RawMessage) (json.RawMessage, error) {
				masked = true
				return b, nil
			}
			var e error
			// Reading and decoding the answer take about 26 MiB; encoding it
			// took about 150 MiB more, and the frame then refused it.
			n := allocated(func() {
				_, e = Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: tc.tool, Arguments: raw(tc.args)})
			})
			if e != tooLarge || masked || n > 64<<20 {
				t.Fatalf("%v, masked %v, %d MiB allocated", e, masked, n>>20)
			}
		})
	}
	t.Run("long values beside lists cut by the budget are returned", func(t *testing.T) {
		// 1000 environment variables whose names take all but 25576 bytes of
		// the budget, and a label that does not fit after them.
		env := make([]any, 1000)
		for i := range env {
			env[i] = fmt.Sprintf("V%04d%s=value", i, strings.Repeat("x", 1015))
		}
		reason := strings.Repeat(`OCI runtime exec failed: exec: "app": <nil> & no such file; `, 64<<10/60)
		answer := raw(obj{"Id": id, "Name": "/app", "Path": "/" + strings.Repeat("p", 4095), "Config": obj{"Env": env, "Labels": obj{"big": strings.Repeat("v", 30000)}, "Image": "registry.example.com/" + strings.Repeat("i", 4000), "WorkingDir": "/" + strings.Repeat("w", 4095), "User": "app"}, "State": obj{"Status": "exited", "Error": reason}})
		f := dockerAnswers(t, func(_ *http.Request, ch crypto.Channel) { writeBody(ch, answer) })
		v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: inspectTool, Arguments: raw(obj{"container": "app"})})
		var out obj
		if e != nil || decode(v.StructuredContent, &out) != nil {
			t.Fatal(e)
		}
		if text(object(out["state"])["error"]) != reason || len(list(out["environment"])) != len(env) || len(labelsOf(out)) != 0 || v.TruncatedReason != "size_limit" || len(v.StructuredContent) <= 1<<20 {
			t.Fatalf("error kept %v, %d names, %d labels, %q, %d bytes", text(object(out["state"])["error"]) == reason, len(list(out["environment"])), len(labelsOf(out)), v.TruncatedReason, len(v.StructuredContent))
		}
	})
}

// An action's card shows the container's name and state within 256 KiB of
// JSON. A result Docker describes at length after the action names the
// action as answered, so that it is not taken for a failure and repeated.
func TestDockerActionKeepsToTheBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	const fields = 256 << 10 // written out, so that a change shows here
	id := strings.Repeat("a", 64)
	var restarts atomic.Int32
	var name atomic.Pointer[string]
	f := dockerAnswers(t, func(req *http.Request, ch crypto.Channel) {
		if req.Method == "POST" && req.URL.Path == "/containers/"+id+"/restart" {
			restarts.Add(1)
			io.WriteString(ch, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
			return
		}
		writeBody(ch, raw(obj{"Id": id, "Name": "/" + *name.Load(), "State": obj{"Status": "running"}}))
	})
	// An ID prefix names the container, so that Docker's name may be any.
	args := raw(obj{"container": "aaaaaaaaaaaa", "action": "restart"})
	prepare := func(n string) (gpp.PreparedAction, error) {
		name.Store(&n)
		return Drivers()["ssh"].Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: actionTool, Arguments: args}})
	}
	// The name and the state "running" with their quotes and separators.
	whole := strings.Repeat("n", fields-len(`"running"`)-1-len(`""`)-1)
	if prep, e := prepare(whole); e != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview.Fields[0].Value != whole {
		t.Fatalf("a name that fills the card: %v %v", e, prep.Outcome)
	}
	if _, e := prepare(whole + "n"); e != tooLarge {
		t.Fatalf("one byte more: %v", e)
	}
	if _, e := prepare(strings.Repeat("<", 64<<10)); e != tooLarge {
		t.Fatalf("64 KiB of <, 384 KiB of JSON: %v", e)
	}
	prep, e := prepare("web")
	if e != nil || prep.Outcome != gpp.PreparedApproval {
		t.Fatal(e)
	}
	long := strings.Repeat("n", 1<<20+256<<10)
	name.Store(&long)
	_, e = Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: actionTool, Arguments: args, Approved: true, ApprovalID: "approved", ApprovedPayload: prep.Preview.Payload, PreparedState: prep.PreparedState})
	if e != actionTooLarge || restarts.Load() != 1 {
		t.Fatalf("%v, %d restarts", e, restarts.Load())
	}
}

// A host that answers with millions of empty log lines gets the last tail of
// them, as a host that sends only those does; the others are read and dropped.
func TestDockerLogsOfMillionsOfLinesHoldOnlyTheLast(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tty := obj{"Id": strings.Repeat("a", 64), "Name": "/test", "Config": obj{"Tty": true}, "State": obj{"Running": true}}
	frames := bytes.Repeat([]byte{1, 0, 0, 0, 0, 0, 0, 0}, (4<<20-16)/8)
	for _, tc := range []struct {
		name      string
		container obj
		body      []byte
	}{
		{"a TTY answer of 4 MiB of line breaks", tty, bytes.Repeat([]byte("\n"), 4<<20-16)},
		{"an answer of 4 MiB of empty frames", testContainer, frames},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := dockerAnswers(t, func(req *http.Request, ch crypto.Channel) {
				if strings.HasSuffix(req.URL.Path, "/logs") {
					fmt.Fprintf(ch, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(tc.body))
					ch.Write(tc.body)
					return
				}
				writeBody(ch, raw(tc.container))
			})
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logsTool, Arguments: raw(obj{"container": "test", "tail": 10})})
			runtime.ReadMemStats(&after)
			var out obj
			if e != nil || decode(v.StructuredContent, &out) != nil {
				t.Fatal(e)
			}
			entries := list(out["entries"])
			if len(entries) != 10 || !v.Truncated || v.TruncatedReason != "output_limit" || string(raw(entries[9])) != `{"stream":"stdout","text":""}` {
				t.Fatalf("%d entries, truncated %v %q: %.300s", len(entries), v.Truncated, v.TruncatedReason, v.StructuredContent)
			}
			// The answer crosses the SSH channel and is read once. An entry
			// for every line took about 1.5 GiB for the line breaks and 200
			// MiB for the frames.
			if grew := after.TotalAlloc - before.TotalAlloc; grew > 96<<20 {
				t.Fatalf("the call allocated %d MiB", grew>>20)
			}
		})
	}
}

// everyLine reads a log answer as the worker did before it held only the last
// lines: every line became an entry, then the newest that fit were kept.
// logEntries must give what it gave.
func everyLine(b []byte, tty, timestamps bool, tail int, budget int64) ([]obj, bool, error) {
	entries := []obj{}
	for len(b) > 0 {
		stream := "stdout"
		payload := b
		if !tty {
			if len(b) < 8 {
				return nil, false, refused
			}
			n := int(binary.BigEndian.Uint32(b[4:8]))
			if n > len(b)-8 {
				return nil, false, refused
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
			if timestamps {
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
	return entries[start:], start > 0, nil
}

// logEntries gives what everyLine gave for random answers of both kinds,
// malformed ones included.
func TestLogEntriesKeepWhatEveryLineKept(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	pieces := []string{"a", "b c", " ", "\n", "\n", "\n\n", "\r\n", "<&>", "é", "\x01", "\u2028", "\t", "2026-12-19T10:00:00.000000000Z "}
	text := func(n int) []byte {
		var b []byte
		for range n {
			b = append(b, pieces[r.IntN(len(pieces))]...)
		}
		return b
	}
	for i := range 20000 {
		tty := r.IntN(3) == 0
		var b []byte
		if tty {
			b = text(r.IntN(16))
		} else {
			for range r.IntN(8) {
				p := text(r.IntN(6))
				head := make([]byte, 8)
				head[0] = byte(r.IntN(4))
				binary.BigEndian.PutUint32(head[4:], uint32(len(p)))
				b = append(append(b, head...), p...)
			}
			switch r.IntN(12) {
			case 0:
				b = append(b, 1, 0, 0) // a frame header cut short
			case 1:
				b = append(b, 2, 0, 0, 0, 0, 0, 0, 9, 'x') // a frame longer than the answer
			case 2:
				b = append(b, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
			}
		}
		tail, budget, stamps := 1+r.IntN(12), int64(r.IntN(500)), r.IntN(2) == 0
		if r.IntN(4) == 0 {
			budget = 1 << 20
		}
		got, cut, e := logEntries(b, tty, stamps, tail, budget)
		want, wantCut, wantErr := everyLine(b, tty, stamps, tail, budget)
		if e != wantErr || cut != wantCut || string(raw(got)) != string(raw(want)) {
			t.Fatalf("case %d (tty %v, tail %d, budget %d, timestamps %v) %q:\ngot  %s %v %v\nwant %s %v %v", i, tty, tail, budget, stamps, b, raw(got), cut, e, raw(want), wantCut, wantErr)
		}
	}
}

// Many short lines cost about a hundred allocations for their last ten, not
// several for every line.
func TestLogEntriesHoldOnlyTheLastLines(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tty    bool
		body   []byte
		stream string
	}{
		{"a TTY answer of line breaks", true, bytes.Repeat([]byte("\n"), 1<<20), "stdout"},
		{"empty frames", false, bytes.Repeat([]byte{2, 0, 0, 0, 0, 0, 0, 0}, 1<<17), "stderr"},
	} {
		var entries []obj
		var cut bool
		allocs := testing.AllocsPerRun(1, func() { entries, cut, _ = logEntries(tc.body, tc.tty, false, 10, 1<<20) })
		if len(entries) != 10 || !cut || string(raw(entries[0])) != `{"stream":"`+tc.stream+`","text":""}` || allocs > 1000 {
			t.Fatalf("%s: %d entries, cut %v, %v allocations", tc.name, len(entries), cut, allocs)
		}
	}
}
