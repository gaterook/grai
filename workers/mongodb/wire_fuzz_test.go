package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/worker"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// plainDialer dials without a guard, as the driver did before.
type plainDialer struct{ worker.Session }

func (d plainDialer) DialContext(ctx context.Context, _ string, address string) (net.Conn, error) {
	return d.Dial(ctx, address)
}

// readThrough reads one reply through g, going on after the one timeout.
func readThrough(g io.Reader) ([]byte, error) {
	var out []byte
	b := make([]byte, 7)
	for timeouts := 0; ; {
		n, err := g.Read(b)
		out = append(out, b[:n]...)
		if err != nil && !timeout(err) {
			return out, err
		}
		if err != nil {
			if timeouts++; timeouts > 1 {
				return out, errors.New("the timeout stuck to the connection")
			}
		}
		if len(out) >= 4 && len(out) == int(binary.LittleEndian.Uint32(out)) {
			return out, nil
		}
	}
}

// driverReads returns what the driver reads as the reply to a ping that the
// server answers with doc, through the wire guard or without it.
func driverReads(t *testing.T, doc []byte, guarded bool) (bson.Raw, error) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := &fake{t: t}
	f.answer = func(c net.Conn, r request) bool {
		if r.name == "ping" {
			c.Write(frame(r, doc))
			return true
		}
		return false
	}
	var client *mongo.Client
	var err error
	if guarded {
		s, err := parseConfig(fakeConfig(nil))
		if err != nil {
			t.Fatal(err)
		}
		client, err = s.open(ctx, f.session(), fakeConfig(nil))
		if err != nil {
			t.Fatal(err)
		}
	} else {
		client, err = mongo.Connect(options.Client().ApplyURI("mongodb://db.test:27017/").SetDialer(plainDialer{f.session()}).SetServerSelectionTimeout(5 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	defer client.Disconnect(ctx)
	return client.Database("admin").RunCommand(ctx, d("ping", 1)).Raw()
}

// FuzzWireReplies feeds valid replies through the wire guard. Each passes
// byte for byte, however it is split and wherever a read deadline passes,
// unless it answers a hello or an authentication step and the guard refuses
// it for a reason it records. The driver reads the same reply to a command
// with the guard and without it. go test runs only the seeds.
func FuzzWireReplies(f *testing.F) {
	for _, seed := range checkSeeds(f) {
		f.Add(seed, uint16(5), false)
		f.Add(seed, uint16(17), true)
	}
	f.Add([]byte(helloReply(1, nil)), uint16(16), true)
	f.Add([]byte(helloReply(1, shortHosts(70))), uint16(30), true)
	f.Fuzz(func(t *testing.T, doc []byte, cut uint16, hello bool) {
		if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) || len(doc) > maxWhole-64 || bsoncore.Document(doc).Validate() != nil {
			return
		}
		command := "ping"
		if hello {
			command = "hello"
		}
		for _, msg := range [][]byte{opMsgMessage(1, doc), opReplyMessage(1, doc)} {
			at := int(cut) % len(msg)
			state := newWireState()
			g, _ := newGuard(state, msg[:at], timedOut(), msg[at:])
			g.Write(msgRequest(requestDoc(command)))
			got, err := readThrough(g)
			if err != nil {
				if !hello || err != state.refusal() || errors.Is(err, io.EOF) {
					t.Fatalf("refused %v (%v): %x", err, state.refusal(), doc)
				}
				continue
			}
			if !bytes.Equal(got, msg) || state.refusal() != nil {
				t.Fatalf("changed: %x", doc)
			}
		}
		// With ok: 1 added, the driver returns the document.
		ok := bsoncore.AppendDoubleElement(bytes.Clone(doc[:len(doc)-1]), "ok", 1)
		ok = append(ok, 0)
		binary.LittleEndian.PutUint32(ok, uint32(len(ok)))
		for _, reply := range [][]byte{doc, ok} {
			with, errWith := driverReads(t, reply, true)
			without, errWithout := driverReads(t, reply, false)
			var cmdWith, cmdWithout mongo.CommandError
			errors.As(errWith, &cmdWith)
			errors.As(errWithout, &cmdWithout)
			if !bytes.Equal(with, without) || (errWith == nil) != (errWithout == nil) || cmdWith.Code != cmdWithout.Code || cmdWith.Message != cmdWithout.Message {
				t.Fatalf("with the guard %v %x, without %v %x", errWith, with, errWithout, without)
			}
		}
	})
}
