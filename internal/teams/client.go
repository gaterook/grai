package teams

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
)

var (
	ErrInvitationMail    = errors.New("Invitation saved, but the email could not be sent. Try again in a minute.")
	ErrInvitationLimited = errors.New("Invitation pending. Wait at least a minute before resending. Each address can receive up to five invitations per hour.")
	ErrSession           = errors.New("Sign in to sharing again.")
	ErrUnavailable       = errors.New("The shared connection is unavailable or access has changed.")
	ErrNetwork           = errors.New("Could not reach the sharing service. Check your connection and try again.")
)

type Account struct {
	Server  string
	Email   string
	Token   string
	Device  string
	Private [32]byte
	routes  sync.Map // grant ID -> last observed transport, never serialized
}

func (a *Account) LastRoute(share string) string {
	value, _ := a.routes.Load(share)
	route, _ := value.(string)
	return route
}

type SignIn struct {
	Server string `json:"-"`
	Email  string `json:"email"`
	Code   string `json:"code,omitempty"`
}

// Do not follow redirects with a session, sign-in code or grant data.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const hostedServer = "https://teams.gaterook.com/grai"

func serverAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	// Only the daemon can select a private service. A page cannot redirect
	// a sign-in code or choose a different service during verification.
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("GRAI_TEAMS_SERVER"))
	}
	if raw == "" || strings.TrimSuffix(raw, "/") == hostedServer {
		return hostedServer, nil
	}
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && !strings.Contains(raw, "#") && (u.EscapedPath() == "" || u.EscapedPath() == "/") &&
		(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return u.Scheme + "://" + u.Host, nil
	}
	return "", errors.New("Invalid sharing service configuration.")
}

func (a *Account) request(ctx context.Context, op string, in, out any) error {
	timeout := 35 * time.Second
	if op == "call" {
		timeout = 130 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var payload []byte
	method := http.MethodGet
	if in != nil {
		method = http.MethodPost
		var err error
		payload, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Server+"/v1/"+op, bytes.NewReader(payload))
	if err != nil {
		return ErrNetwork
	}
	if a.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	req.Header.Set("Content-Type", "application/json")
	if op == "poll" {
		req.Header.Set("X-GRAI-WebRTC", "1")
	}
	stream, signaling := out.(func(io.Reader) error)
	if signaling {
		// A gzip buffer must not hold the answer until the call ends.
		req.Header.Set("Accept-Encoding", "identity")
	}
	resp, err := client.Do(req)
	if err != nil {
		return ErrNetwork
	}
	defer resp.Body.Close()
	if signaling && resp.StatusCode == http.StatusOK {
		return stream(io.LimitReader(resp.Body, 128<<10))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
	if err != nil || len(data) > 16<<20 {
		return ErrNetwork
	}
	if resp.StatusCode != http.StatusOK {
		if op == "ice" && resp.StatusCode == http.StatusNotFound || signaling && resp.StatusCode == http.StatusConflict {
			return errLegacySharing
		}
		if resp.StatusCode == 401 && a.Token != "" {
			return ErrSession
		}
		var problem struct {
			Error             string
			InvitationPending bool
		}
		if json.Unmarshal(data, &problem) == nil && len(problem.Error) > 0 && len(problem.Error) < 300 {
			if action, ok := in.(Action); ok && problem.InvitationPending && (action.Kind == "invite" || action.Kind == "resend-invitation") {
				switch resp.StatusCode {
				case http.StatusServiceUnavailable:
					return ErrInvitationMail
				case http.StatusTooManyRequests:
					return ErrInvitationLimited
				}
			}
			return errors.New(problem.Error)
		}
		return ErrNetwork
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return ErrNetwork
	}
	return nil
}

func SendCode(ctx context.Context, in SignIn) error {
	server, err := serverAddress(in.Server)
	if err != nil {
		return err
	}
	return (&Account{Server: server}).request(ctx, "code", map[string]string{"email": in.Email}, nil)
}

func Login(ctx context.Context, in SignIn) (*Account, error) {
	server, err := serverAddress(in.Server)
	if err != nil {
		return nil, err
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	a := &Account{Server: server, Email: strings.ToLower(strings.TrimSpace(in.Email)), Device: hex.EncodeToString(pub[:]), Private: *priv}
	var resp struct{ Email, Device, Token string }
	if err = a.request(ctx, "login", map[string]string{"email": in.Email, "device": a.Device, "code": in.Code}, &resp); err != nil {
		return nil, err
	}
	if resp.Email != a.Email || resp.Device != a.Device || len(resp.Token) != 43 {
		return nil, ErrNetwork
	}
	a.Token = resp.Token
	return a, nil
}

func (a *Account) Logout(ctx context.Context) error { return a.request(ctx, "logout", struct{}{}, nil) }

func (a *Account) Status(ctx context.Context) (Status, error) {
	var v Status
	if err := a.request(ctx, "status", nil, &v); err != nil {
		return Status{}, err
	}
	if v.Email != a.Email || v.Device != a.Device {
		return Status{}, ErrSession
	}
	for i := range v.Shares {
		v.Shares[i].Route = ""
	}
	v.Server = a.Server
	return v, nil
}

func (a *Account) Change(ctx context.Context, action Action) (string, error) {
	var resp struct{ ID string }
	err := a.request(ctx, "action", action, &resp)
	if err != nil {
		return "", err
	}
	if len(resp.ID) != 32 {
		return "", ErrNetwork
	}
	return resp.ID, nil
}

type Message struct {
	Direction string
	ID        string
	Share     string
	Issued    int64
	Payload   json.RawMessage
}

func (a *Account) peer(device string) (*[32]byte, error) {
	raw, err := hex.DecodeString(device)
	if err != nil || len(raw) != 32 || device == a.Device {
		return nil, ErrUnavailable
	}
	// Reject low-order public keys before using this device with NaCl.
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	key, err := ecdh.X25519().NewPrivateKey(a.Private[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = key.ECDH(pub); err != nil {
		return nil, ErrUnavailable
	}
	return (*[32]byte)(raw), nil
}

func (a *Account) seal(device string, m Message) (Envelope, error) {
	peer, err := a.peer(device)
	if err != nil {
		return Envelope{}, err
	}
	m.Issued = time.Now().Unix()
	raw, err := json.Marshal(m)
	if err != nil {
		return Envelope{}, err
	}
	var nonce [24]byte
	rand.Read(nonce[:])
	data := box.Seal(nonce[:], raw, &nonce, peer, &a.Private)
	return Envelope{ID: m.ID, Share: m.Share, Data: data}, nil
}

func (a *Account) Open(device, direction string, x Envelope) (Message, error) {
	peer, err := a.peer(device)
	if err != nil || len(x.Data) < 24+box.Overhead || len(x.ID) != 32 {
		return Message{}, ErrUnavailable
	}
	raw, ok := box.Open(nil, x.Data[24:], (*[24]byte)(x.Data[:24]), peer, &a.Private)
	var m Message
	if !ok || json.Unmarshal(raw, &m) != nil || m.Share != x.Share || m.ID != x.ID || m.Direction != direction ||
		m.Issued < time.Now().Unix()-60 || m.Issued > time.Now().Unix()+15 {
		return Message{}, ErrUnavailable
	}
	return m, nil
}

func (a *Account) Call(ctx context.Context, share, host string, request json.RawMessage) (json.RawMessage, error) {
	var random [16]byte
	rand.Read(random[:])
	msg, err := a.seal(host, Message{Direction: "call", ID: hex.EncodeToString(random[:]), Share: share, Payload: request})
	if err != nil {
		return nil, err
	}
	resp, err := a.peerCall(ctx, host, msg)
	// Capability negotiation precedes delivery of the encrypted call.
	// Never retry a tool over another path after sending it to a peer.
	legacy := errors.Is(err, errLegacySharing)
	if legacy {
		err = a.request(ctx, "call", msg, &resp)
	}
	if err != nil {
		return nil, err
	}
	if resp.ID != msg.ID || resp.Share != share {
		return nil, ErrUnavailable
	}
	result, err := a.Open(host, "result", resp)
	if legacy && err == nil {
		a.routes.Store(share, "http")
	}
	return result.Payload, err
}

func (a *Account) Poll(ctx context.Context) (Envelope, error) {
	var msg Envelope
	err := a.request(ctx, "poll", struct{}{}, &msg)
	return msg, err
}

func (a *Account) Reply(ctx context.Context, peer string, m Message, result json.RawMessage) error {
	m.Direction, m.Payload = "result", result
	msg, err := a.seal(peer, m)
	if err != nil {
		return err
	}
	err = a.request(ctx, "reply", msg, nil)
	if err == nil {
		a.routes.Store(m.Share, "http")
	}
	return err
}

func (a *Account) CheckCall(ctx context.Context, id, share string) (Share, error) {
	var x Share
	err := a.request(ctx, "check", map[string]string{"id": id, "share": share}, &x)
	if err != nil || x.ID != share {
		return Share{}, ErrUnavailable
	}
	x.Route = ""
	return x, nil
}
