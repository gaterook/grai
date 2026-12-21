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
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

var (
	ErrSession     = errors.New("Sign in to company sharing again.")
	ErrUnavailable = errors.New("The shared endpoint is unavailable or access has changed.")
	ErrNetwork     = errors.New("Could not reach the company server. Check its address and connection.")
)

type Account struct {
	Server  string
	Email   string
	Token   string
	Device  string
	Private [32]byte
}

type SignIn struct {
	Server string `json:"server"`
	Email  string `json:"email"`
	Code   string `json:"code,omitempty"`
}

// Do not follow redirects with a session, sign-in code or grant data.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const hostedServer = "https://teams.gaterook.com/grai"

func serverAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.TrimSuffix(raw, "/") == hostedServer {
		return hostedServer, nil
	}
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && !strings.Contains(raw, "#") && (u.EscapedPath() == "" || u.EscapedPath() == "/") &&
		(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return u.Scheme + "://" + u.Host, nil
	}
	return "", errors.New("Enter the HTTPS address of your company's GRAI server.")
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
	resp, err := client.Do(req)
	if err != nil {
		return ErrNetwork
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
	if err != nil || len(data) > 16<<20 {
		return ErrNetwork
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == 401 && a.Token != "" {
			return ErrSession
		}
		var problem struct{ Error string }
		if json.Unmarshal(data, &problem) == nil && len(problem.Error) > 0 && len(problem.Error) < 300 {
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
	var resp Envelope
	if err = a.request(ctx, "call", msg, &resp); err != nil {
		return nil, err
	}
	if resp.ID != msg.ID || resp.Share != share {
		return nil, ErrUnavailable
	}
	result, err := a.Open(host, "result", resp)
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
	return a.request(ctx, "reply", msg, nil)
}

func (a *Account) CheckCall(ctx context.Context, id, share string) (Share, error) {
	var x Share
	err := a.request(ctx, "check", map[string]string{"id": id, "share": share}, &x)
	if err != nil || x.ID != share {
		return Share{}, ErrUnavailable
	}
	return x, nil
}
