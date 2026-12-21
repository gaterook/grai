package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	shared "github.com/gaterook/grai/internal/worker"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type tunnelOptions struct {
	Host, Username string
	Port           int
	HostKeys       struct {
		Pinned     []string
		KnownHosts string
	}
	Credentials struct {
		Method, Certificate, PrivateKeyPath string
		Vault                               json.RawMessage
	}
	LegacyAlgorithms bool
	Docker           shared.DockerTunnel
}

type hostConfirmation struct{ data gpp.TestConfirmation }

func (h *hostConfirmation) Error() string { return "Verify the SSH tunnel host key." }

func (t tunnelOptions) verify(addr string, remote net.Addr, key ssh.PublicKey) error {
	if t.HostKeys.KnownHosts != "" {
		// Parse the supplied lines through x/crypto for hashed hostnames,
		// revocations and certificates. This temporary file contains public keys only.
		f, err := os.CreateTemp("", "grai-sql-known-hosts-*")
		if err != nil {
			return errDestination
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(t.HostKeys.KnownHosts)
		if f.Close() != nil || err != nil {
			return errDestination
		}
		verify, err := knownhosts.New(f.Name())
		if err != nil {
			return errDestination
		}
		return verify(addr, remote, key)
	}
	for _, pin := range t.HostKeys.Pinned {
		trusted, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pin))
		if err == nil && bytes.Equal(key.Marshal(), trusted.Marshal()) {
			return nil
		}
	}
	if len(t.HostKeys.Pinned) > 0 {
		return errDestination
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	data := gpp.AutoTrustedHostKey{Host: t.Host, Port: t.Port, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Tunnel: true}
	return &hostConfirmation{gpp.TestConfirmation{Kind: "host-key", Text: "Verify the SSH tunnel host key " + data.Fingerprint, Data: encode(data), ConfigPatch: encode(object{"sshTunnel": object{"hostKeys": object{"pinned": []string{pin}}}})}}
}

func (w *worker) tunnelAuth(ctx context.Context, p gpp.ExecuteParams, t tunnelOptions) (ssh.AuthMethod, error) {
	const prefix = "/sshTunnel/credentials/"
	secret := func(field string) ([]byte, error) {
		raw, err := w.peer.Call(ctx, gpp.MethodSecretsGet, gpp.SecretFieldParams{CallToken: p.CallToken, Field: prefix + field})
		var res gpp.SecretResult
		if err != nil || json.Unmarshal(raw, &res) != nil || res.Encoding != "utf8" {
			return nil, errCredentials
		}
		return []byte(res.Value), nil
	}
	var signer ssh.Signer
	var err error
	cert := t.Credentials.Certificate
	switch t.Credentials.Method {
	case "password":
		pw, err := secret("password")
		if err != nil {
			return nil, err
		}
		return ssh.Password(string(pw)), nil
	case "privateKey", "privateKeyFile":
		var key []byte
		if t.Credentials.Method == "privateKeyFile" {
			// The path is checked before any file-system call on it. Keys
			// belong in credential folders, so the sensitive roots do not
			// apply to them.
			path, e := shared.LocalPath(t.Credentials.PrivateKeyPath, w.files.userHome)
			if e != nil {
				return nil, refusedOr(e, errCredentials)
			}
			info, e := os.Lstat(path)
			if e != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil, errCredentials
			}
			key, err = os.ReadFile(path)
		} else {
			key, err = secret("privateKey")
		}
		if err != nil {
			return nil, errCredentials
		}
		defer clear(key)
		signer, err = ssh.ParsePrivateKey(key)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			pass, e := secret("passphrase")
			if e != nil {
				return nil, e
			}
			defer clear(pass)
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, pass)
		}
	case "", "vaultSshCa":
		_, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, errCredentials
		}
		signer, err = ssh.NewSignerFromKey(private)
		if err != nil {
			return nil, errCredentials
		}
		raw, e := w.peer.Call(ctx, gpp.MethodSecretsSSHCertificate, gpp.SecretSSHCertParams{CallToken: p.CallToken, Field: prefix + "vault", Principal: t.Username, Algorithm: "ssh-ed25519", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), TTLSeconds: 300, Extensions: map[string]string{"permit-port-forwarding": ""}})
		var response gpp.SecretSSHCertResult
		if e != nil || json.Unmarshal(raw, &response) != nil || response.Certificate == "" {
			return nil, errCredentials
		}
		cert = response.Certificate
	default:
		return nil, errConfig
	}
	if err != nil {
		return nil, errCredentials
	}
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA && !t.LegacyAlgorithms {
		rsaSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errCredentials
		}
		signer, err = ssh.NewSignerWithAlgorithms(rsaSigner, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
		if err != nil {
			return nil, errCredentials
		}
	}
	if cert != "" {
		public, _, _, _, e := ssh.ParseAuthorizedKey([]byte(cert))
		signed, ok := public.(*ssh.Certificate)
		if e != nil || !ok {
			return nil, errCredentials
		}
		signer, err = ssh.NewCertSigner(signed, signer)
		if err != nil {
			return nil, errCredentials
		}
	}
	return ssh.PublicKeys(signer), nil
}

// Open a direct-tcpip channel only to the configured database. The address
// does not have to resolve on the workstation and no local port is opened.
func (w *worker) tunnel(ctx context.Context, p gpp.ExecuteParams, q query, timeout time.Duration) (net.Conn, error) {
	t := q.cfg.SSHTunnel
	if t.Username == "" {
		return nil, errConfig
	}
	if t.Port == 0 {
		t.Port = 22
	}
	pivot := q
	pivot.cfg.Connection.Host = t.Host
	pivot.cfg.Connection.Port = t.Port
	pivot.cfg.Connection.SSLMode = ""
	ip, port, err := pivot.target(ctx, p.Egress)
	if err != nil {
		return nil, q.probeFailure(err, "SSH_CONNECT")
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(port))
	auth, err := w.tunnelAuth(ctx, p, t)
	if err != nil {
		return nil, q.probeFailure(err, "SSH_CREDENTIALS")
	}
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return nil, q.probeFailure(errDestination, "SSH_CONNECT")
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	config := &ssh.ClientConfig{User: t.Username, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: t.verify, Timeout: timeout}
	shared.ConfigureTunnelAlgorithms(config, t.LegacyAlgorithms)
	sshConn, chans, reqs, err := ssh.NewClientConn(raw, addr, config)
	if err != nil {
		raw.Close()
		var confirmation *hostConfirmation
		var keyError *knownhosts.KeyError
		var revoked *knownhosts.RevokedError
		switch {
		case errors.As(err, &confirmation):
			return nil, err
		case errors.Is(err, errDestination), errors.As(err, &keyError), errors.As(err, &revoked):
			return nil, q.probeFailure(err, "SSH_HOST_KEY")
		}
		return nil, q.probeFailure(err, "SSH_HANDSHAKE")
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	target, err := t.Docker.Resolve(ctx, client, q.cfg.Connection.Host, p.Egress)
	if err != nil {
		client.Close()
		return nil, q.probeFailure(err, "SSH_DOCKER")
	}
	dest := net.JoinHostPort(target, strconv.Itoa(q.port()))
	channel, err := client.DialContext(ctx, "tcp", dest)
	if err != nil {
		client.Close()
		return nil, q.probeFailure(errDestination, "SSH_FORWARD")
	}
	_ = raw.SetDeadline(time.Time{})
	return shared.ForwardedConn(channel, client, raw), nil
}

func (q query) port() int {
	if q.cfg.Connection.Port != 0 {
		return q.cfg.Connection.Port
	}
	if q.kind == "mysql" {
		return 3306
	}
	if q.kind == "sqlserver" {
		return 1433
	}
	if q.kind == "oracle" {
		return 1521
	}
	return 5432
}
func (q query) granted(grant gpp.EgressGrant) bool {
	c := q.cfg.Connection
	addr := net.JoinHostPort(c.Host, strconv.Itoa(q.port()))
	return slices.Contains(grant.Hosts, c.Host) && !slices.Contains(grant.CorePorts, q.port()) && (slices.Contains(grant.TCP, addr) || c.Port == 0)
}
