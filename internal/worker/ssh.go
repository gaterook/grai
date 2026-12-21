package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type SSHCredentials struct {
	Method, Certificate, PrivateKeyPath string
	Vault                               struct{ TTL, Principal, Store string }
}
type SSHHostKeys struct {
	Pinned     []string
	KnownHosts string
}
type SSHHost struct {
	Host, Username   string
	Port             int
	Credentials      SSHCredentials
	HostKeys         SSHHostKeys
	LegacyAlgorithms bool `json:"-"`
}

func (h SSHHost) Address() string {
	port := h.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(h.Host, strconv.Itoa(port))
}

const sshTrust = PublicError("SSH host key is not trusted. Verify the host fingerprint in Test connection.")
const sshLogin = PublicError("SSH sign-in failed. Check the username, credential and host key.")

func (h SSHHost) verify(keys ssh.PublicKey, remote net.Addr, confirm *gpp.TestConfirmation, bastion bool) error {
	address := h.Address()
	lines := strings.TrimSpace(h.HostKeys.KnownHosts)
	for _, line := range h.HostKeys.Pinned {
		key, _, opts, rest, e := ssh.ParseAuthorizedKey([]byte(line))
		if e != nil || len(opts) != 0 || len(rest) != 0 {
			return sshTrust
		}
		lines += "\n" + knownhosts.Normalize(address) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}
	if strings.TrimSpace(lines) == "" {
		if confirm != nil {
			line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(keys)))
			fp := ssh.FingerprintSHA256(keys)
			port := h.Port
			if port == 0 {
				port = 22
			}
			meta, _ := json.Marshal(map[string]any{"kind": "host-key", "host": h.Host, "port": port, "bastion": bastion, "keyType": keys.Type(), "fingerprint": fp, "publicKey": line})
			patch := map[string]any{"hostKeys": map[string]any{"pinned": []string{line}}}
			if bastion {
				patch = map[string]any{"jump": patch}
			}
			cfg, _ := json.Marshal(patch)
			*confirm = gpp.TestConfirmation{Kind: "host-key", Text: fmt.Sprintf("Verify the %s host key for %s before trusting it. Fingerprint %s", keys.Type(), address, fp), Data: meta, ConfigPatch: cfg}
		}
		return sshTrust
	}
	// knownhosts.New parses hashed entries, revocations, explicit ports and
	// certificates. Only public keys are placed in an ephemeral private file.
	f, e := os.CreateTemp("", "grai-known-hosts-*")
	if e != nil {
		return sshTrust
	}
	defer os.Remove(f.Name())
	_, e = io.WriteString(f, lines+"\n")
	if f.Close() != nil || e != nil {
		return sshTrust
	}
	check, e := knownhosts.New(f.Name())
	if e != nil {
		return sshTrust
	}
	if remote == nil {
		remote = &net.TCPAddr{}
	}
	if check(address, remote, keys) != nil {
		return sshTrust
	}
	return nil
}
func (h SSHHost) credential(ctx context.Context, s Session, ptr string, forward bool) (ssh.AuthMethod, error) {
	secret := func(k string) (string, error) { return s.Secret(ctx, ptr+"/"+k) }
	v := h.Credentials
	switch v.Method {
	case "password":
		return ssh.PasswordCallback(func() (string, error) { return secret("password") }), nil
	case "privateKey", "privateKeyFile", "vaultSshCa":
		// A key file's path is checked before any file-system call on it,
		// and before the host is asked anything: a refused path is the
		// person's to fix, whatever the host says. The key is read only
		// after the host key is verified, as any other credential.
		var keyFile string
		var keyErr error
		if v.Method == "privateKeyFile" {
			keyFile, keyErr = LocalPath(v.PrivateKeyPath, s.UserHome)
			if errors.Is(keyErr, localpath.ErrRefused) {
				return nil, keyErr
			}
		}
		return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			var signer ssh.Signer
			var e error
			cert := v.Certificate
			if v.Method == "vaultSshCa" {
				if s.SignSSH == nil || v.Vault.Store == "" {
					return nil, sshLogin
				}
				_, key, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					return nil, sshLogin
				}
				signer, e = ssh.NewSignerFromKey(key)
				if e != nil {
					return nil, sshLogin
				}
				ttl := map[string]int64{"1m": 60, "2m": 120, "5m": 300, "10m": 600, "": 300}[v.Vault.TTL]
				if ttl == 0 {
					return nil, sshLogin
				}
				principal := v.Vault.Principal
				if principal == "" {
					principal = h.Username
				}
				req := gpp.SecretSSHCertParams{Field: ptr + "/vault", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), Algorithm: "ssh-ed25519", Principal: principal, TTLSeconds: ttl}
				if forward {
					req.Extensions = map[string]string{"permit-port-forwarding": ""}
				}
				result, e := s.SignSSH(ctx, req)
				if e != nil {
					return nil, sshLogin
				}
				cert = result.Certificate
				if cert == "" {
					return nil, sshLogin
				}
			} else {
				var material []byte
				if v.Method == "privateKeyFile" {
					if keyErr != nil {
						return nil, sshLogin
					}
					info, e := os.Lstat(keyFile)
					if e != nil || !info.Mode().IsRegular() || info.Size() > 20000 {
						return nil, sshLogin
					}
					f, e := os.Open(keyFile)
					if e != nil {
						return nil, sshLogin
					}
					material, e = io.ReadAll(io.LimitReader(f, 20001))
					f.Close()
					if e != nil || len(material) > 20000 {
						return nil, sshLogin
					}
				} else {
					data, e := secret("privateKey")
					if e != nil {
						return nil, sshLogin
					}
					material = []byte(data)
				}
				defer clear(material)
				signer, e = ssh.ParsePrivateKey(material)
				var encrypted *ssh.PassphraseMissingError
				if errors.As(e, &encrypted) {
					pass, err := secret("passphrase")
					if err != nil {
						return nil, sshLogin
					}
					signer, e = ssh.ParsePrivateKeyWithPassphrase(material, []byte(pass))
				}
				if e != nil {
					return nil, sshLogin
				}
			}
			if pk, ok := signer.PublicKey().(ssh.CryptoPublicKey); ok {
				if rsaKey, ok := pk.CryptoPublicKey().(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
					return nil, sshLogin
				}
			}
			if signer.PublicKey().Type() == ssh.KeyAlgoRSA && !h.LegacyAlgorithms {
				rsaSigner, ok := signer.(ssh.AlgorithmSigner)
				if !ok {
					return nil, sshLogin
				}
				signer, e = ssh.NewSignerWithAlgorithms(rsaSigner, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
				if e != nil {
					return nil, sshLogin
				}
			}
			if cert != "" {
				pub, _, _, rest, e := ssh.ParseAuthorizedKey([]byte(cert))
				c, ok := pub.(*ssh.Certificate)
				if e != nil || !ok || c.CertType != ssh.UserCert || len(rest) != 0 || !bytes.Equal(c.Key.Marshal(), signer.PublicKey().Marshal()) {
					return nil, sshLogin
				}
				signer, e = ssh.NewCertSigner(c, signer)
				if e != nil {
					return nil, sshLogin
				}
			}
			return []ssh.Signer{signer}, nil
		}), nil
	default:
		return nil, sshLogin
	}
}

// SSHClient opens an already-authorized socket. Authentication is deferred
// until after the pinned host key is verified, including for a jump host.
func (h SSHHost) SSHClient(ctx context.Context, s Session, conn net.Conn, pointer string, forward, bastion bool, confirm *gpp.TestConfirmation) (*ssh.Client, error) {
	auth, e := h.credential(ctx, s, pointer, forward)
	if e != nil || h.Username == "" {
		conn.Close()
		if errors.Is(e, localpath.ErrRefused) {
			return nil, e
		}
		return nil, sshLogin
	}
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var trustErr error
	cfg := &ssh.ClientConfig{User: h.Username, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: func(_ string, remote net.Addr, k ssh.PublicKey) error {
		trustErr = h.verify(k, remote, confirm, bastion)
		return trustErr
	}}
	if len(h.HostKeys.Pinned) > 0 && strings.TrimSpace(h.HostKeys.KnownHosts) == "" {
		for _, entry := range h.HostKeys.Pinned {
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(entry))
			if err != nil {
				conn.Close()
				return nil, sshTrust
			}
			if k.Type() == ssh.KeyAlgoRSA {
				cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			} else {
				cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, k.Type())
			}
		}
	}
	ConfigureTunnelAlgorithms(cfg, h.LegacyAlgorithms)
	c, chans, reqs, e := ssh.NewClientConn(conn, h.Address(), cfg)
	if e != nil {
		conn.Close()
		if trustErr != nil {
			return nil, trustErr
		}
		return nil, sshLogin
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// ConfigureTunnelAlgorithms applies the connection's explicit compatibility
// preference without changing the trusted keys or the verification callback.
// Prefer modern algorithms even when the peer needs legacy compatibility.
func ConfigureTunnelAlgorithms(cfg *ssh.ClientConfig, legacy bool) {
	algorithms := ssh.SupportedAlgorithms()
	cfg.Ciphers = algorithms.Ciphers
	cfg.KeyExchanges = algorithms.KeyExchanges
	cfg.MACs = slices.DeleteFunc(algorithms.MACs, func(x string) bool { return x == ssh.HMACSHA1 })
	if len(cfg.HostKeyAlgorithms) == 0 {
		cfg.HostKeyAlgorithms = algorithms.HostKeys
	}
	if legacy {
		cfg.Ciphers = append(cfg.Ciphers, ssh.InsecureCipherAES128CBC)
		cfg.KeyExchanges = append(cfg.KeyExchanges, ssh.InsecureKeyExchangeDH14SHA1)
		cfg.MACs = append(cfg.MACs, ssh.HMACSHA1)
		if slices.Contains(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSASHA256) && !slices.Contains(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSA) {
			cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, ssh.KeyAlgoRSA)
		}
	} else {
		cfg.HostKeyAlgorithms = slices.DeleteFunc(cfg.HostKeyAlgorithms, func(algo string) bool { return !slices.Contains(algorithms.HostKeys, algo) })
	}
}
