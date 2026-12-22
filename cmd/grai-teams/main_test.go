package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/teams/hub"
)

func TestListenerRequiresPublicTLS(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8090", "[::]:8090", ":8090", "example.com:8090"} {
		if checkListener(addr, "", "") == nil || checkListener(addr, "cert", "") == nil {
			t.Fatalf("%s allowed an insecure public listener", addr)
		}
		if err := checkListener(addr, "cert", "key"); err != nil {
			t.Fatal(err)
		}
	}
	for _, addr := range []string{"127.0.0.1:8090", "[::1]:8090"} {
		if err := checkListener(addr, "", ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrivateDatabase(t *testing.T) {
	root := filepath.Join(t.TempDir(), "server")
	db, err := openDB(root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := platform.CheckOwnerOnly(filepath.Join(root, "teams.db"), false); err != nil {
		t.Fatal(err)
	}
}

func TestSMTPDelivery(t *testing.T) {
	// Borrow httptest's loopback certificate for a private SMTP connection.
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	t.Setenv("GRAI_TEAMS_SMTP_USER", "user")
	t.Setenv("GRAI_TEAMS_SMTP_PASSWORD", "secret")
	t.Setenv("GRAI_TEAMS_SMTP_FROM", "sender@example.com")
	t.Setenv("GRAI_TEAMS_SMTP_HELO", "teams.example.com")
	const code = "01234567"
	invite := hub.Invitation{Inviter: "dev&ops@example.com", Group: "Atlas <R&D>", Role: "client"}
	for _, port := range []string{"587", "465"} {
		t.Run(port+"/sign-in", func(t *testing.T) {
			message, err := captureSMTP(t, server, port, "250 Accepted", func(m mailer) error {
				return m.SendCode(t.Context(), "recipient@example.com", code)
			})
			if err != nil {
				t.Fatal(err)
			}
			plain, page := checkMessage(t, message, "Your GRAI sign-in code")
			if strings.Contains(page, "href=") || strings.Contains(plain, "://") {
				t.Fatal("sign-in codes must remain link-free")
			}
			for _, body := range []string{plain, page} {
				if strings.Count(body, code) != 1 || !strings.Contains(body, "10 minutes") || !strings.Contains(body, "Never share this code") {
					t.Fatal("expected one intact code, its expiry and the security warning")
				}
			}
		})
		t.Run(port+"/invitation", func(t *testing.T) {
			message, err := captureSMTP(t, server, port, "250 Accepted", func(m mailer) error {
				return m.SendInvitation(t.Context(), "recipient@example.com", invite)
			})
			if err != nil {
				t.Fatal(err)
			}
			plain, page := checkMessage(t, message, "You're invited to a GRAI group")
			for _, body := range []string{plain, page} {
				for _, want := range []string{"Client", "Continue to GRAI", "Sign in with this email address", "Install GRAI"} {
					if !strings.Contains(body, want) {
						t.Fatalf("missing %q in invitation", want)
					}
				}
				if strings.Contains(body, "sign-in code") || strings.Contains(body, code) || strings.Contains(body, "grai open") {
					t.Fatal("unexpected code or command in invitation")
				}
			}
			const guide = "https://grai.gaterook.com/invite/"
			if strings.Count(page, "href=") != 2 || !strings.Contains(page, `href="`+guide+`"`) ||
				!strings.Contains(page, `href="`+guide+`#install"`) || !strings.Contains(plain, guide+"\n") ||
				!strings.Contains(plain, guide+"#install\n") {
				t.Fatal("expected fixed invitation and install links in both alternatives")
			}
			if !strings.Contains(plain, invite.Group) || !strings.Contains(plain, invite.Inviter) ||
				!strings.Contains(page, "Atlas &lt;R&amp;D&gt;") || !strings.Contains(page, "dev&amp;ops@example.com") || strings.Contains(page, invite.Group) {
				t.Fatal("expected plain and HTML-escaped invitation details")
			}
		})
	}
	t.Run("rejected invitation", func(t *testing.T) {
		_, err := captureSMTP(t, server, "587", "451 Temporary failure", func(m mailer) error {
			return m.SendInvitation(t.Context(), "recipient@example.com", invite)
		})
		if err == nil {
			t.Fatal("reported success after the relay rejected the message")
		}
	})
}

func captureSMTP(t *testing.T, server *httptest.Server, port, response string, send func(mailer) error) ([]byte, error) {
	t.Helper()
	t.Setenv("GRAI_TEAMS_SMTP_ADDR", "127.0.0.1:"+port)
	m, err := smtpConfig()
	if err != nil {
		t.Fatal(err)
	}
	m.tlsConfig.RootCAs = x509.NewCertPool()
	m.tlsConfig.RootCAs.AddCert(server.Certificate())
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	m.addr = listener.Addr().String()

	delivered := make(chan error, 1)
	go func() { delivered <- send(m) }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	smtp := textproto.NewConn(conn)
	step := func(expected, response string) {
		t.Helper()
		if expected != "" {
			line, err := smtp.ReadLine()
			if err != nil || !strings.HasPrefix(line, expected) {
				t.Fatalf("expected SMTP %s: %v", expected, err)
			}
		}
		if err := smtp.PrintfLine("%s", response); err != nil {
			t.Fatal(err)
		}
	}
	if port == "587" {
		step("", "220 SMTP")
		step("EHLO teams.example.com", "250-localhost\r\n250 STARTTLS")
		step("STARTTLS", "220 Ready")
	}
	smtp = textproto.NewConn(tls.Server(conn, server.TLS))
	if port == "465" {
		step("", "220 SMTP")
	}
	step("EHLO teams.example.com", "250-localhost\r\n250 AUTH PLAIN")
	step("AUTH PLAIN ", "235 OK")
	step("MAIL FROM:<sender@example.com>", "250 OK")
	step("RCPT TO:<recipient@example.com>", "250 OK")
	step("DATA", "354 Send message")
	message, err := smtp.ReadDotBytes()
	if err != nil {
		t.Fatal(err)
	}
	step("", response)
	return message, <-delivered
}

func TestInvitationOmitsLinkLikeNames(t *testing.T) {
	for _, name := range []string{"https://example.com", "www.example.org", "example。com", "mailto:someone@example.com"} {
		msg := invitationMessage(hub.Invitation{Group: name, Inviter: "owner@example.com", Role: "admin"})
		for _, body := range []string{msg.plain, msg.body} {
			if strings.Contains(body, name) || !strings.Contains(body, "Admin") {
				t.Fatalf("expected a neutral invitation for group %q", name)
			}
		}
	}
}

func checkMessage(t *testing.T, message []byte, subject string) (string, string) {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("From") != "GRAI <sender@example.com>" || msg.Header.Get("To") != "recipient@example.com" ||
		msg.Header.Get("Subject") != subject || msg.Header.Get("MIME-Version") != "1.0" {
		t.Fatal("unexpected message headers")
	}
	checkType := func(value, want string) string {
		t.Helper()
		got, params, err := mime.ParseMediaType(value)
		if err != nil || got != want {
			t.Fatalf("expected %s, got %q: %v", want, got, err)
		}
		return params["boundary"]
	}
	next := func(r *multipart.Reader) *multipart.Part {
		t.Helper()
		p, err := r.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	checkBody := func(p *multipart.Part, want string) string {
		t.Helper()
		checkType(p.Header.Get("Content-Type"), want)
		data, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	alternatives := multipart.NewReader(msg.Body, checkType(msg.Header.Get("Content-Type"), "multipart/alternative"))
	plain := checkBody(next(alternatives), "text/plain")
	related := next(alternatives)
	parts := multipart.NewReader(related, checkType(related.Header.Get("Content-Type"), "multipart/related"))
	html := checkBody(next(parts), "text/html")
	logo := next(parts)
	checkType(logo.Header.Get("Content-Type"), "image/png")
	id := strings.Trim(logo.Header.Get("Content-ID"), "<>")
	if id == "" || !strings.Contains(html, `src="cid:`+id+`"`) || strings.Contains(strings.ReplaceAll(html, invitationURL, ""), "://") {
		t.Fatal("expected a self-contained message referencing its inline logo")
	}
	if logo.Header.Get("Content-Transfer-Encoding") != "base64" || logo.Header.Get("Content-Disposition") != "inline" {
		t.Fatal("expected an inline base64 logo")
	}
	mark, err := png.Decode(base64.NewDecoder(base64.StdEncoding, logo))
	if err != nil {
		t.Fatal(err)
	}
	if mark.Bounds().Dx() != 36 || mark.Bounds().Dy() != 36 || !strings.Contains(html, `width="36" height="36"`) {
		t.Fatal("the logo must stay small even when a mail reader ignores CSS")
	}
	for _, r := range []*multipart.Reader{parts, alternatives} {
		if _, err := r.NextPart(); err != io.EOF {
			t.Fatal("unexpected or incomplete MIME parts")
		}
	}
	return plain, html
}

func TestSMTPRequiresEncryptionBeforeAuthentication(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	m := mailer{addr: listener.Addr().String(), user: "user", password: "secret",
		from: "sender@example.com", tlsConfig: &tls.Config{ServerName: "127.0.0.1"}}
	done := make(chan error, 1)
	go func() { done <- m.SendCode(t.Context(), "recipient@example.com", "12345678") }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	smtp := textproto.NewConn(conn)
	smtp.PrintfLine("220 SMTP")
	if greeting, _ := smtp.ReadLine(); !strings.HasPrefix(greeting, "EHLO ") {
		t.Fatal("expected the SMTP greeting")
	}
	smtp.PrintfLine("250-localhost\r\n250 AUTH PLAIN")
	if cmd, _ := smtp.ReadLine(); cmd != "STARTTLS" {
		t.Fatal("expected STARTTLS before sending any credentials or mail")
	}
	smtp.PrintfLine("454 TLS unavailable")
	if _, err := smtp.ReadLine(); err == nil || <-done == nil {
		t.Fatal("SMTP delivery proceeded without TLS")
	}
}
