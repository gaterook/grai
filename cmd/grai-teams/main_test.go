package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/platform"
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
	for _, port := range []string{"587", "465"} {
		t.Run(port, func(t *testing.T) {
			t.Setenv("GRAI_TEAMS_SMTP_ADDR", "127.0.0.1:"+port)
			m, err := smtpConfig()
			if err != nil {
				t.Fatal(err)
			}
			m.tlsConfig.RootCAs = x509.NewCertPool()
			m.tlsConfig.RootCAs.AddCert(server.Certificate())
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			m.addr = listener.Addr().String()
			delivered := make(chan error, 1)
			go func() {
				delivered <- m.send(t.Context(), "recipient@example.com", "12345678")
			}()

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
			if err != nil || !strings.Contains(string(message), "12345678") {
				t.Fatal("code not delivered to the private SMTP server")
			}
			step("", "250 Accepted")
			if err := <-delivered; err != nil {
				t.Fatal(err)
			}
		})
	}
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
	go func() { done <- m.send(t.Context(), "recipient@example.com", "12345678") }()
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
