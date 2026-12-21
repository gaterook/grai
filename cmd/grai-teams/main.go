// Command grai-teams runs the self-hosted company sharing service.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/teams/hub"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	addr := os.Getenv("GRAI_TEAMS_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8090"
	}
	cert, key := os.Getenv("GRAI_TEAMS_TLS_CERT"), os.Getenv("GRAI_TEAMS_TLS_KEY")
	if err := checkListener(addr, cert, key); err != nil {
		return err
	}
	sender, err := smtpConfig()
	if err != nil {
		return err
	}
	home := os.Getenv("GRAI_TEAMS_HOME")
	if home == "" {
		home = "grai-teams-data"
	}
	db, err := openDB(home)
	if err != nil {
		return err
	}
	defer db.Close()
	handler, err := hub.NewWithTURN(db, sender.send, os.Getenv("GRAI_TEAMS_TURN_SECRET"))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      3 * time.Minute, // allow a 125-second relayed call
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go handler.ExpireSessions(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if server.Shutdown(shutdown) != nil {
			server.Close()
		}
	}()
	if cert != "" {
		err = server.ListenAndServeTLS(cert, key)
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}

// Plain HTTP is only for a TLS reverse proxy on this same machine.
func checkListener(addr, cert, key string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("set GRAI_TEAMS_LISTEN to host:port")
	}
	if (cert == "") != (key == "") || (cert == "" && !net.ParseIP(host).IsLoopback()) {
		return errors.New("set GRAI_TEAMS_TLS_CERT and GRAI_TEAMS_TLS_KEY, or listen on a loopback IP behind an HTTPS proxy")
	}
	return nil
}

func openDB(home string) (*sql.DB, error) {
	root, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	if err := platform.EnsureOwnerDir(root); err != nil {
		return nil, err
	}
	path := filepath.Join(root, "teams.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		file.Close()
		if err := platform.SetOwnerOnlyACL(path, false); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := platform.CheckOwnerOnly(path, false); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", path)
}

type mailer struct {
	addr, from, hello, user, password string
	tlsConfig                         *tls.Config
	implicitTLS                       bool
}

func smtpConfig() (mailer, error) {
	m := mailer{
		addr:     os.Getenv("GRAI_TEAMS_SMTP_ADDR"),
		from:     os.Getenv("GRAI_TEAMS_SMTP_FROM"),
		hello:    os.Getenv("GRAI_TEAMS_SMTP_HELO"),
		user:     os.Getenv("GRAI_TEAMS_SMTP_USER"),
		password: os.Getenv("GRAI_TEAMS_SMTP_PASSWORD"),
	}
	host, port, err := net.SplitHostPort(m.addr)
	if err != nil || host == "" || port == "" || !hub.ValidEmail(m.from) {
		return mailer{}, errors.New("set GRAI_TEAMS_SMTP_ADDR to host:port and GRAI_TEAMS_SMTP_FROM to an email address")
	}
	if (m.user == "") != (m.password == "") {
		return mailer{}, errors.New("set both GRAI_TEAMS_SMTP_USER and GRAI_TEAMS_SMTP_PASSWORD for SMTP authentication")
	}
	m.tlsConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	m.implicitTLS = port == "465"
	return m, nil
}

func (m mailer) send(ctx context.Context, email, code string) error {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	var transport net.Conn = conn
	if m.implicitTLS {
		transport = tls.Client(conn, m.tlsConfig)
	}
	client, err := smtp.NewClient(transport, m.tlsConfig.ServerName)
	if err != nil {
		return err
	}
	defer client.Close()
	if m.hello != "" {
		if err := client.Hello(m.hello); err != nil {
			return err
		}
	}
	if !m.implicitTLS {
		if err := client.StartTLS(m.tlsConfig); err != nil {
			return err
		}
	}
	if m.user != "" {
		if err := client.Auth(smtp.PlainAuth("", m.user, m.password, m.tlsConfig.ServerName)); err != nil {
			return err
		}
	}
	if err := client.Mail(m.from); err != nil {
		return err
	}
	if err := client.Rcpt(email); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: GRAI <%s>\r\nTo: %s\r\nDate: %s\r\nSubject: Your GRAI sign-in code\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\n\r\n"+
		"Your GRAI sign-in code is %s. It expires in 10 minutes.\r\n\r\n"+
		"Never share this code. If you did not request it, ignore this email.\r\n",
		m.from, email, time.Now().Format(time.RFC1123Z), code)
	if err != nil {
		return err
	}
	return w.Close()
}
