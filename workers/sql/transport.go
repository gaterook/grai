package main

import (
	"crypto/tls"
	"crypto/x509"
)

func (q query) tlsConfig() (*tls.Config, error) {
	opt := q.cfg.Connection
	if opt.SSLMode == "disable" {
		if opt.CACertificate != "" {
			return nil, errConfig
		}
		return nil, nil
	}
	cfg := &tls.Config{ServerName: opt.Host, MinVersion: tls.VersionTLS12}
	if opt.CACertificate != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(opt.CACertificate)) {
			return nil, errConfig
		}
	}
	switch opt.SSLMode {
	case "require":
		// Explicit encryption-only mode. MySQL Auto is handled separately
		// once the driver knows whether the destination is local or tunneled.
		if opt.CACertificate != "" {
			return nil, errConfig
		}
		cfg.InsecureSkipVerify = true
	case "verify-ca":
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errDestination
			}
			intermediate := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediate.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: cfg.RootCAs, Intermediates: intermediate})
			return err
		}
	}
	return cfg, nil
}
