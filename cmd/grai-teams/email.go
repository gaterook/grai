package main

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"slices"
	"strings"
	"time"
)

//go:embed sign-in.html
var signInHTML string

//go:embed grai-mark.png
var graiMark []byte

// The HTML alternative carries its own logo so opening a sign-in message
// never needs a request to an external server.
func writeSignInMessage(w io.Writer, from, to, code string) error {
	alternatives := multipart.NewWriter(w)
	_, err := fmt.Fprintf(w, "From: GRAI <%s>\r\nTo: %s\r\nDate: %s\r\nSubject: Your GRAI sign-in code\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n",
		from, to, time.Now().Format(time.RFC1123Z), alternatives.Boundary())
	if err != nil {
		return err
	}
	plain := "Your GRAI sign-in code is " + code + ". It expires in 10 minutes.\n\n" +
		"Never share this code. If you did not request it, ignore this email.\n"
	if err := writeTextPart(alternatives, "text/plain", plain); err != nil {
		return err
	}

	var body bytes.Buffer
	related := multipart.NewWriter(&body)
	page := strings.Replace(signInHTML, "{{code}}", html.EscapeString(code), 1)
	if err := writeTextPart(related, "text/html", page); err != nil {
		return err
	}
	logo, err := related.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {"image/png"},
		"Content-Id":                {"<grai-mark@gaterook.com>"},
		"Content-Disposition":       {"inline"},
		"Content-Transfer-Encoding": {"base64"},
	})
	if err != nil {
		return err
	}
	// Each 57-byte chunk encodes to one 76-character MIME line.
	for chunk := range slices.Chunk(graiMark, 57) {
		if _, err := io.WriteString(logo, base64.StdEncoding.EncodeToString(chunk)+"\r\n"); err != nil {
			return err
		}
	}
	if err := related.Close(); err != nil {
		return err
	}
	part, err := alternatives.CreatePart(textproto.MIMEHeader{
		"Content-Type": {fmt.Sprintf(`multipart/related; type="text/html"; boundary=%q`, related.Boundary())},
	})
	if err != nil {
		return err
	}
	if _, err := body.WriteTo(part); err != nil {
		return err
	}
	return alternatives.Close()
}

func writeTextPart(message *multipart.Writer, mediaType, content string) error {
	part, err := message.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {mediaType + "; charset=utf-8"},
		"Content-Transfer-Encoding": {"quoted-printable"},
	})
	if err != nil {
		return err
	}
	encoded := quotedprintable.NewWriter(part)
	if _, err := io.WriteString(encoded, content); err != nil {
		return err
	}
	return encoded.Close()
}
