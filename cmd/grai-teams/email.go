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

	"github.com/gaterook/grai/internal/teams/hub"
)

//go:embed email.html
var emailHTML string

//go:embed sign-in.html
var signInHTML string

//go:embed invitation.html
var invitationHTML string

//go:embed grai-mark.png
var graiMark []byte

type message struct {
	subject, preview, plain, body string
}

func signInMessage(code string) message {
	return message{
		subject: "Your GRAI sign-in code",
		preview: "Your one-time code expires in 10 minutes. Enter it only in GRAI on the device where you requested it.",
		plain: "Your GRAI sign-in code is " + code + ". It expires in 10 minutes.\n\n" +
			"Never share this code. If you did not request it, ignore this email.\n",
		body: strings.Replace(signInHTML, "{{code}}", html.EscapeString(code), 1),
	}
}

// The public guide never receives a group name, address or credential.
// Only the signed-in client can list or accept invitations.
const invitationURL = "https://grai.gaterook.com/invite/"

func invitationMessage(invite hub.Invitation) message {
	// Mail readers auto-link domains and URIs even in plain text. Leave
	// potentially clickable group names for the signed-in view in GRAI.
	group := "a GRAI group"
	if !strings.ContainsAny(invite.Group, "./:@\\。．｡\r\n\u2028\u2029") {
		group = invite.Group
	}
	role := map[string]string{"client": "a Client", "host": "a Host", "admin": "an Admin"}[invite.Role]
	return message{
		subject: "You're invited to a GRAI group",
		preview: "Open your group invitation or install GRAI to get started.",
		plain: "Join " + group + "\n\n" +
			invite.Inviter + " invited you to join as " + role + ".\n" +
			"Sign in with this email address to review the invitation.\n\n" +
			"Continue to GRAI: " + invitationURL + "\n" +
			"Install GRAI: " + invitationURL + "#install\n\n" +
			"If you don’t recognize the sender, you can ignore this email.\n",
		body: strings.NewReplacer(
			"{{inviter}}", html.EscapeString(invite.Inviter),
			"{{group}}", html.EscapeString(group),
			"{{role}}", html.EscapeString(role),
			"{{url}}", invitationURL,
		).Replace(invitationHTML),
	}
}

// The HTML alternative carries its own logo so opening a message
// never needs a request to an external server.
func (msg message) writeTo(w io.Writer, from, to string) error {
	alternatives := multipart.NewWriter(w)
	_, err := fmt.Fprintf(w, "From: GRAI <%s>\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n",
		from, to, time.Now().Format(time.RFC1123Z), msg.subject, alternatives.Boundary())
	if err != nil {
		return err
	}
	if err := writeTextPart(alternatives, "text/plain", msg.plain); err != nil {
		return err
	}

	var body bytes.Buffer
	related := multipart.NewWriter(&body)
	page := strings.NewReplacer("{{subject}}", msg.subject, "{{preview}}", msg.preview, "{{body}}", msg.body).Replace(emailHTML)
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
