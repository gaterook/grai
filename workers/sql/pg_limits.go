//go:build !sqlserver && !oracle

package main

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/jackc/pgx/v5/pgproto3"
)

const (
	// maxParameterStatuses and maxParameterStatusBytes cap the ParameterStatus
	// messages of one connection. pgx keeps every name it receives for the
	// connection's life. A server reports about 15 short settings at startup
	// and one more message for each reported setting that changes.
	maxParameterStatuses    = 1024
	maxParameterStatusBytes = 64 << 10
	// maxListMessage caps an authentication request or a protocol
	// negotiation. pgx decodes their SASL mechanisms or unrecognized options
	// into a list that takes 16 bytes for each byte of the message, so one
	// message as large as a row took more than 1 GiB. Real ones take a few
	// hundred bytes; GSSAPI, whose tokens are larger, has no provider here.
	maxListMessage = 64 << 10
)

var (
	errStatusFlood = errors.New("too many ParameterStatus messages")
	errListMessage = errors.New("PostgreSQL authentication request or protocol negotiation over 64 KiB")
)

// pgStatuses follows the message framing of the decrypted stream that pgx's
// frontend reads. It refuses a server that floods it with ParameterStatus
// messages, or announces an authentication request or protocol negotiation
// larger than real servers send, before pgx allocates its body. It wraps the
// frontend's reader rather than the connection: pgx needs the *tls.Conn
// itself for SCRAM channel binding.
type pgStatuses struct {
	io.Reader
	header        [5]byte
	have          int   // header bytes of the current message read so far
	body          int64 // body bytes of the current message still to come
	statuses      int
	statusesBytes int64
}

func (c *pgStatuses) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	for b := p[:max(n, 0)]; len(b) > 0; {
		if c.body > 0 {
			skip := min(int64(len(b)), c.body)
			c.body -= skip
			b = b[skip:]
			continue
		}
		k := copy(c.header[c.have:], b)
		c.have += k
		b = b[k:]
		if c.have < len(c.header) {
			break
		}
		c.have = 0
		// The length counts itself. pgx refuses a length under 4 or over
		// maxServerMessage once it has read this header.
		c.body = int64(binary.BigEndian.Uint32(c.header[1:])) - 4
		switch c.header[0] {
		case 'S':
			c.statuses++
			c.statusesBytes += c.body
			if c.statuses > maxParameterStatuses || c.statusesBytes > maxParameterStatusBytes {
				return 0, errStatusFlood
			}
		case 'R', 'v':
			if c.body > maxListMessage {
				return 0, errListMessage
			}
		}
	}
	return n, err
}

// serverLimit reports an authentication request or protocol negotiation
// refused as larger than real servers send.
func serverLimit(err error) bool { return errors.Is(err, errListMessage) }

// tooLarge reports a PostgreSQL message over maxServerMessage or a flood of
// ParameterStatus messages.
func tooLarge(err error) bool {
	var message *pgproto3.ExceededMaxBodyLenErr
	return errors.As(err, &message) || errors.Is(err, errStatusFlood)
}
