//go:build !sqlserver && !oracle

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
)

// message encodes a PostgreSQL backend message.
func message(kind byte, body []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(body)+4)), body...)
}

// trickle reads the stream through a pgStatuses in reads of size bytes.
func trickle(stream []byte, size int) error {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		for b := stream; len(b) > 0; b = b[min(size, len(b)):] {
			if _, err := server.Write(b[:min(size, len(b))]); err != nil {
				break
			}
		}
		server.Close()
	}()
	_, err := io.Copy(io.Discard, &pgStatuses{Reader: client})
	return err
}

func TestParameterStatusCounterFollowsFraming(t *testing.T) {
	// Row bodies full of the byte 'S' must not count as ParameterStatus
	// messages, however the reads split the headers.
	var stream []byte
	for range 2000 {
		stream = append(stream, message('D', bytes.Repeat([]byte{'S'}, 37))...)
	}
	for range maxParameterStatuses {
		stream = append(stream, message('S', []byte("name\x00value\x00"))...)
	}
	for _, size := range []int{1, 3, 5, 7, 4096} {
		if err := trickle(stream, size); err != nil {
			t.Fatalf("reads of %d bytes: %v", size, err)
		}
		if err := trickle(append(stream, message('S', []byte("one\x00more\x00"))...), size); !errors.Is(err, errStatusFlood) {
			t.Fatalf("reads of %d bytes: one status over the limit was accepted: %v", size, err)
		}
	}
	// The bytes of the statuses count too.
	long := message('S', append(bytes.Repeat([]byte{'v'}, maxParameterStatusBytes-3), "\x00x\x00"...))
	if err := trickle(long, 4096); err != nil {
		t.Fatalf("a status of %d bytes was refused: %v", maxParameterStatusBytes, err)
	}
	if err := trickle(append(long, message('S', []byte{0})...), 4096); !errors.Is(err, errStatusFlood) {
		t.Fatalf("statuses over %d bytes were accepted: %v", maxParameterStatusBytes, err)
	}
}

func TestListMessagesFollowFraming(t *testing.T) {
	// An authentication request or a protocol negotiation over 64 KiB is
	// refused by what its header announces, however the reads split it;
	// rows of any size around them pass.
	const limit = 64 << 10
	row := message('D', bytes.Repeat([]byte{'R'}, limit+1))
	for _, kind := range []byte{'R', 'v'} {
		largest := message(kind, make([]byte, limit))
		over := message(kind, make([]byte, limit+1))
		for _, size := range []int{1, 3, 5, 7, 4096} {
			if err := trickle(slices.Concat(row, largest, row), size); err != nil {
				t.Fatalf("%c of %d bytes in reads of %d bytes: %v", kind, limit, size, err)
			}
			if err := trickle(slices.Concat(row, over), size); !errors.Is(err, errListMessage) {
				t.Fatalf("%c of %d bytes in reads of %d bytes was accepted: %v", kind, limit+1, size, err)
			}
		}
	}
}
