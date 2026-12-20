//go:build !sqlserver && !oracle

package main

import (
	"context"
	"database/sql/driver"
	"math"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// pgx's database/sql adapter decodes each PostgreSQL value with the codec of
// its column's type before any scan sees it, a scan into any too: numbers and
// booleans with strconv, dates and timestamps with pgx's own parser, and a MAC
// address sent in binary as text three times its size. The server names the
// type and format of every column, even ones the adapter did not ask for,
// because it may describe a statement as returning nothing and then describe
// its portal as it likes. A parser that refuses a value quotes all of it into
// its error, which database/sql formats again: 8 MiB of control bytes in an
// int8 column cost about 300 MiB. The text forms of these types take a few
// dozen bytes at most and their binary forms 8, so each connection refuses a
// longer value before the codec reads it.
const maxTypedValue = 1024

// boundedTypes bounds the type map of each connection the adapter opens,
// before the connection runs its first query. The worker's native pgx query
// on that connection uses the same map.
var boundedTypes = stdlib.OptionAfterConnect(func(_ context.Context, conn *pgx.Conn) error {
	boundTypes(conn.TypeMap())
	return nil
})

// boundTypes wraps the codecs that parse or expand a value.
func boundTypes(types *pgtype.Map) {
	bound := func(oid uint32, text, other int) {
		if t, ok := types.TypeForOID(oid); ok {
			types.RegisterType(&pgtype.Type{Name: t.Name, OID: oid, Codec: boundedCodec{Codec: t.Codec, text: text, other: other}})
		}
	}
	for _, oid := range []uint32{pgtype.BoolOID, pgtype.Int2OID, pgtype.Int4OID, pgtype.Int8OID, pgtype.OIDOID, pgtype.XIDOID, pgtype.CIDOID,
		pgtype.Float4OID, pgtype.Float8OID, pgtype.DateOID, pgtype.TimestampOID, pgtype.TimestamptzOID, pgtype.MacaddrOID, pgtype.Macaddr8OID} {
		bound(oid, maxTypedValue, maxTypedValue)
	}
	// A numeric value may have 147,000 digits as text, which reaches the
	// worker copied, not parsed. In binary, a 10-byte header can make pgx
	// build a number of 147,000 digits, which takes 50 MiB and about a fifth
	// of a second. The adapter asks for numeric as text and the native query
	// selects no numeric column, so only a server that ignores the request
	// sends binary.
	bound(pgtype.NumericOID, math.MaxInt, 0)
}

// boundedCodec refuses a value longer than the limit of its format before its
// codec reads it, so the codec never quotes it into an error.
type boundedCodec struct {
	pgtype.Codec
	text, other int // the longest value accepted in text format and in any other format
}

func (c boundedCodec) limit(format int16) int {
	if format == pgtype.TextFormatCode {
		return c.text
	}
	return c.other
}

func (c boundedCodec) PlanScan(m *pgtype.Map, oid uint32, format int16, target any) pgtype.ScanPlan {
	plan := c.Codec.PlanScan(m, oid, format, target)
	if plan == nil {
		return nil
	}
	return boundedPlan{ScanPlan: plan, limit: c.limit(format)}
}

func (c boundedCodec) DecodeDatabaseSQLValue(m *pgtype.Map, oid uint32, format int16, src []byte) (driver.Value, error) {
	if len(src) > c.limit(format) {
		return nil, errTypedValue
	}
	return c.Codec.DecodeDatabaseSQLValue(m, oid, format, src)
}

func (c boundedCodec) DecodeValue(m *pgtype.Map, oid uint32, format int16, src []byte) (any, error) {
	if len(src) > c.limit(format) {
		return nil, errTypedValue
	}
	return c.Codec.DecodeValue(m, oid, format, src)
}

type boundedPlan struct {
	pgtype.ScanPlan
	limit int
}

func (p boundedPlan) Scan(src []byte, target any) error {
	if len(src) > p.limit {
		return errTypedValue
	}
	return p.ScanPlan.Scan(src, target)
}
