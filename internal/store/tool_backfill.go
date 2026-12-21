package store

import (
	"context"
	"database/sql"
	"errors"
)

// LegacyToolPairs selects only the connection's old, hash-only reviews.
func (s *Store) LegacyToolPairs(ctx context.Context, connectionID string) ([]ToolPair, error) {
	return s.queryToolPairs(ctx, `
		SELECT `+toolPairCols+`
		FROM tool_pairs WHERE connection_id = ?
		  AND CASE WHEN json_valid(reviewed_definition_json)
		           THEN json_type(reviewed_definition_json, '$.definition') IS NULL END`, connectionID)
}

// BackfillReviewedDefinition updates only the signed snapshot if neither the
// connection nor the tool policy changed while its server was being probed:
// the pair and its connection must still be the rows the caller read, and the
// rows GRAI wrote last. It skips (false) a pair or connection that isn't.
func (s *Store) BackfillReviewedDefinition(ctx context.Context, pair ToolPair, conn Connection, reviewed string) (bool, error) {
	updated := false
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		cur, err := scanToolPair(tx.QueryRowContext(ctx, `SELECT `+toolPairCols+` FROM tool_pairs WHERE id=?`, pair.ID))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		cur.mark(st)
		if !VerifyToolPair(s.vault, cur) || cur.RowMAC != pair.RowMAC ||
			cur.ReviewedDefinitionJSON != pair.ReviewedDefinitionJSON || cur.UpdatedAt != pair.UpdatedAt {
			return nil
		}
		c, err := getConnection(ctx, tx, st, `id=?`, cur.ConnectionID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if !VerifyConnection(s.vault, c) || c.RowMAC != conn.RowMAC {
			return nil
		}
		next := cur
		next.ReviewedDefinitionJSON = reviewed
		if err := SignToolPair(s.vault, &next); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE tool_pairs SET reviewed_definition_json = ?, row_mac = ? WHERE id = ? AND row_mac = ?`,
			reviewed, next.RowMAC, cur.ID, cur.RowMAC)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		st.put(toolPairKey(cur.ID), next.RowMAC, toolPairOwner(cur.EndpointID, cur.ConnectionID))
		updated = true
		return nil
	})
	return updated, err
}
