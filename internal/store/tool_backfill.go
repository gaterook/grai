package store

import "context"

// LegacyToolPairs selects only the connection's old, hash-only reviews.
func (s *Store) LegacyToolPairs(ctx context.Context, connectionID string) ([]ToolPair, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, endpoint_id, connection_id, tool_name, mode, prod_mode, limits_json,
		       definition_hash, reviewed_definition_json, temp_bypass_until, updated_at, row_mac
		FROM tool_pairs WHERE connection_id = ?
		  AND CASE WHEN json_valid(reviewed_definition_json)
		           THEN json_type(reviewed_definition_json, '$.definition') IS NULL END`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pairs []ToolPair
	for rows.Next() {
		pair, err := scanToolPair(rows)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, pair)
	}
	return pairs, rows.Err()
}

// BackfillReviewedDefinition updates only the signed snapshot if neither the
// connection nor the tool policy changed while its server was being probed.
func (s *Store) BackfillReviewedDefinition(ctx context.Context, pair ToolPair, conn Connection, reviewed string) (bool, error) {
	oldMAC, oldReview := pair.RowMAC, pair.ReviewedDefinitionJSON
	pair.ReviewedDefinitionJSON = reviewed
	if err := SignToolPair(s.vault, &pair); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE tool_pairs SET reviewed_definition_json = ?, row_mac = ?
		WHERE id = ? AND row_mac = ? AND reviewed_definition_json = ? AND updated_at = ?
		  AND EXISTS (SELECT 1 FROM connections WHERE id = tool_pairs.connection_id AND row_mac = ?)`,
		reviewed, pair.RowMAC, pair.ID, oldMAC, oldReview, pair.UpdatedAt, conn.RowMAC)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
