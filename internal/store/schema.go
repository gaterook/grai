package store

// schemaVersion is the newest number that this release writes into
// schema_migrations. A release refuses data with a higher one (ErrNewerData).
const schemaVersion = 4

// Automatic updates go back to the previous release only while the layout of the
// data is the same (DataFormat). A change that an earlier release cannot read
// needs a new number in schema_migrations.
const schemaV1SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
	key        TEXT PRIMARY KEY,
	value      TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
	id          TEXT PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL,
	env         TEXT NOT NULL,
	read_only   INTEGER NOT NULL DEFAULT 0,
	enabled     INTEGER NOT NULL DEFAULT 1,
	limits_json TEXT NOT NULL DEFAULT '{}',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	row_mac     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connections (
	id             TEXT PRIMARY KEY,
	name           TEXT NOT NULL UNIQUE,
	type           TEXT NOT NULL,
	env            TEXT NOT NULL,
	config_json    TEXT NOT NULL DEFAULT '{}',
	config_version INTEGER NOT NULL DEFAULT 1,
	enabled        INTEGER NOT NULL DEFAULT 1,
	metadata_json  TEXT NOT NULL DEFAULT '{}',
	created_at     INTEGER NOT NULL,
	updated_at     INTEGER NOT NULL,
	row_mac        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
	id            TEXT PRIMARY KEY,
	connection_id TEXT NOT NULL,
	field         TEXT NOT NULL,
	version       INTEGER NOT NULL DEFAULT 1,
	ciphertext    BLOB NOT NULL,
	source        TEXT NOT NULL DEFAULT 'local',
	metadata_json TEXT NOT NULL DEFAULT '{}',
	updated_at    INTEGER NOT NULL,
	UNIQUE(connection_id, field),
	FOREIGN KEY(connection_id) REFERENCES connections(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tool_pairs (
	id                       TEXT PRIMARY KEY,
	endpoint_id              TEXT NOT NULL,
	connection_id            TEXT NOT NULL,
	tool_name                TEXT NOT NULL,
	mode                     TEXT NOT NULL,
	prod_mode                TEXT NOT NULL DEFAULT '',
	limits_json              TEXT NOT NULL DEFAULT '{}',
	definition_hash          TEXT NOT NULL DEFAULT '',
	reviewed_definition_json TEXT NOT NULL DEFAULT '',
	temp_bypass_until        INTEGER,
	updated_at               INTEGER NOT NULL,
	row_mac                  TEXT NOT NULL,
	UNIQUE(endpoint_id, connection_id, tool_name),
	FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE,
	FOREIGN KEY(connection_id) REFERENCES connections(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS approvals (
	id                  TEXT PRIMARY KEY,
	handle              TEXT NOT NULL UNIQUE,
	kind                TEXT NOT NULL,
	endpoint_id         TEXT NOT NULL,
	endpoint_slug       TEXT NOT NULL,
	client_id           TEXT NOT NULL,
	client_label        TEXT NOT NULL DEFAULT '',
	connection_id       TEXT NOT NULL DEFAULT '',
	connection_name     TEXT NOT NULL DEFAULT '',
	env                 TEXT NOT NULL DEFAULT 'dev',
	tool_name           TEXT NOT NULL DEFAULT '',
	tool_key            TEXT NOT NULL DEFAULT '',
	status              TEXT NOT NULL,
	version             INTEGER NOT NULL DEFAULT 0,
	digest              TEXT NOT NULL,
	action_sha256       TEXT NOT NULL,
	rule_id             TEXT NOT NULL DEFAULT '',
	comment_policy      TEXT NOT NULL DEFAULT 'optional',
	call_json           TEXT NOT NULL DEFAULT '{}',
	action_preview_json TEXT NOT NULL DEFAULT '{}',
	prepared_state_json TEXT NOT NULL DEFAULT '',
	change_request_json TEXT NOT NULL DEFAULT '',
	result_json         TEXT,
	result_expires_at   INTEGER,
	error_text          TEXT NOT NULL DEFAULT '',
	outcome_unknown     INTEGER NOT NULL DEFAULT 0,
	created_at          INTEGER NOT NULL,
	expires_at          INTEGER NOT NULL,
	resolved_at         INTEGER,
	resolved_by         TEXT NOT NULL DEFAULT '',
	decided_via         TEXT NOT NULL DEFAULT '',
	comment             TEXT NOT NULL DEFAULT '',
	row_mac             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires ON approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_approvals_dedup ON approvals(endpoint_id, client_id, digest, status);
CREATE INDEX IF NOT EXISTS idx_approvals_client_status ON approvals(client_id, status);

CREATE TABLE IF NOT EXISTS client_grants (
	id           TEXT PRIMARY KEY,
	client_name  TEXT NOT NULL,
	endpoint_id  TEXT NOT NULL,
	status       TEXT NOT NULL DEFAULT 'active',
	created_at   INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	revoked_at   INTEGER,
	row_mac      TEXT NOT NULL DEFAULT '',
	FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_client_grants_endpoint ON client_grants(endpoint_id, status);

CREATE TABLE IF NOT EXISTS audit_tool_calls (
	id                INTEGER PRIMARY KEY AUTOINCREMENT,
	call_id           TEXT NOT NULL,
	phase             TEXT NOT NULL,
	created_at        INTEGER NOT NULL,
	hour_bucket       INTEGER NOT NULL,
	endpoint_slug     TEXT NOT NULL DEFAULT '',
	tool_name         TEXT NOT NULL DEFAULT '',
	tool_key          TEXT NOT NULL DEFAULT '',
	connection_name   TEXT NOT NULL DEFAULT '',
	env               TEXT NOT NULL DEFAULT '',
	client            TEXT NOT NULL DEFAULT '',
	client_info_json  TEXT,
	token_label       TEXT NOT NULL DEFAULT '',
	principal_kind    TEXT NOT NULL DEFAULT '',
	ingress           TEXT NOT NULL DEFAULT '',
	caller_ip         TEXT NOT NULL DEFAULT '',
	protocol_version  TEXT NOT NULL DEFAULT '',
	approval_delivery TEXT NOT NULL DEFAULT '',
	trace_id          TEXT NOT NULL DEFAULT '',
	span_id           TEXT NOT NULL DEFAULT '',
	args_masked_json  TEXT,
	args_sha256       TEXT NOT NULL DEFAULT '',
	request_bytes     INTEGER,
	classification    TEXT NOT NULL DEFAULT '',
	decision          TEXT NOT NULL DEFAULT '',
	rule_id           TEXT NOT NULL DEFAULT '',
	approval_id       TEXT NOT NULL DEFAULT '',
	duration_ms       INTEGER,
	gateway_ms        INTEGER,
	resource_ms       INTEGER,
	approval_wait_ms  INTEGER,
	result_bytes      INTEGER,
	result_sha256     TEXT NOT NULL DEFAULT '',
	result_preview    TEXT NOT NULL DEFAULT '',
	masked_count      INTEGER,
	truncated         INTEGER,
	error_kind        TEXT NOT NULL DEFAULT '',
	error_message     TEXT NOT NULL DEFAULT '',
	facets_json       TEXT,
	action_sha256     TEXT NOT NULL DEFAULT '',
	executed_sha256   TEXT NOT NULL DEFAULT '',
	outcome_unknown   INTEGER,
	decided_via       TEXT NOT NULL DEFAULT '',
	comment_sha256    TEXT NOT NULL DEFAULT '',
	prev_sha256       TEXT NOT NULL,
	row_sha256        TEXT NOT NULL,
	row_mac           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_tool_calls_call_id ON audit_tool_calls(call_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool_calls_created ON audit_tool_calls(created_at);

CREATE TRIGGER IF NOT EXISTS trg_audit_tool_calls_no_update
BEFORE UPDATE ON audit_tool_calls
BEGIN
	SELECT RAISE(ABORT, 'audit_tool_calls is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_tool_calls_no_delete
BEFORE DELETE ON audit_tool_calls
BEGIN
	SELECT RAISE(ABORT, 'audit_tool_calls is append-only');
END;

CREATE TABLE IF NOT EXISTS audit_setup_changes (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	created_at      INTEGER NOT NULL,
	what            TEXT NOT NULL,
	subject         TEXT NOT NULL,
	change_from     TEXT NOT NULL DEFAULT '',
	change_to       TEXT NOT NULL DEFAULT '',
	reason          TEXT NOT NULL DEFAULT '',
	by_actor        TEXT NOT NULL DEFAULT '',
	env             TEXT NOT NULL DEFAULT '',
	endpoint_slug   TEXT NOT NULL DEFAULT '',
	connection_name TEXT NOT NULL DEFAULT '',
	details_json    TEXT,
	prev_sha256     TEXT NOT NULL,
	row_sha256      TEXT NOT NULL,
	row_mac         TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_setup_changes_created ON audit_setup_changes(created_at);

CREATE TRIGGER IF NOT EXISTS trg_audit_setup_changes_no_update
BEFORE UPDATE ON audit_setup_changes
BEGIN
	SELECT RAISE(ABORT, 'audit_setup_changes is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_setup_changes_no_delete
BEFORE DELETE ON audit_setup_changes
BEGIN
	SELECT RAISE(ABORT, 'audit_setup_changes is append-only');
END;

CREATE TABLE IF NOT EXISTS form_tickets (
	id         TEXT PRIMARY KEY,
	client_id  TEXT NOT NULL,
	kind       TEXT NOT NULL,
	target_id  TEXT NOT NULL DEFAULT '',
	field      TEXT NOT NULL DEFAULT '',
	consumed   INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_form_tickets_expires ON form_tickets(expires_at);

CREATE TABLE IF NOT EXISTS connection_drafts (
	id                 TEXT PRIMARY KEY,
	name               TEXT NOT NULL,
	type               TEXT NOT NULL,
	env                TEXT NOT NULL,
	config_json        TEXT NOT NULL DEFAULT '{}',
	secret_fields_json TEXT NOT NULL DEFAULT '[]',
	status             TEXT NOT NULL DEFAULT 'draft',
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL,
	expires_at         INTEGER NOT NULL,
	row_mac            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS draft_secrets (
	id            TEXT PRIMARY KEY,
	draft_id      TEXT NOT NULL,
	field         TEXT NOT NULL,
	version       INTEGER NOT NULL DEFAULT 1,
	ciphertext    BLOB NOT NULL,
	source        TEXT NOT NULL DEFAULT 'local',
	metadata_json TEXT NOT NULL DEFAULT '{}',
	updated_at    INTEGER NOT NULL,
	UNIQUE(draft_id, field),
	FOREIGN KEY(draft_id) REFERENCES connection_drafts(id) ON DELETE CASCADE
);
`

const schemaV3SQL = `
CREATE TABLE IF NOT EXISTS audit_call_details (
	call_id          TEXT PRIMARY KEY,
	connection_type  TEXT NOT NULL DEFAULT '',
	connection_env   TEXT NOT NULL DEFAULT '',
	client_name      TEXT NOT NULL DEFAULT '',
	action_language  TEXT NOT NULL DEFAULT '',
	action_text      TEXT NOT NULL DEFAULT '',
	arguments_json   TEXT NOT NULL DEFAULT '',
	result_preview   TEXT NOT NULL DEFAULT '',
	policy_reason    TEXT NOT NULL DEFAULT '',
	error_detail     TEXT NOT NULL DEFAULT '',
	approval_id      TEXT NOT NULL DEFAULT '',
	created_at_ms    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_call_details_approval ON audit_call_details(approval_id);

CREATE TABLE IF NOT EXISTS audit_setup_details (
	change_id        TEXT PRIMARY KEY,
	detail_json      TEXT NOT NULL DEFAULT '',
	error_detail     TEXT NOT NULL DEFAULT ''
);
`

// schemaV4Columns are the columns schema v4 adds to tables of earlier releases.
// CREATE TABLE above already has them for a new database; ALTER TABLE ... ADD
// COLUMN is not idempotent, so each is added only when PRAGMA table_info lacks it.
var schemaV4Columns = []struct{ table, column, decl string }{
	{"audit_tool_calls", "row_mac", "TEXT NOT NULL DEFAULT ''"},
	{"audit_setup_changes", "row_mac", "TEXT NOT NULL DEFAULT ''"},
	{"client_grants", "row_mac", "TEXT NOT NULL DEFAULT ''"},
	{"connection_drafts", "row_mac", "TEXT NOT NULL DEFAULT ''"},
}

// schemaV4SQL holds the registry of the protected rows GRAI wrote last: per
// row a key, a tag (its MAC, or a hash of a stored secret's ciphertext) and
// the row owning it. The integrity head carries its count and digest.
const schemaV4SQL = `
CREATE TABLE IF NOT EXISTS integrity_rows (
	key   TEXT PRIMARY KEY,
	tag   TEXT NOT NULL,
	owner TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
`
