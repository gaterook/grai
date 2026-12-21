package mcp

import (
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/store"
)

func TestDraftExpiryGuidesTheModel(t *testing.T) {
	s := discoverySession(t)
	ctx := t.Context()
	d := store.ConnectionDraft{
		ID: "dr_old", Name: "expired", Type: "postgres", Env: "dev", Status: "draft",
		CreatedAt: time.Now().Add(-3 * time.Hour).UnixMilli(), ExpiresAt: time.Now().Add(-time.Hour).UnixMilli(),
	}
	if err := s.engine.Store().CreateConnectionDraft(ctx, &d); err != nil {
		t.Fatal(err)
	}
	_, err := s.engine.GetDraft(ctx, d.ID)
	if err == nil || !strings.Contains(err.Error(), "Add connection") {
		t.Fatalf("person: %v", err)
	}
	msg := draftErrorText(err)
	if !strings.Contains(msg, d.ID) || !strings.Contains(msg, time.UnixMilli(d.ExpiresAt).UTC().Format(time.RFC3339)) || !strings.Contains(msg, "create_connection_draft") {
		t.Fatalf("model: %q", msg)
	}
}
