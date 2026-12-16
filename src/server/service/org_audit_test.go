package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestOrgAuditFilterRetentionAndExport(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgAuditService(st)
	ctx := context.Background()
	actorID := int64(17)
	if err := svc.Record(ctx, 42, &actorID, "org.member.added", "user:23", "role=member"); err != nil {
		t.Fatalf("record audit event: %v", err)
	}
	entries, total, err := svc.ListFiltered(ctx, 42, 1, 50, OrgAuditFilter{Action: "org.member.added", Search: "member"})
	if err != nil || total != 1 || len(entries) != 1 {
		t.Fatalf("filtered audit list = %d/%d, err=%v; want 1/1", len(entries), total, err)
	}
	if err := svc.SetRetentionDays(ctx, 42, 365); err != nil {
		t.Fatalf("set retention: %v", err)
	}
	if got, err := svc.RetentionDays(ctx, 42); err != nil || got != 365 {
		t.Fatalf("retention = %d, err=%v; want 365", got, err)
	}
	export, err := svc.CreateExport(ctx, 42, "example-org", actorID, "json", OrgAuditFilter{})
	if err != nil {
		t.Fatalf("create export: %v", err)
	}
	saved, err := svc.GetExport(ctx, 42, export.ID)
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	var payload struct {
		ExportInfo map[string]any  `json:"export_info"`
		Events     []OrgAuditEntry `json:"events"`
	}
	if err := json.Unmarshal(saved.Body, &payload); err != nil || len(payload.Events) != 1 || payload.ExportInfo["hash"] == nil {
		t.Fatalf("invalid JSON audit export: events=%d info=%v err=%v", len(payload.Events), payload.ExportInfo, err)
	}
	if _, err := svc.GetExport(ctx, 43, export.ID); err == nil {
		t.Fatal("another organization accessed the export")
	}
}

func TestOrgAuditPDFExportPreservesAuditTextAndMetadata(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewOrgAuditService(st)
	ctx := context.Background()
	actorID := int64(9)
	if err := svc.Record(ctx, 77, &actorID, "backup.failed", "backup:annual", "Résumé export résumé"); err != nil {
		t.Fatalf("record audit event: %v", err)
	}
	export, err := svc.CreateExport(ctx, 77, "acme-corp", actorID, "pdf", OrgAuditFilter{})
	if err != nil {
		t.Fatalf("create PDF export: %v", err)
	}
	if export.ContentType != "application/pdf" {
		t.Fatalf("content type = %q, want application/pdf", export.ContentType)
	}
	entries, _, err := svc.ListFiltered(ctx, 77, 1, 250, OrgAuditFilter{})
	if err != nil {
		t.Fatalf("list events for PDF hash: %v", err)
	}
	serialized, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal PDF hash input: %v", err)
	}
	hash := sha256.Sum256(serialized)
	wantHash := "sha256:" + hex.EncodeToString(hash[:])
	saved, err := svc.GetExport(ctx, 77, export.ID)
	if err != nil {
		t.Fatalf("get PDF export: %v", err)
	}
	if !bytes.HasPrefix(saved.Body, []byte("%PDF-1.7")) || !bytes.Contains(saved.Body, []byte("%%EOF")) {
		t.Fatal("export is not a complete PDF document")
	}
	for _, expected := range []string{"/Count 1", "backup.failed", "acme-corp", "org_77", "user_9", "Total events: 1", wantHash, strings.TrimPrefix(pdfActualText("Résumé"), "FEFF")} {
		if !bytes.Contains(saved.Body, []byte(expected)) {
			t.Errorf("PDF export is missing %q", expected)
		}
	}
	if !strings.Contains(string(saved.Body), "startxref") {
		t.Fatal("PDF export is missing its cross-reference table")
	}
}
