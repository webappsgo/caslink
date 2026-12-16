package handler

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserConsentAppendRollsBackWhenAuditWriteFails(t *testing.T) {
	st := newSchemaTestStore(t)
	auth := service.NewAuthService(st)
	user := seedUser(t, auth, "consent-atomic", "consent-atomic@example.test")
	consents := service.NewUserConsentService(st, service.NewAuditService(st))
	if _, err := st.ServerDB.ExecContext(context.Background(), `CREATE TRIGGER reject_consent_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	err := consents.Append(context.Background(), user.ID, map[string]bool{"preferences": true}, "1", "account_update", time.Now(), "", "")
	if err == nil {
		t.Fatal("consent append succeeded despite the required audit write failing")
	}
	var count int
	if err := st.UsersDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM user_consents WHERE user_id = ?`, user.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("consent history retained %d rows after audit failure", count)
	}
}
