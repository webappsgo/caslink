package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

type securityPGPDeadlineDB struct {
	DatabaseAccess
	queryRowDeadlines []time.Duration
	queryDeadlines    []time.Duration
}

func (db *securityPGPDeadlineDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	deadline, ok := ctx.Deadline()
	if ok {
		db.queryRowDeadlines = append(db.queryRowDeadlines, time.Until(deadline))
	}
	return db.DatabaseAccess.QueryRowContext(ctx, query, args...)
}

func (db *securityPGPDeadlineDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	deadline, ok := ctx.Deadline()
	if ok {
		db.queryDeadlines = append(db.queryDeadlines, time.Until(deadline))
	}
	return db.DatabaseAccess.QueryContext(ctx, query, args...)
}

func TestSecurityPGPReadsHaveOperationDeadlines(t *testing.T) {
	st := newSchemaTestStore(t)
	usersDB := &securityPGPDeadlineDB{DatabaseAccess: st.UsersDB}
	serverDB := &securityPGPDeadlineDB{DatabaseAccess: st.ServerDB}
	st.UsersDB = usersDB
	st.ServerDB = serverDB

	if _, err := st.GetAdminSecurityPublicKey(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListAdminSecurityRecipients(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetSecurityPGPMetadata(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertDeadline := func(name string, got time.Duration, want time.Duration) {
		t.Helper()
		if got < want-time.Second || got > want {
			t.Errorf("%s deadline has %s remaining, want within one second of %s", name, got, want)
		}
	}
	if len(usersDB.queryRowDeadlines) != 1 || len(usersDB.queryDeadlines) != 1 || len(serverDB.queryRowDeadlines) != 1 {
		t.Fatalf("recorded deadlines: user rows=%d user row=%d server row=%d, want 1 each", len(usersDB.queryDeadlines), len(usersDB.queryRowDeadlines), len(serverDB.queryRowDeadlines))
	}
	assertDeadline("admin public key", usersDB.queryRowDeadlines[0], 5*time.Second)
	assertDeadline("admin security recipients", usersDB.queryDeadlines[0], 15*time.Second)
	assertDeadline("security PGP metadata", serverDB.queryRowDeadlines[0], 5*time.Second)
}

func TestSecurityPGPMetadataAndExportReservation(t *testing.T) {
	store := newSchemaTestStore(t)
	ctx := context.Background()
	if _, found, err := store.GetSecurityPGPMetadata(ctx); err != nil || found {
		t.Fatalf("empty PGP metadata = (found=%v, err=%v)", found, err)
	}

	created := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.FixedZone("test", -5*60*60))
	rotated := created.Add(24 * time.Hour)
	want := SecurityPGPMetadata{
		Fingerprint:         "0123456789ABCDEF",
		CreatedAt:           created,
		ExpiresAt:           created.AddDate(1, 0, 0),
		LastRotatedAt:       &rotated,
		KeyserversPublished: "[\"keys.example.test\"]",
		Revoked:             true,
	}
	if err := store.SaveSecurityPGPMetadata(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, found, err := store.GetSecurityPGPMetadata(ctx)
	if err != nil || !found {
		t.Fatalf("GetSecurityPGPMetadata() = (found=%v, err=%v)", found, err)
	}
	if got.Fingerprint != want.Fingerprint || !got.CreatedAt.Equal(created) || !got.ExpiresAt.Equal(want.ExpiresAt) || got.LastRotatedAt == nil || !got.LastRotatedAt.Equal(rotated) || got.KeyserversPublished != want.KeyserversPublished || !got.Revoked {
		t.Fatalf("PGP metadata round trip = %+v, want %+v", got, want)
	}
	want.Revoked = false
	if err := store.SaveSecurityPGPMetadata(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, found, err = store.GetSecurityPGPMetadata(ctx)
	if err != nil || !found || got.Revoked {
		t.Fatalf("PGP metadata update = (%+v, %v, %v)", got, found, err)
	}

	now := time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC)
	if err := store.ReserveSecurityPGPExport(ctx, 7, now); err != nil {
		t.Fatalf("first private-key export reservation failed: %v", err)
	}
	if err := store.ReserveSecurityPGPExport(ctx, 7, now.Add(59*time.Minute)); !errors.Is(err, ErrSecurityPGPExportRateLimited) {
		t.Fatalf("early repeated export error = %v", err)
	}
	if err := store.ReserveSecurityPGPExport(ctx, 7, now.Add(time.Hour)); err != nil {
		t.Fatalf("export reservation after one hour failed: %v", err)
	}
}

func TestAdminSecurityPublicKeysAreScopedAndListedForNotification(t *testing.T) {
	store := newSchemaTestStore(t)
	ctx := context.Background()
	if _, err := store.UsersDB.ExecContext(ctx, `INSERT INTO admins (username,email,password_hash,is_primary) VALUES ('primary','primary@example.test','hash',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UsersDB.ExecContext(ctx, `INSERT INTO admins (username,email,password_hash,is_primary) VALUES ('secondary','secondary@example.test','hash',0)`); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminSecurityPublicKey(ctx, 1, "armored public key"); err != nil {
		t.Fatal(err)
	}
	key, err := store.GetAdminSecurityPublicKey(ctx, 1)
	if err != nil || key != "armored public key" {
		t.Fatalf("GetAdminSecurityPublicKey() = %q, %v", key, err)
	}
	recipients, err := store.ListAdminSecurityRecipients(ctx)
	if err != nil || len(recipients) != 2 {
		t.Fatalf("ListAdminSecurityRecipients() = %+v, %v", recipients, err)
	}
	if recipients[0].AdminID != 1 || recipients[0].Username != "primary" || recipients[0].Email != "primary@example.test" || recipients[0].PublicKey != "armored public key" || recipients[1].PublicKey != "" {
		t.Fatalf("unexpected recipient list: %+v", recipients)
	}
	if err := store.SetAdminSecurityPublicKey(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	key, err = store.GetAdminSecurityPublicKey(ctx, 1)
	if err != nil || key != "" {
		t.Fatalf("cleared key = %q, %v", key, err)
	}
}

func TestCommitSecurityPGPRotationTransformsEncryptedReports(t *testing.T) {
	store := newSchemaTestStore(t)
	ctx := context.Background()
	if err := store.InsertSecurityReport(SecurityReport{
		TrackingID: "report-1", IDWindow: 1, Severity: "high", Component: "web",
		Status: "received", BodyEncrypted: "old-ciphertext", BodyAlgorithm: "pgp",
		ContactEncrypted: "contact-ciphertext", CreditPreference: "no", TokenHash: "hash",
	}); err != nil {
		t.Fatal(err)
	}
	meta := SecurityPGPMetadata{
		Fingerprint: "FEDCBA9876543210", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().AddDate(1, 0, 0),
	}
	calls := 0
	if err := store.CommitSecurityPGPRotation(ctx, meta, func(ciphertext string) (string, error) {
		calls++
		if ciphertext != "old-ciphertext" {
			t.Fatalf("rotation received unexpected ciphertext %q", ciphertext)
		}
		return "new-ciphertext", nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("transform called %d times, want 1", calls)
	}
	var encrypted string
	if err := store.ServerDB.QueryRowContext(ctx, `SELECT body_enc FROM security_reports WHERE tracking_id=?`, "report-1").Scan(&encrypted); err != nil || encrypted != "new-ciphertext" {
		t.Fatalf("rotated ciphertext = %q, err=%v", encrypted, err)
	}
	if _, found, err := store.GetSecurityPGPMetadata(ctx); err != nil || !found {
		t.Fatalf("rotation metadata missing: found=%v err=%v", found, err)
	}
	if err := store.CommitSecurityPGPRotation(ctx, meta, nil); err == nil {
		t.Fatal("rotation without a report transform was accepted")
	}
}
