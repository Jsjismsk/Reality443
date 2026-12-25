package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func TestStoreMigrationsSecretsAndBackup(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// Verify WAL mode is active.
	var jm string
	if err := s.DB.QueryRow(`PRAGMA journal_mode;`).Scan(&jm); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if jm != "wal" {
		t.Fatalf("expected WAL journal mode, got %q", jm)
	}

	// Verify CA and default template created.
	ca, err := s.LoadCA()
	if err != nil || len(ca.CertPEM) == 0 {
		t.Fatalf("LoadCA failed: %v", err)
	}
	ctrlCert, err := s.LoadControllerCert()
	if err != nil || len(ctrlCert.CertPEM) == 0 {
		t.Fatalf("LoadControllerCert failed: %v", err)
	}

	// Ensure admin creation and password verify.
	if err := s.EnsureAdmin("admin", "AdminPass!123", protocol.AdminRoleAdmin); err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}
	var hash string
	if err := s.DB.QueryRow(`SELECT password_hash FROM admin_users WHERE username = 'admin'`).Scan(&hash); err != nil {
		t.Fatalf("read admin hash: %v", err)
	}
	if !protocol.VerifyPassword("AdminPass!123", hash) {
		t.Fatalf("admin password hash failed verification")
	}

	// Secret encryption round-trip.
	enc, err := s.Encrypt("sensitive-node-key")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	dec, err := s.Decrypt(enc)
	if err != nil || dec != "sensitive-node-key" {
		t.Fatalf("Decrypt mismatch: %q %v", dec, err)
	}

	// Encrypted backup & restore into fresh directory.
	_ = s.SetSetting("custom_note", "hello-r4-v2")
	bk, err := s.ExportBackup("StrongBackupPass!")
	if err != nil {
		t.Fatalf("ExportBackup: %v", err)
	}
	restoreDir := filepath.Join(t.TempDir(), "restored")
	if err := RestoreBackup(restoreDir, "StrongBackupPass!", bk); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	s2, err := Open(restoreDir)
	if err != nil {
		t.Fatalf("Open restored: %v", err)
	}
	defer s2.Close()
	val, err := s2.GetSetting("custom_note")
	if err != nil || val != "hello-r4-v2" {
		t.Fatalf("restored setting mismatch: %q %v", val, err)
	}
	dec2, err := s2.Decrypt(enc)
	if err != nil || dec2 != "sensitive-node-key" {
		t.Fatalf("restored master key cannot decrypt previous secret: %q %v", dec2, err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "r4.db")); err != nil {
		t.Fatalf("missing restored db file")
	}
}
