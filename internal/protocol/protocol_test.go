package protocol

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestCAAndMTLSConfigs(t *testing.T) {
	ca, err := GenerateCA("r4-test-ca")
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	srv, err := IssueLeafCert(ca, "agent-1", []string{"127.0.0.1"}, time.Hour, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		t.Fatalf("IssueLeafCert server: %v", err)
	}
	cli, err := IssueLeafCert(ca, "controller", nil, time.Hour, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("IssueLeafCert client: %v", err)
	}
	srvCfg, err := BuildMTLSServerConfig(srv.CertPEM, srv.KeyPEM, ca.CertPEM, true, []string{cli.Fingerprint})
	if err != nil {
		t.Fatalf("BuildMTLSServerConfig: %v", err)
	}
	if srvCfg.MinVersion < tls.VersionTLS13 || srvCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("unexpected mTLS server config: minVersion=%x clientAuth=%v", srvCfg.MinVersion, srvCfg.ClientAuth)
	}
	cliCfg, err := BuildMTLSClientConfig(cli.CertPEM, cli.KeyPEM, ca.CertPEM, srv.Fingerprint, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildMTLSClientConfig: %v", err)
	}
	if len(cliCfg.Certificates) != 1 {
		t.Fatalf("expected 1 client cert")
	}
	if !FingerprintsEqual(srv.Fingerprint, strings.ReplaceAll(strings.ToLower(srv.Fingerprint), ":", "")) {
		t.Fatalf("expected normalized fingerprint equality")
	}
	if FingerprintsEqual(srv.Fingerprint, cli.Fingerprint) {
		t.Fatalf("different certs should not match")
	}
}

func TestCryptoPrimitives(t *testing.T) {
	hash, err := HashPassword("Sup3rS3cret!Pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("Sup3rS3cret!Pass", hash) {
		t.Fatalf("VerifyPassword should succeed")
	}
	if VerifyPassword("WrongPassword", hash) {
		t.Fatalf("VerifyPassword should reject wrong password")
	}

	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	enc, err := EncryptSecret(key, "top-secret-uuid")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	dec, err := DecryptSecret(key, enc)
	if err != nil || dec != "top-secret-uuid" {
		t.Fatalf("DecryptSecret got %q err=%v", dec, err)
	}

	bk, err := EncryptBackup("backup-pass-123", []byte("sqlite-bytes"))
	if err != nil {
		t.Fatalf("EncryptBackup: %v", err)
	}
	if _, err := DecryptBackup("wrong-pass-123", bk); err == nil {
		t.Fatalf("expected backup decrypt failure on wrong passphrase")
	}
	got, err := DecryptBackup("backup-pass-123", bk)
	if err != nil || string(got) != "sqlite-bytes" {
		t.Fatalf("DecryptBackup mismatch: %q %v", got, err)
	}

	totpSecret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Now().UTC()
	code, err := TOTPCode(totpSecret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if !VerifyTOTP(totpSecret, code, now) {
		t.Fatalf("VerifyTOTP should accept current code")
	}
	if !VerifyTOTP(totpSecret, code, now.Add(25*time.Second)) {
		t.Fatalf("VerifyTOTP should accept ±1 step window")
	}
	if VerifyTOTP(totpSecret, "000000", now.Add(5*time.Minute)) {
		t.Fatalf("VerifyTOTP should reject stale code")
	}
	uri := TOTPAuthURI("R4 Console", "admin", totpSecret)
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("unexpected TOTP URI: %s", uri)
	}
}

func TestReplayGuard(t *testing.T) {
	g := NewReplayGuard(60 * time.Second)
	now := time.Now()
	if err := g.Check("nonce-12345678", now.Unix(), now); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := g.Check("nonce-12345678", now.Unix(), now); err == nil {
		t.Fatalf("expected replay rejection")
	}
	if err := g.Check("nonce-abcdefgh", now.Add(-2*time.Minute).Unix(), now); err == nil {
		t.Fatalf("expected stale timestamp rejection")
	}
}

func TestPairingRoundTrip(t *testing.T) {
	fp := CertFingerprintDER([]byte("agent-cert-material"))
	tok, err := NewPairingToken()
	if err != nil {
		t.Fatalf("NewPairingToken: %v", err)
	}
	bundle := PairingBundle{
		NodeID:      "node-sjc-01",
		Endpoint:    "203.0.113.10",
		Port:        41234,
		PairingPath: "/r4-a1b2c3d4e5f6",
		Token:       tok,
		Fingerprint: fp,
		ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
		Mode:        ModeDirect,
	}
	block := FormatRegistrationBlock(bundle)
	parsed, err := ParseRegistrationBlock(block)
	if err != nil {
		t.Fatalf("ParseRegistrationBlock failed: %v\nblock:\n%s", err, block)
	}
	if parsed.NodeID != bundle.NodeID || parsed.Port != bundle.Port || parsed.Token != bundle.Token {
		t.Fatalf("parsed mismatch: %+v vs %+v", parsed, bundle)
	}
	if !FingerprintsEqual(parsed.Fingerprint, bundle.Fingerprint) {
		t.Fatalf("fingerprint mismatch")
	}

	expired := bundle
	expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if _, err := ParseRegistrationBlock(FormatRegistrationBlock(expired)); err == nil {
		t.Fatalf("expected expired pairing bundle rejection")
	}
}
