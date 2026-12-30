// An explicit, single-host renewal runs under Caddy's service account. The
// running web server handles HTTP-01 via the shared CertMagic storage. No
// private key or ACME account data goes back to the menu process.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
)

const zeroDirectory = "https://acme.zerossl.com/v2/DV90"

var (
	errBusy     = errors.New("another order is pending")
	errChanged  = errors.New("certificate changed during renewal")
	errRestore  = errors.New("certificate rollback failed")
	errRollback = errors.New("certificate rollback complete")
)

type refreshRequest struct {
	Name   string
	CA     string
	Email  string
	Before string
}

func (r refreshRequest) valid() bool {
	return (r.CA == directory || r.CA == zeroDirectory) &&
		domainName.MatchString(r.Name) && strings.Contains(r.Name, ".") &&
		!strings.Contains(r.Name, "..") && net.ParseIP(r.Name) == nil &&
		len(r.Email) <= 254 && !strings.ContainsAny(r.Email, "\r\n/\\") &&
		(r.Before == "" || regexp.MustCompile("^[0-9a-f]{64}$").MatchString(r.Before))
}

// Keep the actual issuance lock until the parent verifies a handshake with
// the new certificate. CertMagic acquires the same lock internally. Staging
// all certificate writes prevents a partial or rejected chain replacing it.
type renewalStorage struct {
	*certmagic.FileStorage
	lockName string
	files    map[string][]byte
}

func (s *renewalStorage) Lock(ctx context.Context, key string) error {
	if key == s.lockName {
		return nil
	}
	if strings.HasPrefix(key, "issue_cert_") {
		return errChanged
	}
	return s.FileStorage.Lock(ctx, key)
}
func (s *renewalStorage) Unlock(ctx context.Context, key string) error {
	if key == s.lockName {
		return nil
	}
	return s.FileStorage.Unlock(ctx, key)
}
func (s *renewalStorage) Store(ctx context.Context, key string, value []byte) error {
	if _, ok := s.files[key]; ok {
		s.files[key] = append([]byte(nil), value...)
		return nil
	}
	if strings.HasPrefix(key, "certificates/") {
		return errChanged
	}
	return s.FileStorage.Store(ctx, key, value)
}
func (s *renewalStorage) Delete(ctx context.Context, key string) error {
	if strings.HasPrefix(key, "certificates/") {
		return nil
	}
	return s.FileStorage.Delete(ctx, key)
}

func fingerprint(der []byte) string { return fmt.Sprintf("%x", sha256.Sum256(der)) }

func storedFingerprint(folder, domain string) (string, error) {
	info, err := os.Lstat(folder)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !info.IsDir() {
		return "", errChanged
	}
	files, err := os.ReadDir(folder)
	if err != nil || len(files) != 3 {
		return "", errChanged
	}
	for _, ext := range []string{".crt", ".key", ".json"} {
		st, err := os.Lstat(filepath.Join(folder, domain+ext))
		if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 1<<20 {
			return "", errChanged
		}
	}
	b, err := os.ReadFile(filepath.Join(folder, domain+".crt"))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errChanged
	}
	return fingerprint(block.Bytes), nil
}

func verifyCandidate(domain string, crt, key, meta []byte, roots *x509.CertPool) (string, error) {
	var record certmagic.CertificateResource
	if json.Unmarshal(meta, &record) != nil || len(record.SANs) != 1 || record.SANs[0] != domain {
		return "", errChanged
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return "", err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", err
	}
	chain := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(raw)
		if err != nil {
			return "", err
		}
		chain.AddCert(intermediate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: domain, Roots: roots, Intermediates: chain}); err != nil {
		return "", err
	}
	return fingerprint(leaf.Raw), nil
}

func renew(ctx context.Context, base string, r refreshRequest, template certmagic.ACMEIssuer, roots *x509.CertPool, confirm func(string) bool) error {
	store := &renewalStorage{FileStorage: &certmagic.FileStorage{Path: base}, lockName: "issue_cert_" + r.Name}
	locked, err := store.TryLock(ctx, store.lockName)
	if err != nil {
		return err
	}
	if !locked {
		return errBusy
	}
	defer store.FileStorage.Unlock(context.Background(), store.lockName)
	if _, err := os.Lstat(filepath.Join(base, "r4-orders", r.Name, "order.json")); !os.IsNotExist(err) {
		return errBusy
	}

	var cfg *certmagic.Config
	log := zap.NewNop()
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return cfg, nil }, Logger: log,
	})
	defer cache.Stop()
	cfg = certmagic.New(cache, certmagic.Config{Storage: store, Logger: log})
	template.CA = r.CA
	template.Email = r.Email
	template.Agreed = true
	template.DisableTLSALPNChallenge = true
	template.ListenHost = "127.0.0.1"
	template.Logger = log
	ca := certmagic.NewACMEIssuer(cfg, template)
	cfg.Issuers = []certmagic.Issuer{ca}
	issuerKey := ca.IssuerKey()
	keys := certmagic.StorageKeys
	crt, key, meta := keys.SiteCert(issuerKey, r.Name), keys.SitePrivateKey(issuerKey, r.Name), keys.SiteMeta(issuerKey, r.Name)
	store.files = map[string][]byte{crt: nil, key: nil, meta: nil}
	dest := store.Filename(keys.CertsSitePrefix(issuerKey, r.Name))
	parent := filepath.Dir(dest)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	before, err := storedFingerprint(dest, r.Name)
	if err != nil || before != r.Before {
		return errChanged
	}
	tmp, err := os.MkdirTemp(parent, ".r4-renew-")
	if err != nil {
		return err
	}
	retain := false
	defer func() {
		if !retain {
			os.RemoveAll(tmp)
		}
	}()
	// Test exchange support on this filesystem before spending an ACME order.
	if before != "" {
		other, err := os.MkdirTemp(parent, ".r4-exchange-")
		if err != nil {
			return err
		}
		err = exchange(tmp, other)
		os.Remove(other)
		if err != nil {
			return err
		}
	}
	if err := cfg.RenewCertSync(ctx, r.Name, true); err != nil {
		return err
	}
	after, err := verifyCandidate(r.Name, store.files[crt], store.files[key], store.files[meta], roots)
	if err != nil {
		return err
	}
	if after == before {
		return errChanged
	}
	for path, content := range store.files {
		if err := write(filepath.Join(tmp, filepath.Base(path)), content); err != nil {
			return err
		}
	}
	if f, err := storedFingerprint(dest, r.Name); err != nil || f != before {
		return errChanged
	}
	if before == "" {
		err = os.Rename(tmp, dest)
	} else {
		err = exchange(tmp, dest)
	}
	if err != nil {
		return err
	}
	if confirm(after) {
		return nil
	}

	// Never erase a different concurrently replaced certificate or the only
	// remaining copy of the old chain if the filesystem refuses rollback.
	if current, err := storedFingerprint(dest, r.Name); err != nil || current != after {
		retain = true
		return errRestore
	}
	if before == "" {
		err = os.Rename(dest, tmp)
	} else {
		err = exchange(tmp, dest)
	}
	if err != nil {
		retain = true
		return errRestore
	}
	return errRollback
}

func refreshCommand(arg string) int {
	fd, err := strconv.Atoi(arg)
	if err != nil || fd < 3 {
		return 2
	}
	f := os.NewFile(uintptr(fd), "control")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return 2
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 4096)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := reader.ReadSlice('\n')
	var r refreshRequest
	if err != nil || json.Unmarshal(line, &r) != nil || !r.valid() {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	err = renew(ctx, "data/caddy", r, certmagic.ACMEIssuer{}, nil, func(after string) bool {
		conn.SetDeadline(time.Now().Add(4 * time.Minute))
		if _, err := fmt.Fprintln(conn, "READY", after); err != nil {
			return false
		}
		answer, err := reader.ReadSlice('\n')
		return err == nil && string(answer) == "COMMIT\n"
	})
	if err == nil {
		io.WriteString(conn, "DONE\n")
		return 0
	}
	var problem acme.Problem
	switch {
	case errors.Is(err, errBusy):
		fmt.Fprintln(conn, "BUSY")
	case errors.Is(err, errChanged):
		fmt.Fprintln(conn, "CHANGED")
	case errors.Is(err, errRestore):
		fmt.Fprintln(conn, "RECOVERY")
	case errors.Is(err, errRollback):
		fmt.Fprintln(conn, "RESTORED")
	case errors.As(err, &problem) && (problem.Status == 429 || strings.HasSuffix(problem.Type, ":rateLimited")):
		if matches := deadline.FindStringSubmatch(problem.Detail); matches != nil {
			fmt.Fprintln(conn, "LIMIT", matches[1], "UTC")
		} else {
			fmt.Fprintln(conn, "LIMIT")
		}
	default:
		fmt.Fprintln(conn, "FAILED")
	}
	return 1
}
