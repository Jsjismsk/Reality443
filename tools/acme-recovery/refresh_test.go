package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
)

func TestManualRenewal(t *testing.T) {
	ca, newJob := trial(t)
	j := newJob()
	pool := x509.NewCertPool()
	pool.AddCert(ca.tlsRoot)
	issuerOpts := certmagic.ACMEIssuer{TrustedRoots: pool, AltHTTPPort: j.listener.Addr().(*net.TCPAddr).Port}
	r := refreshRequest{Name: j.domain, CA: ca.host + "/directory", Email: "test@example.org"}
	fs := &certmagic.FileStorage{Path: j.base}
	cfg := certmagic.NewDefault()
	cfg.Logger = zap.NewNop()
	cfg.Storage = fs
	listener := certmagic.NewACMEIssuer(cfg, certmagic.ACMEIssuer{CA: r.CA, Logger: zap.NewNop()})
	web := &http.Server{Handler: listener.HTTPChallengeHandler(http.NotFoundHandler())}
	go web.Serve(j.listener)
	t.Cleanup(func() { web.Close() })
	dir := fs.Filename(certmagic.StorageKeys.CertsSitePrefix(listener.IssuerKey(), r.Name))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	attempt := func(accept bool) error {
		ca.ready = false
		return renew(ctx, j.base, r, issuerOpts, j.roots, func(after string) bool {
			fp, err := storedFingerprint(dir, r.Name)
			if err != nil || fp != after || fp == r.Before {
				t.Error("expected staged certificate on disk")
			}
			if accept {
				r.Before = after
			}
			return accept
		})
	}
	if err := attempt(true); err != nil {
		t.Fatal("issue", err)
	}
	if len(r.Before) != 64 || ca.orders != 1 {
		t.Fatal("missing first issue")
	}
	before := r.Before
	if err := attempt(false); !errors.Is(err, errRollback) {
		t.Fatal("rollback", err)
	}
	if fp, err := storedFingerprint(dir, r.Name); err != nil || fp != before {
		t.Fatal("did not restore previous cert")
	}
	if err := attempt(true); err != nil || r.Before == before {
		t.Fatal("second renewal", err)
	}
	if ca.orders != 3 {
		t.Fatal("unexpected number of orders", ca.orders)
	}
	if err := fs.Lock(ctx, "issue_cert_"+r.Name); err != nil {
		t.Fatal(err)
	}
	if err := attempt(true); !errors.Is(err, errBusy) {
		t.Fatal(err)
	}
	if err := fs.Unlock(ctx, "issue_cert_"+r.Name); err != nil {
		t.Fatal(err)
	}
	latest := r.Before
	r.Before = before
	if err := attempt(true); !errors.Is(err, errChanged) || ca.orders != 3 {
		t.Fatal("stale precondition", err)
	}
	r.Before = latest
	ca.limited = true
	err := attempt(true)
	var p acme.Problem
	if !errors.As(err, &p) || p.Status != 429 {
		t.Fatal("expected a rate limit", err)
	}
	if fp, err := storedFingerprint(dir, r.Name); err != nil || fp != latest {
		t.Fatal("429 changed certificate")
	}
	if dirs, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(dirs) != 1 {
		t.Fatal("staging directory left behind")
	}
	if err := write(filepath.Join(j.base, "r4-orders", r.Name, "order.json"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := attempt(true); !errors.Is(err, errBusy) || ca.orders != 4 {
		t.Fatal("pending request ignored", err)
	}
}

func TestManualRequestValidation(t *testing.T) {
	for _, r := range []refreshRequest{{Name: "../test.example", CA: directory}, {Name: "127.0.0.1", CA: directory}, {Name: "x.test", CA: "http://example.org"}, {Name: "x.test", CA: directory, Before: strings.Repeat("g", 64)}} {
		if r.valid() {
			t.Fatal("accepted invalid arguments")
		}
	}
	for _, url := range []string{directory, zeroDirectory} {
		r := refreshRequest{Name: "test.example.org", CA: url, Before: strings.Repeat("e", 64)}
		if !r.valid() {
			t.Fatal("valid request rejected")
		}
	}
}
