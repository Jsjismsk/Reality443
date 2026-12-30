package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/mholt/acmez/v3/acme"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCA struct {
	t                             *testing.T
	host                          string
	ln                            net.Listener
	ready, limited                bool
	invalid, omitDeadline         bool
	orders, finals, gets, missing int
	private                       *ecdsa.PrivateKey
	root                          *x509.Certificate
	tlsRoot                       *x509.Certificate
	chain                         []byte
}

func (f *fakeCA) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Replay-Nonce", "bm9uY2U")
	enc := json.NewEncoder(w)
	status := "pending"
	if f.ready {
		status = "ready"
	}
	order := map[string]any{"status": status, "identifiers": []map[string]string{{"type": "dns", "value": "example.org"}}, "authorizations": []string{f.host + "/auth"}, "finalize": f.host + "/final"}
	switch r.URL.Path {
	case "/directory":
		enc.Encode(map[string]string{"newNonce": f.host + "/nonce", "newAccount": f.host + "/account", "newOrder": f.host + "/order"})
	case "/nonce":
		w.WriteHeader(200)
	case "/account":
		w.Header().Set("Location", f.host+"/account/1")
		enc.Encode(map[string]string{"status": "valid"})
	case "/order":
		f.orders++
		if f.limited {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(429)
			detail := "retry after 2099-12-25 01:56:37 UTC"
			if f.omitDeadline {
				detail = "rate limited"
			}
			enc.Encode(map[string]any{"type": "urn:ietf:params:acme:error:rateLimited", "status": 429, "detail": detail})
			return
		}
		w.Header().Set("Location", f.host+"/order/1")
		w.WriteHeader(201)
		enc.Encode(order)
	case "/order/1":
		if f.invalid {
			order["status"] = "invalid"
		}
		enc.Encode(order)
	case "/auth":
		a := "pending"
		if f.ready {
			a = "valid"
		}
		enc.Encode(map[string]any{"status": a, "identifier": map[string]string{"type": "dns", "value": "example.org"}, "challenges": []map[string]string{{"type": "http-01", "status": a, "token": "exampletoken", "url": f.host + "/check"}}})
	case "/check":
		req, _ := http.NewRequest("GET", "http://"+f.ln.Addr().String()+"/.well-known/acme-challenge/exampletoken", nil)
		req.Host = "example.org"
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			f.t.Error(e)
			w.WriteHeader(400)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.HasPrefix(string(body), "exampletoken.") {
			f.t.Error("bad key authorization")
		}
		f.ready = true
		enc.Encode(map[string]string{"type": "http-01", "status": "valid", "url": f.host + "/check"})
	case "/final":
		f.finals++
		var req struct{ Payload string }
		json.NewDecoder(r.Body).Decode(&req)
		raw, _ := base64.RawURLEncoding.DecodeString(req.Payload)
		var fields struct{ CSR string }
		json.Unmarshal(raw, &fields)
		csr, _ := base64.RawURLEncoding.DecodeString(fields.CSR)
		parsed, e := x509.ParseCertificateRequest(csr)
		if e != nil || parsed.CheckSignature() != nil {
			f.t.Error("bad CSR")
			w.WriteHeader(400)
			return
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: parsed.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, e := x509.CreateCertificate(rand.Reader, leaf, f.root, parsed.PublicKey, f.private)
		if e != nil {
			f.t.Error(e)
			return
		}
		f.chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		order["status"] = "valid"
		order["certificate"] = f.host + "/cert/1"
		enc.Encode(order)
	case "/cert/1":
		f.gets++
		if f.gets <= f.missing {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(404)
			enc.Encode(map[string]any{"type": "urn:ietf:params:acme:error:malformed", "status": 404, "detail": "Certificate not found"})
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.chain)
	default:
		f.t.Errorf("unexpected request %s", r.URL.Path)
		w.WriteHeader(400)
	}
}
func trial(t *testing.T) (*fakeCA, func() *job) {
	t.Helper()
	ca := &fakeCA{t: t}
	ca.private, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "R4 ephemeral test root"}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, root, root, &ca.private.PublicKey, ca.private)
	if e != nil {
		t.Fatal(e)
	}
	ca.root, _ = x509.ParseCertificate(der)
	server := httptest.NewTLSServer(http.HandlerFunc(ca.handle))
	t.Cleanup(server.Close)
	ca.host = server.URL
	ca.tlsRoot = server.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(ca.root)
	base := t.TempDir()
	return ca, func() *job {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ca.ln = ln
		t.Cleanup(func() { ln.Close() })
		return &job{base: base, domain: "example.org", listener: ln, client: &acme.Client{Directory: ca.host + "/directory", HTTPClient: server.Client(), PollInterval: time.Millisecond}, roots: pool, delays: []time.Duration{time.Millisecond, time.Millisecond}}
	}
}
func TestRetrySameOrder(t *testing.T) {
	f, newJob := trial(t)
	f.missing = 2
	j := newJob()
	if e := j.obtain(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.orders != 1 || f.finals != 1 || f.gets != 3 {
		t.Fatal(f.orders, f.finals, f.gets)
	}
	for _, ext := range []string{".crt", ".key", ".json"} {
		st, e := os.Stat(filepath.Join(j.output(), j.domain+ext))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("storage", e)
		}
	}
	t.Logf("orders=%d finalizations=%d downloads=%d", f.orders, f.finals, f.gets)
}
func TestResumeAfterRestart(t *testing.T) {
	f, newJob := trial(t)
	f.missing = 3
	j := newJob()
	if e := j.obtain(context.Background()); e == nil {
		t.Fatal("expected pending chain")
	}
	if _, e := os.Stat(j.state("site.key")); e != nil {
		t.Fatal(e)
	}
	if e := newJob().obtain(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.orders != 1 || f.finals != 1 || f.gets != 4 {
		t.Fatal(f.orders, f.finals, f.gets)
	}
	t.Logf("orders=%d finalizations=%d downloads=%d", f.orders, f.finals, f.gets)
}
func TestRateLimit(t *testing.T) {
	f, newJob := trial(t)
	f.limited = true
	for range 2 {
		if e := newJob().obtain(context.Background()); e == nil || !strings.Contains(e.Error(), "2099") {
			t.Fatal(e)
		}
	}
	if f.orders != 1 || f.finals != 0 || f.gets != 0 {
		t.Fatal(f.orders, f.finals, f.gets)
	}
}
func TestVerification(t *testing.T) {
	f, newJob := trial(t)
	j := newJob()
	j.roots = x509.NewCertPool()
	if e := j.obtain(context.Background()); e == nil {
		t.Fatal("untrusted chain was accepted")
	}
	if _, e := os.Stat(j.output()); !os.IsNotExist(e) {
		t.Fatal("unexpected install")
	}
	if e := newJob().obtain(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.orders != 1 || f.finals != 1 {
		t.Fatal(fmt.Sprint(f.orders, f.finals))
	}
}

type recordTransport struct{ calls int }

func (r *recordTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return &http.Response{StatusCode: 500}, nil
}

func TestSuppressSecondOrderPost(t *testing.T) {
	next := new(recordTransport)
	tr := transport{next: next}
	r, _ := http.NewRequest("POST", "https://acme-v02.api.letsencrypt.org/acme/new-order", nil)
	if _, e := tr.RoundTrip(r); e != nil {
		t.Fatal(e)
	}
	if _, e := tr.RoundTrip(r); e == nil || next.calls != 1 {
		t.Fatal("repeated order POST")
	}
}

func TestRefuseUnknownSubmission(t *testing.T) {
	f, newJob := trial(t)
	j := newJob()
	if e := save(j.state("order.json"), checkpoint{Submitted: true}); e != nil {
		t.Fatal(e)
	}
	if e := j.obtain(context.Background()); e == nil || f.orders != 0 {
		t.Fatal("uncertain prior request caused a new order")
	}
}

func TestInvalidOrderResetsOnlyAfterDefinitiveStatus(t *testing.T) {
	f, next := trial(t)
	f.invalid = true
	j := next()
	if err := j.obtain(context.Background()); !errors.Is(err, errInvalidOrder) || f.orders != 1 {
		t.Fatal("terminal status did not stop the original attempt")
	}
	k, err := os.ReadFile(j.state("site.key"))
	if err != nil {
		t.Fatal(err)
	}
	f.invalid = false
	f.ready = true
	if err = next().obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(j.output(), j.domain+".key"))
	if err != nil || string(k) != string(got) || f.orders != 2 || f.finals != 1 {
		t.Fatal("explicit recovery must reuse the original site key")
	}
}

func TestNoDeadlineRejectionCanBeRetried(t *testing.T) {
	f, next := trial(t)
	f.limited, f.omitDeadline = true, true
	if err := next().obtain(context.Background()); err == nil || f.orders != 1 {
		t.Fatal("rejection should stop")
	}
	f.limited, f.ready = false, true
	if err := next().obtain(context.Background()); err != nil || f.orders != 2 {
		t.Fatal("a rejected request was incorrectly marked ambiguous", err)
	}
}

type limitedTransport string

func (l limitedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	h := http.Header{}
	h.Set("Retry-After", string(l))
	return &http.Response{StatusCode: 429, Header: h}, nil
}

func TestRetryAfterHeader(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://acme-v02.api.letsencrypt.org/acme/new-order", nil)
	for _, header := range []string{"120", time.Now().Add(2 * time.Minute).UTC().Format(http.TimeFormat)} {
		tr := transport{next: limitedTransport(header)}
		if _, err := tr.RoundTrip(req); err != nil || time.Until(tr.retryAfter) < 115*time.Second {
			t.Fatal("retry header ignored")
		}
	}
}
