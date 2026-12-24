// R4 preflight for the first Let's Encrypt certificate. Runs as the web
// service user, with an already bound HTTP listener inherited from R4.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

const directory = "https://acme-v02.api.letsencrypt.org/directory"
const issuer = "acme-v02.api.letsencrypt.org-directory"

var domainName = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$")
var deadline = regexp.MustCompile("retry after ([0-9-]+ [0-9:]+) UTC")

func write(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func save(path string, x any) error {
	b, e := json.Marshal(x)
	if e != nil {
		return e
	}
	return write(path, b)
}
func key(path string, create bool) (*ecdsa.PrivateKey, error) {
	b, e := os.ReadFile(path)
	if os.IsNotExist(e) && create {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		der, e := x509.MarshalECPrivateKey(k)
		if e != nil {
			return nil, e
		}
		return k, write(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}
	if e != nil {
		return nil, e
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("invalid key file")
	}
	if block.Type == "PRIVATE KEY" {
		k, e := x509.ParsePKCS8PrivateKey(block.Bytes)
		if e != nil {
			return nil, e
		}
		if ec, ok := k.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, errors.New("unsupported account key type")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

type checkpoint struct {
	Order, Certificate string
	RetryAfter         time.Time
	// An ambiguous network failure must not cause a second newOrder request.
	Submitted bool
}
type job struct {
	base, domain string
	client       *acme.Client
	account      acme.Account
	listener     net.Listener
	roots        *x509.CertPool
	delays       []time.Duration
}

func (j *job) state(name string) string { return filepath.Join(j.base, "r4-orders", j.domain, name) }
func (j *job) output() string           { return filepath.Join(j.base, "certificates", issuer, j.domain) }
func (j *job) login(ctx context.Context) error {
	path := filepath.Join(j.base, "acme", issuer, "users", "default", "default")
	b, e := os.ReadFile(path + ".json")
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	k, err := key(path+".key", os.IsNotExist(e))
	if err != nil {
		return err
	}
	if e == nil {
		if err = json.Unmarshal(b, &j.account); err != nil {
			return err
		}
	} else {
		j.account, err = j.client.NewAccount(ctx, acme.Account{TermsOfServiceAgreed: true, PrivateKey: k})
		if err != nil {
			return err
		}
		if err = save(path+".json", j.account); err != nil {
			return err
		}
	}
	if j.account.Status != "valid" || j.account.Location == "" {
		return errors.New("invalid account")
	}
	j.account.PrivateKey = k
	return nil
}
func (j *job) authorize(ctx context.Context, order acme.Order) error {
	for _, uri := range order.Authorizations {
		a, err := j.client.GetAuthorization(ctx, j.account, uri)
		if err != nil {
			return err
		}
		if a.Identifier.Value != j.domain {
			return errors.New("unexpected authorization name")
		}
		if a.Status == "valid" {
			continue
		}
		if a.Status != "pending" {
			return errors.New("authorization is not pending")
		}
		found := false
		for _, c := range a.Challenges {
			if c.Type != acme.ChallengeTypeHTTP01 {
				continue
			}
			found = true
			mux := http.NewServeMux()
			mux.HandleFunc(c.HTTP01ResourcePath(), func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				fmt.Fprint(w, c.KeyAuthorization)
			})
			srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second}
			go srv.Serve(j.listener)
			defer srv.Close()
			if c.Status == "pending" {
				if _, err = j.client.InitiateChallenge(ctx, j.account, c); err != nil {
					return err
				}
			}
			if _, err = j.client.PollAuthorization(ctx, j.account, a); err != nil {
				return err
			}
			break
		}
		if !found {
			return errors.New("no HTTP-01 challenge")
		}
	}
	return nil
}

func (j *job) obtain(ctx context.Context) error {
	path := j.state("order.json")
	var cp checkpoint
	b, e := os.ReadFile(path)
	if e == nil {
		if err := json.Unmarshal(b, &cp); err != nil {
			return err
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if time.Now().Before(cp.RetryAfter) {
		return fmt.Errorf("HTTP 429 retry after %s UTC", cp.RetryAfter.UTC().Format(time.DateTime))
	}
	if cp.Submitted && cp.Order == "" {
		return errors.New("previous order submission uncertain; refusing to duplicate")
	}
	if err := j.login(ctx); err != nil {
		return err
	}
	k, err := key(j.state("site.key"), cp.Order == "")
	if err != nil {
		return err
	}
	if cp.Order == "" {
		cp.Submitted = true
		if err = save(path, cp); err != nil {
			return err
		}
		order, e := j.client.NewOrder(ctx, j.account, acme.Order{Identifiers: []acme.Identifier{{Type: "dns", Value: j.domain}}})
		if e != nil {
			var p acme.Problem
			if errors.As(e, &p) && p.Status == 429 {
				if m := deadline.FindStringSubmatch(p.Detail); len(m) == 2 {
					if t, parseErr := time.Parse(time.DateTime, m[1]); parseErr == nil {
						cp.RetryAfter = t
						cp.Submitted = false
						if err = save(path, cp); err != nil {
							return err
						}
						return fmt.Errorf("HTTP 429 retry after %s UTC", m[1])
					}
				}
			}
			return e
		}
		if order.Location == "" {
			return errors.New("missing order location")
		}
		cp.Order = order.Location
		if err = save(path, cp); err != nil {
			return err
		}
		fmt.Println("已保存站点私钥和订单。")
	} else {
		fmt.Println("沿用已保存的订单和站点私钥。")
	}
	if cp.Certificate == "" {
		ord, e := j.client.GetOrder(ctx, j.account, acme.Order{Location: cp.Order})
		if e != nil {
			return e
		}
		if len(ord.Identifiers) != 1 || ord.Identifiers[0].Value != j.domain {
			return errors.New("order name mismatch")
		}
		if ord.Status == "pending" {
			if e = j.authorize(ctx, ord); e != nil {
				return e
			}
		}
		for ord.Status == "pending" || ord.Status == "processing" {
			if err = sleep(ctx, 2*time.Second); err != nil {
				return err
			}
			ord, e = j.client.GetOrder(ctx, j.account, acme.Order{Location: cp.Order})
			if e != nil {
				return e
			}
		}
		if ord.Status == "ready" {
			csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{j.domain}}, k)
			if e != nil {
				return e
			}
			ord, e = j.client.FinalizeOrder(ctx, j.account, ord, csr)
			if e != nil {
				return e
			}
		}
		if ord.Status != "valid" || ord.Certificate == "" {
			return fmt.Errorf("order status %s; no new order created", ord.Status)
		}
		cp.Certificate = ord.Certificate
		if err = save(path, cp); err != nil {
			return err
		}
	}
	// This loop cannot call NewOrder or FinalizeOrder.
	for n := 0; ; n++ {
		chains, e := j.client.GetCertificateChain(ctx, j.account, cp.Certificate)
		if e == nil {
			if len(chains) == 0 {
				return errors.New("empty certificate response")
			}
			return j.install(chains)
		}
		var p acme.Problem
		if !errors.As(e, &p) || p.Status != 404 || n >= len(j.delays) {
			return e
		}
		fmt.Printf("证书链暂未就绪（404），%s 后只下载原证书。\n", j.delays[n])
		if err = sleep(ctx, j.delays[n]); err != nil {
			return err
		}
	}
}
func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (j *job) install(chains []acme.Certificate) error {
	priv, e := os.ReadFile(j.state("site.key"))
	if e != nil {
		return e
	}
	for _, chain := range chains {
		pair, e := tls.X509KeyPair(chain.ChainPEM, priv)
		if e != nil {
			continue
		}
		leaf, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			continue
		}
		inter := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			if x, err := x509.ParseCertificate(der); err == nil {
				inter.AddCert(x)
			}
		}
		if _, e = leaf.Verify(x509.VerifyOptions{DNSName: j.domain, Roots: j.roots, Intermediates: inter}); e != nil {
			continue
		}
		parent := filepath.Dir(j.output())
		if e = os.MkdirAll(parent, 0700); e != nil {
			return e
		}
		tmp, e := os.MkdirTemp(parent, ".r4-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		dest := filepath.Join(tmp, j.domain)
		if e = write(dest+".key", priv); e != nil {
			return e
		}
		if e = write(dest+".crt", chain.ChainPEM); e != nil {
			return e
		}
		if e = save(dest+".json", map[string]any{"sans": []string{j.domain}, "issuer_data": chain}); e != nil {
			return e
		}
		if e = os.Rename(tmp, j.output()); e != nil {
			return e
		}
		// The only long-lived key copy now belongs to Caddy.
		os.Remove(j.state("site.key"))
		os.Remove(j.state("order.json"))
		fmt.Println("域名、私钥和证书链校验通过，已交给 Caddy 管理。")
		return nil
	}
	return errors.New("certificate chain, hostname or private key did not verify")
}

// Limit newOrder to one HTTP submission, even if the ACME library attempts a transport retry.
type transport struct {
	requestSent bool
	next        http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "acme-v02.api.letsencrypt.org" {
		return nil, errors.New("unexpected CA endpoint")
	}
	if req.URL.Path == "/acme/new-order" {
		if t.requestSent {
			return nil, errors.New("suppressed duplicate new order")
		}
		t.requestSent = true
	}
	return t.next.RoundTrip(req)
}
func main() {
	if len(os.Args) != 3 || !domainName.MatchString(os.Args[1]) || strings.Contains(os.Args[1], "..") {
		os.Exit(2)
	}
	fd, e := strconv.Atoi(os.Args[2])
	if e != nil || fd < 3 {
		os.Exit(2)
	}
	f := os.NewFile(uintptr(fd), "http01")
	ln, e := net.FileListener(f)
	if e != nil {
		os.Exit(2)
	}
	f.Close()
	defer ln.Close()
	h := &http.Client{Transport: &transport{next: http.DefaultTransport}, Timeout: 30 * time.Second}
	j := job{base: "data/caddy", domain: os.Args[1], listener: ln, client: &acme.Client{Directory: directory, HTTPClient: h, UserAgent: "Reality443/1.1.1", PollInterval: 2 * time.Second}, delays: []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second, 24 * time.Second, 45 * time.Second, 90 * time.Second}}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err := j.obtain(ctx); err != nil {
		var p acme.Problem
		if errors.As(err, &p) {
			fmt.Fprintf(os.Stderr, "ACME HTTP %d %s\n", p.Status, p.Type)
		} else if strings.HasPrefix(err.Error(), "HTTP 429 retry after ") {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "签发流程未完成 (%T)，已保留现场。\n", err)
		}
		os.Exit(1)
	}
}
