package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var user = netip.MustParseAddr("192.0.2.7")
var second = netip.MustParseAddr("2001:db8::2")

func newTest(t *testing.T, total int64) (*limiter, *time.Duration) {
	t.Helper()
	clock := new(time.Duration)
	l, err := newLimiter(policy{Seconds: 10, PerIP: 1, Total: total, Repeats: 3})
	if err != nil {
		t.Fatal(err)
	}
	l.clock = func() time.Duration { return *clock }
	return l, clock
}

func send(t *testing.T, tr *transfer, n int) bool {
	t.Helper()
	alarm := false
	for n > 0 {
		use := tr.reserve(n)
		if use == 0 {
			t.Fatalf("unexpected throttle with %d bytes left", n)
		}
		if tr.commit(use, use) {
			alarm = true
		}
		n -= use
	}
	return alarm
}
func burst(t *testing.T, l *limiter, ip netip.Addr) bool {
	t.Helper()
	tr := l.start(ip, false)
	if tr == nil {
		t.Fatal("source unavailable")
	}
	defer tr.done()
	return send(t, tr, mib)
}

func TestFrequentRequestsBelowByteBudget(t *testing.T) {
	l, _ := newTest(t, 0)
	for i := 0; i < 5000; i++ {
		tfr := l.start(user, false)
		if tfr == nil || send(t, tfr, 1) {
			t.Fatal("tiny requests counted as abuse")
		}
		tfr.done()
	}
	if s := l.snapshot(); s.Bytes != 5000 || s.Events != 0 || s.Refused != 0 {
		t.Fatalf("stats: %+v", s)
	}
}
func TestSustainedOnlyAndOneLargeFile(t *testing.T) {
	l, at := newTest(t, 0)
	ongoing := l.start(user, false)
	for i := 0; i < 8; i++ {
		if send(t, ongoing, mib) {
			t.Fatal("a single file issued a ban")
		}
		if ongoing.reserve(1) != 0 {
			t.Fatal("transfer should be held until time moves")
		}
		if l.start(user, false) != nil {
			t.Fatal("refused request admitted")
		}
		*at += 10 * time.Second
	}
	ongoing.done()
	if s := l.snapshot(); s.Events != 1 || s.Throttled != 1 || s.Bytes != 8*mib {
		t.Fatal(s)
	}
	for i := 0; i < 3; i++ {
		if burst(t, l, user) != (i == 2) {
			t.Fatalf("bad decision for interval %d", i)
		}
		*at += 11 * time.Second
	}
}
func TestGapsAndDifferentIPsCannotCombine(t *testing.T) {
	l, at := newTest(t, 0)
	if burst(t, l, user) {
		t.Fatal("initial event")
	}
	*at += 41 * time.Second
	if burst(t, l, user) || burst(t, l, second) {
		t.Fatal("expired event reused")
	}
	*at += 10 * time.Second
	if burst(t, l, user) || burst(t, l, second) {
		t.Fatal("different clients counted together")
	}
	*at += 10 * time.Second
	if !burst(t, l, user) {
		t.Fatal("sustained burst not recognized")
	}
}
func TestSameBytesDifferentRates(t *testing.T) {
	l, at := newTest(t, 0)
	for i := 0; i < 12; i++ {
		tr := l.start(user, false)
		if tr == nil || send(t, tr, mib/4) {
			t.Fatal("low rate throttled")
		}
		tr.done()
		*at += 4 * time.Second
	}
	if got := l.snapshot(); got.Events != 0 || got.Bytes != 3*mib {
		t.Fatalf("stats: %+v", got)
	}
}
func TestPendingIsNotCountedAsTraffic(t *testing.T) {
	l, _ := newTest(t, 0)
	tr := l.start(user, false)
	defer tr.done()
	use := tr.reserve(230)
	tr.commit(use, 5)
	if s := l.snapshot(); s.Bytes != 5 || s.Window != 5 || s.Events != 0 || tr.a.w.pending != 0 {
		t.Fatal(s)
	}
}
func TestConcurrentSameIP(t *testing.T) {
	l, _ := newTest(t, 0)
	var wg sync.WaitGroup
	var total atomic.Int64
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := l.start(user, false)
			if tr == nil {
				return
			}
			defer tr.done()
			for {
				n := tr.reserve(7498)
				if n == 0 {
					return
				}
				tr.commit(n, n)
				total.Add(int64(n))
			}
		}()
	}
	wg.Wait()
	if total.Load() != mib || l.snapshot().Events != 1 || l.site.pending != 0 {
		t.Fatal(total.Load(), l.snapshot())
	}
}
func TestCombinedCapDoesNotBlameAVisitor(t *testing.T) {
	l, at := newTest(t, 1)
	for _, addr := range []netip.Addr{user, second} {
		tr := l.start(addr, false)
		send(t, tr, mib/2)
		tr.done()
	}
	if l.start(user, false) != nil || l.snapshot().Events != 0 {
		t.Fatal("invalid aggregate decision")
	}
	*at += 10 * time.Second
	if l.snapshot().Window != 0 {
		t.Fatal("stale aggregate data")
	}
}
func TestReservationAndCancellation(t *testing.T) {
	l, _ := newTest(t, 0)
	tr := l.start(user, false)
	defer tr.done()
	send(t, tr, mib)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &limitedWriter{t: tr, ctx: ctx}
	if n, err := w.Write([]byte("late")); err == nil || n != 0 {
		t.Fatal(n, err)
	}
}
func TestPolicyValidation(t *testing.T) {
	for _, p := range []policy{{}, {Seconds: 10, PerIP: 2, Total: 1, Repeats: 3}, {Seconds: 10, PerIP: 2, Repeats: 1}, {Seconds: 10, PerIP: 1, Repeats: 3, Allow: []string{"0.0.0.0/0"}}} {
		if _, err := newLimiter(p); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	l, err := newLimiter(policy{Seconds: 10, PerIP: 2, Repeats: 3, Allow: []string{"192.0.2.0/24", "2001:db8::1"}})
	if err != nil || !l.trusted(user) || l.trusted(second) || !l.trusted(netip.MustParseAddr("::1")) {
		t.Fatal("bad exemption")
	}
}
func sampleSite(t *testing.T) (*origin, *time.Duration) {
	t.Helper()
	d := t.TempDir()
	www := filepath.Join(d, "www")
	for _, dir := range []string{www, filepath.Join(www, "field"), filepath.Join(d, "denied")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"index.html", "field/test.dat", ".env", "sub-secret", "test.pem"} {
		if err := os.WriteFile(filepath.Join(www, file), bytes.Repeat([]byte("a"), 128), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "events.log"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "events.log"), filepath.Join(www, "symlink")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(www)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	l, at := newTest(t, 0)
	return &origin{root: root, base: d, budget: l, logEvents: true}, at
}
func fetch(o *origin, ip, method, path string, options ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("X-R4-Peer", ip)
	for i := 0; i < len(options); i += 2 {
		r.Header.Set(options[i], options[i+1])
	}
	w := httptest.NewRecorder()
	o.ServeHTTP(w, r)
	return w
}
func TestStaticResponsesAndIsolation(t *testing.T) {
	o, _ := sampleSite(t)
	first := fetch(o, user.String(), "GET", "/?secret=private")
	if first.Code != 200 || first.Body.Len() != 128 {
		t.Fatal(first.Code)
	}
	head := fetch(o, user.String(), "HEAD", "/field/test.dat")
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Fatal("HEAD")
	}
	cached := fetch(o, user.String(), "GET", "/", "If-None-Match", first.Header().Get("Etag"))
	if cached.Code != 304 || cached.Body.Len() != 0 {
		t.Fatal("cache response")
	}
	part := fetch(o, user.String(), "GET", "/field/test.dat", "Range", "bytes=32-47")
	if part.Code != 206 || part.Body.Len() != 16 {
		t.Fatal("range response")
	}
	if o.budget.snapshot().Bytes != 144 {
		t.Fatal("wrong transmitted bytes", o.budget.snapshot())
	}
	for _, path := range []string{"/sub-secret", "/.env", "/%2e%2e/index.html", "/test.pem", "/symlink", "/field/", "/field", "/missing"} {
		if got := fetch(o, user.String(), "GET", path); got.Code != 404 && got.Code != 301 {
			t.Fatal(path, got.Code)
		}
	}
	if got := fetch(o, "invalid", "GET", "/"); got.Code != 400 {
		t.Fatal("untrusted request accepted")
	}
	if got := fetch(o, user.String(), "POST", "/"); got.Code != 405 {
		t.Fatal("non-read method accepted")
	}
}
func TestBanExpiryAndLocalHealth(t *testing.T) {
	o, _ := sampleSite(t)
	f := filepath.Join(o.base, "denied", user.String())
	expiry := time.Now().Unix() + 600
	if err := os.WriteFile(f, []byte(strconv.FormatInt(expiry, 10)), 0600); err != nil {
		t.Fatal(err)
	}
	blocked := fetch(o, user.String(), "GET", "/", "X-Forwarded-For", "127.0.0.1")
	retry, err := strconv.ParseInt(blocked.Header().Get("Retry-After"), 10, 64)
	if blocked.Code != http.StatusTooManyRequests || blocked.Body.Len() != 0 || err != nil || retry > 600 || retry < expiry-time.Now().Unix() {
		t.Fatal("missing denial")
	}
	if w := fetch(o, "127.0.0.1", "GET", "/"); w.Code != 200 || o.budget.snapshot().Bytes != 0 {
		t.Fatal("local self-check counted")
	}
	if w := fetch(o, second.String(), "GET", "/"); w.Code != 200 {
		t.Fatal("other IP denied")
	}
	if err := os.WriteFile(f, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if w := fetch(o, user.String(), "GET", "/"); w.Code != 200 {
		t.Fatal("expired ban")
	}
}
func TestOnlyOneMinimalEventAfterSustainedBytes(t *testing.T) {
	o, at := sampleSite(t)
	for i := 0; i < 3; i++ {
		tr := o.budget.start(user, false)
		send(t, tr, mib-128)
		tr.done()
		r := fetch(o, user.String(), "GET", "/index.html?authorization=private", "Cookie", "secret")
		_, _ = io.Copy(io.Discard, r.Body)
		b, _ := os.ReadFile(filepath.Join(o.base, "events.log"))
		if i < 2 && len(b) > 0 {
			t.Fatalf("early ban %q", b)
		}
		if i == 2 && (!strings.HasSuffix(string(b), " r4-web sustained 192.0.2.7\n") || strings.ContainsAny(string(b), "?/=") || bytes.Count(b, []byte{'\n'}) != 1) {
			t.Fatal(string(b))
		}
		*at += 10 * time.Second
	}
}

func TestIndexedDirectoryAndNoRedirectOutsideOrigin(t *testing.T) {
	o, _ := sampleSite(t)
	if err := os.WriteFile(filepath.Join(o.base, "www", "field", "index.html"), []byte("guide"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"//field", "/%2Ffield", "/%5Cfield", "/field/../field"} {
		r := fetch(o, user.String(), "GET", target)
		if r.Code != 404 || r.Header().Get("Location") != "" {
			t.Fatalf("unexpected redirect for %s", target)
		}
	}
	r := fetch(o, user.String(), "GET", "/field?lang=en")
	if r.Code != 308 || r.Header().Get("Location") != "/field/?lang=en" || r.Body.Len() != 0 {
		t.Fatal("invalid canonical directory URL")
	}
	r = fetch(o, user.String(), "GET", r.Header().Get("Location"))
	if r.Code != 200 || r.Body.String() != "guide" || o.budget.snapshot().Bytes != 5 {
		t.Fatal("indexed page did not consume its exact body budget")
	}
}

func TestManySmallResponsesCanTriggerSustainedTraffic(t *testing.T) {
	l, at := newTest(t, 0)
	for round := 0; round < 3; round++ {
		for i := 0; i < 128; i++ {
			tr := l.start(user, false)
			if tr == nil {
				t.Fatal("unexpected refusal")
			}
			event := send(t, tr, mib/128)
			tr.done()
			if event != (round == 2 && i == 127) {
				t.Fatal("wrong decision", round, i)
			}
		}
		if l.start(user, false) != nil {
			t.Fatal("no capacity should remain")
		}
		*at += 10 * time.Second
	}
}

func TestRollingWindowAcrossClockBoundary(t *testing.T) {
	l, at := newTest(t, 0)
	*at = 9900 * time.Millisecond
	tr := l.start(user, false)
	if send(t, tr, 3*mib/4) {
		t.Fatal("premature event")
	}
	tr.done()
	*at = 10100 * time.Millisecond
	tr = l.start(user, false)
	send(t, tr, mib/4)
	tr.done()
	*at = 19899 * time.Millisecond
	if l.start(user, false) != nil {
		t.Fatal("wall-clock boundary leaked a second budget")
	}
	*at = 19900 * time.Millisecond
	if s := l.snapshot(); s.Window != mib/4 || s.Bytes != mib || s.Events != 1 {
		t.Fatal(s)
	}
}
