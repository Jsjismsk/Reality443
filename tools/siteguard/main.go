// Local-only static origin for R4. Caddy owns TLS and selects the public
// website route before replacing the client address header on the Unix hop.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type origin struct {
	root      *os.Root
	base      string
	budget    *limiter
	logEvents bool
	logLock   sync.Mutex
}

func (o *origin) banSeconds(ip netip.Addr) int64 {
	if !o.logEvents {
		return 0
	}
	data, err := os.ReadFile(filepath.Join(o.base, "denied", ip.String()))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		return int64(o.budget.span / time.Second)
	}
	expiry, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return int64(o.budget.span / time.Second)
	}
	now := time.Now().Unix()
	if expiry <= now {
		return 0
	}
	return min(expiry-now, 86400)
}

func (o *origin) record(ip netip.Addr) {
	if !o.logEvents {
		return
	}
	o.logLock.Lock()
	defer o.logLock.Unlock()
	// This directory is root-owned. The service can only append to its
	// own event file, never rename files read by Fail2ban.
	f, err := os.OpenFile(filepath.Join(o.base, "events.log"), os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err == nil {
		defer f.Close()
		fi, e := f.Stat()
		if e != nil {
			err = e
		} else if fi.Size() >= 512*1024 {
			err = f.Truncate(0)
		}
		if err == nil {
			_, err = fmt.Fprintf(f, "%s r4-web sustained %s\n", time.Now().Format("2006-01-02 15:04:05"), ip.String())
		}
	}
	if err != nil {
		o.budget.Lock()
		o.budget.stats.LogErrors++
		o.budget.Unlock()
	}
}

type limitedWriter struct {
	http.ResponseWriter
	t       *transfer
	peer    netip.Addr
	site    *origin
	ctx     context.Context
	checkAt time.Time
}

func (w *limitedWriter) Write(buf []byte) (int, error) {
	sent := 0
	for len(buf) > 0 {
		if err := w.ctx.Err(); err != nil {
			return sent, err
		}
		if time.Now().After(w.checkAt) {
			if w.site.banSeconds(w.peer) > 0 {
				return sent, errors.New("temporarily blocked")
			}
			w.checkAt = time.Now().Add(time.Second)
		}
		n := w.t.reserve(len(buf))
		if n == 0 {
			select {
			case <-w.ctx.Done():
				return sent, w.ctx.Err()
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		used, err := w.ResponseWriter.Write(buf[:n])
		if w.t.commit(n, used) {
			w.site.record(w.peer)
		}
		sent += used
		if err != nil {
			return sent, err
		}
		if used != n {
			return sent, io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return sent, nil
}

func empty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "0")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

func (o *origin) open(name string) (*os.File, os.FileInfo, error) {
	if !strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return nil, nil, os.ErrNotExist
	}
	name = strings.TrimPrefix(name, "/")
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	current := ""
	for _, label := range strings.Split(name, "/") {
		s := strings.ToLower(label)
		if s == "" || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "sub-") {
			return nil, nil, os.ErrNotExist
		}
		current = path.Join(current, label)
		fi, err := o.root.Lstat(current)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return nil, nil, os.ErrNotExist
		}
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".env", ".key", ".pem", ".bak", ".sql", ".swp", ".db", ".sqlite", ".log":
		return nil, nil, os.ErrNotExist
	}
	f, err := o.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || (!fi.Mode().IsRegular() && !fi.IsDir()) {
		f.Close()
		return nil, nil, os.ErrNotExist
	}
	return f, fi, nil
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.Header.Get("X-R4-Peer"))
	if err != nil || ip.Zone() != "" {
		empty(w, 400)
		return
	}
	ip = ip.Unmap()
	if r.Method != "GET" && r.Method != "HEAD" {
		empty(w, 405)
		return
	}
	if !o.budget.trusted(ip) {
		retry := o.banSeconds(ip)
		t := o.budget.start(ip, retry > 0)
		if t == nil {
			if retry == 0 {
				retry = int64(o.budget.span / time.Second)
			}
			w.Header().Set("Retry-After", strconv.FormatInt(retry, 10))
			empty(w, 429)
			return
		}
		defer t.done()
		w = &limitedWriter{ResponseWriter: w, t: t, peer: ip, site: o, ctx: r.Context(), checkAt: time.Now().Add(time.Second)}
	}
	f, fi, err := o.open(r.URL.Path)
	if err != nil {
		empty(w, 404)
		return
	}
	defer f.Close()
	if fi.IsDir() {
		// Keep relative assets working when a visitor omits the last
		// slash. Never list directory contents or redirect to another host.
		if !strings.HasSuffix(r.URL.Path, "/") {
			p := r.URL.Path + "/"
			if index, info, err := o.open(p); err == nil {
				index.Close()
				if info.Mode().IsRegular() {
					location := url.URL{Path: p, RawQuery: r.URL.RawQuery}
					w.Header().Set("Location", location.RequestURI())
					empty(w, http.StatusPermanentRedirect)
					return
				}
			}
		}
		empty(w, 404)
		return
	}
	if strings.Contains(r.Header.Get("Range"), ",") {
		empty(w, 416)
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, fi.ModTime().UnixNano(), fi.Size()))
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

func serve(base string) error {
	data, err := os.ReadFile(filepath.Join(base, "policy.json"))
	if err != nil {
		return err
	}
	var config policy
	if err = json.Unmarshal(data, &config); err != nil {
		return err
	}
	b, err := newLimiter(config)
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(base), "www")
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return errors.New("invalid web root")
	}
	web, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer web.Close()
	socket := filepath.Join(base, "run", "site.sock")
	if err = os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	handler := &origin{root: web, base: base, budget: b, logEvents: config.LogEvents}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 35 * time.Second,
		MaxHeaderBytes: 64 * 1024, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { <-ctx.Done(); server.Close() }()
	go func() {
		last := stats{}
		first := true
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			now := b.snapshot()
			if !first && last == now {
				continue
			}
			buf, _ := json.Marshal(now)
			temp := filepath.Join(base, "run", "stats.new")
			if os.WriteFile(temp, buf, 0600) == nil && os.Rename(temp, filepath.Join(base, "run", "stats.json")) == nil {
				first = false
				last = now
			}
		}
	}()
	err = server.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if os.Geteuid() == 0 {
		os.Exit(1)
	}
	syscall.Umask(0077)
	exe, err := os.Executable()
	if err != nil || serve(filepath.Dir(exe)) != nil {
		os.Exit(1)
	}
}
