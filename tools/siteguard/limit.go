// Byte accounting for the static website. No URL, request count or file
// length participates in the abuse decision.
package main

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	mib        = 1 << 20
	slots      = 64
	maxClients = 8192
	maxStreams = 256
)

type policy struct {
	Repeats   int      `json:"repeats"`
	Seconds   int      `json:"seconds"`
	PerIP     int64    `json:"per_ip"`
	Total     int64    `json:"total"`
	Allow     []string `json:"allow"`
	LogEvents bool     `json:"events"`
}

type interval struct {
	last  time.Duration
	bytes int64
}

// Use the end of each interval, so rounding never releases bytes early.
type window struct {
	history       [slots + 1]interval
	used, pending int64
	last          time.Duration
}

func (w *window) expire(now, span time.Duration) {
	for i := range w.history {
		item := &w.history[i]
		if item.bytes > 0 && now-item.last >= span {
			w.used -= item.bytes
			*item = interval{}
		}
	}
}

func (w *window) add(now, span time.Duration, n int64) {
	if n <= 0 {
		return
	}
	i := int(now / (span / slots) % (slots + 1))
	item := &w.history[i]
	w.used -= item.bytes
	if now-item.last >= span {
		item.bytes = 0
	}
	item.last = now
	item.bytes += n
	w.used += item.bytes
	w.last = now
}

type account struct {
	recent     []time.Duration
	w          window
	sinceEvent int64
	active     int
	lastEvent  time.Duration
	issued     bool
}

type stats struct {
	Window    int64 `json:"window_bytes"`
	Bytes     int64 `json:"sent_bytes"`
	Refused   int64 `json:"refused"`
	Throttled int64 `json:"throttled"`
	Events    int64 `json:"events"`
	Active    int   `json:"active"`
	LogErrors int64 `json:"log_errors"`
}

type limiter struct {
	repeats int
	horizon time.Duration
	sync.Mutex
	span         time.Duration
	perIP, total int64
	allow        []netip.Prefix
	clients      map[netip.Addr]*account
	site         window
	stats        stats
	lastSweep    time.Duration
	clock        func() time.Duration
}

func newLimiter(p policy) (*limiter, error) {
	if p.Repeats < 2 || p.Repeats > 20 || p.Seconds < 2 || p.Seconds > 120 || p.PerIP < 1 || p.PerIP > 8192 ||
		(p.Total != 0 && (p.Total < p.PerIP || p.Total > 131072)) {
		return nil, errors.New("invalid website budgets")
	}
	start := time.Now()
	l := &limiter{repeats: p.Repeats, horizon: time.Duration(p.Seconds*(p.Repeats+1)) * time.Second, span: time.Duration(p.Seconds) * time.Second, perIP: p.PerIP * mib,
		total: p.Total * mib, clients: make(map[netip.Addr]*account), clock: func() time.Duration { return time.Since(start) }}
	for _, row := range p.Allow {
		net, err := netip.ParsePrefix(row)
		if err != nil {
			a, e := netip.ParseAddr(row)
			if e != nil {
				return nil, errors.New("invalid trusted address")
			}
			net = netip.PrefixFrom(a, a.BitLen())
		}
		if net.Bits() == 0 {
			return nil, errors.New("unrestricted exemption")
		}
		l.allow = append(l.allow, net)
	}
	return l, nil
}

func (l *limiter) trusted(addr netip.Addr) bool {
	if addr.IsLoopback() {
		return true
	}
	for _, p := range l.allow {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *limiter) sweep(now time.Duration) {
	if now-l.lastSweep < time.Second {
		return
	}
	l.lastSweep = now
	for addr, a := range l.clients {
		if a.active == 0 && now-a.w.last >= l.span && (len(a.recent) == 0 || now-a.lastEvent >= l.horizon) {
			delete(l.clients, addr)
		}
	}
}

func (l *limiter) available(a *account, now time.Duration) int64 {
	a.w.expire(now, l.span)
	n := l.perIP - a.w.used - a.w.pending
	if l.total > 0 {
		l.site.expire(now, l.span)
		n = min(n, l.total-l.site.used-l.site.pending)
	}
	return max(0, n)
}

type transfer struct {
	l                *limiter
	a                *account
	reported, slowed bool
}

func (l *limiter) start(peer netip.Addr, blocked bool) *transfer {
	l.Lock()
	defer l.Unlock()
	now := l.clock()
	l.sweep(now)
	if blocked || l.stats.Active >= maxStreams {
		l.stats.Refused++
		return nil
	}
	a := l.clients[peer]
	if a == nil {
		if len(l.clients) >= maxClients {
			l.stats.Refused++
			return nil
		}
		a = &account{}
		a.w.last = now
		l.clients[peer] = a
	}
	if l.available(a, now) <= 0 {
		l.stats.Refused++
		return nil
	}
	a.active++
	l.stats.Active++
	return &transfer{l: l, a: a}
}

func (t *transfer) done() {
	t.l.Lock()
	defer t.l.Unlock()
	t.a.active--
	t.l.stats.Active--
}

// Pending reservations bound concurrent streams. Only the bytes accepted
// by the writer are committed to the rolling time windows.
func (t *transfer) reserve(want int) int {
	l := t.l
	l.Lock()
	defer l.Unlock()
	n := min(int64(want), l.available(t.a, l.clock()), 32768)
	if n == 0 && !t.slowed {
		l.stats.Throttled++
		t.slowed = true
	}
	t.a.w.pending += n
	l.site.pending += n
	return int(n)
}

func (t *transfer) commit(reserved, sent int) bool {
	l, a := t.l, t.a
	l.Lock()
	defer l.Unlock()
	now := l.clock()
	l.site.pending -= int64(reserved)
	a.w.pending -= int64(reserved)
	if sent == 0 {
		return false
	}
	for _, w := range []*window{&a.w, &l.site} {
		w.expire(now, l.span)
		w.add(now, l.span, int64(sent))
	}
	l.stats.Bytes += int64(sent)
	a.sinceEvent += int64(sent)
	// At most one event per complete window, and one per individual
	// response, even if that response takes many windows to download.
	if t.reported || a.w.used < l.perIP || a.sinceEvent < l.perIP || (a.issued && now-a.lastEvent < l.span) {
		return false
	}
	a.issued = true
	a.lastEvent = now
	a.sinceEvent = 0
	t.reported = true
	l.stats.Events++
	// Fail2ban's retry counter is not a precise sliding window. Submit
	// one authenticated local event only once the entire pattern is seen.
	for len(a.recent) > 0 && now-a.recent[0] >= l.horizon {
		a.recent = a.recent[1:]
	}
	a.recent = append(a.recent, now)
	if len(a.recent) < l.repeats {
		return false
	}
	a.recent = nil
	return true
}

func (l *limiter) snapshot() stats {
	l.Lock()
	defer l.Unlock()
	now := l.clock()
	l.sweep(now)
	l.site.expire(now, l.span)
	l.stats.Window = l.site.used
	return l.stats
}
