package protocol

import (
	"errors"
	"math"
	"sync"
	"time"
)

const (
	// HeaderTimestamp carries the Unix epoch seconds of an RPC request.
	HeaderTimestamp = "X-R4-Timestamp"
	// HeaderNonce carries the unique request identifier for replay protection.
	HeaderNonce = "X-R4-Nonce"
)

// ReplayGuard validates request timestamp skew and rejects duplicate request IDs.
type ReplayGuard struct {
	mu      sync.Mutex
	maxSkew time.Duration
	seen    map[string]time.Time
	lastGC  time.Time
}

// NewReplayGuard creates a replay detector with the given clock skew window (default 60s).
func NewReplayGuard(maxSkew time.Duration) *ReplayGuard {
	if maxSkew <= 0 {
		maxSkew = 60 * time.Second
	}
	return &ReplayGuard{
		maxSkew: maxSkew,
		seen:    make(map[string]time.Time),
		lastGC:  time.Now(),
	}
}

// Check verifies that timestamp is within maxSkew of now and nonce has not been used.
func (g *ReplayGuard) Check(nonce string, timestamp int64, now time.Time) error {
	if len(nonce) < 8 || len(nonce) > 128 {
		return errors.New("invalid request nonce")
	}
	skew := math.Abs(float64(now.Unix() - timestamp))
	if skew > g.maxSkew.Seconds() {
		return errors.New("request timestamp outside allowed window")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.lastGC) > g.maxSkew {
		cutoff := now.Add(-2 * g.maxSkew)
		for k, exp := range g.seen {
			if exp.Before(cutoff) {
				delete(g.seen, k)
			}
		}
		g.lastGC = now
	}
	if _, exists := g.seen[nonce]; exists {
		return errors.New("replayed request nonce rejected")
	}
	g.seen[nonce] = now
	return nil
}
