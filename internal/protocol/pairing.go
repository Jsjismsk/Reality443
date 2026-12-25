package protocol

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const PairingTTL = 10 * time.Minute

// NewPairingToken generates a high-entropy single-use pairing credential.
func NewPairingToken() (string, error) {
	return RandomToken(24)
}

// RandomManagementPort selects a random high port in [20000, 59999].
func RandomManagementPort() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(40000))
	if err != nil {
		return 0, err
	}
	return 20000 + int(n.Int64()), nil
}

// FormatRegistrationBlock renders the exact copy-paste R4 Agent Registration block.
func FormatRegistrationBlock(b PairingBundle) string {
	bar := strings.Repeat("━", 42)
	mode := b.Mode
	if mode == "" {
		mode = ModeDirect
	}
	var sb strings.Builder
	sb.WriteString(bar + "\n")
	sb.WriteString(" R4 Agent Registration\n")
	sb.WriteString(bar + "\n")
	fmt.Fprintf(&sb, " Node ID        %s\n", b.NodeID)
	fmt.Fprintf(&sb, " Endpoint       %s\n", b.Endpoint)
	fmt.Fprintf(&sb, " Port           %d\n", b.Port)
	fmt.Fprintf(&sb, " Mode           %s\n", mode)
	fmt.Fprintf(&sb, " Pairing path   %s\n", b.PairingPath)
	fmt.Fprintf(&sb, " Pairing token  %s\n", b.Token)
	fmt.Fprintf(&sb, " Fingerprint    %s\n", b.Fingerprint)
	fmt.Fprintf(&sb, " Expires        %s\n", b.ExpiresAt.UTC().Format(time.RFC3339))
	sb.WriteString(bar + "\n")
	return sb.String()
}

// ParseRegistrationBlock parses either a formatted R4 Agent Registration block,
// a JSON PairingBundle, or loose key: value / key value lines pasted by an admin.
func ParseRegistrationBlock(input string) (*PairingBundle, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return nil, errors.New("registration information is empty")
	}
	if strings.HasPrefix(raw, "{") {
		var b PairingBundle
		if err := json.Unmarshal([]byte(raw), &b); err != nil {
			return nil, fmt.Errorf("invalid JSON registration block: %w", err)
		}
		return validateBundle(&b)
	}
	b := &PairingBundle{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "━") || strings.HasPrefix(line, "─") || strings.HasPrefix(line, "=") {
			continue
		}
		if strings.EqualFold(line, "R4 Agent Registration") {
			continue
		}
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "node id", "node_id", "nodeid", "id":
			b.NodeID = v
		case "endpoint", "host", "address", "ip":
			b.Endpoint = v
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q", v)
			}
			b.Port = p
		case "mode":
			b.Mode = ConnectionMode(strings.ToLower(v))
		case "pairing path", "pairing_path", "path":
			b.PairingPath = v
		case "pairing token", "pairing_token", "token":
			b.Token = v
		case "fingerprint", "sha-256", "sha256":
			b.Fingerprint = v
		case "expires", "expires_at", "expires in":
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				b.ExpiresAt = t
			}
		}
	}
	return validateBundle(b)
}

func splitKV(line string) (string, string, bool) {
	// Support known multi-word labels first.
	prefixes := []string{
		"Node ID", "Pairing path", "Pairing token", "Expires in",
		"node_id", "pairing_path", "pairing_token", "expires_at",
		"Endpoint", "Port", "Mode", "Fingerprint", "Expires",
		"SHA-256", "SHA256", "Host", "Address", "Path", "Token",
	}
	lower := strings.ToLower(line)
	for _, p := range prefixes {
		lp := strings.ToLower(p)
		if strings.HasPrefix(lower, lp) {
			rest := strings.TrimSpace(line[len(p):])
			rest = strings.TrimLeft(rest, ":=")
			rest = strings.TrimSpace(rest)
			if rest != "" {
				return p, rest, true
			}
		}
	}
	for _, sep := range []string{":", "="} {
		if idx := strings.Index(line, sep); idx > 0 {
			return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]), true
		}
	}
	return "", "", false
}

func validateBundle(b *PairingBundle) (*PairingBundle, error) {
	if b.NodeID == "" {
		return nil, errors.New("missing Node ID")
	}
	if b.Mode == "" {
		b.Mode = ModeDirect
	}
	if b.Mode == ModeDirect || b.Mode == ModeBoth {
		if b.Endpoint == "" {
			return nil, errors.New("missing Endpoint")
		}
		if b.Port < 1 || b.Port > 65535 {
			return nil, errors.New("invalid management port")
		}
		if b.PairingPath == "" || !strings.HasPrefix(b.PairingPath, "/") {
			return nil, errors.New("invalid pairing path")
		}
	}
	if len(b.Token) < 12 {
		return nil, errors.New("missing or invalid pairing token")
	}
	if len(NormalizeFingerprint(b.Fingerprint)) != 64 {
		return nil, errors.New("invalid SHA-256 certificate fingerprint")
	}
	if !b.ExpiresAt.IsZero() && time.Now().After(b.ExpiresAt) {
		return nil, errors.New("pairing token has expired")
	}
	return b, nil
}
