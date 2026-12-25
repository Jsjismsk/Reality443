package controller

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

const sessionCookieName = "r4_session"

type ctxKey string

const authUserKey ctxKey = "auth_user"

// AuthUser represents the authenticated Web Console administrator attached to request context.
type AuthUser struct {
	ID          string             `json:"id"`
	Username    string             `json:"username"`
	Role        protocol.AdminRole `json:"role"`
	TOTPEnabled bool               `json:"totp_enabled"`
}

// LoginLimiter protects login endpoints with per-IP rate limiting and lockout.
type LoginLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	locked   map[string]time.Time
}

func NewLoginLimiter() *LoginLimiter {
	return &LoginLimiter{
		failures: map[string][]time.Time{},
		locked:   map[string]time.Time{},
	}
}

func (l *LoginLimiter) IsLocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.locked[ip]; ok {
		if now.Before(until) {
			return true
		}
		delete(l.locked, ip)
		delete(l.failures, ip)
	}
	return false
}

func (l *LoginLimiter) RecordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-10 * time.Minute)
	recent := make([]time.Time, 0, len(l.failures[ip])+1)
	for _, t := range l.failures[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	l.failures[ip] = recent
	if len(recent) >= 5 {
		l.locked[ip] = now.Add(15 * time.Minute)
	}
}

func (l *LoginLimiter) RecordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
	delete(l.locked, ip)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) currentUser(r *http.Request) *AuthUser {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	tokenHash := protocol.SHA256Hex(c.Value)
	var u AuthUser
	var role string
	var totpInt, disabled int
	var expStr string
	err = s.store.DB.QueryRow(`
		SELECT u.id, u.username, u.role, u.totp_enabled, u.disabled, se.expires_at
		FROM sessions se
		JOIN admin_users u ON u.id = se.user_id
		WHERE se.token_hash = ?
	`, tokenHash).Scan(&u.ID, &u.Username, &role, &totpInt, &disabled, &expStr)
	if err != nil || disabled != 0 {
		return nil
	}
	exp, err := time.Parse(time.RFC3339, expStr)
	if err != nil || time.Now().After(exp) {
		_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
		return nil
	}
	u.Role = protocol.AdminRole(role)
	u.TOTPEnabled = totpInt != 0
	return &u
}

func userFromCtx(r *http.Request) *AuthUser {
	if u, ok := r.Context().Value(authUserKey).(*AuthUser); ok {
		return u
	}
	return nil
}

// requireAuth rejects unauthenticated API calls immediately with 401 JSON (NEVER redirects).
func (s *Server) requireAuth(minRole protocol.AdminRole, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		u := s.currentUser(r)
		if u == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if !roleAllows(u.Role, minRole) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		ctx := context.WithValue(r.Context(), authUserKey, u)
		next(w, r.WithContext(ctx))
	}
}

func roleAllows(have, need protocol.AdminRole) bool {
	rank := map[protocol.AdminRole]int{
		protocol.AdminRoleReadOnly: 1,
		protocol.AdminRoleOperator: 2,
		protocol.AdminRoleAdmin:    3,
	}
	return rank[have] >= rank[need]
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := clientIP(r)
	if s.limiter.IsLocked(ip, time.Now()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts; temporarily locked"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	var id, hash, role, totpEnc string
	var totpEnabled, disabled int
	err := s.store.DB.QueryRow(`
		SELECT id, password_hash, role, totp_secret_enc, totp_enabled, disabled
		FROM admin_users WHERE username = ?
	`, strings.TrimSpace(req.Username)).Scan(&id, &hash, &role, &totpEnc, &totpEnabled, &disabled)
	if err != nil || disabled != 0 || !protocol.VerifyPassword(req.Password, hash) {
		s.limiter.RecordFailure(ip, time.Now())
		s.store.Audit(req.Username, "", "login_failed", "console", "Invalid credentials", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	if totpEnabled != 0 {
		secret, err := s.store.Decrypt(totpEnc)
		if err != nil || !protocol.VerifyTOTP(secret, req.TOTPCode, time.Now()) {
			s.limiter.RecordFailure(ip, time.Now())
			s.store.Audit(req.Username, role, "login_2fa_failed", "console", "Invalid TOTP code", ip)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid 2FA code", "totp_required": true})
			return
		}
	}

	rawToken, err := protocol.RandomToken(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session error"})
		return
	}
	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	_, err = s.store.DB.Exec(
		`INSERT INTO sessions (token_hash, user_id, ip, user_agent, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		protocol.SHA256Hex(rawToken), id, ip, r.UserAgent(), exp.Format(time.RFC3339), now.Format(time.RFC3339),
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session persistence failed"})
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE admin_users SET last_login_at = ? WHERE id = ?`, now.Format(time.RFC3339), id)
	s.limiter.RecordSuccess(ip)
	s.store.Audit(req.Username, role, "login_success", "console", "Signed in", ip)

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  exp,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"user": AuthUser{
			ID:          id,
			Username:    req.Username,
			Role:        protocol.AdminRole(role),
			TOTPEnabled: totpEnabled != 0,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_, _ = s.store.DB.Exec(`DELETE FROM sessions WHERE token_hash = ?`, protocol.SHA256Hex(c.Value))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleSetup2FA(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	secret, err := protocol.GenerateTOTPSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	enc, err := s.store.Encrypt(secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE admin_users SET totp_secret_enc = ? WHERE id = ?`, enc, u.ID)
	writeJSON(w, http.StatusOK, map[string]string{
		"secret": secret,
		"uri":    protocol.TOTPAuthURI("R4 Console", u.Username, secret),
	})
}

func (s *Server) handleVerify2FA(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var enc string
	if err := s.store.DB.QueryRow(`SELECT totp_secret_enc FROM admin_users WHERE id = ?`, u.ID).Scan(&enc); err != nil || enc == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "2FA not initialized"})
		return
	}
	secret, err := s.store.Decrypt(enc)
	if err != nil || !protocol.VerifyTOTP(secret, req.Code, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid 2FA code"})
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE admin_users SET totp_enabled = 1 WHERE id = ?`, u.ID)
	s.store.Audit(u.Username, string(u.Role), "enable_2fa", u.Username, "Enabled TOTP two-factor authentication", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

func (s *Server) handleDisable2FA(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	_, _ = s.store.DB.Exec(`UPDATE admin_users SET totp_enabled = 0, totp_secret_enc = '' WHERE id = ?`, u.ID)
	s.store.Audit(u.Username, string(u.Role), "disable_2fa", u.Username, "Disabled TOTP two-factor authentication", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

// CreateAdminUser helper for settings API.
func (s *Server) createAdminUser(username, password string, role protocol.AdminRole) (string, error) {
	if role != protocol.AdminRoleAdmin && role != protocol.AdminRoleOperator && role != protocol.AdminRoleReadOnly {
		role = protocol.AdminRoleReadOnly
	}
	hash, err := protocol.HashPassword(password)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	_, err = s.store.DB.Exec(
		`INSERT INTO admin_users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, strings.TrimSpace(username), hash, string(role), time.Now().UTC().Format(time.RFC3339),
	)
	return id, err
}
