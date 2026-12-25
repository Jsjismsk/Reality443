package store

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/Jsjismsk/Reality443/internal/mihomo"
	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// Store wraps SQLite (WAL mode) plus AES-256-GCM master key for secret encryption.
type Store struct {
	DB        *sql.DB
	DataDir   string
	DBPath    string
	MasterKey []byte
}

// Open initializes SQLite WAL storage in dataDir and runs idempotent migrations.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dataDir, "master.key")
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, "r4.db")
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-8192)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{DB: db, DataDir: dataDir, DBPath: dbPath, MasterKey: key}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.ensureDefaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.DB.Close()
}

func loadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) == 32 {
		return b, nil
	}
	k, err := protocol.GenerateMasterKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, k, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Encrypt wraps protocol.EncryptSecret using the store's master key.
func (s *Store) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return protocol.EncryptSecret(s.MasterKey, plain)
}

// Decrypt wraps protocol.DecryptSecret using the store's master key.
func (s *Store) Decrypt(cipher string) (string, error) {
	if cipher == "" {
		return "", nil
	}
	return protocol.DecryptSecret(s.MasterKey, cipher)
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS admin_users (
			id TEXT PRIMARY KEY,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			totp_secret_enc TEXT NOT NULL DEFAULT '',
			totp_enabled INTEGER NOT NULL DEFAULT 0,
			disabled INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			last_login_at TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL,
			FOREIGN KEY(user_id) REFERENCES admin_users(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			icon TEXT NOT NULL DEFAULT '🌐',
			region TEXT NOT NULL DEFAULT '',
			country_code TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			role TEXT NOT NULL DEFAULT 'agent',
			mode TEXT NOT NULL DEFAULT 'direct',
			endpoint TEXT NOT NULL DEFAULT '',
			mgmt_port INTEGER NOT NULL DEFAULT 0,
			mgmt_path TEXT NOT NULL DEFAULT '',
			cert_fingerprint TEXT NOT NULL DEFAULT '',
			client_cert_enc TEXT NOT NULL DEFAULT '',
			client_key_enc TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'offline',
			last_seen TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			kernel_version TEXT NOT NULL DEFAULT '',
			ipv4 TEXT NOT NULL DEFAULT '',
			ipv6 TEXT NOT NULL DEFAULT '',
			agent_version TEXT NOT NULL DEFAULT '',
			latency_ms REAL NOT NULL DEFAULT 0,
			metrics_json TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS inbounds (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			tag TEXT NOT NULL,
			protocol TEXT NOT NULL,
			network TEXT NOT NULL,
			security TEXT NOT NULL,
			listen TEXT NOT NULL DEFAULT '0.0.0.0',
			port INTEGER NOT NULL,
			domain TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT 'auto',
			config_json TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS outbounds (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL DEFAULT '',
			tag TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT 'manual',
			protocol TEXT NOT NULL,
			address TEXT NOT NULL DEFAULT '',
			port INTEGER NOT NULL DEFAULT 0,
			country_code TEXT NOT NULL DEFAULT '',
			config_json TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS routing_rules (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL DEFAULT '',
			priority INTEGER NOT NULL DEFAULT 100,
			name TEXT NOT NULL,
			match_json TEXT NOT NULL DEFAULT '{}',
			outbound_tag TEXT NOT NULL,
			protected INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS relay_lines (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			icon TEXT NOT NULL DEFAULT '🌐',
			entry_node_id TEXT NOT NULL,
			realm_node_id TEXT NOT NULL DEFAULT '',
			realm_port INTEGER NOT NULL DEFAULT 443,
			inbound_id TEXT NOT NULL,
			auth_user_email TEXT NOT NULL,
			auth_uuid TEXT NOT NULL,
			primary_outbound_id TEXT NOT NULL,
			active_outbound_id TEXT NOT NULL,
			backup_outbound_ids_json TEXT NOT NULL DEFAULT '[]',
			failover_policy_json TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL DEFAULT 'healthy',
			fail_streak INTEGER NOT NULL DEFAULT 0,
			recover_streak INTEGER NOT NULL DEFAULT 0,
			last_switch_at TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS end_users (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			email TEXT UNIQUE NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS override_templates (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL,
			current_version INTEGER NOT NULL DEFAULT 1,
			is_default INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS override_revisions (
			id TEXT PRIMARY KEY,
			template_id TEXT NOT NULL,
			version INTEGER NOT NULL,
			content TEXT NOT NULL,
			comment TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT 'system',
			created_at TEXT NOT NULL,
			FOREIGN KEY(template_id) REFERENCES override_templates(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			token TEXT UNIQUE NOT NULL,
			user_id TEXT NOT NULL DEFAULT '',
			items_json TEXT NOT NULL DEFAULT '[]',
			override_template_id TEXT NOT NULL DEFAULT '',
			traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS probe_samples (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL DEFAULT '',
			line_id TEXT NOT NULL DEFAULT '',
			probe_type TEXT NOT NULL,
			target TEXT NOT NULL,
			ok INTEGER NOT NULL,
			latency_ms REAL NOT NULL,
			loss_pct REAL NOT NULL DEFAULT 0,
			detail_json TEXT NOT NULL DEFAULT '{}',
			recorded_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_probe_recorded ON probe_samples(recorded_at);`,
		`CREATE INDEX IF NOT EXISTS idx_probe_line ON probe_samples(line_id, recorded_at);`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id TEXT PRIMARY KEY,
			severity TEXT NOT NULL,
			source TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			acknowledged INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id TEXT PRIMARY KEY,
			domain TEXT NOT NULL,
			node_id TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT 'Let''s Encrypt',
			status TEXT NOT NULL DEFAULT 'active',
			expires_at TEXT NOT NULL,
			auto_renew INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			actor TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS system_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.DB.Exec(stmt); err != nil {
			return fmt.Errorf("migrate failed: %w\nSQL: %s", err, stmt)
		}
	}
	return nil
}

func (s *Store) ensureDefaults() error {
	// Ensure Controller Root CA exists.
	if _, err := s.GetSetting("ca_cert_pem"); err != nil {
		ca, err := protocol.GenerateCA("R4 v2.0 Controller CA")
		if err != nil {
			return err
		}
		encKey, err := s.Encrypt(string(ca.KeyPEM))
		if err != nil {
			return err
		}
		_ = s.SetSetting("ca_cert_pem", string(ca.CertPEM))
		_ = s.SetSetting("ca_key_enc", encKey)
		_ = s.SetSetting("ca_fingerprint", ca.Fingerprint)

		// Issue Controller mTLS leaf certificate for talking to Agents.
		ctrlCert, err := protocol.IssueLeafCert(ca, "r4-controller", []string{"localhost", "127.0.0.1"}, 5*365*24*time.Hour,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
		if err != nil {
			return err
		}
		encCtrlKey, err := s.Encrypt(string(ctrlCert.KeyPEM))
		if err != nil {
			return err
		}
		_ = s.SetSetting("controller_cert_pem", string(ctrlCert.CertPEM))
		_ = s.SetSetting("controller_key_enc", encCtrlKey)
		_ = s.SetSetting("controller_fingerprint", ctrlCert.Fingerprint)
	}

	// Ensure default UI settings exist.
	defaults := map[string]string{
		"language":             "en",
		"theme":                "dark",
		"panel_title":          "R4 Console",
		"stealth_mode":         "true",
		"panel_allow_ips":      "",
		"heartbeat_interval":   "15",
		"metrics_interval":     "30",
		"probe_tcp_interval":   "30",
		"probe_https_interval": "60",
	}
	for k, v := range defaults {
		if _, err := s.GetSetting(k); err != nil {
			_ = s.SetSetting(k, v)
		}
	}

	// Ensure default Mihomo override template exists.
	var tplCount int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM override_templates`).Scan(&tplCount); err == nil && tplCount == 0 {
		now := time.Now().UTC().Format(time.RFC3339)
		tid := uuid.NewString()
		_, err := s.DB.Exec(
			`INSERT INTO override_templates (id, name, description, content, current_version, is_default, updated_at, created_at) VALUES (?, ?, ?, ?, 1, 1, ?, ?)`,
			tid, "Daily Routing", "Default Mihomo YAML override template with DNS and geo rules", mihomo.DefaultOverrideTemplate, now, now,
		)
		if err == nil {
			_, _ = s.DB.Exec(
				`INSERT INTO override_revisions (id, template_id, version, content, comment, created_by, created_at) VALUES (?, ?, 1, ?, 'Initial default template', 'system', ?)`,
				uuid.NewString(), tid, mihomo.DefaultOverrideTemplate, now,
			)
		}
	}

	// Ensure panel path exists.
	if _, err := s.GetSetting("panel_path"); err != nil {
		suffix, err := protocol.RandomHex(6)
		if err != nil {
			return err
		}
		_ = s.SetSetting("panel_path", "/r4-"+suffix)
	}
	return nil
}

// GetSetting fetches a setting value by key.
func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.DB.QueryRow(`SELECT value FROM system_settings WHERE key = ?`, key).Scan(&val)
	return val, err
}

// SetSetting upserts a key/value setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec(
		`INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	return err
}

// LoadCA returns the Controller Root CA certificate pair.
func (s *Store) LoadCA() (*protocol.CertPair, error) {
	certPEM, err := s.GetSetting("ca_cert_pem")
	if err != nil {
		return nil, err
	}
	keyEnc, err := s.GetSetting("ca_key_enc")
	if err != nil {
		return nil, err
	}
	keyPEM, err := s.Decrypt(keyEnc)
	if err != nil {
		return nil, err
	}
	fp, _ := s.GetSetting("ca_fingerprint")
	return &protocol.CertPair{CertPEM: []byte(certPEM), KeyPEM: []byte(keyPEM), Fingerprint: fp}, nil
}

// LoadControllerCert returns the Controller's mTLS leaf certificate pair.
func (s *Store) LoadControllerCert() (*protocol.CertPair, error) {
	certPEM, err := s.GetSetting("controller_cert_pem")
	if err != nil {
		return nil, err
	}
	keyEnc, err := s.GetSetting("controller_key_enc")
	if err != nil {
		return nil, err
	}
	keyPEM, err := s.Decrypt(keyEnc)
	if err != nil {
		return nil, err
	}
	fp, _ := s.GetSetting("controller_fingerprint")
	return &protocol.CertPair{CertPEM: []byte(certPEM), KeyPEM: []byte(keyPEM), Fingerprint: fp}, nil
}

// Audit appends an immutable management action record.
func (s *Store) Audit(actor, role, action, target, detail, ip string) {
	_, _ = s.DB.Exec(
		`INSERT INTO audit_logs (actor, role, action, target, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		actor, role, action, target, detail, ip, time.Now().UTC().Format(time.RFC3339),
	)
}

// AddAlert inserts a dashboard alert.
func (s *Store) AddAlert(severity, source, title, message string) {
	_, _ = s.DB.Exec(
		`INSERT INTO alerts (id, severity, source, title, message, acknowledged, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)`,
		uuid.NewString(), severity, source, title, message, time.Now().UTC().Format(time.RFC3339),
	)
}

// BackupPayload bundles the SQLite snapshot and master key for encrypted export.
type BackupPayload struct {
	Version   string `json:"version"`
	CreatedAt string `json:"created_at"`
	MasterKey []byte `json:"master_key"`
	SQLiteDB  []byte `json:"sqlite_db"`
}

// ExportBackup checkpoints WAL, reads the SQLite file + master key, and encrypts with passphrase.
func (s *Store) ExportBackup(passphrase string) ([]byte, error) {
	if _, err := s.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
		return nil, err
	}
	tmp := filepath.Join(s.DataDir, fmt.Sprintf("backup-tmp-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmp)
	if _, err := s.DB.Exec(fmt.Sprintf(`VACUUM INTO '%s';`, tmp)); err != nil {
		return nil, fmt.Errorf("sqlite snapshot failed: %w", err)
	}
	dbBytes, err := os.ReadFile(tmp)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(BackupPayload{
		Version:   protocol.Version,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		MasterKey: s.MasterKey,
		SQLiteDB:  dbBytes,
	})
	if err != nil {
		return nil, err
	}
	return protocol.EncryptBackup(passphrase, raw)
}

// RestoreBackup decrypts an encrypted backup archive and atomically replaces r4.db and master.key.
// Caller should re-open Store after restore.
func RestoreBackup(dataDir, passphrase string, encrypted []byte) error {
	raw, err := protocol.DecryptBackup(passphrase, encrypted)
	if err != nil {
		return err
	}
	var payload BackupPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("invalid backup payload: %w", err)
	}
	if len(payload.MasterKey) != 32 || len(payload.SQLiteDB) == 0 {
		return errors.New("backup payload incomplete")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	keyTmp := filepath.Join(dataDir, "master.key.tmp")
	if err := os.WriteFile(keyTmp, payload.MasterKey, 0o600); err != nil {
		return err
	}
	dbTmp := filepath.Join(dataDir, "r4.db.tmp")
	if err := os.WriteFile(dbTmp, payload.SQLiteDB, 0o600); err != nil {
		_ = os.Remove(keyTmp)
		return err
	}
	_ = os.Remove(filepath.Join(dataDir, "r4.db-wal"))
	_ = os.Remove(filepath.Join(dataDir, "r4.db-shm"))
	if err := os.Rename(keyTmp, filepath.Join(dataDir, "master.key")); err != nil {
		return err
	}
	return os.Rename(dbTmp, filepath.Join(dataDir, "r4.db"))
}

// HasAdmin reports whether at least one admin user exists.
func (s *Store) HasAdmin() (bool, error) {
	var c int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&c)
	return c > 0, err
}

// EnsureAdmin creates or resets an administrator account with an Argon2id password hash.
func (s *Store) EnsureAdmin(username, password string, role protocol.AdminRole) error {
	hash, err := protocol.HashPassword(password)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.DB.Exec(
		`INSERT INTO admin_users (id, username, password_hash, role, created_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role, disabled = 0`,
		uuid.NewString(), username, hash, string(role), now,
	)
	return err
}
