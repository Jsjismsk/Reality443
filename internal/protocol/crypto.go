package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// CertPair holds PEM-encoded certificate and private key bytes.
type CertPair struct {
	CertPEM     []byte
	KeyPEM      []byte
	Fingerprint string
}

// GenerateCA creates a self-signed ECDSA P-256 Root CA valid for 10 years.
func GenerateCA(commonName string) (*CertPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Reality443"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return encodeCertPair(der, priv)
}

// GenerateSelfSignedCert creates an ECDSA P-256 leaf cert for initial Agent bootstrap.
func GenerateSelfSignedCert(commonName string, hosts []string, validFor time.Duration) (*CertPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{"Reality443"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	applySANs(tmpl, hosts)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return encodeCertPair(der, priv)
}

// IssueLeafCert signs an ECDSA P-256 certificate with the provided CA pair.
func IssueLeafCert(ca *CertPair, commonName string, hosts []string, validFor time.Duration, usages []x509.ExtKeyUsage) (*CertPair, error) {
	caCert, caKey, err := parseCertAndKey(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA: %w", err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{"Reality443"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  usages,
	}
	applySANs(tmpl, hosts)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	return encodeCertPair(der, priv)
}

func applySANs(tmpl *x509.Certificate, hosts []string) {
	seenIP := map[string]bool{}
	seenDNS := map[string]bool{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			if !seenIP[ip.String()] {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
				seenIP[ip.String()] = true
			}
		} else if !seenDNS[h] {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
			seenDNS[h] = true
		}
	}
	if !seenIP["127.0.0.1"] {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"))
	}
	if !seenIP["::1"] {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("::1"))
	}
	if !seenDNS["localhost"] {
		tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	}
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func encodeCertPair(certDER []byte, priv *ecdsa.PrivateKey) (*CertPair, error) {
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return &CertPair{
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Fingerprint: CertFingerprintDER(certDER),
	}, nil
}

func parseCertAndKey(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, nil, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, errors.New("invalid key PEM")
	}
	if k, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		return cert, k, nil
	}
	pkcs, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	ecKey, ok := pkcs.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("key is not ECDSA")
	}
	return cert, ecKey, nil
}

// CertFingerprintPEM returns the colon-separated uppercase SHA-256 fingerprint of a PEM cert.
func CertFingerprintPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", errors.New("invalid certificate PEM")
	}
	return CertFingerprintDER(block.Bytes), nil
}

// CertFingerprintDER returns the colon-separated uppercase SHA-256 fingerprint of DER bytes.
func CertFingerprintDER(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// NormalizeFingerprint strips colons/spaces and uppercases hex for safe comparison.
func NormalizeFingerprint(fp string) string {
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	fp = strings.ReplaceAll(fp, "-", "")
	return strings.ToUpper(strings.TrimPrefix(strings.ToUpper(fp), "SHA256="))
}

// FingerprintsEqual compares two SHA-256 cert fingerprints in constant time.
func FingerprintsEqual(a, b string) bool {
	na := NormalizeFingerprint(a)
	nb := NormalizeFingerprint(b)
	if len(na) != 64 || len(nb) != 64 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(na), []byte(nb)) == 1
}

// BuildMTLSServerConfig builds a TLS 1.3 mTLS server config verifying client certs against caPEM.
// If optionalPin is non-empty, the leaf certificate SHA-256 fingerprint must also match.
func BuildMTLSServerConfig(serverCertPEM, serverKeyPEM, caPEM []byte, requireClient bool, allowedFingerprints []string) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid client CA PEM")
		}
		cfg.ClientCAs = pool
	}
	if requireClient {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		// Still inspect a client cert if supplied (needed when pairing endpoint shares listener).
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	if len(allowedFingerprints) > 0 {
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				if requireClient {
					return errors.New("missing client certificate")
				}
				return nil
			}
			got := CertFingerprintDER(rawCerts[0])
			for _, want := range allowedFingerprints {
				if FingerprintsEqual(got, want) {
					return nil
				}
			}
			return fmt.Errorf("client certificate fingerprint rejected: %s", got)
		}
	}
	return cfg, nil
}

// BuildMTLSClientConfig builds a TLS 1.3 client config pinned to a CA or exact leaf fingerprint.
func BuildMTLSClientConfig(clientCertPEM, clientKeyPEM, caPEM []byte, pinnedFingerprint string, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
	}
	if len(clientCertPEM) > 0 && len(clientKeyPEM) > 0 {
		cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid CA PEM")
		}
		cfg.RootCAs = pool
	}
	if pinnedFingerprint != "" {
		// Self-signed Agent bootstrap certs or strict pinning: verify exact SHA-256 fingerprint.
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no certificate")
			}
			got := CertFingerprintDER(rawCerts[0])
			if !FingerprintsEqual(got, pinnedFingerprint) {
				return fmt.Errorf("server certificate fingerprint mismatch: got %s", got)
			}
			// If CA is also provided, confirm expiry window is valid.
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("server certificate expired or not yet valid")
			}
			return nil
		}
	}
	return cfg, nil
}

// GenerateMasterKey generates a random 32-byte key for AES-256-GCM at-rest encryption.
func GenerateMasterKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// EncryptSecret encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
func EncryptSecret(key []byte, plaintext string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts values produced by EncryptSecret.
func DecryptSecret(key []byte, ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, "enc:v1:") {
		return "", errors.New("unsupported ciphertext format")
	}
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, body := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// EncryptBackup encrypts arbitrary backup bytes with an Argon2id passphrase-derived key.
func EncryptBackup(passphrase string, plaintext []byte) ([]byte, error) {
	if len(passphrase) < 8 {
		return nil, errors.New("backup passphrase must be at least 8 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 8+len(salt)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, []byte("R4BKUP01")...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, []byte("R4BKUP01"))
	return out, nil
}

// DecryptBackup decrypts a backup created by EncryptBackup.
func DecryptBackup(passphrase string, data []byte) ([]byte, error) {
	const headerLen = 8
	if len(data) < headerLen+argonSaltLen+12 || string(data[:headerLen]) != "R4BKUP01" {
		return nil, errors.New("invalid backup file format")
	}
	salt := data[headerLen : headerLen+argonSaltLen]
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(data) < headerLen+argonSaltLen+ns {
		return nil, errors.New("truncated backup payload")
	}
	nonce := data[headerLen+argonSaltLen : headerLen+argonSaltLen+ns]
	ciphertext := data[headerLen+argonSaltLen+ns:]
	return gcm.Open(nil, nonce, ciphertext, []byte("R4BKUP01"))
}

// HashPassword hashes a password using Argon2id and returns a PHC-encoded string.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a plaintext password against an Argon2id PHC hash in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// RandomHex returns n cryptographically random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomToken returns n random bytes encoded as unpadded URL-safe base64.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SHA256Hex computes the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// GenerateTOTPSecret creates a random base32-encoded 20-byte RFC 6238 secret.
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// TOTPCode generates a 6-digit RFC 6238 HMAC-SHA1 TOTP code for the given time.
func TOTPCode(secret string, at time.Time) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// VerifyTOTP checks a 6-digit TOTP code allowing ±1 30-second window.
func VerifyTOTP(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return false
	}
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		expected, err := TOTPCode(secret, at.Add(delta))
		if err == nil && subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// TOTPAuthURI constructs an otpauth:// URL suitable for authenticator apps.
func TOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}
