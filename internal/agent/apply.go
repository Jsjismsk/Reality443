package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// ConfigTarget describes a managed service configuration file.
type ConfigTarget struct {
	Path      string
	Mode      os.FileMode
	Service   string
	Validator func(tmpPath string) error
	Reloader  func(service string) error
}

// ApplyTransactional writes content to a temp file, validates it, backs up the prior file,
// atomically replaces target.Path, reloads the service, and rolls back on any error.
func ApplyTransactional(target ConfigTarget, content string) error {
	if target.Path == "" {
		return errors.New("target path is empty")
	}
	dir := filepath.Dir(target.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	mode := target.Mode
	if mode == 0 {
		mode = 0o600
	}

	tmp, err := os.CreateTemp(dir, ".r4-apply-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if target.Validator != nil {
		if err := target.Validator(tmpPath); err != nil {
			return fmt.Errorf("validation failed (no changes applied): %w", err)
		}
	}

	backupPath := target.Path + ".r4bak"
	hadPrev := false
	if prevBytes, err := os.ReadFile(target.Path); err == nil {
		if err := os.WriteFile(backupPath, prevBytes, mode); err != nil {
			return fmt.Errorf("backup failed: %w", err)
		}
		hadPrev = true
	}

	if err := os.Rename(tmpPath, target.Path); err != nil {
		return fmt.Errorf("atomic swap failed: %w", err)
	}

	if target.Reloader != nil && target.Service != "" {
		if err := target.Reloader(target.Service); err != nil {
			// Roll back automatically.
			if hadPrev {
				if prev, rerr := os.ReadFile(backupPath); rerr == nil {
					_ = os.WriteFile(target.Path, prev, mode)
					_ = target.Reloader(target.Service)
				}
			}
			return fmt.Errorf("service reload failed and rolled back: %w", err)
		}
	}
	return nil
}

// DefaultXrayValidator runs `xray run -test -c <tmpPath>` if the binary exists.
func DefaultXrayValidator(xrayBin string) func(string) error {
	return func(tmpPath string) error {
		if _, err := os.Stat(xrayBin); err != nil {
			return nil // Binary not installed yet in dry/dev environments.
		}
		cmd := exec.Command(xrayBin, "run", "-test", "-c", tmpPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("xray test: %v: %s", err, truncateStr(string(out), 400))
		}
		return nil
	}
}

// DefaultCaddyValidator runs `caddy validate --config <tmpPath> --adapter caddyfile`.
func DefaultCaddyValidator(caddyBin string) func(string) error {
	return func(tmpPath string) error {
		if _, err := os.Stat(caddyBin); err != nil {
			return nil
		}
		cmd := exec.Command(caddyBin, "validate", "--config", tmpPath, "--adapter", "caddyfile")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("caddy validate: %v: %s", err, truncateStr(string(out), 400))
		}
		return nil
	}
}

// resolveServiceName maps legacy "r443-caddy" to R4's actual "r443-web" service unit when present.
func resolveServiceName(service string) string {
	if service != "r443-caddy" {
		return service
	}
	if _, err := os.Stat("/etc/systemd/system/r443-caddy.service"); err == nil {
		return service
	}
	if _, err := os.Stat("/etc/init.d/r443-caddy"); err == nil {
		return service
	}
	if _, err := os.Stat("/etc/systemd/system/r443-web.service"); err == nil {
		return "r443-web"
	}
	if _, err := os.Stat("/etc/init.d/r443-web"); err == nil {
		return "r443-web"
	}
	return service
}

// DefaultServiceControl restarts or inspects a systemd or OpenRC service.
func DefaultServiceControl(service, action string) error {
	service = resolveServiceName(service)
	if action == "" {
		action = "restart"
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		cmd := exec.Command("systemctl", action, service+".service")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s %s: %v: %s", action, service, err, truncateStr(string(out), 300))
		}
		return nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		cmd := exec.Command("rc-service", service, action)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("rc-service %s %s: %v: %s", service, action, err, truncateStr(string(out), 300))
		}
		return nil
	}
	return fmt.Errorf("no supported service manager (systemd/openrc) detected")
}

// DefaultServiceStatus returns "active", "inactive", or "unknown".
func DefaultServiceStatus(service string) string {
	service = resolveServiceName(service)
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		cmd := exec.Command("systemctl", "is-active", service+".service")
		out, err := cmd.Output()
		if err != nil {
			return "inactive"
		}
		return trimSpace(string(out))
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		if exec.Command("rc-service", service, "status").Run() == nil {
			return "active"
		}
		return "inactive"
	}
	return "unknown"
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\n' || s[start] == '\r' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\r' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

// NowUTC returns current UTC timestamp helper.
func NowUTC() time.Time { return time.Now().UTC() }
