package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Jsjismsk/Reality443/internal/controller"
	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/store"
	"github.com/Jsjismsk/Reality443/web"
)

func main() {
	dataDir := flag.String("data-dir", "/opt/reality443/controller", "Controller data directory")
	listen := flag.String("listen", "127.0.0.1:9443", "Loopback HTTP listen address for Caddy reverse proxy")
	tlsListen := flag.String("tls-listen", "", "Optional built-in HTTPS listen address (e.g. 0.0.0.0:9445)")
	tlsHosts := flag.String("tls-hosts", "", "Comma-separated SAN hosts/IPs for auto-generated HTTPS certificate")
	tlsCert := flag.String("tls-cert", "", "Optional path to custom TLS certificate PEM")
	tlsKey := flag.String("tls-key", "", "Optional path to custom TLS key PEM")
	agentListen := flag.String("agent-listen", "", "Optional mTLS Agent reverse tunnel listen address (e.g. 0.0.0.0:9444)")
	publicAgentURL := flag.String("public-agent-url", "", "Public wss:// URL advertised to reverse-mode Agents")
	panelPath := flag.String("panel-path", "", "Secret Web Console path prefix")
	decoyFile := flag.String("decoy-html", "", "Optional path to static decoy index.html")
	initUser := flag.String("init-admin", "admin", "Initial/reset admin username")
	initPassEnv := flag.String("init-pass-env", "R4_ADMIN_PASSWORD", "Environment variable holding initial/reset admin password")
	resetAdmin := flag.Bool("reset-admin", false, "Reset admin credentials offline and exit")
	disable2FA := flag.Bool("disable-2fa", false, "Disable 2FA for --init-admin offline and exit")
	showInfo := flag.Bool("show-panel-info", false, "Print panel path and CA fingerprint and exit")
	backupOut := flag.String("backup", "", "Write encrypted backup to file and exit")
	restoreIn := flag.String("restore", "", "Restore encrypted backup from file and exit")
	passEnv := flag.String("passphrase-env", "R4_BACKUP_PASSPHRASE", "Environment variable holding backup passphrase")
	version := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *version {
		fmt.Println(protocol.Version)
		return
	}

	if *restoreIn != "" {
		pass := os.Getenv(*passEnv)
		data, err := os.ReadFile(*restoreIn)
		if err != nil {
			log.Fatalf("read backup: %v", err)
		}
		if err := store.RestoreBackup(*dataDir, pass, data); err != nil {
			log.Fatalf("restore failed: %v", err)
		}
		fmt.Println("Backup restored successfully.")
		return
	}

	st, err := store.Open(*dataDir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if *backupOut != "" {
		pass := os.Getenv(*passEnv)
		data, err := st.ExportBackup(pass)
		if err != nil {
			log.Fatalf("backup export failed: %v", err)
		}
		if err := os.WriteFile(*backupOut, data, 0o600); err != nil {
			log.Fatalf("write backup: %v", err)
		}
		fmt.Printf("Encrypted backup saved to %s (%d bytes)\n", *backupOut, len(data))
		return
	}

	if *disable2FA {
		if _, err := st.DB.Exec(`UPDATE admin_users SET totp_enabled = 0, totp_secret_enc = '' WHERE username = ?`, *initUser); err != nil {
			log.Fatalf("disable 2FA failed: %v", err)
		}
		fmt.Printf("2FA disabled for %s\n", *initUser)
		return
	}

	if *resetAdmin {
		pass := os.Getenv(*initPassEnv)
		generated := false
		if pass == "" {
			tok, err := protocol.RandomToken(12)
			if err != nil {
				log.Fatal(err)
			}
			pass = tok
			generated = true
		}
		if err := st.EnsureAdmin(*initUser, pass, protocol.AdminRoleAdmin); err != nil {
			log.Fatalf("reset admin failed: %v", err)
		}
		fmt.Printf("Admin username: %s\n", *initUser)
		if generated {
			fmt.Printf("New password:   %s\n", pass)
		} else {
			fmt.Println("Password updated from environment variable.")
		}
		return
	}

	if *showInfo {
		pp, _ := st.GetSetting("panel_path")
		fp, _ := st.GetSetting("ca_fingerprint")
		fmt.Printf("Version:        %s\n", protocol.Version)
		fmt.Printf("Panel path:     %s\n", pp)
		fmt.Printf("CA fingerprint: %s\n", fp)
		return
	}

	hasAdmin, err := st.HasAdmin()
	if err != nil {
		log.Fatal(err)
	}
	if !hasAdmin {
		pass := os.Getenv(*initPassEnv)
		generated := false
		if pass == "" {
			tok, err := protocol.RandomToken(12)
			if err != nil {
				log.Fatal(err)
			}
			pass = tok
			generated = true
		}
		if err := st.EnsureAdmin(*initUser, pass, protocol.AdminRoleAdmin); err != nil {
			log.Fatalf("create initial admin: %v", err)
		}
		if generated {
			log.Printf("Initial admin created: username=%s password=%s (save this now!)", *initUser, pass)
		}
	}

	decoyHTML := ""
	if *decoyFile != "" {
		if b, err := os.ReadFile(*decoyFile); err == nil {
			decoyHTML = string(b)
		}
	}
	assets, _ := web.Assets()

	var sanHosts []string
	for _, h := range strings.Split(*tlsHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			sanHosts = append(sanHosts, h)
		}
	}
	srv, err := controller.New(controller.Config{
		DataDir:        *dataDir,
		ListenAddr:     *listen,
		TLSListen:      *tlsListen,
		TLSHosts:       sanHosts,
		TLSCertFile:    *tlsCert,
		TLSKeyFile:     *tlsKey,
		AgentListen:    *agentListen,
		PublicAgentURL: *publicAgentURL,
		PanelPath:      *panelPath,
		DecoyHTML:      decoyHTML,
		WebFS:          assets,
	}, st)
	if err != nil {
		log.Fatalf("controller init failed: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		log.Fatalf("controller start failed: %v", err)
	}
	log.Printf("r4-controller v%s listening on http://%s https=%s panel=%s agent_mtls=%s",
		protocol.Version, srv.ListenAddr(), srv.TLSListenAddr(), srv.PanelPath(), srv.AgentListenAddr())
	<-ctx.Done()
	_ = srv.Close()
}
