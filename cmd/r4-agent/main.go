package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jsjismsk/Reality443/internal/agent"
	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func main() {
	dataDir := flag.String("data-dir", "/opt/reality443/agent", "Agent data directory")
	endpoint := flag.String("endpoint", "", "Public management endpoint (IP or domain)")
	listen := flag.String("listen", "0.0.0.0", "Listen address for direct mTLS HTTPS mode")
	port := flag.Int("port", 0, "Direct management port (0 = random high port)")
	mode := flag.String("mode", "", "Connection mode: direct, reverse, or both (defaults to persisted mode)")
	ctrlURL := flag.String("controller-url", "", "Controller WSS URL for reverse mode")
	printReg := flag.Bool("print-registration", false, "Print R4 Agent Registration block and exit")
	newToken := flag.Bool("new-pairing-token", false, "Generate a new 10-minute single-use pairing token and print it")
	revoke := flag.Bool("revoke-controller", false, "Revoke currently paired Controller trust anchor")
	version := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *version {
		fmt.Println(protocol.Version)
		return
	}

	ag, err := agent.New(agent.Config{
		DataDir:       *dataDir,
		Endpoint:      *endpoint,
		ListenAddr:    *listen,
		Port:          *port,
		Mode:          protocol.ConnectionMode(*mode),
		ControllerURL: *ctrlURL,
	})
	if err != nil {
		log.Fatalf("r4-agent init failed: %v", err)
	}

	if *revoke {
		if err := ag.RevokeController(); err != nil {
			log.Fatalf("revoke failed: %v", err)
		}
		fmt.Println("Controller access revoked.")
		return
	}
	if *newToken {
		b, err := ag.GeneratePairingToken()
		if err != nil {
			log.Fatalf("token generation failed: %v", err)
		}
		fmt.Print(protocol.FormatRegistrationBlock(b))
		return
	}
	if *printReg {
		b, err := ag.PairingBundle()
		if err != nil {
			log.Fatalf("registration lookup failed: %v", err)
		}
		fmt.Print(protocol.FormatRegistrationBlock(b))
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := ag.Start(ctx); err != nil {
		log.Fatalf("r4-agent start failed: %v", err)
	}
	log.Printf("r4-agent v%s started node_id=%s mode=%s port=%d paired=%v",
		protocol.Version, ag.NodeID(), *mode, ag.ListenPort(), ag.IsPaired())
	if !ag.IsPaired() {
		if b, err := ag.PairingBundle(); err == nil {
			fmt.Print(protocol.FormatRegistrationBlock(b))
		}
	}
	<-ctx.Done()
	_ = ag.Close()
}
