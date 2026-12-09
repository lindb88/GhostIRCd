// Command ghostircd is the GhostIRCd IRC server.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/server"
	"github.com/lindb88/GhostIRCd/internal/version"
)

// defaultConfigPath follows each system's convention: /etc on Linux and
// OpenBSD, /usr/pkg/etc on NetBSD, /usr/local/etc on the other BSDs and macOS.
func defaultConfigPath() string {
	switch runtime.GOOS {
	case "linux", "openbsd":
		return "/etc/ghostircd/ghostircd.conf"
	case "netbsd":
		return "/usr/pkg/etc/ghostircd/ghostircd.conf"
	}
	return "/usr/local/etc/ghostircd/ghostircd.conf"
}

func main() {
	configPath := flag.String("config", defaultConfigPath(), "path to the configuration file")
	checkOnly := flag.Bool("t", false, "check the configuration and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s (%s %s/%s)\n", version.String(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}

	logger := log.New(os.Stderr, "ghostircd: ", log.LstdFlags)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal(err)
	}
	srv, err := server.New(cfg, logger)
	if err != nil {
		logger.Fatal(err)
	}
	if *checkOnly {
		fmt.Println("configuration OK")
		return
	}
	if err := srv.Start(); err != nil {
		logger.Fatal(err)
	}
	logger.Printf("%s started as %s", version.String(), cfg.ServerName)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigs {
		if sig == syscall.SIGHUP {
			if err := srv.Reload(); err != nil {
				logger.Printf("reload failed, keeping the old settings: %v", err)
			} else {
				logger.Print("reloaded TLS certificate and MOTD")
			}
			continue
		}
		logger.Printf("received %v, shutting down", sig)
		srv.Shutdown("Server shutting down")
		return
	}
}
