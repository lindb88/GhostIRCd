// Command ghostircd is the GhostIRCd IRC server.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/lindb88/GhostIRCd/internal/crypt"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/sandbox"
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
	mkpasswd := flag.Bool("mkpasswd", false, "hash a password for an oper line and exit")
	flag.Parse()

	if *mkpasswd {
		if err := makePassword(); err != nil {
			fmt.Fprintln(os.Stderr, "ghostircd:", err)
			os.Exit(1)
		}
		return
	}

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

	sandboxed := false
	if cfg.Sandbox && sandbox.Supported {
		// After Start: the listeners are open, and the config, MOTD,
		// certificate and G-lines are loaded.
		policy := sandbox.Paths(
			[]string{cfg.Path, cfg.MOTDFile, cfg.TLSCert, cfg.TLSKey},
			[]string{cfg.GlineFile, cfg.AccountFile},
		)
		if err := sandbox.Apply(policy); err != nil {
			srv.Shutdown("Server shutting down")
			logger.Fatalf("sandbox: %v (set \"sandbox no\" to run without it)", err)
		}
		sandboxed = true
		var paths []string
		for _, r := range policy.Rules {
			paths = append(paths, r.Path+" "+r.Perm)
		}
		logger.Printf("sandbox: %s active; files: %s", sandbox.Name, strings.Join(paths, ", "))
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigs {
		if sig == syscall.SIGHUP {
			if err := srv.Reload(); err != nil {
				logger.Printf("reload failed, keeping the old settings: %v", err)
				if sandboxed {
					logger.Print("(the sandbox allows only the directories used at startup; files moved elsewhere need a restart)")
				}
			} else {
				logger.Print("reloaded opers, reserved nicks, MOTD and TLS certificate")
			}
			continue
		}
		logger.Printf("received %v, shutting down", sig)
		srv.Shutdown("Server shutting down")
		return
	}
}

// makePassword reads a password (twice, without echo, on a terminal) and
// prints its SHA-512 crypt hash for an oper line.
func makePassword() error {
	tty := false
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		tty = true
	}
	in := bufio.NewReader(os.Stdin)
	read := func(prompt string) (string, error) {
		if tty {
			fmt.Fprint(os.Stderr, prompt)
			stty("-echo")
			defer func() {
				stty("echo")
				fmt.Fprintln(os.Stderr)
			}()
		}
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("no password given")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	pw, err := read("Password: ")
	if err != nil {
		return err
	}
	if pw == "" {
		return fmt.Errorf("empty password")
	}
	if tty {
		again, err := read("Again: ")
		if err != nil {
			return err
		}
		if again != pw {
			return fmt.Errorf("the passwords differ")
		}
	}
	h, err := crypt.Hash(pw)
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

// stty turns terminal echo on or off; it works on Linux, the BSDs and macOS.
func stty(arg string) {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	cmd.Run()
}
