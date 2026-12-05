// Command dns-ui is the DNS-UI panel and node in one binary.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/panel"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

func dataDir() string {
	if d := os.Getenv("DNS_UI_DIR"); d != "" {
		return d
	}
	return "/etc/dns-ui"
}

func usage() {
	fmt.Println(`DNS-UI ` + version.Version + `

Usage:
  dns-ui                     menu
  dns-ui run                 start the panel (or the node, once joined)
  dns-ui version
  dns-ui uri                 print the panel address
  dns-ui setting [flags]     change sign-in and panel address
      --username NAME --password PASS --port N --path /secret/ --reset-2fa --show
  dns-ui node join TOKEN [--port N]

The data folder is /etc/dns-ui (DNS_UI_DIR changes it).`)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		menu()
		return
	}
	var err error
	switch args[0] {
	case "run":
		err = run()
	case "version", "-v", "--version":
		fmt.Printf("dns-ui %s", version.Version)
		if version.Commit != "" {
			fmt.Printf(" (%s, built %s)", version.Commit, version.Built)
		}
		fmt.Println()
	case "uri":
		err = printURI()
	case "setting", "settings":
		err = setting(args[1:])
	case "node":
		if len(args) >= 3 && args[1] == "join" {
			fs := flag.NewFlagSet("join", flag.ExitOnError)
			port := fs.Int("port", 0, "node API port")
			insecure := fs.Bool("insecure", false, "skip the CA fingerprint check")
			fs.Parse(args[3:])
			var st *node.State
			st, err = node.Join(dataDir(), args[2], *port, *insecure)
			if err == nil {
				fmt.Printf("Joined the panel as %s (node API on port %d).\n", st.Name, st.Port)
			}
		} else {
			usage()
		}
	case "menu":
		menu()
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := dataDir()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if node.IsJoined(dir) {
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		return node.Run(ctx, dir, log)
	}
	if err := panel.ApplyStagedRestore(dir); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	p, err := panel.Open(dir)
	if err != nil {
		return err
	}
	defer p.Close()
	if p.DB.AdminCount() == 0 {
		// first start without the installer: a random login, printed once to the journal
		user, pass := store.RandomAlnum(10), store.RandomAlnum(16)
		p.DB.SetAdmin(user, pass)
		gen := config.LoadGeneral(p.DB)
		if gen.Path == "/" {
			gen.Path = "/" + store.RandomAlnum(12) + "/"
			p.DB.PutJSON(config.KeyGeneral, gen)
		}
		fmt.Fprintf(os.Stderr, "First start. Username: %s  Password: %s  Path: %s\n", user, pass, gen.Path)
	}
	restart := false
	rctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-p.RestartRequested():
			restart = true
			cancel()
		case <-rctx.Done():
		}
	}()
	err = p.Run(rctx)
	cancel()
	if restart {
		p.Close()
		time.Sleep(300 * time.Millisecond)
		os.Exit(3) // systemd starts us again
	}
	return err
}

func openDB() (*store.DB, error) {
	dir := dataDir()
	if node.IsJoined(dir) {
		return nil, errors.New("this server is a node: its settings live on the panel")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(filepath.Join(dir, "dns-ui.db"))
}

func setting(args []string) error {
	fs := flag.NewFlagSet("setting", flag.ExitOnError)
	user := fs.String("username", "", "admin username")
	pass := fs.String("password", "", "admin password")
	port := fs.Int("port", 0, "panel port")
	path := fs.String("path", "", "panel path, like /secret/")
	reset2fa := fs.Bool("reset-2fa", false, "turn two-factor sign-in off")
	show := fs.Bool("show", false, "print the current settings")
	fs.Parse(args)
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if *user != "" || *pass != "" {
		a, err := db.FirstAdmin()
		u, pw := *user, *pass
		if err == nil {
			if u == "" {
				u = a.Username
			}
			if pw == "" {
				return errors.New("give --password too")
			}
		} else if u == "" || pw == "" {
			return errors.New("give --username and --password")
		}
		if err := db.SetAdmin(u, pw); err != nil {
			return err
		}
		fmt.Println("Sign-in changed.")
	}
	gen := config.LoadGeneral(db)
	if *port != 0 {
		if *port < 1 || *port > 65535 {
			return errors.New("the port must be between 1 and 65535")
		}
		gen.Port = *port
	}
	if *path != "" {
		p := *path
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		gen.Path = p
	}
	if *port != 0 || *path != "" {
		if err := db.PutJSON(config.KeyGeneral, gen); err != nil {
			return err
		}
		fmt.Println("Panel address changed. Restart to apply: systemctl restart dns-ui")
	}
	if *reset2fa {
		a, err := db.FirstAdmin()
		if err != nil {
			return err
		}
		a.TOTPSecret = ""
		db.UpdateAdmin(a)
		fmt.Println("Two-factor sign-in is off.")
	}
	if *show {
		a, _ := db.FirstAdmin()
		name := ""
		if a != nil {
			name = a.Username
		}
		fmt.Printf("Username: %s\nPort: %d\nPath: %s\nDomain: %s\n", name, gen.Port, gen.Path, gen.Domain)
	}
	return nil
}

func panelURI(db *store.DB) string {
	gen := config.LoadGeneral(db)
	ssl := config.LoadSSL(db)
	scheme := "http"
	if ssl.Method != "none" && ssl.Method != "" {
		scheme = "https"
	}
	host := gen.Domain
	if host == "" {
		host, _ = panel.PublicAddrs()
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), gen.Path)
}

func printURI() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Println(panelURI(db))
	return nil
}

// ---- menu ----

func sh(name string, args ...string) {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Run()
}

func ask(r *bufio.Reader, q string) string {
	fmt.Print(q)
	s, _ := r.ReadString('\n')
	return strings.TrimSpace(s)
}

func menu() {
	in := bufio.NewReader(os.Stdin)
	for {
		role := "panel"
		if node.IsJoined(dataDir()) {
			role = "node"
		}
		state, _ := exec.Command("systemctl", "is-active", "dns-ui").Output()
		fmt.Printf("\n  DNS-UI %s  (%s, %s)\n\n", version.Version, role, strings.TrimSpace(string(state)))
		if role == "panel" {
			fmt.Println("  1. Show the panel address and username")
			fmt.Println("  2. Change username and password")
			fmt.Println("  3. Change the panel port")
			fmt.Println("  4. Change the panel path")
			fmt.Println("  5. Turn two-factor sign-in off")
		}
		fmt.Println("  6. Restart")
		fmt.Println("  7. Stop")
		fmt.Println("  8. Show the log")
		fmt.Println("  9. Uninstall")
		fmt.Println("  0. Exit")
		c := ask(in, "\n  Choose: ")
		switch c {
		case "1":
			if db, err := openDB(); err == nil {
				a, _ := db.FirstAdmin()
				fmt.Println("\n  Address: ", panelURI(db))
				if a != nil {
					fmt.Println("  Username:", a.Username)
				}
				fmt.Println("  The password is stored hashed; change it with option 2.")
				db.Close()
			}
		case "2":
			u := ask(in, "  New username (empty keeps it): ")
			p := ask(in, "  New password: ")
			if p == "" {
				fmt.Println("  Nothing changed.")
				continue
			}
			args := []string{"--password", p}
			if u != "" {
				args = append(args, "--username", u)
			}
			if err := setting(args); err != nil {
				fmt.Println("  Error:", err)
			}
		case "3":
			p := ask(in, "  New port: ")
			if err := setting([]string{"--port", p}); err == nil {
				sh("systemctl", "restart", "dns-ui")
			} else {
				fmt.Println("  Error:", err)
			}
		case "4":
			p := ask(in, "  New path (empty for a random one): ")
			if p == "" {
				p = "/" + store.RandomAlnum(12) + "/"
			}
			if err := setting([]string{"--path", p}); err == nil {
				sh("systemctl", "restart", "dns-ui")
			} else {
				fmt.Println("  Error:", err)
			}
		case "5":
			setting([]string{"--reset-2fa"})
		case "6":
			sh("systemctl", "restart", "dns-ui")
		case "7":
			sh("systemctl", "stop", "dns-ui")
		case "8":
			sh("journalctl", "-u", "dns-ui", "-n", "100", "--no-pager")
		case "9":
			if ask(in, "  Type yes to remove DNS-UI and all its data: ") == "yes" {
				sh("systemctl", "disable", "--now", "dns-ui")
				os.Remove("/etc/systemd/system/dns-ui.service")
				sh("systemctl", "daemon-reload")
				sh("nft", "delete", "table", "ip", "dns-ui")
				os.RemoveAll(dataDir())
				exe, _ := os.Executable()
				os.Remove(exe)
				fmt.Println("  Removed.")
				return
			}
		case "0", "q", "":
			return
		}
	}
}
