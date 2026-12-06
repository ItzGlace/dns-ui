package panel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webui"
)

const sessionCookie = "dns-ui-session"

type webServer struct {
	p      *Panel
	mu     sync.Mutex
	srvs   []*http.Server
	base   string
	tls    bool
	fails  sync.Map // ip -> *failCount
	static fs.FS
}

type failCount struct {
	mu    sync.Mutex
	n     int
	until time.Time
	first time.Time
}

func newWebServer(p *Panel) *webServer { return &webServer{p: p, static: webui.FS()} }

// start listens on the panel port (and a separate DoH port when one is set).
func (w *webServer) start() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	gen := config.LoadGeneral(w.p.DB)
	dns := config.LoadDNS(w.p.DB)
	w.base = gen.Path
	if !strings.HasPrefix(w.base, "/") {
		w.base = "/" + w.base
	}
	if !strings.HasSuffix(w.base, "/") {
		w.base += "/"
	}
	var doh *config.Listener
	for i := range dns.Listeners {
		if l := dns.Listeners[i]; l.Proto == "doh" && l.Enabled {
			doh = &dns.Listeners[i]
		}
	}
	cert := w.p.Cert()
	w.tls = cert != nil
	tc := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := w.p.Cert(); c != nil {
			return c, nil
		}
		return nil, errors.New("no certificate")
	}}

	main := http.NewServeMux()
	if doh != nil && (doh.Port == 0 || doh.Port == gen.Port) {
		main.HandleFunc(dohPath(doh), w.doh)
	}
	main.Handle(w.base, http.StripPrefix(strings.TrimSuffix(w.base, "/"), w.app()))
	if w.base != "/" {
		main.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) { http.NotFound(rw, r) })
	}
	addr := net.JoinHostPort(gen.ListenIP, strconv.Itoa(gen.Port))
	if err := w.serve(addr, main, tc); err != nil {
		return fmt.Errorf("panel port %d: %w", gen.Port, err)
	}
	if doh != nil && doh.Port != 0 && doh.Port != gen.Port {
		mux := http.NewServeMux()
		mux.HandleFunc(dohPath(doh), w.doh)
		if err := w.serve(net.JoinHostPort(doh.IP, strconv.Itoa(doh.Port)), mux, tc); err != nil {
			w.p.Log.Error("DoH listener", "comp", "dns", "err", err)
		}
	}
	return nil
}

func dohPath(l *config.Listener) string {
	p := l.Path
	if p == "" {
		p = "/dns-query"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func (w *webServer) serve(addr string, h http.Handler, tc *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: securityHeaders(h), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: nil}
	w.srvs = append(w.srvs, srv)
	if w.tls {
		// ServeTLS (not a tls.NewListener) so HTTP/2 is offered: DNS-over-HTTPS clients need it
		srv.TLSConfig = tc
		go srv.ServeTLS(ln, "", "")
		return nil
	}
	go srv.Serve(ln)
	return nil
}

func (w *webServer) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.srvs {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		s.Shutdown(ctx)
		cancel()
	}
	w.srvs = nil
}

// restart applies new port, path or certificate settings after the current reply is sent.
func (w *webServer) restart() {
	go func() {
		time.Sleep(500 * time.Millisecond)
		w.stop()
		if err := w.start(); err != nil {
			w.p.Log.Error("panel restart failed", "comp", "panel", "err", err)
		}
	}()
}

// baseURL is the panel address nodes and links use.
func (w *webServer) baseURL(r *http.Request) string {
	gen := config.LoadGeneral(w.p.DB)
	scheme := "http"
	if w.tls {
		scheme = "https"
	}
	host := gen.Domain
	if host == "" {
		if r != nil {
			host, _, _ = net.SplitHostPort(r.Host)
			if host == "" {
				host = r.Host
			}
		}
		if host == "" {
			host, _ = PublicAddrs()
		}
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), w.base)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hd := rw.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(rw, r)
	})
}

func clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func (w *webServer) doh(rw http.ResponseWriter, r *http.Request) {
	w.p.DNS.ServeDoH(rw, r, clientIP(r))
}

var pages = map[string]string{"/": "index.html", "/dns": "dns.html", "/nodes": "nodes.html", "/clients": "clients.html", "/settings": "settings.html", "/logs": "logs.html"}

// app serves everything under the panel path.
func (w *webServer) app() http.Handler {
	api := w.api()
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "" {
			http.Redirect(rw, r, w.base, http.StatusFound)
			return
		}
		switch {
		case strings.HasPrefix(p, "/api/"):
			api.ServeHTTP(rw, r)
		case strings.HasPrefix(p, "/assets/"):
			w.asset(rw, r, strings.TrimPrefix(p, "/"))
		case p == "/login":
			if _, ok := w.session(r); ok {
				http.Redirect(rw, r, w.base, http.StatusFound)
				return
			}
			w.page(rw, r, "login.html")
		case p == "/node.sh":
			w.nodeScript(rw, r)
		case strings.HasPrefix(p, "/dl/dns-ui-linux-"):
			w.binary(rw, r, strings.TrimPrefix(p, "/dl/dns-ui-linux-"))
		default:
			file, ok := pages[p]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			if _, ok := w.session(r); !ok {
				http.Redirect(rw, r, w.base+"login", http.StatusFound)
				return
			}
			w.page(rw, r, file)
		}
	})
}

func (w *webServer) asset(rw http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(w.static, name)
	if err != nil {
		http.NotFound(rw, r)
		return
	}
	switch path.Ext(name) {
	case ".css":
		rw.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".js":
		rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".svg":
		rw.Header().Set("Content-Type", "image/svg+xml")
	case ".woff2":
		rw.Header().Set("Content-Type", "font/woff2")
	}
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Write(b)
}

func (w *webServer) page(rw http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(w.static, name)
	if err != nil {
		http.Error(rw, "the web panel was not built into this binary (run build.sh)", 500)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
	rw.Write(b)
}

// nodeScript is the installer a new node runs: bash <(curl -Ls <panel>/node.sh) --join TOKEN
func (w *webServer) nodeScript(rw http.ResponseWriter, r *http.Request) {
	base := w.baseURL(r)
	rw.Header().Set("Content-Type", "text/x-shellscript")
	fmt.Fprintf(rw, nodeSh, base)
}

const nodeSh = `#!/usr/bin/env bash
# DNS-UI node installer. Usage: bash <(curl -Ls <panel>/node.sh) --join TOKEN [--port 2097]
set -e
PANEL=%q
TOKEN=""; PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --join) TOKEN="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    *) shift;;
  esac
done
[ -n "$TOKEN" ] || { echo "Usage: node.sh --join TOKEN"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "Unsupported CPU: $(uname -m)"; exit 1;;
esac
if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq nftables >/dev/null;
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q nftables;
  elif command -v yum >/dev/null 2>&1; then yum install -y -q nftables; fi
fi
echo "Downloading DNS-UI ($ARCH) from the panel..."
curl -fsSLk -o /usr/local/bin/dns-ui.new "${PANEL}dl/dns-ui-linux-${ARCH}"
chmod +x /usr/local/bin/dns-ui.new
mv -f /usr/local/bin/dns-ui.new /usr/local/bin/dns-ui
mkdir -p /etc/dns-ui
/usr/local/bin/dns-ui node join "$TOKEN" ${PORT:+--port "$PORT"}
cat > /etc/systemd/system/dns-ui.service <<'UNIT'
[Unit]
Description=DNS-UI
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/dns-ui run
Restart=always
RestartSec=2
SuccessExitStatus=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now dns-ui >/dev/null 2>&1
systemctl restart dns-ui
echo "Node joined. The panel shows it online in a few seconds."
`

// binary serves this program to new nodes (another CPU type is fetched from GitHub releases).
func (w *webServer) binary(rw http.ResponseWriter, r *http.Request, arch string) {
	if arch != runtime.GOARCH {
		http.Redirect(rw, r, "https://github.com/Sir-MmD/dns-ui/releases/download/"+versionString()+"/dns-ui-linux-"+arch, http.StatusFound)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	f, err := os.Open(exe)
	if err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	defer f.Close()
	rw.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(rw, f)
}

// ---- auth ----

type ctxKey int

const adminKey ctxKey = 1

// session returns the admin id of a valid session cookie.
func (w *webServer) session(r *http.Request) (int64, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return 0, false
	}
	id, err := w.p.DB.Session(c.Value)
	return id, err == nil
}

// authed wraps API handlers: a session cookie (with the CSRF header on changes) or a token.
func (w *webServer) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			if !config.LoadAPI(w.p.DB).Enabled {
				writeErr(rw, 403, "the API is turned off in Settings > API")
				return
			}
			if !w.p.DB.CheckToken(strings.TrimPrefix(auth, "Bearer ")) {
				writeErr(rw, 401, "invalid token")
				return
			}
			a, err := w.p.DB.FirstAdmin()
			if err != nil {
				writeErr(rw, 500, "no admin")
				return
			}
			h(rw, r.WithContext(context.WithValue(r.Context(), adminKey, a.ID)))
			return
		}
		id, ok := w.session(r)
		if !ok {
			writeErr(rw, 401, "sign in first")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-DNS-UI") != "1" {
			writeErr(rw, 403, "missing request header")
			return
		}
		h(rw, r.WithContext(context.WithValue(r.Context(), adminKey, id)))
	}
}

func adminID(r *http.Request) int64 {
	id, _ := r.Context().Value(adminKey).(int64)
	return id
}

// blocked reports whether an address made too many failed sign-ins (5 in 15 minutes).
func (w *webServer) blocked(ip string) bool {
	v, ok := w.fails.Load(ip)
	if !ok {
		return false
	}
	f := v.(*failCount)
	f.mu.Lock()
	defer f.mu.Unlock()
	return time.Now().Before(f.until)
}

func (w *webServer) failed(ip string) (attempt int, nowBlocked bool) {
	v, _ := w.fails.LoadOrStore(ip, &failCount{})
	f := v.(*failCount)
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.first) > 15*time.Minute {
		f.n, f.first = 0, time.Now()
	}
	f.n++
	if f.n >= 5 {
		f.until = time.Now().Add(15 * time.Minute)
		f.n = 0
		return 5, true
	}
	return f.n, false
}

func (w *webServer) setSession(rw http.ResponseWriter, r *http.Request, adminID int64) error {
	tok, err := w.p.DB.NewSession(adminID, clientIP(r).String(), 7*24*3600)
	if err != nil {
		return err
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: tok, Path: w.base, HttpOnly: true, Secure: w.tls, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
	return nil
}

// ---- JSON helpers ----

func writeJSON(rw http.ResponseWriter, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(rw).Encode(v)
}

func writeErr(rw http.ResponseWriter, code int, msg string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	json.NewEncoder(rw).Encode(map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request: %w", err)
	}
	return nil
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func (w *webServer) audit(r *http.Request, kind, event, details, result string) {
	ip := clientIP(r)
	from := ip.String()
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		details += " (API)"
	}
	w.p.DB.Audit(store.AuditEntry{Kind: kind, Event: event, Details: details, IP: from, CC: w.p.Country(ip), Result: result})
}
