package panel

import (
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/totp"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// api routes /api/v1/... (paths here are relative to the panel path).
func (w *webServer) api() http.Handler {
	m := http.NewServeMux()
	a := w.authed
	// sign in
	m.HandleFunc("POST /api/v1/login", w.login)
	m.HandleFunc("POST /api/v1/logout", w.logout)
	m.HandleFunc("POST /api/v1/node/join", w.nodeJoin)
	m.HandleFunc("GET /api/v1/me", a(w.me))
	m.HandleFunc("PUT /api/v1/ui/theme", a(w.putTheme))
	m.HandleFunc("GET /api/v1/status", a(w.status))
	m.HandleFunc("GET /api/v1/overview", a(w.overview))
	// DNS groups
	m.HandleFunc("GET /api/v1/groups", a(w.listGroups))
	m.HandleFunc("POST /api/v1/groups", a(w.saveGroup))
	m.HandleFunc("PUT /api/v1/groups/{id}", a(w.saveGroup))
	m.HandleFunc("PATCH /api/v1/groups/{id}", a(w.toggleGroup))
	m.HandleFunc("DELETE /api/v1/groups/{id}", a(w.deleteGroup))
	m.HandleFunc("POST /api/v1/groups/check", a(w.checkGroupAPI))
	m.HandleFunc("POST /api/v1/groups/order", a(w.orderGroups))
	m.HandleFunc("GET /api/v1/geo/sites", a(w.geoSites))
	// nodes
	m.HandleFunc("GET /api/v1/nodes", a(w.listNodes))
	m.HandleFunc("POST /api/v1/nodes", a(w.saveNode))
	m.HandleFunc("PUT /api/v1/nodes/{id}", a(w.saveNode))
	m.HandleFunc("PATCH /api/v1/nodes/{id}", a(w.toggleNode))
	m.HandleFunc("DELETE /api/v1/nodes/{id}", a(w.deleteNode))
	m.HandleFunc("POST /api/v1/nodes/{id}/restart", a(w.restartNode))
	m.HandleFunc("POST /api/v1/nodes/{id}/token", a(w.nodeToken))
	// clients
	m.HandleFunc("GET /api/v1/clients", a(w.listClients))
	m.HandleFunc("POST /api/v1/clients", a(w.saveClient))
	m.HandleFunc("PUT /api/v1/clients/{id}", a(w.saveClient))
	m.HandleFunc("PATCH /api/v1/clients/{id}", a(w.toggleClient))
	m.HandleFunc("DELETE /api/v1/clients/{id}", a(w.deleteClient))
	m.HandleFunc("POST /api/v1/clients/{id}/reset", a(w.resetClient))
	// settings
	m.HandleFunc("GET /api/v1/settings", a(w.getSettings))
	m.HandleFunc("PUT /api/v1/settings/{section}", a(w.putSettings))
	m.HandleFunc("GET /api/v1/dns", a(w.dnsStatus))
	m.HandleFunc("POST /api/v1/dns/{action}", a(w.dnsAction))
	m.HandleFunc("POST /api/v1/ssl/obtain", a(w.sslObtain))
	m.HandleFunc("GET /api/v1/geo", a(w.geoInfo))
	m.HandleFunc("POST /api/v1/geo/update", a(w.geoUpdate))
	m.HandleFunc("GET /api/v1/backup", a(w.backup))
	m.HandleFunc("POST /api/v1/restore", a(w.restore))
	m.HandleFunc("POST /api/v1/telegram/test", a(w.telegramTest))
	m.HandleFunc("GET /api/v1/tokens", a(w.listTokens))
	m.HandleFunc("POST /api/v1/tokens", a(w.newToken))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", a(w.deleteToken))
	m.HandleFunc("GET /api/v1/update", a(w.updateInfo))
	m.HandleFunc("POST /api/v1/update/check", a(w.updateCheck))
	m.HandleFunc("POST /api/v1/update/apply", a(w.updateApply))
	m.HandleFunc("PUT /api/v1/account", a(w.putAccount))
	m.HandleFunc("POST /api/v1/account/totp", a(w.totpSetup))
	// logs
	m.HandleFunc("GET /api/v1/logs/info", a(w.logInfo))
	m.HandleFunc("GET /api/v1/logs/live", a(w.logLive))
	m.HandleFunc("POST /api/v1/logs/{kind}/list", a(w.logList))
	m.HandleFunc("POST /api/v1/logs/{kind}/values", a(w.logValues))
	m.HandleFunc("POST /api/v1/logs/{kind}/summary", a(w.logSummary))
	m.HandleFunc("POST /api/v1/logs/{kind}/export", a(w.logExport))
	m.HandleFunc("GET /api/v1/logs/audit", a(w.auditList))
	m.HandleFunc("GET /api/v1/logs/sys", a(w.sysList))
	m.HandleFunc("/api/", func(rw http.ResponseWriter, r *http.Request) { writeErr(rw, 404, "no such API call") })
	return m
}

// ---- sign in ----

func (w *webServer) login(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ip := clientIP(r)
	ips := ip.String()
	if w.blocked(ips) {
		writeErr(rw, 429, "too many failed attempts, try again in 15 minutes")
		return
	}
	a, err := w.p.DB.AdminByName(strings.TrimSpace(in.Username))
	ok := err == nil && store.CheckPassword(a.PassHash, in.Password)
	if ok && a.TOTPSecret != "" {
		if in.Code == "" {
			writeJSON(rw, map[string]bool{"need_code": true})
			return
		}
		ok = totp.Check(a.TOTPSecret, in.Code)
	}
	if !ok {
		n, blocked := w.failed(ips)
		why := "wrong username or password"
		if a != nil && a.TOTPSecret != "" && in.Code != "" {
			why = "wrong two-factor code"
		}
		details := why + ", attempt " + itoa(n)
		result := "failed"
		if blocked {
			details = why + ", IP blocked 15 min"
			result = "blocked"
		}
		w.audit(r, "login", "Sign in failed", details, result)
		w.p.notify("failed_login", "Failed sign-in from "+ips+" "+w.p.Country(ip)+" ("+why+")")
		writeErr(rw, 401, why)
		return
	}
	if err := w.setSession(rw, r, a.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	how := "password"
	if a.TOTPSecret != "" {
		how = "password and 2FA"
	}
	w.audit(r, "login", "Sign in", a.Username+", "+how, "ok")
	w.p.Log.Info("admin signed in", "comp", "panel", "from", ips)
	w.p.notify("login", "Sign-in by "+a.Username+" from "+ips+" "+w.p.Country(ip))
	writeJSON(rw, map[string]bool{"ok": true})
}

func itoa(n int) string { return strconv.Itoa(n) }

func (w *webServer) logout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		w.p.DB.DeleteSession(c.Value)
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: "", Path: w.base, MaxAge: -1, HttpOnly: true})
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) me(rw http.ResponseWriter, r *http.Request) {
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	writeJSON(rw, map[string]any{"username": a.Username, "totp": a.TOTPSecret != "", "theme": rawJSON(a.Theme)})
}

type rawJSON string

func (r rawJSON) MarshalJSON() ([]byte, error) {
	if r == "" {
		return []byte("null"), nil
	}
	return []byte(r), nil
}

func (w *webServer) putTheme(rw http.ResponseWriter, r *http.Request) {
	var v map[string]any
	if err := readJSON(r, &v); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	b, _ := jsonMarshal(v)
	a.Theme = string(b)
	if err := w.p.DB.UpdateAdmin(a); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

// status feeds the top bar: version, update, whitelist mode and node health.
func (w *webServer) status(rw http.ResponseWriter, r *http.Request) {
	gen := config.LoadGeneral(w.p.DB)
	latest, avail := w.p.UpdateAvailable()
	nodes, _ := w.p.DB.Nodes()
	var total, ok, warn, down int
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		total++
		switch w.p.nodes.live(n).Status {
		case "ok":
			ok++
		case "warn":
			warn++
		default:
			down++
		}
	}
	running, since, _ := w.p.DNS.Running()
	host, _ := os.Hostname()
	writeJSON(rw, map[string]any{
		"version": version.Version, "latest": latest, "update": avail,
		"whitelist": gen.Whitelist, "host": host, "arch": runtime.GOARCH,
		"nodes": map[string]int{"total": total, "ok": ok, "warn": warn, "down": down},
		"dns":   map[string]any{"running": running, "since": since.Unix()},
		"time":  time.Now().Unix(),
	})
}
