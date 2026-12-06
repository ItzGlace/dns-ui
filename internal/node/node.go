// Package node is the node role: it joins a panel once, then serves an mTLS API on which the
// panel pushes its config, asks for Layer 4 mappings and collects stats and connection logs.
package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// JoinToken is what the panel puts (base64 JSON) in the install command.
type JoinToken struct {
	Panel  string `json:"u"` // panel base URL, ends with the web path
	Secret string `json:"t"`
	CA     string `json:"f"` // CA fingerprint
	NodeID int64  `json:"n"`
	Port   int    `json:"p"`
}

// Encode returns the token as it appears in the command.
func (t JoinToken) Encode() string {
	b, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeJoinToken reads a token from the command line.
func DecodeJoinToken(s string) (JoinToken, error) {
	var t JoinToken
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return t, errors.New("the join token is not valid")
	}
	if err := json.Unmarshal(b, &t); err != nil || t.Panel == "" || t.Secret == "" {
		return t, errors.New("the join token is not valid")
	}
	return t, nil
}

// JoinRequest is sent by a node to the panel.
type JoinRequest struct {
	Secret  string   `json:"secret"`
	NodeID  int64    `json:"node_id"`
	CSR     string   `json:"csr"`
	Addrs   []string `json:"addrs"`
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Port    int      `json:"port"`
}

// JoinResponse carries the signed certificate and the CA.
type JoinResponse struct {
	Cert string `json:"cert"`
	CA   string `json:"ca"`
	Name string `json:"name"`
}

// State is stored in dir/node.json once joined.
type State struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Panel string `json:"panel"`
	Port  int    `json:"port"`
}

// Hello is a node's description of itself.
type Hello struct {
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Addrs   []string `json:"addrs"`
	Started int64    `json:"started"`
	Config  int64    `json:"config"` // version of the config in use
	Errors  string   `json:"errors,omitempty"`
}

// Poll is the panel's periodic pull.
type Poll struct {
	Hello  Hello        `json:"hello"`
	Stats  engine.Stats `json:"stats"`
	Events []logs.Conn  `json:"events"`
	Seq    int64        `json:"seq"`
}

// MapRequest asks for a Layer 4 mapping.
type MapRequest struct {
	Group  int64  `json:"group"`
	Client string `json:"client"`
	Name   string `json:"name"`
}

// IsJoined reports whether dir holds a node identity.
func IsJoined(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "node", "node.json"))
	return err == nil
}

func addrStrings() []string {
	var out []string
	for _, a := range engine.LocalAddrs() {
		out = append(out, a.String())
	}
	return out
}

// Join exchanges the token for a certificate and writes the node identity into dir/node.
func Join(dir, token string, port int, insecure bool) (*State, error) {
	t, err := DecodeJoinToken(token)
	if err != nil {
		return nil, err
	}
	if port == 0 {
		port = t.Port
	}
	if port == 0 {
		port = 2097
	}
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		return nil, err
	}
	req := JoinRequest{Secret: t.Secret, NodeID: t.NodeID, CSR: string(csrPEM), Addrs: addrStrings(), Version: version.Version, Arch: runtime.GOARCH, Port: port}
	body, _ := json.Marshal(req)
	// the panel may still use a self-signed certificate; the CA fingerprint in the token is
	// what proves we talk to the right panel
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := hc.Post(strings.TrimSuffix(t.Panel, "/")+"/api/v1/node/join", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("cannot reach the panel: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return nil, fmt.Errorf("the panel refused: %s", e.Error)
	}
	var jr JoinResponse
	if err := json.Unmarshal(rb, &jr); err != nil {
		return nil, err
	}
	fp, err := pki.FingerprintPEM([]byte(jr.CA))
	if err != nil || (fp != t.CA && !insecure) {
		return nil, errors.New("the panel's certificate authority does not match the token")
	}
	nd := filepath.Join(dir, "node")
	if err := os.MkdirAll(nd, 0o700); err != nil {
		return nil, err
	}
	st := &State{ID: t.NodeID, Name: jr.Name, Panel: t.Panel, Port: port}
	sb, _ := json.MarshalIndent(st, "", "  ")
	for name, data := range map[string][]byte{"node.key": keyPEM, "node.crt": []byte(jr.Cert), "ca.crt": []byte(jr.CA), "node.json": sb} {
		if err := os.WriteFile(filepath.Join(nd, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// Server is a running node.
type Server struct {
	dir     string
	state   State
	log     *slog.Logger
	eng     *engine.Engine
	geo     *geo.Store
	geoBusy atomic.Bool
	started time.Time

	mu     sync.Mutex
	events []logs.Conn
	seq    int64
	cfgErr string
}

// Run starts the node: engine with the last saved config, then the mTLS API.
func Run(ctx context.Context, dir string, log *slog.Logger) error {
	nd := filepath.Join(dir, "node")
	sb, err := os.ReadFile(filepath.Join(nd, "node.json"))
	if err != nil {
		return err
	}
	s := &Server{dir: nd, log: log, started: time.Now()}
	if err := json.Unmarshal(sb, &s.state); err != nil {
		return err
	}
	gs, err := geo.Open(filepath.Join(dir, "geo"), false)
	if err != nil {
		log.Warn("geo files unavailable", "err", err)
	}
	s.geo = gs
	s.eng = engine.New(engine.Options{Log: log, Geo: gs, Events: s.addEvent})
	if b, err := os.ReadFile(filepath.Join(nd, "config.json")); err == nil {
		var cfg engine.Config
		if json.Unmarshal(b, &cfg) == nil {
			if err := s.eng.Apply(cfg); err != nil {
				s.cfgErr = err.Error()
				log.Warn("saved config applied with errors", "err", err)
			}
		}
	}
	defer s.eng.Close()
	if gs != nil {
		go geoLoop(ctx, gs, log)
	}

	cert, err := tls.LoadX509KeyPair(filepath.Join(nd, "node.crt"), filepath.Join(nd, "node.key"))
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(filepath.Join(nd, "ca.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tc := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || chains[0][0].Subject.CommonName != pki.PanelName {
				return errors.New("not the panel")
			}
			return nil
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.hello()) })
	mux.HandleFunc("PUT /v1/config", s.putConfig)
	mux.HandleFunc("POST /v1/map", s.mapL4)
	mux.HandleFunc("GET /v1/poll", s.poll)
	mux.HandleFunc("POST /v1/restart", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }() // systemd starts it again
	})
	mux.HandleFunc("POST /v1/update", s.update)
	srv := &http.Server{Addr: fmt.Sprintf(":%d", s.state.Port), Handler: mux, TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	log.Info("node API listening", "port", s.state.Port, "node", s.state.Name)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// catchUpGeo updates the geo files at once when the panel has newer ones, so names of a new
// geosite category the panel already answers are not refused here.
func (s *Server) catchUpGeo(panel string) {
	if s.geo == nil || panel == "" || panel <= s.geo.Get().Version || !s.geoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.geoBusy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if v, changed, err := s.geo.Update(ctx, false); err != nil {
			s.log.Warn("geo update failed", "err", err)
		} else if changed {
			s.log.Info("geo files updated to match the panel", "version", v)
		}
	}()
}

func geoLoop(ctx context.Context, gs *geo.Store, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if v, changed, err := gs.Update(ctx, false); err != nil {
				log.Warn("geo update failed", "err", err)
			} else if changed {
				log.Info("geo files updated", "version", v)
			}
		}
	}
}

func (s *Server) hello() Hello {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Hello{Version: version.Version, Arch: runtime.GOARCH, Addrs: addrStrings(), Started: s.started.Unix(), Config: s.eng.Config().Version, Errors: s.cfgErr}
}

func (s *Server) addEvent(c logs.Conn) {
	s.mu.Lock()
	s.seq++
	s.events = append(s.events, c)
	if len(s.events) > 20000 {
		s.events = s.events[len(s.events)-20000:]
	}
	s.mu.Unlock()
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	var cfg engine.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	err := s.eng.Apply(cfg)
	s.catchUpGeo(cfg.Geo)
	s.mu.Lock()
	s.cfgErr = ""
	if err != nil {
		s.cfgErr = err.Error()
	}
	s.mu.Unlock()
	if b, e := json.Marshal(cfg); e == nil {
		os.WriteFile(filepath.Join(s.dir, "config.json"), b, 0o600)
	}
	out := map[string]any{"ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, out)
}

func (s *Server) mapL4(w http.ResponseWriter, r *http.Request) {
	var m MapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&m); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	c, err := netip.ParseAddr(m.Client)
	if err != nil {
		http.Error(w, "bad client", 400)
		return
	}
	real, err := s.eng.MapL4(r.Context(), m.Group, c, m.Name)
	if err != nil {
		w.WriteHeader(502)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"real": real.String()})
}

// poll returns stats since the last poll and the connection events after seq.
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	var after int64
	fmt.Sscan(r.URL.Query().Get("after"), &after)
	p := Poll{Hello: s.hello(), Stats: s.eng.Stats()}
	s.mu.Lock()
	// events up to "after" reached the panel: drop them, then send the next ones
	first := s.seq - int64(len(s.events)) + 1
	if after >= first {
		n := after - first + 1
		if n > int64(len(s.events)) {
			n = int64(len(s.events))
		}
		s.events = s.events[n:]
		first += n
	}
	cnt := len(s.events)
	if cnt > 5000 {
		cnt = 5000
	}
	p.Events = append([]logs.Conn(nil), s.events[:cnt]...)
	if cnt > 0 {
		p.Seq = first + int64(cnt) - 1
	} else {
		p.Seq = s.seq
	}
	s.mu.Unlock()
	writeJSON(w, p)
}

// update downloads a new binary from the URL the panel gives, swaps it and restarts.
func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.URL == "" {
		http.Error(w, "url needed", 400)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: strings.Contains(req.URL, s.state.Panel)}}}
	resp, err := hc.Get(req.URL)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		http.Error(w, resp.Status, 502)
		return
	}
	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		http.Error(w, err.Error(), 502)
		return
	}
	f.Close()
	if out, err := exec.Command(tmp, "version").CombinedOutput(); err != nil {
		os.Remove(tmp)
		http.Error(w, "the new binary does not run: "+strings.TrimSpace(string(out)), 502)
		return
	}
	if err := os.Rename(tmp, exe); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
	go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// Client is the panel's connection to one node.
type Client struct {
	ID   int64
	Addr string // host:port
	hc   *http.Client
}

// NewClient prepares an mTLS client for a node.
func NewClient(id int64, host string, port int, ca *pki.CA) *Client {
	tc := &tls.Config{
		Certificates: []tls.Certificate{ca.Client},
		RootCAs:      ca.Pool(),
		ServerName:   pki.NodeName(id),
		MinVersion:   tls.VersionTLS13,
	}
	return &Client{
		ID:   id,
		Addr: net.JoinHostPort(host, fmt.Sprint(port)),
		hc: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			TLSClientConfig:     tc,
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     5 * time.Minute,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		}},
	}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(rb))
		}
		return fmt.Errorf("%s", e.Error)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

func (c *Client) Hello(ctx context.Context) (Hello, error) {
	var h Hello
	err := c.do(ctx, "GET", "/v1/hello", nil, &h)
	return h, err
}

func (c *Client) PutConfig(ctx context.Context, cfg engine.Config) error {
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := c.do(ctx, "PUT", "/v1/config", cfg, &out); err != nil {
		return err
	}
	if !out.OK {
		return errors.New(out.Error)
	}
	return nil
}

func (c *Client) Map(ctx context.Context, m MapRequest) error {
	return c.do(ctx, "POST", "/v1/map", m, nil)
}

func (c *Client) Poll(ctx context.Context, after int64) (Poll, error) {
	var p Poll
	err := c.do(ctx, "GET", fmt.Sprintf("/v1/poll?after=%d", after), nil, &p)
	return p, err
}

func (c *Client) Restart(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/restart", nil, nil)
}

func (c *Client) Update(ctx context.Context, url string) error {
	return c.do(ctx, "POST", "/v1/update", map[string]string{"url": url}, nil)
}
