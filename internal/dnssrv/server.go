// Package dnssrv is the DNS server clients use. Names in a DNS group get the forward target's
// address (Layer 7) or a pool IP with a per-client mapping on the target (Layer 4); everything
// else is resolved through the upstreams.
package dnssrv

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

// Mapper installs a Layer 4 mapping (client -> real address of name) on a node.
type Mapper interface {
	MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) error
}

// Country looks up a client's country.
type Country func(netip.Addr) string

// Server is the DNS server.
type Server struct {
	log      *slog.Logger
	logs     *logs.Logs
	country  Country
	mapper   Mapper
	policy   atomic.Pointer[Policy]
	resolver atomic.Pointer[resolver.Resolver]
	certs    func() *tls.Certificate

	mu      sync.Mutex
	servers []*dns.Server
	running bool
	started time.Time
	status  []ListenerStatus
	recent  sync.Map // l4 mapping cache: key -> time of mapping
	total   atomic.Int64
	l4fail  atomic.Int64
}

// ListenerStatus reports one listener.
type ListenerStatus struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Up    bool   `json:"up"`
	Error string `json:"error,omitempty"`
}

// New creates a stopped server.
func New(log *slog.Logger, lg *logs.Logs, country Country, mapper Mapper, certs func() *tls.Certificate) *Server {
	s := &Server{log: log, logs: lg, country: country, mapper: mapper, certs: certs}
	s.policy.Store(NewPolicy())
	r, _ := resolver.New(nil, 20000)
	s.resolver.Store(r)
	return s
}

// SetPolicy swaps the policy (groups, targets, clients) live.
func (s *Server) SetPolicy(p *Policy) {
	s.policy.Store(p)
	s.recent.Clear()
}

// Policy returns the policy in use.
func (s *Server) Policy() *Policy { return s.policy.Load() }

// SetResolver swaps the upstream resolver live.
func (s *Server) SetResolver(r *resolver.Resolver) { s.resolver.Store(r) }

// Resolver returns the resolver in use.
func (s *Server) Resolver() *resolver.Resolver { return s.resolver.Load() }

// Running reports whether the listeners are up and since when.
func (s *Server) Running() (bool, time.Time, []ListenerStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running, s.started, append([]ListenerStatus(nil), s.status...)
}

// Total is the number of queries answered since start.
func (s *Server) Total() int64 { return s.total.Load() }

// Start opens the enabled listeners (DoH is served by the panel web server, not here).
func (s *Server) Start(cfg config.DNS) error {
	s.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = nil
	var errs []string
	for _, l := range cfg.Listeners {
		if !l.Enabled || l.Proto == "doh" || l.Proto == "doq" {
			if l.Enabled && l.Proto == "doq" {
				s.status = append(s.status, ListenerStatus{Proto: l.Proto, Addr: hostPort(l.IP, l.Port), Error: "DNS over QUIC is not available in this version"})
			}
			continue
		}
		addr := hostPort(l.IP, l.Port)
		st := ListenerStatus{Proto: l.Proto, Addr: addr}
		srvs, err := s.listenAll(l.Proto, l.IP, l.Port)
		if err != nil {
			st.Error = err.Error()
			errs = append(errs, fmt.Sprintf("%s %s: %v", l.Proto, addr, err))
		} else {
			st.Up = true
			s.servers = append(s.servers, srvs...)
		}
		s.status = append(s.status, st)
	}
	s.running = len(s.servers) > 0
	s.started = time.Now()
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func hostPort(ip string, port int) string {
	if ip == "" {
		ip = "0.0.0.0"
	}
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

// listenAll opens a listener on ip:port. When the wildcard address is taken on part of the
// machine (systemd-resolved keeps 127.0.0.53:53), it listens on every other address instead.
func (s *Server) listenAll(proto, ip string, port int) ([]*dns.Server, error) {
	srv, err := s.listen(proto, hostPort(ip, port))
	if err == nil {
		return []*dns.Server{srv}, nil
	}
	if !(ip == "" || ip == "0.0.0.0" || ip == "::") || !errors.Is(err, syscall.EADDRINUSE) {
		return nil, err
	}
	var out []*dns.Server
	for _, a := range localAddrs() {
		one, e := s.listen(proto, net.JoinHostPort(a.String(), fmt.Sprint(port)))
		if e != nil {
			continue
		}
		out = append(out, one)
	}
	if len(out) == 0 {
		return nil, err
	}
	s.log.Info("listening per address because the wildcard address is busy", "proto", proto, "port", port, "addresses", len(out))
	return out, nil
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					ip = ip.Unmap()
					if ip.IsLinkLocalUnicast() {
						continue
					}
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// reuse lets the listener share port 53 with systemd-resolved's stub on 127.0.0.53.
func reuse(network, address string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
	return err
}

func (s *Server) listen(proto, addr string) (*dns.Server, error) {
	lc := net.ListenConfig{Control: reuse}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { s.serve(w, r, proto) })
	var srv *dns.Server
	switch proto {
	case "udp":
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return nil, err
		}
		srv = &dns.Server{PacketConn: pc, Handler: h, UDPSize: 65535}
	case "tcp":
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if err != nil {
			return nil, err
		}
		srv = &dns.Server{Listener: ln, Handler: h, ReadTimeout: 10 * time.Second}
	case "dot":
		if s.certs == nil || s.certs() == nil {
			return nil, errors.New("needs a panel certificate (Settings > SSL)")
		}
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if err != nil {
			return nil, err
		}
		tl := tls.NewListener(ln, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.certs(), nil }, MinVersion: tls.VersionTLS12})
		srv = &dns.Server{Listener: tl, Net: "tcp-tls", Handler: h, ReadTimeout: 10 * time.Second}
	default:
		return nil, fmt.Errorf("unknown protocol %q", proto)
	}
	started := make(chan error, 1)
	srv.NotifyStartedFunc = func() { started <- nil }
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			select {
			case started <- err:
			default:
			}
		}
	}()
	select {
	case err := <-started:
		if err != nil {
			return nil, err
		}
	case <-time.After(3 * time.Second):
		return nil, errors.New("listener did not start")
	}
	return srv, nil
}

// Stop closes every listener.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, srv := range s.servers {
		srv.Shutdown()
	}
	s.servers = nil
	s.running = false
	for i := range s.status {
		s.status[i].Up = false
	}
}

func remoteAddr(w dns.ResponseWriter) netip.Addr {
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

func (s *Server) serve(w dns.ResponseWriter, r *dns.Msg, proto string) {
	resp := s.Answer(context.Background(), r, remoteAddr(w), proto)
	if resp == nil {
		return
	}
	if proto == "udp" {
		size := uint16(512)
		if o := r.IsEdns0(); o != nil {
			size = o.UDPSize()
		}
		resp.Truncate(int(size))
	}
	w.WriteMsg(resp)
}

// Answer builds the reply to one query from a client. It is shared by every listener.
func (s *Server) Answer(ctx context.Context, r *dns.Msg, client netip.Addr, proto string) *dns.Msg {
	if r == nil || len(r.Question) != 1 || r.Response {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		return m
	}
	start := time.Now()
	s.total.Add(1)
	q := r.Question[0]
	p := s.policy.Load()
	entry := logs.Query{TS: start.UnixMilli(), Client: client.String(), Name: strings.TrimSuffix(strings.ToLower(q.Name), "."), Type: q.Qtype, Proto: proto}
	if s.country != nil {
		entry.CC = s.country(client)
	}
	defer func() {
		entry.MS = int(time.Since(start).Milliseconds())
		if s.logs != nil {
			s.logs.AddQuery(entry)
		}
	}()

	cl, ok := p.Client(client)
	if !ok {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		entry.Rcode = dns.RcodeRefused
		return m
	}

	if gid := p.Matcher.Match(q.Name); gid != 0 && cl.Allows(gid) {
		if g := p.Groups[gid]; g != nil {
			if m, handled := s.group(ctx, r, p, g, client, &entry); handled {
				return m
			}
		}
	}

	m, cached, err := s.resolver.Load().Exchange(ctx, r)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		entry.Rcode = dns.RcodeServerFailure
		entry.Answer = "upstream failed"
		return m
	}
	m.RecursionAvailable = true
	entry.Cache = cached
	entry.Rcode = m.Rcode
	entry.Answer = firstAnswer(m)
	return m
}

// group answers a name that belongs to a DNS group. handled=false sends it upstream.
func (s *Server) group(ctx context.Context, r *dns.Msg, p *Policy, g *GroupRule, client netip.Addr, e *logs.Query) (*dns.Msg, bool) {
	q := r.Question[0]
	t := p.Targets[g.NodeID]
	if t == nil {
		return nil, false
	}
	e.GroupID, e.NodeID, e.Layer = g.ID, g.NodeID, g.Layer
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	m.Authoritative = false
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: p.TTL}
	switch q.Qtype {
	case dns.TypeA:
		var ip netip.Addr
		if g.Layer == logs.L4 {
			ip = g.Pool
			hdr.Ttl = 30
			if s.mapper != nil && client.Is4() {
				key := fmt.Sprintf("%d|%s|%s", g.ID, client, q.Name)
				if last, ok := s.recent.Load(key); !ok || time.Since(last.(time.Time)) > 60*time.Second {
					mctx, cancel := context.WithTimeout(ctx, 3*time.Second)
					err := s.mapper.MapL4(mctx, g.NodeID, g.ID, g.Pool, client, strings.TrimSuffix(q.Name, "."))
					cancel()
					if err != nil {
						s.l4fail.Add(1)
						s.log.Warn("l4 mapping failed", "group", g.Name, "client", client, "name", q.Name, "err", err)
						m.Rcode = dns.RcodeServerFailure
						e.Rcode = dns.RcodeServerFailure
						e.Answer = "mapping failed"
						return m, true
					}
					s.recent.Store(key, time.Now())
				}
			}
		} else {
			ip = t.Addr4
		}
		if ip.IsValid() && ip.Is4() {
			hdr.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: ip.AsSlice()})
			e.Answer = ip.String()
		}
	case dns.TypeAAAA:
		// Layer 4 pools are IPv4; a missing AAAA makes clients use IPv4.
		if g.Layer == logs.L7 && t.Addr6.IsValid() {
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: t.Addr6.AsSlice()})
			e.Answer = t.Addr6.String()
		}
	case dns.TypeHTTPS, dns.TypeSVCB:
		// HTTPS records carry the real addresses (ipv4hint) and ECH keys: answer with none.
	default:
		return nil, false
	}
	return m, true
}

func firstAnswer(m *dns.Msg) string {
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			return a.A.String()
		case *dns.AAAA:
			return a.AAAA.String()
		}
	}
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok {
			return strings.TrimSuffix(c.Target, ".")
		}
	}
	if m.Rcode != dns.RcodeSuccess {
		return dns.RcodeToString[m.Rcode]
	}
	return ""
}

// ServeDoH handles DNS over HTTPS (RFC 8484, GET and POST) for the panel web server.
func (s *Server) ServeDoH(w http.ResponseWriter, r *http.Request, client netip.Addr) {
	var raw []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		raw, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	case http.MethodPost:
		raw, err = io.ReadAll(io.LimitReader(r.Body, 65535))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(raw) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	q := new(dns.Msg)
	if err := q.Unpack(raw); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if !running {
		http.Error(w, "dns server stopped", http.StatusServiceUnavailable)
		return
	}
	m := s.Answer(r.Context(), q, client, "doh")
	b, err := m.Pack()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age=0")
	w.Write(b)
}
