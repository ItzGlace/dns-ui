package panel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// acmeState gets and renews the panel certificate from Let's Encrypt (HTTP-01 on port 80, or
// DNS-01 through a Cloudflare token).
type acmeState struct {
	p    *Panel
	mu   sync.Mutex
	http map[string][]byte // challenge path -> response
	busy bool
}

func newACME(p *Panel) *acmeState { return &acmeState{p: p, http: map[string][]byte{}} }

// challenge answers HTTP-01 requests that arrive on port 80 (through the Layer 7 listener).
func (a *acmeState) challenge(host, path string) ([]byte, bool) {
	if !strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, ok := a.http[path]
	return b, ok
}

// CertInfo describes the certificate in use.
type CertInfo struct {
	Domain  string `json:"domain"`
	Issuer  string `json:"issuer"`
	Expires int64  `json:"expires"`
	Days    int    `json:"days"`
	Valid   bool   `json:"valid"`
	Error   string `json:"error,omitempty"`
}

func (p *Panel) certInfo() CertInfo {
	c := p.Cert()
	if c == nil || len(c.Certificate) == 0 {
		return CertInfo{}
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return CertInfo{Error: err.Error()}
	}
	name := x.Subject.CommonName
	if len(x.DNSNames) > 0 {
		name = x.DNSNames[0]
	}
	issuer := x.Issuer.Organization
	is := x.Issuer.CommonName
	if len(issuer) > 0 {
		is = issuer[0]
	}
	days := int(time.Until(x.NotAfter).Hours() / 24)
	return CertInfo{Domain: name, Issuer: is, Expires: x.NotAfter.Unix(), Days: days, Valid: time.Now().Before(x.NotAfter)}
}

// obtain gets a new certificate for the panel domain and loads it.
func (a *acmeState) obtain(ctx context.Context) error {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return errors.New("a certificate request is already running")
	}
	a.busy = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.busy = false
		a.mu.Unlock()
	}()
	gen := config.LoadGeneral(a.p.DB)
	s := config.LoadSSL(a.p.DB)
	domain := strings.TrimSpace(gen.Domain)
	if domain == "" {
		return errors.New("set the panel domain in Settings > General first")
	}
	if s.Method != "http" && s.Method != "cf" {
		return errors.New("choose Let's Encrypt (HTTP) or Let's Encrypt (Cloudflare token)")
	}
	if s.Method == "cf" && s.CFToken == "" {
		return errors.New("enter the Cloudflare API token")
	}
	dir := filepath.Join(a.p.Dir, "ssl")
	os.MkdirAll(dir, 0o700)
	key, err := accountKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return err
	}
	cl := &acme.Client{Key: key, DirectoryURL: acme.LetsEncryptURL}
	acct := &acme.Account{}
	if s.Email != "" {
		acct.Contact = []string{"mailto:" + s.Email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("Let's Encrypt account: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return err
	}
	var cleanup []func()
	defer func() {
		for _, f := range cleanup {
			f()
		}
	}()
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		want := "http-01"
		if s.Method == "cf" {
			want = "dns-01"
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == want {
				ch = c
			}
		}
		if ch == nil {
			return fmt.Errorf("Let's Encrypt offered no %s challenge", want)
		}
		if want == "http-01" {
			body, err := cl.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				return err
			}
			path := cl.HTTP01ChallengePath(ch.Token)
			a.mu.Lock()
			a.http[path] = []byte(body)
			a.mu.Unlock()
			cleanup = append(cleanup, func() { a.mu.Lock(); delete(a.http, path); a.mu.Unlock() })
			if stop := a.tempHTTP(s.HTTPPort); stop != nil {
				cleanup = append(cleanup, stop)
			}
		} else {
			val, err := cl.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return err
			}
			del, err := cloudflareTXT(ctx, s.CFToken, "_acme-challenge."+z.Identifier.Value, val)
			if err != nil {
				return fmt.Errorf("Cloudflare: %w", err)
			}
			cleanup = append(cleanup, del)
			time.Sleep(15 * time.Second) // let the record reach Cloudflare's edge
		}
		if _, err := cl.Accept(ctx, ch); err != nil {
			return err
		}
		if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
			return fmt.Errorf("domain check failed: %w", err)
		}
	}
	uri := order.URI
	order, err = cl.WaitOrder(ctx, uri)
	if err != nil {
		return err
	}
	if order.URI == "" {
		order.URI = uri
	}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, ck)
	if err != nil {
		return err
	}
	// CreateCertFromOrder polls the order URL we know; CreateOrderCert would need a Location
	// header on the finalize answer, which not every CA sends
	ders, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return err
	}
	var chain bytes.Buffer
	for _, d := range ders {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	kd, _ := x509.MarshalECPrivateKey(ck)
	certPath, keyPath := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, chain.Bytes(), 0o644); err != nil {
		return err
	}
	s.CertPath, s.KeyPath = certPath, keyPath
	a.p.DB.PutJSON(config.KeySSL, s)
	if err := a.p.loadCert(); err != nil {
		return err
	}
	a.p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Certificate issued", Details: domain + ", " + map[string]string{"http": "HTTP-01", "cf": "DNS-01 via Cloudflare"}[s.Method]})
	a.p.Log.Info("certificate issued", "comp", "acme", "domain", domain)
	return nil
}

// tempHTTP serves challenges on port when nothing else listens there; it returns a stop func.
func (a *acmeState) tempHTTP(port int) func() {
	if port == 0 {
		port = 80
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil // the Layer 7 listener has the port and answers challenges itself
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := a.challenge(r.Host, r.URL.Path); ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	})}
	go srv.Serve(ln)
	return func() { srv.Close() }
}

func accountKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			return x509.ParseECPrivateKey(blk.Bytes)
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	d, _ := x509.MarshalECPrivateKey(k)
	return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: d}), 0o600)
}

// cloudflareTXT creates a TXT record and returns a func that deletes it.
func cloudflareTXT(ctx context.Context, token, name, value string) (func(), error) {
	call := func(method, path string, body any, out any) error {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4"+path, rd)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var env struct {
			Success bool                       `json:"success"`
			Errors  []struct{ Message string } `json:"errors"`
			Result  json.RawMessage            `json:"result"`
		}
		json.NewDecoder(resp.Body).Decode(&env)
		if !env.Success {
			msg := resp.Status
			if len(env.Errors) > 0 {
				msg = env.Errors[0].Message
			}
			return errors.New(msg)
		}
		if out != nil {
			return json.Unmarshal(env.Result, out)
		}
		return nil
	}
	// find the zone: try example.com for _acme-challenge.panel.example.com, and so on
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	var zoneID string
	for i := 1; i < len(labels)-1; i++ {
		var zones []struct {
			ID string `json:"id"`
		}
		if err := call("GET", "/zones?name="+strings.Join(labels[i:], "."), nil, &zones); err != nil {
			return nil, err
		}
		if len(zones) > 0 {
			zoneID = zones[0].ID
			break
		}
	}
	if zoneID == "" {
		return nil, errors.New("no zone for " + name + " in this Cloudflare account")
	}
	var rec struct {
		ID string `json:"id"`
	}
	if err := call("POST", "/zones/"+zoneID+"/dns_records", map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60}, &rec); err != nil {
		return nil, err
	}
	return func() {
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ctx = c
		call("DELETE", "/zones/"+zoneID+"/dns_records/"+rec.ID, nil, nil)
	}, nil
}

// renew renews the certificate when it expires within 30 days. Certificates that are not
// renewed here (your own, or auto-renew off) get a warning in their last 14 days.
func (a *acmeState) renew(ctx context.Context) {
	s := config.LoadSSL(a.p.DB)
	info := a.p.certInfo()
	if (s.Method != "http" && s.Method != "cf") || !s.AutoRenew {
		if info.Domain != "" && info.Days < 14 {
			a.p.notify("cert_expiry", fmt.Sprintf("The panel certificate for %s expires in %d days", info.Domain, info.Days))
		}
		return
	}
	if info.Valid && info.Days > 30 {
		return
	}
	if err := a.obtain(ctx); err != nil {
		a.p.Log.Warn("certificate renewal failed", "comp", "acme", "err", err)
		a.p.notify("cert_expiry", "Certificate renewal failed: "+err.Error())
	}
}
