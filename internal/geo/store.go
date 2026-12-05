package geo

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// build.sh downloads the latest files into data/ before go build, so a fresh install works offline.
//
//go:embed all:data
var bundled embed.FS

const repo = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases"

// Files is one loaded pair of geo files.
type Files struct {
	Site     *Site
	IP       *IP
	Version  string // release tag, for example 202612042204
	SiteSize int
	IPSize   int
	FromDisk bool // false when the bundled copy is in use
}

// Store holds the current files and swaps them live after an update.
type Store struct {
	dir    string
	withIP bool
	cur    atomic.Pointer[Files]
	mu     sync.Mutex
	subs   []func(*Files)
	client *http.Client
}

// BundledVersion is the release tag of the copy built into the binary, or "".
func BundledVersion() string {
	b, err := bundled.ReadFile("data/version.txt")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Open loads the files from dir when they are valid and not older than the bundled copy,
// otherwise the bundled copy. withIP=false skips geoip.dat (nodes do not need it).
func Open(dir string, withIP bool) (*Store, error) {
	s := &Store{dir: dir, withIP: withIP, client: &http.Client{Timeout: 5 * time.Minute}}
	var f *Files
	if dir != "" {
		disk, err := s.loadDisk()
		if err == nil && disk.Version >= BundledVersion() {
			f = disk
		}
	}
	if f == nil {
		b, err := s.loadBundled()
		if err != nil {
			return nil, err
		}
		f = b
	}
	s.cur.Store(f)
	return s, nil
}

// SetHTTPClient replaces the client used for downloads (for example to go through a proxy).
func (s *Store) SetHTTPClient(c *http.Client) { s.client = c }

func (s *Store) loadDisk() (*Files, error) {
	site, err := os.ReadFile(filepath.Join(s.dir, "geosite.dat"))
	if err != nil {
		return nil, err
	}
	var ip []byte
	if s.withIP {
		if ip, err = os.ReadFile(filepath.Join(s.dir, "geoip.dat")); err != nil {
			return nil, err
		}
	}
	ver, _ := os.ReadFile(filepath.Join(s.dir, "version.txt"))
	f, err := build(site, ip, strings.TrimSpace(string(ver)), s.withIP)
	if err != nil {
		return nil, err
	}
	f.FromDisk = true
	return f, nil
}

func (s *Store) loadBundled() (*Files, error) {
	site, err := bundled.ReadFile("data/geosite.dat")
	if err != nil {
		return nil, errors.New("geo: no bundled geosite.dat (run build.sh)")
	}
	var ip []byte
	if s.withIP {
		if ip, err = bundled.ReadFile("data/geoip.dat"); err != nil {
			return nil, errors.New("geo: no bundled geoip.dat (run build.sh)")
		}
	}
	return build(site, ip, BundledVersion(), s.withIP)
}

func build(site, ip []byte, ver string, withIP bool) (*Files, error) {
	f := &Files{Version: ver, SiteSize: len(site), IPSize: len(ip)}
	var err error
	if f.Site, err = ParseSite(site); err != nil {
		return nil, err
	}
	if withIP {
		if f.IP, err = ParseIP(ip); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Get returns the files in use.
func (s *Store) Get() *Files { return s.cur.Load() }

// OnChange registers a callback run after new files are loaded.
func (s *Store) OnChange(fn func(*Files)) {
	s.mu.Lock()
	s.subs = append(s.subs, fn)
	s.mu.Unlock()
}

// Latest asks GitHub for the newest release tag.
func (s *Store) Latest(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, repo+"/latest", nil)
	c := *s.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/")
	if i < 0 {
		return "", fmt.Errorf("geo: unexpected answer from GitHub (%s)", resp.Status)
	}
	return loc[i+5:], nil
}

// Update downloads the latest release when it is newer than the files in use, checks the
// SHA-256 sums, writes the files to disk and swaps them in. It returns the version in use.
func (s *Store) Update(ctx context.Context, force bool) (string, bool, error) {
	tag, err := s.Latest(ctx)
	if err != nil {
		return s.Get().Version, false, err
	}
	if !force && tag <= s.Get().Version {
		return s.Get().Version, false, nil
	}
	names := []string{"geosite.dat"}
	if s.withIP {
		names = append(names, "geoip.dat")
	}
	data := map[string][]byte{}
	for _, n := range names {
		b, err := s.fetch(ctx, repo+"/download/"+tag+"/"+n)
		if err != nil {
			return s.Get().Version, false, err
		}
		sum, err := s.fetch(ctx, repo+"/download/"+tag+"/"+n+".sha256sum")
		if err == nil {
			want, _, _ := strings.Cut(strings.TrimSpace(string(sum)), " ")
			got := sha256.Sum256(b)
			if !strings.EqualFold(want, hex.EncodeToString(got[:])) {
				return s.Get().Version, false, fmt.Errorf("geo: %s checksum mismatch", n)
			}
		}
		data[n] = b
	}
	f, err := build(data["geosite.dat"], data["geoip.dat"], tag, s.withIP)
	if err != nil {
		return s.Get().Version, false, err
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return s.Get().Version, false, err
	}
	for n, b := range data {
		if err := writeAtomic(filepath.Join(s.dir, n), b); err != nil {
			return s.Get().Version, false, err
		}
	}
	if err := writeAtomic(filepath.Join(s.dir, "version.txt"), []byte(tag+"\n")); err != nil {
		return s.Get().Version, false, err
	}
	f.FromDisk = true
	s.cur.Store(f)
	s.mu.Lock()
	subs := append([]func(*Files){}, s.subs...)
	s.mu.Unlock()
	for _, fn := range subs {
		fn(f)
	}
	return tag, true, nil
}

func (s *Store) fetch(ctx context.Context, url string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("geo: %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
