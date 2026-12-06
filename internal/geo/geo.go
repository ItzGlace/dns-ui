// Package geo reads the v2ray geosite.dat and geoip.dat files (Loyalsoldier/v2ray-rules-dat).
//
// geosite.dat is indexed once (category name, offset, rule count) and a category is parsed only
// when a DNS group uses it. geoip.dat is turned into sorted ranges for the client country lookup.
// Both files are bundled into the binary and replaced live by the updater, nothing restarts.
package geo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
)

// RuleType follows the v2ray Domain.Type enum.
type RuleType int

const (
	Plain  RuleType = 0 // keyword: substring match
	Regex  RuleType = 1
	Domain RuleType = 2 // the domain and every subdomain
	Full   RuleType = 3 // exact name
)

// Rule is one entry of a geosite category.
type Rule struct {
	Type  RuleType
	Value string
	Attrs []string
}

// Category is a geosite list name with its rule count, for the group editor search.
type Category struct {
	Name  string `json:"name"`
	Rules int    `json:"rules"`
}

type siteEntry struct {
	off, n int
	rules  int
}

// Site is a parsed index over geosite.dat.
type Site struct {
	raw   []byte
	idx   map[string]siteEntry
	cats  []Category
	mu    sync.Mutex
	cache map[string][]Rule
}

// ParseSite indexes a geosite.dat file. Categories are parsed lazily.
func ParseSite(raw []byte) (_ *Site, err error) {
	defer recoverCorrupt(&err)
	s := &Site{raw: raw, idx: map[string]siteEntry{}, cache: map[string][]Rule{}}
	b := raw
	off := 0
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, fmt.Errorf("geosite: bad tag at %d", off)
		}
		if num != 1 || typ != protowire.BytesType {
			m := protowire.ConsumeFieldValue(num, typ, b[n:])
			if m < 0 {
				return nil, fmt.Errorf("geosite: bad field at %d", off)
			}
			b = b[n+m:]
			off += n + m
			continue
		}
		v, m := protowire.ConsumeBytes(b[n:])
		if m < 0 {
			return nil, fmt.Errorf("geosite: bad entry at %d", off)
		}
		name, rules := siteHeader(v)
		if name != "" {
			s.idx[name] = siteEntry{off: off + n + m - len(v), n: len(v), rules: rules}
			s.cats = append(s.cats, Category{Name: name, Rules: rules})
		}
		b = b[n+m:]
		off += n + m
	}
	if len(s.idx) == 0 {
		return nil, errors.New("geosite: no categories")
	}
	sort.Slice(s.cats, func(i, j int) bool { return s.cats[i].Name < s.cats[j].Name })
	return s, nil
}

// siteHeader reads a GeoSite message: country_code (1) and the number of domains (2).
func siteHeader(b []byte) (string, int) {
	name, rules := "", 0
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return name, rules
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return name, rules
			}
			name = strings.ToLower(string(v))
			b = b[m:]
			continue
		}
		if num == 2 {
			rules++
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return name, rules
		}
		b = b[m:]
	}
	return name, rules
}

// Categories lists every category with its rule count, sorted by name.
func (s *Site) Categories() []Category { return s.cats }

// Has reports whether a category exists.
func (s *Site) Has(name string) bool {
	name, _, _ = strings.Cut(strings.ToLower(name), "@")
	_, ok := s.idx[name]
	return ok
}

// Rules returns the rules of a category. "name@attr" keeps only rules carrying that attribute,
// "name@!attr" only rules without it.
func (s *Site) Rules(name string) ([]Rule, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	base, attr, hasAttr := strings.Cut(name, "@")
	s.mu.Lock()
	rules, ok := s.cache[base]
	s.mu.Unlock()
	if !ok {
		e, found := s.idx[base]
		if !found {
			return nil, false
		}
		rules = parseSiteRules(s.raw[e.off : e.off+e.n])
		s.mu.Lock()
		s.cache[base] = rules
		s.mu.Unlock()
	}
	if !hasAttr {
		return rules, true
	}
	neg := strings.HasPrefix(attr, "!")
	attr = strings.TrimPrefix(attr, "!")
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		has := false
		for _, a := range r.Attrs {
			if a == attr {
				has = true
				break
			}
		}
		if has != neg {
			out = append(out, r)
		}
	}
	return out, true
}

func parseSiteRules(b []byte) []Rule {
	var out []Rule
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 2 && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				break
			}
			if r, ok := parseDomain(v); ok {
				out = append(out, r)
			}
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			break
		}
		b = b[m:]
	}
	return out
}

func parseDomain(b []byte) (Rule, bool) {
	var r Rule
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return r, false
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return r, false
			}
			r.Type = RuleType(v)
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return r, false
			}
			r.Value = strings.ToLower(string(v))
			b = b[m:]
		case num == 3 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return r, false
			}
			if k := attrKey(v); k != "" {
				r.Attrs = append(r.Attrs, k)
			}
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return r, false
			}
			b = b[m:]
		}
	}
	return r, r.Value != ""
}

func attrKey(b []byte) string {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return ""
			}
			return strings.ToLower(string(v))
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return ""
		}
		b = b[m:]
	}
	return ""
}

// ---- geoip ----

type range4 struct {
	lo, hi uint32
	cc     uint16
}

type range6 struct {
	lo, hi [16]byte
	cc     uint16
}

// IP maps addresses to two-letter country codes.
type IP struct {
	v4    []range4
	v6    []range6
	codes []string // every code in the file, lowercase, for info
	ccs   []string // index -> two-letter code
}

// ParseIP reads geoip.dat. Only two-letter country codes are kept for the lookup.
func ParseIP(raw []byte) (_ *IP, err error) {
	defer recoverCorrupt(&err)
	g := &IP{}
	ccIndex := map[string]uint16{}
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, errors.New("geoip: bad tag")
		}
		b = b[n:]
		if num != 1 || typ != protowire.BytesType {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, errors.New("geoip: bad field")
			}
			b = b[m:]
			continue
		}
		v, m := protowire.ConsumeBytes(b)
		if m < 0 {
			return nil, errors.New("geoip: bad entry")
		}
		b = b[m:]
		g.addEntry(v, ccIndex)
	}
	if len(g.codes) == 0 {
		return nil, errors.New("geoip: no entries")
	}
	sort.Slice(g.v4, func(i, j int) bool { return g.v4[i].lo < g.v4[j].lo })
	sort.Slice(g.v6, func(i, j int) bool { return bytes.Compare(g.v6[i].lo[:], g.v6[j].lo[:]) < 0 })
	g.v4 = merge4(g.v4)
	return g, nil
}

func (g *IP) addEntry(b []byte, ccIndex map[string]uint16) {
	var code string
	var cidrs [][]byte
	reverse := false
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return
			}
			code = strings.ToLower(string(v))
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return
			}
			cidrs = append(cidrs, v)
			b = b[m:]
		case num == 3 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return
			}
			reverse = v != 0
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return
			}
			b = b[m:]
		}
	}
	if code == "" {
		return
	}
	g.codes = append(g.codes, code)
	if len(code) != 2 || reverse {
		return
	}
	idx, ok := ccIndex[code]
	if !ok {
		idx = uint16(len(g.ccs))
		ccIndex[code] = idx
		g.ccs = append(g.ccs, strings.ToUpper(code))
	}
	for _, c := range cidrs {
		ip, bits := parseCIDR(c)
		if len(ip) == 4 && bits >= 0 && bits <= 32 {
			lo := binary.BigEndian.Uint32(ip)
			var mask uint32
			if bits < 32 {
				mask = ^uint32(0) >> bits
			}
			lo &^= mask
			g.v4 = append(g.v4, range4{lo: lo, hi: lo | mask, cc: idx})
		} else if len(ip) == 16 && bits >= 0 && bits <= 128 {
			var lo, hi [16]byte
			copy(lo[:], ip)
			for i := 0; i < 16; i++ {
				keep := bits - i*8
				switch {
				case keep >= 8:
					hi[i] = lo[i]
				case keep <= 0:
					lo[i] = 0
					hi[i] = 0xff
				default:
					m := byte(0xff << (8 - keep))
					lo[i] &= m
					hi[i] = lo[i] | ^m
				}
			}
			g.v6 = append(g.v6, range6{lo: lo, hi: hi, cc: idx})
		}
	}
}

// recoverCorrupt turns a panic while parsing into an error, so a broken file falls back to
// the bundled copy instead of stopping the service.
func recoverCorrupt(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("the file is corrupt: %v", r)
	}
}

func parseCIDR(b []byte) ([]byte, int) {
	var ip []byte
	bits := 0 // proto3 leaves out a zero prefix length
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, -1
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, -1
			}
			ip = v
			b = b[m:]
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, -1
			}
			bits = int(v)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, -1
			}
			b = b[m:]
		}
	}
	return ip, bits
}

func merge4(in []range4) []range4 {
	if len(in) == 0 {
		return in
	}
	out := in[:1]
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if r.cc == last.cc && r.lo <= last.hi+1 && last.hi != ^uint32(0) {
			if r.hi > last.hi {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// Country returns the two-letter code (upper case) for an address, or "".
func (g *IP) Country(a netip.Addr) string {
	if g == nil || !a.IsValid() {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		v := a.As4()
		x := binary.BigEndian.Uint32(v[:])
		i := sort.Search(len(g.v4), func(i int) bool { return g.v4[i].lo > x }) - 1
		if i >= 0 && x <= g.v4[i].hi {
			return g.ccs[g.v4[i].cc]
		}
		return ""
	}
	x := a.As16()
	i := sort.Search(len(g.v6), func(i int) bool { return bytes.Compare(g.v6[i].lo[:], x[:]) > 0 }) - 1
	if i >= 0 && bytes.Compare(x[:], g.v6[i].hi[:]) <= 0 {
		return g.ccs[g.v6[i].cc]
	}
	return ""
}

// Codes is the number of entries (country and special lists) in geoip.dat.
func (g *IP) Codes() int { return len(g.codes) }
