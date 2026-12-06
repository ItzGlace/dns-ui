package dnssrv

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// maxUDP is the largest UDP reply sent, whatever size the query asks for (the DNS flag day
// value). Bigger answers go over TCP.
const maxUDP = 1232

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
	over   int // replies refused since the bucket ran dry
}

func (b *bucket) take(rate, burst float64, now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = burst
	} else {
		b.tokens += now.Sub(b.last).Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		b.over = 0
		return true
	}
	b.over++
	return false
}

// rateGate is one shared token bucket.
type rateGate struct {
	mu          sync.Mutex
	b           bucket
	rate, burst float64
}

func (g *rateGate) allow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.b.take(g.rate, g.burst, time.Now())
}

// rrl limits identical UDP replies to one network: the usual defence against a spoofed
// victim getting floods of answers it never asked for.
type rrl struct {
	mu    sync.Mutex
	m     map[string]*bucket
	sweep time.Time
}

const (
	rrlRate  = 20  // identical replies per second to one /24 (IPv4) or /56 (IPv6)
	rrlBurst = 40  // and in a burst
	rrlMax   = 1e5 // remembered (network, name, type) keys
)

// check reports whether to send the reply. When not, slip says whether to send an empty
// truncated reply instead: a real client then retries over TCP, a spoofed victim gets nothing
// bigger than the query.
func (r *rrl) check(client netip.Addr, q dns.Question) (send, slip bool) {
	bits := 24
	if !client.Is4() {
		bits = 56
	}
	nb, err := client.Prefix(bits)
	if err != nil {
		return true, false
	}
	key := nb.String() + "|" + strings.ToLower(q.Name) + "|" + strconv.Itoa(int(q.Qtype))
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*bucket{}
	}
	b := r.m[key]
	if b == nil {
		if len(r.m) >= rrlMax || now.Sub(r.sweep) > 10*time.Second {
			for k, v := range r.m {
				if now.Sub(v.last) > 5*time.Second {
					delete(r.m, k)
				}
			}
			r.sweep = now
			if len(r.m) >= rrlMax {
				r.m = map[string]*bucket{}
			}
		}
		b = &bucket{}
		r.m[key] = b
	}
	if b.take(rrlRate, rrlBurst, now) {
		return true, false
	}
	return false, b.over%2 == 1
}
