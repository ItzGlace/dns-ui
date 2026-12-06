package dnssrv

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestRRL(t *testing.T) {
	var r rrl
	q := dns.Question{Name: "example.com.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}
	victim := netip.MustParseAddr("203.0.113.7")
	sent, slipped := 0, 0
	for i := 0; i < 1000; i++ {
		send, slip := r.check(victim, q)
		if send {
			sent++
		} else if slip {
			slipped++
		}
	}
	if sent > rrlBurst+5 {
		t.Fatalf("%d of 1000 identical replies sent at once, want about %d", sent, rrlBurst)
	}
	if slipped == 0 {
		t.Fatal("no truncated replies: real clients would never retry over TCP")
	}
	// the same /24 shares the limit, another network does not
	if send, _ := r.check(netip.MustParseAddr("203.0.113.99"), q); send {
		t.Fatal("another address in the same /24 was not limited")
	}
	if send, _ := r.check(netip.MustParseAddr("198.51.100.7"), q); !send {
		t.Fatal("another network was limited")
	}
}
