package panel

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
)

func TestTryLimitsParallelAttempts(t *testing.T) {
	w := &webServer{}
	key := tryKey(netip.MustParseAddr("203.0.113.5"))
	var passed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if n, ok := w.try(key); ok {
				passed.Add(1)
				w.tryFailed(key, n)
			}
		}()
	}
	wg.Wait()
	if p := passed.Load(); p > maxTries {
		t.Fatalf("%d of 200 parallel attempts got through, want at most %d", p, maxTries)
	}
	if _, ok := w.try(key); ok {
		t.Fatal("the address is not blocked after using its tries")
	}
}

func TestTryKeyGroupsIPv6(t *testing.T) {
	a := tryKey(netip.MustParseAddr("2001:db8:1:2::1"))
	b := tryKey(netip.MustParseAddr("2001:db8:1:2:ffff::9"))
	if a != b {
		t.Fatalf("one /64 gives two keys: %s and %s", a, b)
	}
	if tryKey(netip.MustParseAddr("::ffff:203.0.113.5")) != "203.0.113.5" {
		t.Fatal("an IPv4-mapped address is not keyed as IPv4")
	}
}
