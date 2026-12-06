package totp

import (
	"testing"
	"time"
)

func TestStep(t *testing.T) {
	s := NewSecret()
	now := uint64(time.Now().Unix() / 30)
	c, err := code(s, now)
	if err != nil {
		t.Fatal(err)
	}
	step, ok := Step(s, c)
	if !ok || step < now-1 || step > now+1 {
		t.Fatalf("Step = %d, %v; want about %d, true", step, ok, now)
	}
	if _, ok := Step(s, "000000x"); ok {
		t.Fatal("a 7 character code was accepted")
	}
}
