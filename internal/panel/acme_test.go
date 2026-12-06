package panel

import (
	"testing"
	"time"
)

func TestRenewDue(t *testing.T) {
	day := 24 * time.Hour
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		life time.Duration
		left time.Duration // time left before the end
		want bool
	}{
		{"90 days, 31 left", 90 * day, 31 * day, false},
		{"90 days, 29 left", 90 * day, 29 * day, true},
		{"1 year, 31 left", 365 * day, 31 * day, false},
		{"1 year, 29 left", 365 * day, 29 * day, true},
		{"6 days, 60 h left", 160 * time.Hour, 60 * time.Hour, false},
		{"6 days, 50 h left", 160 * time.Hour, 50 * time.Hour, true},
		{"expired", 160 * time.Hour, -time.Hour, true},
	} {
		na := nb.Add(c.life)
		if got := renewDue(nb, na, na.Add(-c.left)); got != c.want {
			t.Errorf("%s: renewDue = %v, want %v", c.name, got, c.want)
		}
	}
}
