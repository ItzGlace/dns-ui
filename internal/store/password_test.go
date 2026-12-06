package store

import (
	"strings"
	"testing"
)

func TestPasswordOK(t *testing.T) {
	for p, ok := range map[string]bool{
		"short":                 false,
		"12345678":              true,
		"رمزعبور۱۲":             true, // 9 characters, 18 bytes
		"رمز۱۲۳":                false,
		strings.Repeat("a", 72): true,
		strings.Repeat("a", 73): false,
		strings.Repeat("ر", 37): false, // 74 bytes: bcrypt would refuse it
	} {
		if err := PasswordOK(p); (err == nil) != ok {
			t.Errorf("PasswordOK(%q) = %v, want ok=%v", p, err, ok)
		}
	}
}
