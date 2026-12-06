package pki

import (
	"testing"
	"time"
)

func TestClientCertificateRenews(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := ca.ClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := ca.ClientCertificate(); b != a {
		t.Fatal("a fresh client certificate was replaced")
	}
	if a.Leaf.Subject.CommonName != PanelName || time.Until(a.Leaf.NotAfter) < 360*24*time.Hour {
		t.Fatal("not a panel certificate valid for a year")
	}
	// as if the panel had run for 11 months and a half
	a.Leaf.NotAfter = time.Now().Add(15 * 24 * time.Hour)
	if b, _ := ca.ClientCertificate(); b == a || time.Until(b.Leaf.NotAfter) < 360*24*time.Hour {
		t.Fatal("a client certificate close to its end was not replaced")
	}
}
