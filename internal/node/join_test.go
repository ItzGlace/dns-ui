package node

import "testing"

func TestJoinProofs(t *testing.T) {
	key := JoinKey("the-secret")
	req := JoinRequest{NodeID: 3, CSR: "csr", Addrs: []string{"198.51.100.1"}, Version: "v1.0.0", Arch: "amd64", Port: 2097}
	p := req.RequestProof(key)
	if p != req.RequestProof(key) {
		t.Fatal("the proof is not stable")
	}
	changed := req
	changed.CSR = "attacker csr"
	if changed.RequestProof(key) == p {
		t.Fatal("a changed certificate request keeps the same proof")
	}
	if req.RequestProof(JoinKey("guess")) == p {
		t.Fatal("another secret gives the same proof")
	}
	resp := JoinResponse{Cert: "cert", CA: "ca", Name: "node-3"}
	rp := resp.ResponseProof(key)
	resp.CA = "attacker ca"
	if resp.ResponseProof(key) == rp {
		t.Fatal("a changed CA keeps the same proof")
	}
}
