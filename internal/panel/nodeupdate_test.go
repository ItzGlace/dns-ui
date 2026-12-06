package panel

import (
	"testing"
	"time"
)

func TestUpdateSlot(t *testing.T) {
	m := &nodeManager{}
	if !m.updateSlot(false) {
		t.Fatal("the first update must get the slot")
	}
	if m.updateSlot(false) || m.updateSlot(true) {
		t.Fatal("a second update must wait while one runs")
	}
	m.updRunning = false // the first one is done
	if m.updateSlot(false) {
		t.Fatal("an automatic update must wait for the gap after the previous one")
	}
	if !m.updateSlot(true) {
		t.Fatal("a manual update does not wait for the gap")
	}
	m.updRunning, m.updLast = false, time.Now().Add(-updateGap-time.Second)
	if !m.updateSlot(false) {
		t.Fatal("after the gap an automatic update may run")
	}
}
