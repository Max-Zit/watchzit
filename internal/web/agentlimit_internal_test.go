package web

import (
	"testing"
	"time"
)

// TestReportAllowed: a burst of reports passes (a reconnect), then one per
// reportGap; a quiet agent gets its burst back.
func TestReportAllowed(t *testing.T) {
	c := &agentConn{}
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for i := 0; i < reportBurst; i++ {
		if !c.reportAllowed(now) {
			t.Fatalf("report %d of the burst dropped", i+1)
		}
	}
	if c.reportAllowed(now) {
		t.Fatal("report past the burst let through")
	}
	if c.reportAllowed(now.Add(reportGap / 2)) {
		t.Fatal("report within the gap let through")
	}
	if !c.reportAllowed(now.Add(reportGap + time.Second)) {
		t.Fatal("report after the gap dropped")
	}
	// the usual minute between reports always passes
	later := now.Add(time.Hour)
	for i := 0; i < 10; i++ {
		if !c.reportAllowed(later.Add(time.Duration(i) * time.Minute)) {
			t.Fatalf("report %d a minute apart dropped", i)
		}
	}
}
