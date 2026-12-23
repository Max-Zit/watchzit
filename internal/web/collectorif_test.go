package web_test

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/agent"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// TestRemoteInterfaceRenumbered: a remote collector finds the interface of
// a check at a new index and the console saves it; an interface that is
// gone, with another one at its index, is down.
func TestRemoteInterfaceRenumbered(t *testing.T) {
	agent.ProtectDir = func(string) error { return nil }
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	dev, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	snmpmon.LoadTestDevice(dev)
	snmpmon.SetTestInterface(dev, 1, "sfp1")
	snmpmon.SetTestInterface(dev, 9, "ether1") // was 1
	snmpmon.SetTestInterface(dev, 2, "ether2") // was 4, sfp9 was here
	prof, err := e.st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "site", Version: 2, Port: int(dev.Addr().Port()), Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "site-router", Address: "127.0.0.1", SNMP: prof})
	if err != nil {
		t.Fatal(err)
	}
	check, err := e.st.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 1, IfName: "ether1"}, IntervalS: 10})
	if err != nil {
		t.Fatal(err)
	}

	snmpmon.MoveTestDisk(dev, 131072, 7)
	disk, err := e.st.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckSNMPStor, Params: store.CheckParams{Index: 131072, Descr: "system disk"}, IntervalS: 10})
	if err != nil {
		t.Fatal(err)
	}
	sw, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	snmpmon.LoadTestSwitch(sw)
	swProf, err := e.st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "switch", Version: 2, Port: int(sw.Addr().Port()), Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	swID, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "site-switch", Address: "127.0.0.1", SNMP: swProf})
	if err != nil {
		t.Fatal(err)
	}
	stp, err := e.st.CreateCheck(ctx, swID, store.CheckInput{Type: store.CheckSNMPSTP, IntervalS: 10})
	if err != nil {
		t.Fatal(err)
	}
	gone, err := e.st.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckSNMPIf, Params: store.CheckParams{IfIndex: 2, IfName: "sfp9"}, IntervalS: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetInterfaces(ctx, id, []store.Interface{{Index: 1, Name: "ether1"}, {Index: 2, Name: "sfp9"}, {Index: 4, Name: "ether2"}}); err != nil {
		t.Fatal(err)
	}

	url, fp := agentServer(t, e)
	e.srv.AgentFingerprint = fp
	r := c.post("/agents/tokens", "name", "Site", "days", "1", "max_uses", "1")
	d, err := agent.ParseEnrollCode(regexp.MustCompile(`WZ1-[A-Za-z0-9_-]+`).FindString(r.body))
	if err != nil {
		t.Fatal(err)
	}
	d.Server = url
	dir := t.TempDir()
	cfg, err := enrollWithAddresses(ctx, dir, d, []string{"10.20.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	coll := itoa64(cfg.DeviceID)
	c.post("/devices/"+coll+"/collector", "role", "on")
	c.post("/devices/"+itoa64(id)+"/collector", "collector", coll)
	c.post("/devices/"+itoa64(swID)+"/collector", "collector", coll)
	a := &agent.Agent{Dir: dir, Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sample: func(context.Context, []string) *proto.Report {
			return &proto.Report{Time: time.Now().UTC(), CPU: 1, MemTotal: 1 << 30}
		},
		Collect: func(context.Context) *proto.Inventory { return &proto.Inventory{Hostname: "probe1"} }}
	actx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { _ = a.Run(actx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor(t, "the new index from the collector", func() bool {
		x, err := e.st.CheckByID(ctx, check)
		return err == nil && x.Status == store.StatusUp && x.Params.IfIndex == 9 && x.Params.IfName == "ether1"
	})
	waitFor(t, "the new row of the disk", func() bool {
		x, err := e.st.CheckByID(ctx, disk)
		return err == nil && x.Status == store.StatusUp && x.Params.Index == 7 && x.Params.IfIndex == 0
	})
	waitFor(t, "the root bridge from the collector", func() bool {
		x, err := e.st.CheckByID(ctx, stp)
		return err == nil && x.Status == store.StatusUp && x.Params.Root != ""
	})
	// the other one is gone: what the collector read is another interface
	waitFor(t, "the interface that is gone", func() bool {
		x, err := e.st.CheckByID(ctx, gone)
		return err == nil && x.Status == store.StatusDown && x.LastText == "interface sfp9 not found on the device" && x.Params.IfGone
	})
}
