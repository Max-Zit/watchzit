package web_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// TestBackupWithoutCollector: when a collector is none any more (its role is
// off, its agent or its device is removed), its devices are the console's:
// their backup collector stops, and does not come back with a new one.
func TestBackupWithoutCollector(t *testing.T) {
	for name, end := range map[string]func(c *client, coll string){
		"role off":       func(c *client, coll string) { c.post("/devices/"+coll+"/collector", "role", "off") },
		"agent removed":  func(c *client, coll string) { c.post("/devices/" + coll + "/agent/remove") },
		"device deleted": func(c *client, coll string) { c.post("/devices/" + coll + "/delete") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			c, _ := e.setupAdmin("192.168.1.10")
			url, _ := agentServer(t, e)
			own, backup := newRawAgent(t, e, url, "10.1.0.5"), newRawAgent(t, e, url, "10.1.0.6")
			chk := e.site(own)
			x, err := e.st.CheckByID(ctx, chk)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.st.SetCollector(ctx, backup.dev, true); err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.SetDeviceBackup(ctx, []int64{x.DeviceID}, backup.dev); err != nil {
				t.Fatal(err)
			}
			ws := backup.dial()
			backup.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.13.0"})
			if n := runs(t, ws); n != 1 {
				t.Fatalf("the backup runs %d checks of a collector that is away", n)
			}
			end(c, itoa64(own.dev))
			if n := runs(t, ws); n != 0 {
				t.Fatalf("the backup still runs %d checks", n)
			}
			d, err := e.st.DeviceByID(ctx, x.DeviceID)
			if err != nil || d.CollectorID != 0 || d.BackupID != 0 {
				t.Fatalf("collector %d, backup %d, %v", d.CollectorID, d.BackupID, err)
			}
		})
	}
}

// TestBackupLeftBehind: a backup an older version left on a device of the
// console gets none of its checks.
func TestBackupLeftBehind(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	x, err := e.st.CheckByID(ctx, e.site(h))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET collector_id=NULL, collector_backup_id=$2 WHERE id=$1`, x.DeviceID, h.dev); err != nil {
		t.Fatal(err)
	}
	if cs, err := e.st.BackupChecks(ctx, h.dev); err != nil || len(cs) != 0 {
		t.Fatalf("%d checks, %v", len(cs), err)
	}
	if cs, _ := e.st.DeviceChecks(ctx, x.DeviceID); len(cs) != 1 || cs[0].Status != store.StatusUnknown {
		t.Fatalf("checks %+v", cs)
	}
}

// runs is how many checks the next message of the console tells to run.
func runs(t *testing.T, ws *websocket.Conn) int {
	t.Helper()
	raw, err := readType(ws, proto.TypeCollectorConfig)
	if err != nil {
		t.Fatal(err)
	}
	var cfg poller.RemoteConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return len(cfg.Checks)
}
