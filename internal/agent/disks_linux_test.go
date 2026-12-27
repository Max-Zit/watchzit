package agent

import (
	"errors"
	"testing"
	"time"
)

// A network drive whose server is away is named and not waited for; it is
// asked again only when the last question came back.
func TestDeadNetworkDrive(t *testing.T) {
	const mounts = `proc /proc proc rw 0 0
/dev/sda1 / ext4 rw 0 0
nas:/dead /mnt/dead\040share nfs4 rw 0 0
nas:/gone /mnt/gone nfs rw 0 0
//nas/x /mnt/x cifs rw 0 0
//nas/none /mnt/none cifs rw 0 0
/dev/sda1 /again ext4 rw 0 0
`
	back := make(chan struct{})
	asks := make(chan string, 20)
	stat := func(m string) (uint64, uint64, error) {
		switch m {
		case "/mnt/dead share":
			asks <- m
			<-back
		case "/mnt/gone":
			return 0, 0, errors.New("stale file handle")
		case "/mnt/none":
			return 0, 0, nil
		}
		return 100, 40, nil
	}
	read := func() map[string]bool {
		t.Helper()
		start := time.Now()
		out := map[string]bool{}
		for _, d := range mountedDisks(mounts, stat, 300*time.Millisecond) {
			if !d.NoAnswer && (d.Total != 100 || d.Used != 40) {
				t.Fatalf("%+v", d)
			}
			out[d.Mount] = !d.NoAnswer
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("waited for the dead drive")
		}
		return out
	}
	for range 3 {
		got := read()
		if len(got) != 4 || !got["/"] || !got["/mnt/x"] || got["/mnt/dead share"] || got["/mnt/gone"] {
			t.Fatalf("disks %v", got)
		}
		for _, m := range []string{"/mnt/dead share", "/mnt/gone"} {
			if _, ok := got[m]; !ok {
				t.Fatalf("%s is not named", m)
			}
		}
	}
	if len(asks) != 1 {
		t.Fatalf("asked %d times while it hangs", len(asks))
	}
	close(back)
	for end := time.Now().Add(5 * time.Second); !read()["/mnt/dead share"]; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still dead after the server is back")
		}
	}
}
