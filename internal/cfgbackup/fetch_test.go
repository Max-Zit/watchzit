package cfgbackup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// device is an SSH server that gives each command to run, which answers it
// and returns the exit status.
func device(t *testing.T, run func(cmd string, ch ssh.Channel) uint32) Target {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	session := func(nc ssh.NewChannel) {
		ch, rq, err := nc.Accept()
		if err != nil {
			return
		}
		for r := range rq {
			if r.Type != "exec" {
				_ = r.Reply(false, nil)
				continue
			}
			_ = r.Reply(true, nil)
			st := run(string(r.Payload[4:]), ch)
			_, _ = ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, st))
			_ = ch.Close()
			return
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					go session(nc)
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	p, _ := strconv.Atoi(port)
	return Target{Address: host, Port: p, User: "backup", Password: "pw"}
}

// TestFetchBothStreams: messages and the configuration arrive at the same
// time; neither damages the other.
func TestFetchBothStreams(t *testing.T) {
	const n = 3000
	tg := device(t, func(_ string, ch ssh.Channel) uint32 {
		var wg sync.WaitGroup
		for _, w := range []struct {
			to   interface{ Write([]byte) (int, error) }
			line string
		}{{ch, "set name=core\n"}, {ch.Stderr(), "warning\n"}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range n {
					_, _ = w.to.Write([]byte(w.line))
				}
			}()
		}
		wg.Wait()
		return 0
	})
	tg.Method, tg.Command = Command, "show"
	r, err := Fetch(context.Background(), tg)
	if err != nil || r.Incomplete || r.Cut {
		t.Fatalf("%+v %v", r, err)
	}
	if want := strings.Repeat("warning\n", n) + strings.Repeat("set name=core\n", n); r.Text != want {
		t.Fatalf("%d bytes, want %d: lines lost or mixed", len(r.Text), len(want))
	}
}

// TestFetchCut: what the time or the size cut off is no whole configuration,
// whatever the method.
func TestFetchCut(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	slow := device(t, func(_ string, ch ssh.Channel) uint32 {
		_, _ = ch.Write([]byte("config system global\n"))
		<-stop
		return 0
	})
	slow.Timeout = time.Second
	long := device(t, func(_ string, ch ssh.Channel) uint32 {
		b := []byte(strings.Repeat("config system global\n", 1000))
		for { // never ends by itself
			if _, err := ch.Write(b); err != nil {
				return 0
			}
		}
	})
	whole := device(t, func(_ string, ch ssh.Channel) uint32 {
		_, _ = ch.Write([]byte("config system global\nend\n"))
		return 1 // some devices end like this
	})
	for _, m := range []string{FortiGate, Command, Cisco, MikroTik} {
		for name, tg := range map[string]Target{"time": slow, "size": long} {
			tg.Method, tg.Command = m, "show"
			start := time.Now()
			r, err := Fetch(context.Background(), tg)
			if err != nil || !r.Cut || !r.Incomplete || !CutShort(m, r, "") || len(r.Text) > MaxSize+1 {
				t.Errorf("%s, %s: %v", m, name, err)
			}
			if name == "size" && time.Since(start) > 30*time.Second {
				t.Errorf("%s: read on for %v after the limit", m, time.Since(start))
			}
		}
	}
	for _, m := range []string{FortiGate, Command} {
		whole.Method, whole.Command = m, "show"
		if r, err := Fetch(context.Background(), whole); err != nil || r.Cut || CutShort(m, r, "") {
			t.Errorf("%s: %+v %v", m, r, err)
		}
	}
}

// TestFetchBadBytes: a banner in another character set does not keep a
// configuration out of the database.
func TestFetchBadBytes(t *testing.T) {
	d := device(t, func(_ string, ch ssh.Channel) uint32 {
		_, _ = ch.Write([]byte("hostname r1\nbanner Zug\xe4nge\x00\nend\n"))
		return 0
	})
	d.Method, d.Command = Command, "show"
	r, err := Fetch(context.Background(), d)
	if err != nil || r.Text != "hostname r1\nbanner Zug?nge\nend\n" {
		t.Fatalf("%+v %v", r, err)
	}
}
