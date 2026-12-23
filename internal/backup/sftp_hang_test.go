package backup

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

// TestSFTPSilentServer: a server that accepts the connection and never
// answers ends the attempt, by its own limit and by the context.
func TestSFTPSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	port, _ := strconv.Atoi(p)
	c := SFTP{Host: "127.0.0.1", Port: port, User: "u", Password: "p"}
	try := func(ctx context.Context) {
		t.Helper()
		done := make(chan error, 1)
		go func() { _, err := TestSFTP(ctx, c); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("no error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("still waiting")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	try(ctx)
	old := sshHandshakeTimeout
	sshHandshakeTimeout = 200 * time.Millisecond
	defer func() { sshHandshakeTimeout = old }()
	try(context.Background())
}
