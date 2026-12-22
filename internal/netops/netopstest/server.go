// Package netopstest has a fake MikroTik router and a fake Cisco IOS switch
// for tests: SSH servers that know only the commands WatchZit may send,
// remember them in their order and behave like the devices.
package netopstest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Server is the SSH side of a fake device.
type Server struct {
	Host    string
	Port    int
	HostKey string // as WatchZit pins it

	mu     sync.Mutex
	logins map[string]string // user → password
	cmds   []string
	conns  int
	open   map[net.Conn]bool
}

// AddLogin adds a user besides backup / backup-pw and writer / writer-pw.
func (s *Server) AddLogin(user, pw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logins[user] = pw
}

// Commands are the commands received so far (backups not included).
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

// Connections counts the logins.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *Server) note(cmd string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)
}

// hangUp closes every connection (the device restarts).
func (s *Server) hangUp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.open {
		_ = c.Close()
	}
}

type handler interface {
	reachable() bool
	exec(user, cmd string, ch io.ReadWriter)
	shell(user string, ch io.ReadWriter)
}

func (s *Server) start(t testing.TB, h handler) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.logins = map[string]string{"backup": "backup-pw", "writer": "writer-pw"}
	s.open = map[net.Conn]bool{}
	s.HostKey = signer.PublicKey().Type() + " " + base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if want, ok := s.logins[c.User()]; ok && want == string(p) {
			return nil, nil
		}
		return nil, errors.New("wrong password")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().(*net.TCPAddr)
	s.Host, s.Port = "127.0.0.1", a.Port
	t.Cleanup(func() { _ = l.Close(); s.hangUp() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if !h.reachable() {
				_ = c.Close()
				continue
			}
			go s.serve(c, cfg, h)
		}
	}()
}

func (s *Server) serve(c net.Conn, cfg *ssh.ServerConfig, h handler) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conns++
	s.open[c] = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.open, c); s.mu.Unlock() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, rq, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range rq {
				switch r.Type {
				case "pty-req":
					_ = r.Reply(true, nil)
				case "shell":
					_ = r.Reply(true, nil)
					go func() { h.shell(sc.User(), ch); _ = ch.Close() }()
				case "exec":
					n := binary.BigEndian.Uint32(r.Payload)
					cmd := string(r.Payload[4 : 4+n])
					_ = r.Reply(true, nil)
					go func() {
						h.exec(sc.User(), cmd, ch)
						_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						_ = ch.Close()
					}()
				default:
					_ = r.Reply(false, nil)
				}
			}
		}()
	}
}
