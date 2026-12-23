package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Only "<count> <" starts an octet-counted frame (RFC 6587: the message
// begins with its <PRI>). Lines that merely start with a number were cut
// into pieces.
func TestExtractFrameLineStartingWithANumber(t *testing.T) {
	for _, line := range []string{
		"1 2026-12-23T10:00:00Z host app 1 - - relay-stripped RFC 5424",
		"12 packets dropped on eth0",
		"404 not found",
	} {
		frame, consumed := extractFrame([]byte(line + "\nnext\n"))
		if string(frame) != line || consumed != len(line)+1 {
			t.Errorf("%q: frame %q, consumed %d", line, frame, consumed)
		}
	}
}

// The count may arrive before the message: wait instead of guessing.
func TestExtractFrameCountWithoutMessageYet(t *testing.T) {
	if frame, consumed := extractFrame([]byte("11 ")); frame != nil || consumed != 0 {
		t.Fatalf("got frame=%q consumed=%d, want to wait for more", frame, consumed)
	}
}

type failingListener struct {
	net.Listener
	calls atomic.Int64
	done  chan struct{}
}

func (l *failingListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
		return nil, errors.New("too many open files")
	}
}
func (l *failingListener) Close() error { return nil }

// A lasting accept error (out of file descriptors) must not spin the CPU
// and flood the log.
func TestTCPAcceptErrorsAreThrottled(t *testing.T) {
	db := rawDB(t, config{})
	l := &failingListener{done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() { serveTCP(ctx, l, db); close(finished) }()
	time.Sleep(500 * time.Millisecond)
	if n := l.calls.Load(); n > 20 {
		t.Errorf("%d accept attempts in 0.5 s, want a growing pause between them", n)
	}
	cancel()
	close(l.done)
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not stop")
	}
}

func TestTCPConnectionsAreLimited(t *testing.T) {
	conns := &tcpConns{set: map[net.Conn]struct{}{}, max: 2}
	pipe := func() net.Conn { a, b := net.Pipe(); t.Cleanup(func() { a.Close(); b.Close() }); return a }
	a, b, c := pipe(), pipe(), pipe()
	if !conns.add(a) || !conns.add(b) {
		t.Fatal("connections below the limit refused")
	}
	if conns.add(c) {
		t.Fatal("third connection accepted with a limit of 2")
	}
	conns.remove(a)
	if !conns.add(c) {
		t.Fatal("connection refused after one closed")
	}
}
