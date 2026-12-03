package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		opts  Options
		batch bool
		want  []string
	}{
		{
			name: "alias passed as given",
			opts: Options{SSH: []string{"ssh"}, Jump: "bastion"},
			want: []string{"-W", "vault.example.org:443", "--", "bastion"},
		},
		{
			name: "port split off as -p",
			opts: Options{SSH: []string{"ssh"}, Jump: "jdoe@bastion.example.org:2222"},
			want: []string{"-p", "2222", "-W", "vault.example.org:443", "--", "jdoe@bastion.example.org"},
		},
		{
			name: "bracketed IPv6 with a port",
			opts: Options{SSH: []string{"ssh"}, Jump: "jdoe@[2001:db8::1]:2222"},
			want: []string{"-p", "2222", "-W", "vault.example.org:443", "--", "jdoe@2001:db8::1"},
		},
		{
			name: "bare IPv6 keeps its colons",
			opts: Options{SSH: []string{"ssh"}, Jump: "2001:db8::1"},
			want: []string{"-W", "vault.example.org:443", "--", "2001:db8::1"},
		},
		{
			name: "user name containing @",
			opts: Options{SSH: []string{"ssh"}, Jump: "jdoe@example.org@bastion:2222"},
			want: []string{"-p", "2222", "-W", "vault.example.org:443", "--", "jdoe@example.org@bastion"},
		},
		{
			name: "identity file only",
			opts: Options{SSH: []string{"ssh"}, Jump: "bastion", Key: "/keys/jump"},
			want: []string{
				"-i", "/keys/jump", "-o", "IdentitiesOnly=yes",
				"-W", "vault.example.org:443", "--", "bastion",
			},
		},
		{
			name:  "batch mode",
			opts:  Options{SSH: []string{"ssh"}, Jump: "bastion"},
			batch: true,
			want:  []string{"-o", "BatchMode=yes", "-W", "vault.example.org:443", "--", "bastion"},
		},
		{
			name: "leading arguments kept first",
			opts: Options{SSH: []string{"ssh", "-F", "/etc/ssh/other"}, Jump: "bastion"},
			want: []string{"-F", "/etc/ssh/other", "-W", "vault.example.org:443", "--", "bastion"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, err := New(tc.opts)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if got := d.args("vault.example.org:443", tc.batch); !slices.Equal(got, tc.want) {
				t.Errorf("args() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts Options
	}{
		{name: "no ssh program", opts: Options{Jump: "bastion"}},
		{name: "no jump host", opts: Options{SSH: []string{"ssh"}}},
		{name: "empty port", opts: Options{SSH: []string{"ssh"}, Jump: "bastion:"}},
		{name: "port out of range", opts: Options{SSH: []string{"ssh"}, Jump: "bastion:70000"}},
		{name: "port not a number", opts: Options{SSH: []string{"ssh"}, Jump: "bastion:ssh"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(tc.opts); err == nil {
				t.Errorf("New(%+v) error = nil, want an error", tc.opts)
			}
		})
	}
}

// TestSetBatch checks that batch mode reaches connections dialled after the
// switch, which is what lets cleanup after an interrupt reconnect without a
// prompt.
func TestSetBatch(t *testing.T) {
	t.Parallel()
	d, err := New(Options{SSH: []string{"ssh"}, Jump: "bastion"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	d.SetBatch(true)
	if args := d.args("vault.example.org:443", d.batch.Load()); !slices.Contains(args, "BatchMode=yes") {
		t.Errorf("args() after SetBatch(true) = %q, want BatchMode=yes", args)
	}
}

// standInDialer returns a Dialer whose ssh is the stand-in, and the buffer
// ssh's diagnostics go to.
func standInDialer(t *testing.T, jump string) (*Dialer, *syncBuffer) {
	t.Helper()
	var stderr syncBuffer
	d, err := New(Options{SSH: []string{os.Args[0], standIn}, Jump: jump, Stderr: &stderr})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return d, &stderr
}

// listen starts a TCP server on a loopback port that hands each connection to
// serve, and returns its address.
func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String()
}

func TestDialRoundTrip(t *testing.T) {
	t.Parallel()
	target := listen(t, func(c net.Conn) {
		defer c.Close()
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, strings.ToUpper(line))
	})
	d, _ := standInDialer(t, "bastion.example.org")

	c, err := d.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("ReadAll() error = %v, want the far end closing cleanly", err)
	}
	if string(got) != "PING\n" {
		t.Errorf("read %q, want %q", got, "PING\n")
	}
	if err := c.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
	assertExited(t, c)
}

// TestDialFarEndCloses is the idle timeout case: the target closes a
// connection nobody is using, and the reader has to see io.EOF rather than an
// error, which is what tells an HTTP transport to dial afresh.
func TestDialFarEndCloses(t *testing.T) {
	t.Parallel()
	target := listen(t, func(c net.Conn) { _ = c.Close() })
	d, _ := standInDialer(t, "bastion.example.org")

	c, err := d.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	defer c.Close()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("Read() error = %v, want io.EOF", err)
	}
}

func TestDialJumpRefuses(t *testing.T) {
	t.Parallel()
	d, stderr := standInDialer(t, refusedJump)

	c, err := d.DialContext(t.Context(), "tcp", "vault.example.org:443")
	if err != nil {
		t.Fatalf("DialContext() error = %v, want ssh's failure on the first read", err)
	}
	defer c.Close()

	_, err = c.Read(make([]byte, 1))
	var exitErr *ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("Read() error = %v, want an *ExitError", err)
	}
	if exitErr.Jump != refusedJump {
		t.Errorf("ExitError.Jump = %q, want %q", exitErr.Jump, refusedJump)
	}
	var procErr *exec.ExitError
	if !errors.As(err, &procErr) || procErr.ExitCode() != 255 {
		t.Errorf("Read() error = %v, want it to carry exit status 255", err)
	}
	if !strings.Contains(stderr.String(), "Connection refused") {
		t.Errorf("ssh stderr = %q, want ssh's own reason passed through", stderr.String())
	}
}

func TestDialRejectsUDP(t *testing.T) {
	t.Parallel()
	d, _ := standInDialer(t, "bastion.example.org")
	if _, err := d.DialContext(t.Context(), "udp", "vault.example.org:443"); err == nil {
		t.Error("DialContext(udp) error = nil, want an error")
	}
}

func TestDialCancelled(t *testing.T) {
	t.Parallel()
	d, _ := standInDialer(t, "bastion.example.org")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.DialContext(ctx, "tcp", "vault.example.org:443"); !errors.Is(err, context.Canceled) {
		t.Errorf("DialContext() error = %v, want context.Canceled", err)
	}
}

// TestCloseIdempotent checks Close can run twice, since cleanup after an
// interrupt can race the transport closing the same connection.
func TestCloseIdempotent(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	target := listen(t, func(c net.Conn) {
		<-block
		_ = c.Close()
	})
	d, _ := standInDialer(t, "bastion.example.org")

	c, err := d.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	for range 2 {
		if err := c.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}
	assertExited(t, c)
}

// assertExited fails unless the ssh behind c has been reaped, so that no test
// leaves a process behind.
func assertExited(t *testing.T, c net.Conn) {
	t.Helper()
	select {
	case <-c.(*conn).exited:
	default:
		t.Error("ssh still running after Close")
	}
}

// syncBuffer is a bytes.Buffer safe to write from the goroutine that copies
// ssh's stderr while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
