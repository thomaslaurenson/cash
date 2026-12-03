// Package tunnel reaches a host through an SSH jump host by running the
// system ssh with -W, and presents each ssh process as a net.Conn that an HTTP
// client can dial.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// exitWait bounds how long a read that reached the end of ssh's output waits
// for ssh to exit, so that it can report whether ssh failed. ssh closes its
// output as it exits, so the wait is normally a few milliseconds.
const exitWait = 2 * time.Second

// closeWait is how long Close gives ssh to exit after its input is closed,
// before killing it.
const closeWait = time.Second

// Options describes how to reach the jump host.
type Options struct {
	// SSH is the ssh program, followed by any arguments that go before cash's
	// own.
	SSH []string

	// Jump is the jump host's destination: [user@]host[:port] or an ssh config
	// alias. It is passed to ssh as given, apart from a port, which is split off
	// and passed as -p because ssh's destination argument accepts a port only in
	// ssh:// form.
	Jump string

	// Key is an identity file for the jump host. Empty leaves the choice to ssh
	// config and the agent.
	Key string

	// Batch stops ssh from asking for anything, so that it fails at once rather
	// than waiting for an answer nobody can give.
	Batch bool

	// Stderr receives ssh's own diagnostics. ssh asks for passphrases and host
	// key confirmation on the terminal itself, not here.
	Stderr io.Writer

	// Logger receives debug lines about each ssh process.
	Logger *slog.Logger
}

// Dialer starts one ssh process for each connection it dials.
type Dialer struct {
	ssh    []string
	jump   string
	dest   string
	port   string
	key    string
	stderr io.Writer
	logger *slog.Logger
	batch  atomic.Bool
}

// New returns a Dialer for the jump host o describes.
func New(o Options) (*Dialer, error) {
	if len(o.SSH) == 0 {
		return nil, errors.New("no ssh program given")
	}
	dest, port, err := splitJump(o.Jump)
	if err != nil {
		return nil, err
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	d := &Dialer{
		ssh:    slices.Clone(o.SSH),
		jump:   o.Jump,
		dest:   dest,
		port:   port,
		key:    o.Key,
		stderr: o.Stderr,
		logger: logger,
	}
	d.batch.Store(o.Batch)
	return d, nil
}

// SetBatch switches batch mode on or off for connections dialled from now on.
//
// Cleanup after an interrupt turns it on. A connection dialled then has nobody
// waiting at the terminal to answer ssh, so a passphrase prompt would only
// hold up the exit.
func (d *Dialer) SetBatch(on bool) {
	d.batch.Store(on)
}

// Jump returns the jump host as it was given.
func (d *Dialer) Jump() string {
	return d.jump
}

// DialContext starts ssh to forward a connection to addr, a host and port the
// jump host resolves and connects to.
//
// ctx bounds starting ssh and nothing more. An HTTP transport keeps a
// connection for later requests once the request that dialled it has
// finished, so the process has to outlive the dialling context; Close ends it.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("dial %s %q through %s: only tcp can be forwarded", network, addr, d.jump)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	args := d.args(addr, d.batch.Load())
	d.logger.Debug("starting ssh", slog.String("program", d.ssh[0]), slog.Any("args", args))
	return start(d.ssh[0], args, d.jump, addr, d.stderr, d.logger)
}

// args builds ssh's arguments for forwarding to target.
//
// The destination follows "--", so that a destination starting with "-" can
// never be read as an option.
func (d *Dialer) args(target string, batch bool) []string {
	args := slices.Clone(d.ssh[1:])
	if batch {
		args = append(args, "-o", "BatchMode=yes")
	}
	if d.port != "" {
		args = append(args, "-p", d.port)
	}
	if d.key != "" {
		args = append(args, "-i", d.key, "-o", "IdentitiesOnly=yes")
	}
	return append(args, "-W", target, "--", d.dest)
}

// splitJump separates a port from the jump host's destination.
//
// Only the part after the last "@" can carry a port, since ssh splits a user
// name off at the last "@" too. A host without a port, including an IPv6
// address written without brackets, is returned as given.
func splitJump(jump string) (dest, port string, err error) {
	if jump == "" {
		return "", "", errors.New("no jump host given")
	}
	user, host := "", jump
	if i := strings.LastIndex(jump, "@"); i >= 0 {
		user, host = jump[:i+1], jump[i+1:]
	}
	h, p, splitErr := net.SplitHostPort(host)
	if splitErr != nil {
		return jump, "", nil
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("jump host %q: invalid port %q", jump, p)
	}
	return user + h, p, nil
}

// ExitError reports that ssh failed while carrying a connection, which is how
// a refused connection, a failed login or an unreachable target shows up. ssh
// has already written the reason to its Stderr.
type ExitError struct {
	Jump string
	Err  error
}

// Error names the jump host and how ssh exited.
func (e *ExitError) Error() string {
	return fmt.Sprintf("ssh to %s failed: %v", e.Jump, e.Err)
}

// Unwrap returns how ssh exited, an *exec.ExitError when it ran and failed.
func (e *ExitError) Unwrap() error {
	return e.Err
}

// conn is one ssh process, read and written as a network connection.
//
// The pipes are made here rather than with StdoutPipe and StdinPipe, because
// Wait closes the pipes it made as soon as the process exits, and a read still
// in flight would then lose what ssh wrote last. Owning the pipes lets a
// goroutine reap ssh the moment it exits, while reads carry on to the end of
// its output.
type conn struct {
	proc   *exec.Cmd
	out    *os.File
	in     *os.File
	jump   string
	target string
	logger *slog.Logger

	// exited is closed once ssh has exited and waitErr is set.
	exited  chan struct{}
	waitErr error

	closeOnce sync.Once
}

func start(program string, args []string, jump, target string, stderr io.Writer, logger *slog.Logger) (*conn, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("make a pipe for ssh: %w", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, fmt.Errorf("make a pipe for ssh: %w", err)
	}

	proc := exec.Command(program, args...)
	proc.Stdin = inR
	proc.Stdout = outW
	proc.Stderr = stderr
	if err := proc.Start(); err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW} {
			_ = f.Close()
		}
		return nil, fmt.Errorf("start %s: %w", program, err)
	}
	// ssh holds its own copies of these ends now. Keeping ours open would stop
	// a read from ever seeing the end of ssh's output.
	_ = inR.Close()
	_ = outW.Close()

	c := &conn{
		proc:   proc,
		out:    outR,
		in:     inW,
		jump:   jump,
		target: target,
		logger: logger,
		exited: make(chan struct{}),
	}
	go func() {
		c.waitErr = proc.Wait()
		logger.Debug("ssh exited", slog.String("target", target), slog.Any("result", c.waitErr))
		close(c.exited)
	}()
	return c, nil
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.out.Read(p)
	if errors.Is(err, io.EOF) {
		return n, c.failure(io.EOF)
	}
	return n, err
}

func (c *conn) Write(p []byte) (int, error) {
	n, err := c.in.Write(p)
	if err != nil {
		return n, c.failure(err)
	}
	return n, nil
}

// failure explains an error from ssh's pipes. When ssh exited with a failure,
// that is the real reason and is returned in place of err; a broken pipe or an
// early end of output only says that ssh went away.
//
// A clean exit leaves err alone. That is how ssh reports the far end closing
// the connection, such as Vault closing an idle one, and an HTTP transport
// needs to see io.EOF there to treat it as a closed connection.
func (c *conn) failure(err error) error {
	select {
	case <-c.exited:
	case <-time.After(exitWait):
		return err
	}
	if c.waitErr != nil {
		return &ExitError{Jump: c.jump, Err: c.waitErr}
	}
	return err
}

// Close ends the connection by closing ssh's input, which makes ssh close the
// forwarded connection and exit, and kills ssh if it has not exited shortly
// after. It is safe to call more than once.
func (c *conn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.in.Close()
		select {
		case <-c.exited:
		case <-time.After(closeWait):
			_ = c.proc.Process.Kill()
			<-c.exited
		}
		_ = c.out.Close()
	})
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	return addr(c.jump)
}

func (c *conn) RemoteAddr() net.Addr {
	return addr(c.target)
}

func (c *conn) SetDeadline(t time.Time) error {
	return errors.Join(c.out.SetReadDeadline(t), c.in.SetWriteDeadline(t))
}

func (c *conn) SetReadDeadline(t time.Time) error {
	return c.out.SetReadDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	return c.in.SetWriteDeadline(t)
}

// addr names one end of a forwarded connection: the jump host on cash's side,
// the target on the far side.
type addr string

func (a addr) Network() string {
	return "ssh"
}

func (a addr) String() string {
	return string(a)
}
