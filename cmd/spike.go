package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/thomaslaurenson/cash/internal/tunnel"
	"github.com/thomaslaurenson/cash/internal/ui"
	"github.com/thomaslaurenson/cash/internal/vault"
)

// Routes to Vault, as --via names them.
const (
	viaDirect = "direct"
	viaJump   = "jump"
	viaAuto   = "auto"
)

// Auth methods, as --method names them.
const (
	methodLDAP     = "ldap"
	methodUserpass = "userpass"
	methodToken    = "token"
)

// Prompts the spike can wait at after logging in, as --wait names them.
const (
	waitMenu = "menu"
	waitLine = "line"
)

const (
	// directTimeout bounds the health check on the direct route.
	directTimeout = 10 * time.Second

	// autoProbeTimeout is how long the auto route waits for a direct answer
	// before trying the jump host.
	autoProbeTimeout = 3 * time.Second

	// unattendedTimeout bounds each request when nobody can be asked for a
	// passphrase, so a hung connection fails rather than waiting for ever.
	unattendedTimeout = 30 * time.Second

	// revokeTimeout bounds revoking the token after an interrupt, when the
	// person has asked to stop and is waiting for the prompt back.
	revokeTimeout = 10 * time.Second
)

// spikeFlags are the spike command's flags, named as the vault settings will
// be.
type spikeFlags struct {
	address       string
	method        string
	authPath      string
	username      string
	caCert        string
	tlsServerName string
	via           string
	jump          string
	jumpKey       string
	wait          string
	passwordStdin bool
}

// spikeSettings is what a spike run does, once flags and environment are
// settled.
type spikeSettings struct {
	address       string
	caCertPath    string
	tlsServerName string

	method   string
	authPath string
	username string

	// token is VAULT_TOKEN, used for the token method unless a token is piped.
	token         string
	passwordStdin bool

	via     string
	jump    string
	jumpKey string
	wait    string

	// interactive says whether stdin is a terminal. Without one nothing
	// prompts, and ssh runs in batch mode.
	interactive bool
}

// newSpikeCmd builds the hidden spike command. It reaches Vault, logs in,
// waits at a prompt and revokes the token, reporting how each step went, so
// that the jump host route can be tried on each platform before signing is
// built on it. It goes once signing is in place.
func (a *App) newSpikeCmd() *cobra.Command {
	var f spikeFlags
	c := &cobra.Command{
		Use:    "spike",
		Short:  "Try the route to Vault, logging in and revoking",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runSpike(cmd.Context(), cmd.ErrOrStderr(), f)
		},
	}
	fl := c.Flags()
	fl.StringVar(&f.address, "address", "", "vault URL")
	fl.StringVar(&f.method, "method", "", "auth method: ldap, userpass or token")
	fl.StringVar(&f.authPath, "auth-path", "", "path the auth method is enabled at")
	fl.StringVar(&f.username, "username", "", "login name for ldap and userpass")
	fl.StringVar(&f.caCert, "ca-cert", "", "PEM file of the CA that signed Vault's TLS certificate")
	fl.StringVar(&f.tlsServerName, "tls-server-name", "", "name Vault's TLS certificate is checked against")
	fl.StringVar(&f.via, "via", "", "route to Vault: direct, jump or auto")
	fl.StringVar(&f.jump, "jump", "", "ssh destination of the jump host")
	fl.StringVar(&f.jumpKey, "jump-key", "", "identity file for the jump host")
	fl.StringVar(&f.wait, "wait", waitMenu, "prompt to wait at after login: menu or line")
	fl.BoolVar(&f.passwordStdin, "password-stdin", false, "read the password or token from stdin")
	return c
}

// spikeSettings settles f against the environment. Everything that would
// stop a run is found here, before anything connects.
func (a *App) spikeSettings(f spikeFlags) (spikeSettings, error) {
	s := spikeSettings{
		address:       firstSet(f.address, a.getenv("VAULT_ADDR")),
		caCertPath:    expandHome(a.home, firstSet(f.caCert, a.getenv("VAULT_CACERT"))),
		tlsServerName: firstSet(f.tlsServerName, a.getenv("VAULT_TLS_SERVER_NAME")),
		method:        f.method,
		username:      f.username,
		token:         a.getenv("VAULT_TOKEN"),
		passwordStdin: f.passwordStdin,
		via:           f.via,
		jump:          f.jump,
		jumpKey:       expandHome(a.home, f.jumpKey),
		wait:          f.wait,
		interactive:   ui.IsTerminal(a.in),
	}
	if s.address == "" {
		return s, errors.New("no vault address: pass --address or set VAULT_ADDR")
	}

	if s.method == "" && s.token != "" {
		s.method = methodToken
	}
	switch s.method {
	case methodLDAP, methodUserpass, methodToken:
	case "":
		return s, errors.New("no auth method: pass --method ldap, userpass or token")
	default:
		return s, fmt.Errorf("--method %q: want ldap, userpass or token", s.method)
	}
	s.authPath = firstSet(f.authPath, s.method)

	if s.via == "" {
		s.via = viaDirect
		if s.jump != "" {
			s.via = viaAuto
		}
	}
	switch s.via {
	case viaDirect:
	case viaJump, viaAuto:
		if s.jump == "" {
			return s, fmt.Errorf("--via %s needs --jump", s.via)
		}
	default:
		return s, fmt.Errorf("--via %q: want direct, jump or auto", s.via)
	}

	if s.wait != waitMenu && s.wait != waitLine {
		return s, fmt.Errorf("--wait %q: want menu or line", s.wait)
	}

	if !s.interactive {
		if s.method != methodToken && s.username == "" {
			return s, errors.New("stdin is not a terminal, so pass --username")
		}
		if !s.passwordStdin && (s.method != methodToken || s.token == "") {
			return s, errors.New("stdin is not a terminal, so pass --password-stdin")
		}
	}
	return s, nil
}

// runSpike connects, logs in, waits, looks the token up and revokes it,
// reporting each step on errw.
func (a *App) runSpike(ctx context.Context, errw io.Writer, f spikeFlags) error {
	s, err := a.spikeSettings(f)
	if err != nil {
		return err
	}
	u := ui.New(a.in, errw, s.interactive)

	r, err := a.connect(ctx, s, errw)
	if err != nil {
		return err
	}
	defer r.client.Close()

	if err := a.login(ctx, r, s, u, errw); err != nil {
		return err
	}
	defer a.revoke(ctx, r, s, errw)

	if err := a.wait(ctx, s, u, errw); err != nil {
		return err
	}

	rctx, cancel := r.requestContext(ctx, s.interactive)
	defer cancel()
	before := r.dials.n.Load()
	tok, err := r.client.LookupSelf(rctx)
	if err != nil {
		return err
	}
	report(errw, "token lookup answered over %s, TTL now %s", r.dialledSince(before), tok.TTL)
	return nil
}

// route is a client for Vault and the way it reaches it.
type route struct {
	client *vault.Client
	dials  *dialCounter

	// tunnel is the jump host dialer, nil on the direct route.
	tunnel *tunnel.Dialer
}

// connect reaches Vault by the route s names and waits for its health check.
// Through a jump host that wait is what keeps ssh's prompts and cash's apart:
// once a request has crossed the tunnel, ssh has finished asking.
func (a *App) connect(ctx context.Context, s spikeSettings, errw io.Writer) (*route, error) {
	var caCert []byte
	if s.caCertPath != "" {
		b, err := os.ReadFile(s.caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read the CA bundle: %w", err)
		}
		caCert = b
	}
	progress := io.Discard
	if isTerminal(errw) {
		progress = errw
	}

	if s.via != viaJump {
		r, err := a.newRoute(s, caCert, nil)
		if err != nil {
			return nil, err
		}
		timeout := directTimeout
		if s.via == viaAuto {
			timeout = autoProbeTimeout
		}
		fmt.Fprintf(progress, "[*] Connecting to %s\n", r.client.Server())
		err = r.health(ctx, timeout, errw)
		if err == nil {
			return r, nil
		}
		r.client.Close()

		// Only no response at all falls back. A response, even an error
		// status, means Vault was reached directly and has said why it
		// refuses, which the jump host would only repeat.
		var unreachable *vault.UnreachableError
		if s.via == viaDirect || ctx.Err() != nil || !errors.As(err, &unreachable) {
			return nil, err
		}
		report(errw, "no direct response (%v), trying %s", err, s.jump)
	}

	tun, err := tunnel.New(tunnel.Options{
		SSH:    []string{"ssh"},
		Jump:   s.jump,
		Key:    s.jumpKey,
		Batch:  !s.interactive,
		Stderr: errw,
		Logger: a.logger,
	})
	if err != nil {
		return nil, err
	}
	r, err := a.newRoute(s, caCert, tun)
	if err != nil {
		return nil, err
	}
	// No deadline with a person at the terminal: ssh may be waiting for them
	// to answer a host key question, type a passphrase or touch a key.
	var timeout time.Duration
	if !s.interactive {
		timeout = unattendedTimeout
	}
	fmt.Fprintf(progress, "[*] Connecting to %s via %s\n", r.client.Server(), s.jump)
	if err := r.health(ctx, timeout, errw); err != nil {
		r.client.Close()
		return nil, err
	}
	return r, nil
}

// newRoute returns a route to Vault through tun, or directly when tun is nil.
func (a *App) newRoute(s spikeSettings, caCert []byte, tun *tunnel.Dialer) (*route, error) {
	dials := &dialCounter{dial: (&net.Dialer{}).DialContext}
	if tun != nil {
		dials.dial = tun.DialContext
	}
	c, err := vault.New(vault.Options{
		Address:       s.address,
		TLSServerName: s.tlsServerName,
		CACert:        caCert,
		Dial:          dials.DialContext,
		Logger:        a.logger,
	})
	if err != nil {
		return nil, err
	}
	return &route{client: c, dials: dials, tunnel: tun}, nil
}

// health runs the health check, bounded by timeout unless it is zero, and
// reports how long the answer took.
func (r *route) health(ctx context.Context, timeout time.Duration, errw io.Writer) error {
	hctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	started := time.Now()
	h, err := r.client.Health(hctx)
	if err != nil {
		if ctx.Err() == nil && errors.Is(hctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("no response within %s: %w", timeout, err)
		}
		return err
	}
	report(errw, "health check answered in %s over %s (vault %s, standby %t)",
		since(started), r.name(), h.Version, h.Standby)
	return nil
}

// name describes the route for the spike's report.
func (r *route) name() string {
	if r.tunnel == nil {
		return "the direct route"
	}
	return "a tunnel through " + r.tunnel.Jump()
}

// requestContext bounds one request after the health check. Through a jump
// host with a person at the terminal there is no deadline, since a request
// after Vault's idle timeout starts ssh again, which may stop to ask for a
// passphrase.
func (r *route) requestContext(ctx context.Context, interactive bool) (context.Context, context.CancelFunc) {
	if r.tunnel != nil && interactive {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, unattendedTimeout)
}

// dialledSince describes the connections dialled since the count was before.
func (r *route) dialledSince(before int64) string {
	switch n := r.dials.n.Load() - before; n {
	case 0:
		return "the existing connection"
	case 1:
		return "a new connection"
	default:
		return fmt.Sprintf("%d new connections", n)
	}
}

// login asks for whatever the auth method needs and logs in. A token the user
// supplied is used as it is, and is never revoked.
func (a *App) login(ctx context.Context, r *route, s spikeSettings, u *ui.UI, errw io.Writer) error {
	username := s.username
	if s.method != methodToken && username == "" {
		var err error
		if username, err = u.Line(ctx, "Username: "); err != nil {
			return err
		}
		if username == "" {
			return errors.New("no username given")
		}
	}

	var secret string
	var err error
	switch {
	case s.passwordStdin:
		secret, err = u.ReadLine()
	case s.method == methodToken && s.token != "":
		secret = s.token
	case s.method == methodToken:
		secret, err = u.Password(ctx, "Token: ")
	default:
		secret, err = u.Password(ctx, fmt.Sprintf("Password for %s: ", username))
	}
	if err != nil {
		return err
	}
	// An empty password can mean an anonymous bind to some LDAP servers, so it
	// is never sent.
	if secret == "" {
		return errors.New("no password or token given")
	}

	if s.method == methodToken {
		r.client.UseToken(secret)
		report(errw, "using the supplied token, which is never revoked")
		return nil
	}

	rctx, cancel := r.requestContext(ctx, s.interactive)
	defer cancel()
	before := r.dials.n.Load()
	auth, err := r.client.Login(rctx, s.authPath, username, secret)
	if err != nil {
		return err
	}
	report(errw, "logged in as %s over %s, token TTL %s", username, r.dialledSince(before), auth.TTL)
	return nil
}

// wait holds a prompt open until the person answers it, which is how the
// spike tries a menu left open past Vault's idle timeout, and Ctrl-C at a
// prompt after login.
//
// The menu reads keys in raw mode, where Ctrl-C is a byte to cash and ssh
// never sees it. The line prompt reads in the terminal's normal mode, where
// Ctrl-C signals ssh as well.
func (a *App) wait(ctx context.Context, s spikeSettings, u *ui.UI, errw io.Writer) error {
	if !s.interactive {
		report(errw, "stdin is not a terminal, so not waiting at a prompt")
		return nil
	}
	started := time.Now()
	var err error
	if s.wait == waitMenu {
		err = u.Proceed(ctx, "Waiting at a menu. Enter carries on, q or Ctrl-C backs out ")
	} else {
		_, err = u.Line(ctx, "Waiting at a line prompt. Enter carries on, Ctrl-C interrupts: ")
	}
	outcome := "carried on"
	switch {
	case errors.Is(err, ui.ErrCancelled):
		outcome = "backed out"
	case ctx.Err() != nil:
		outcome = "interrupted"
	case err != nil:
		outcome = "failed"
	}
	report(errw, "%s after %s at the %s prompt", outcome, since(started), s.wait)
	return err
}

// revoke revokes a token cash logged in for. It runs on every way out,
// including an interrupt, and reports which connection carried it.
//
// After an interrupt it uses a fresh context, since the run's own is already
// cancelled, and switches the tunnel to batch mode: a new ssh then fails at
// once rather than asking a person who has just asked to stop. One attempt
// that gets no response is retried, because a connection ssh lost with the
// interrupt can still be handed out before the transport notices it is gone,
// and a POST is never retried for it.
func (a *App) revoke(ctx context.Context, r *route, s spikeSettings, errw io.Writer) {
	if !r.client.Revocable() {
		return
	}
	interrupted := ctx.Err() != nil

	var cctx context.Context
	var cancel context.CancelFunc
	if interrupted {
		if r.tunnel != nil {
			r.tunnel.SetBatch(true)
		}
		cctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	} else {
		cctx, cancel = r.requestContext(ctx, s.interactive)
	}
	defer cancel()

	started := time.Now()
	before := r.dials.n.Load()
	err := r.client.RevokeSelf(cctx)
	var apiErr *vault.APIError
	if err != nil && !errors.As(err, &apiErr) && cctx.Err() == nil {
		report(errw, "revoke got no response (%v), trying once more", err)
		err = r.client.RevokeSelf(cctx)
	}
	if err != nil {
		fmt.Fprintf(errw, "[!] could not revoke the token: %v; it lapses at its TTL\n", err)
		report(errw, "revoke failed after %s, having dialled %s", since(started), r.dialledSince(before))
		return
	}
	how := r.dialledSince(before)
	if interrupted && r.tunnel != nil && r.dials.n.Load() > before {
		how += " (ssh in batch mode)"
	}
	report(errw, "token revoked over %s in %s", how, since(started))
}

// dialCounter counts the connections a client dials, which is how the spike
// tells a request that reused the kept-alive connection from one that needed
// a new one, and through a jump host a new ssh.
type dialCounter struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	n    atomic.Int64
}

// DialContext counts the dial and passes it on.
func (d *dialCounter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.n.Add(1)
	return d.dial(ctx, network, addr)
}

// report writes one line of the spike's findings. These go to stderr whether
// or not it is a terminal, since they are what a tester sends back.
func report(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "[*] spike: "+format+"\n", args...)
}

// since is the time since started, rounded for reading.
func since(started time.Time) time.Duration {
	return time.Since(started).Round(time.Millisecond)
}

// firstSet returns the first of values that is not empty.
func firstSet(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// expandHome resolves a leading ~ in p against home, on Windows too.
func expandHome(home, p string) string {
	if p == "~" {
		return home
	}
	if len(p) >= 2 && p[0] == '~' && os.IsPathSeparator(p[1]) {
		return filepath.Join(home, p[2:])
	}
	return p
}
