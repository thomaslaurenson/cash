package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/tunnel"
	"github.com/thomaslaurenson/cash/internal/ui"
	"github.com/thomaslaurenson/cash/internal/vault"
)

const (
	// directTimeout bounds the health check on the direct route.
	directTimeout = 10 * time.Second

	// unattendedTimeout bounds each request when nobody can be asked for a
	// passphrase, so a hung connection fails rather than waiting for ever.
	unattendedTimeout = 30 * time.Second

	// revokeTimeout bounds revoking the token after an interrupt, when the
	// person has asked to stop and is waiting for the prompt back.
	revokeTimeout = 10 * time.Second
)

// vaultSettings is one vault, settled from the config and flags.
type vaultSettings struct {
	// name is the vault's name in the config, and empty for a one-off vault
	// defined by flags.
	name string

	address       string
	caCertPath    string
	tlsServerName string

	method   string
	authPath string
	username string

	// role may hold {mount}, which stands for each target's mount path.
	role string

	// jump decides the route: through the jump host when set, directly when
	// empty.
	jump    string
	jumpKey string

	// knownCAs is the fingerprint of each CA recorded for the vault in the
	// config, by mount path. A one-off vault has none.
	knownCAs map[string]string
}

// label names the vault in messages: its name in the config, or the address
// of a one-off vault.
func (v vaultSettings) label() string {
	return firstSet(v.name, v.address)
}

// roleFor returns role with {mount} standing for mount, or empty when role
// is.
func roleFor(role, mount string) string {
	return strings.ReplaceAll(role, "{mount}", mount)
}

// route is a client for Vault and the way it reaches it.
type route struct {
	client *vault.Client

	// tunnel is the jump host dialer, nil on the direct route.
	tunnel *tunnel.Dialer

	// interactive says whether a person is at the terminal, which decides how
	// long a request may wait.
	interactive bool
}

// connect reaches Vault through the jump host when v has one, and directly
// when it does not, then waits for its health check. A route that fails is
// reported, never swapped for the other one.
//
// Through a jump host the health check is what keeps ssh's prompts and cash's
// apart: once a request has crossed the tunnel, ssh has finished asking.
func (a *App) connect(ctx context.Context, v vaultSettings, interactive bool, errw io.Writer) (*route, error) {
	var caCert []byte
	if v.caCertPath != "" {
		b, err := os.ReadFile(v.caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read the CA bundle: %w", err)
		}
		caCert = b
	}
	progress := progressWriter(errw)

	var tun *tunnel.Dialer
	if v.jump != "" {
		var err error
		tun, err = tunnel.New(tunnel.Options{
			SSH:    []string{"ssh"},
			Jump:   v.jump,
			Key:    v.jumpKey,
			Batch:  !interactive,
			Stderr: errw,
			Logger: a.logger,
		})
		if err != nil {
			return nil, err
		}
	}
	r, err := a.newRoute(v, caCert, tun, interactive)
	if err != nil {
		return nil, err
	}

	// Through a jump host with a person at the terminal there is no deadline:
	// ssh may be waiting for them to answer a host key question, type a
	// passphrase or touch a key.
	timeout := directTimeout
	switch {
	case tun != nil && interactive:
		timeout = 0
	case tun != nil:
		timeout = unattendedTimeout
	}
	if tun == nil {
		fmt.Fprintf(progress, "[*] Connecting to %s\n", r.client.Server())
	} else {
		fmt.Fprintf(progress, "[*] Connecting to %s via %s\n", r.client.Server(), v.jump)
	}
	if err := a.health(ctx, r, timeout); err != nil {
		r.client.Close()
		return nil, err
	}
	return r, nil
}

// newRoute returns a route to Vault through tun, or directly when tun is nil.
func (a *App) newRoute(v vaultSettings, caCert []byte, tun *tunnel.Dialer, interactive bool) (*route, error) {
	dial := (&net.Dialer{}).DialContext
	if tun != nil {
		dial = tun.DialContext
	}
	c, err := vault.New(vault.Options{
		Address:       v.address,
		TLSServerName: v.tlsServerName,
		CACert:        caCert,
		Dial:          dial,
		Logger:        a.logger,
	})
	if err != nil {
		return nil, err
	}
	return &route{client: c, tunnel: tun, interactive: interactive}, nil
}

// health runs the health check, bounded by timeout unless it is zero.
func (a *App) health(ctx context.Context, r *route, timeout time.Duration) error {
	hctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	h, err := r.client.Health(hctx)
	if err != nil {
		if ctx.Err() == nil && errors.Is(hctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("no response within %s: %w", timeout, err)
		}
		return err
	}
	a.logger.Debug("vault is healthy", slog.String("server", r.client.Server()),
		slog.String("version", h.Version), slog.Bool("standby", h.Standby))
	return nil
}

// requestContext bounds one request after the health check. Through a jump
// host with a person at the terminal there is no deadline, since a request
// after Vault's idle timeout starts ssh again, which may stop to ask for a
// passphrase.
func (r *route) requestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if r.tunnel != nil && r.interactive {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, unattendedTimeout)
}

// login asks for whatever the auth method needs and logs in. With piped set,
// secret is the password or token already read from stdin for
// --password-stdin; otherwise it is asked for. A token the user supplied is
// used as it is, and is never revoked.
func (a *App) login(ctx context.Context, r *route, v vaultSettings, secret string, piped bool, u *ui.UI) error {
	username := v.username
	if v.method != config.MethodToken && username == "" {
		var err error
		if username, err = askUsername(ctx, u); err != nil {
			return err
		}
	}

	if !piped {
		var err error
		if v.method == config.MethodToken {
			secret, err = u.Password(ctx, "Token: ")
		} else {
			secret, err = u.Password(ctx, fmt.Sprintf("Password for %s: ", username))
		}
		if err != nil {
			return err
		}
	}
	// An empty password can mean an anonymous bind to some LDAP servers, so it
	// is never sent.
	if secret == "" {
		return errors.New("no password or token given")
	}

	if v.method == config.MethodToken {
		r.client.UseToken(secret)
		a.logger.Debug("using the supplied token, which is never revoked")
		return nil
	}

	rctx, cancel := r.requestContext(ctx)
	defer cancel()
	auth, err := r.client.Login(rctx, v.authPath, username, secret)
	if err != nil {
		return err
	}
	a.logger.Debug("logged in", slog.String("username", username), slog.Duration("ttl", auth.TTL))
	return nil
}

// askUsername asks for the login name. The local account name is deliberately
// not offered as a default, since it is often not the Vault one and cash fills
// in nothing it was not given.
func askUsername(ctx context.Context, u *ui.UI) (string, error) {
	username, err := u.Line(ctx, "Username: ")
	if err != nil {
		return "", err
	}
	if username == "" {
		return "", errors.New("no username given")
	}
	return username, nil
}

// revoke revokes a token cash logged in for. It runs on every way out,
// including an interrupt.
//
// After an interrupt it uses a fresh context, since the run's own is already
// cancelled, and switches the tunnel to batch mode: a new ssh then fails at
// once rather than asking a person who has just asked to stop. One attempt
// that gets no response is retried, because a connection ssh lost with the
// interrupt can still be handed out before the transport notices it is gone,
// and a POST is never retried for it.
func (a *App) revoke(ctx context.Context, r *route, errw io.Writer) {
	if !r.client.Revocable() {
		return
	}

	var cctx context.Context
	var cancel context.CancelFunc
	if ctx.Err() != nil {
		if r.tunnel != nil {
			r.tunnel.SetBatch(true)
		}
		cctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	} else {
		cctx, cancel = r.requestContext(ctx)
	}
	defer cancel()

	err := r.client.RevokeSelf(cctx)
	var apiErr *vault.APIError
	if err != nil && !errors.As(err, &apiErr) && cctx.Err() == nil {
		a.logger.Debug("revoke got no response, trying once more", slog.Any("error", err))
		err = r.client.RevokeSelf(cctx)
	}
	if err != nil {
		fmt.Fprintf(errw, "[!] could not revoke the token: %v; it lapses at its TTL\n", err)
		return
	}
	a.logger.Debug("token revoked")
}
