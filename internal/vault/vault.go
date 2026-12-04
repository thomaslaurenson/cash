// Package vault is a client for the few parts of Vault's HTTP API that cash
// uses: the health check, logging in, finding SSH CAs and their roles, an SSH
// CA's public key and signing, and the token's own capabilities, lookup and
// revocation.
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxResponse caps how much of a response body is read. Every response cash
// asks for is a few hundred bytes of JSON.
const maxResponse = 1 << 20

// healthPath asks a standby or performance standby node to answer 200 rather
// than 429 or 473, so that any unsealed node counts as reachable.
const healthPath = "sys/health?standbyok=true&perfstandbyok=true"

// ErrNoCA reports that no SSH CA answers at a mount: there is no mount at that
// path, it is not an SSH secrets engine, or it has no signing key yet.
var ErrNoCA = errors.New("no SSH CA")

// Options configures a Client.
type Options struct {
	// Address is Vault's URL, and where every request connects whatever the
	// route.
	Address string

	// TLSServerName is the name Vault's certificate is checked against and sent
	// as SNI. Empty means the host in Address.
	TLSServerName string

	// CACert is a PEM bundle of the CAs that may sign Vault's certificate.
	// Empty means the system trust store.
	CACert []byte

	// Dial opens a connection to the host and port of Address. Nil dials
	// directly.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// Logger receives a debug line for each request. Tokens and request bodies
	// are never logged.
	Logger *slog.Logger
}

// Client talks to one Vault and holds the token it logged in with.
type Client struct {
	base      *url.URL
	server    string
	http      *http.Client
	transport *http.Transport
	logger    *slog.Logger

	token     string
	revocable bool
}

// New returns a Client for the Vault o describes. It does not connect.
func New(o Options) (*Client, error) {
	base, err := url.Parse(o.Address)
	if err != nil {
		return nil, fmt.Errorf("parse address %q: %w", o.Address, err)
	}
	if (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return nil, fmt.Errorf("address %q: want an http or https URL with a host", o.Address)
	}

	server := o.TLSServerName
	if server == "" {
		server = base.Hostname()
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: server}
	if len(o.CACert) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(o.CACert) {
			return nil, errors.New("no PEM certificates in the CA bundle")
		}
		tlsConfig.RootCAs = pool
	}

	dial := o.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	// One connection, kept for the whole run. Through a jump host every new
	// connection is a new ssh process, which can mean another passphrase or
	// security key touch. IdleConnTimeout is zero because the 90 seconds
	// http.DefaultTransport uses would start ssh again after any long prompt;
	// Vault's own idle timeout still closes the connection, and the next request
	// then dials afresh. No TLS handshake timeout either: through a jump host the
	// handshake waits while ssh asks for a passphrase, which takes as long as
	// the person typing it. The caller's context bounds every request instead.
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dial,
		TLSClientConfig:     tlsConfig,
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     0,
	}
	return &Client{
		base:      base,
		server:    server,
		http:      &http.Client{Transport: transport},
		transport: transport,
		logger:    logger,
	}, nil
}

// Server returns the name Vault is known by: the TLS server name when one was
// given, otherwise the host in the address. Progress lines show this rather
// than an address that may be an IP.
func (c *Client) Server() string {
	return c.server
}

// Close closes any connection the client holds, which ends the ssh process
// behind it. The token is not revoked.
func (c *Client) Close() {
	c.transport.CloseIdleConnections()
}

// Health is what Vault's health check says about the node that answered.
type Health struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Standby     bool   `json:"standby"`
	Version     string `json:"version"`
	ClusterName string `json:"cluster_name"`
}

// Health checks that Vault is reachable, initialised and unsealed. A node that
// is not initialised or is sealed is an *APIError, since Vault was reached and
// answered.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	status, body, err := c.send(ctx, http.MethodGet, healthPath, nil)
	if err != nil {
		return nil, fmt.Errorf("reach %s: %w", c.server, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotImplemented:
		return nil, &APIError{Method: http.MethodGet, Path: "sys/health", Status: status,
			Errors: []string{"vault is not initialised"}}
	case http.StatusServiceUnavailable:
		return nil, &APIError{Method: http.MethodGet, Path: "sys/health", Status: status,
			Errors: []string{"vault is sealed"}}
	default:
		return nil, apiError(http.MethodGet, "sys/health", status, body)
	}
	var h Health
	if err := json.Unmarshal(body, &h); err != nil {
		return nil, fmt.Errorf("read health of %s: %w", c.server, err)
	}
	return &h, nil
}

// Auth is what a login returned, apart from the token, which the client keeps.
type Auth struct {
	Policies []string
	TTL      time.Duration
}

// Login logs in with a password, through ldap or userpass enabled at mount,
// and keeps the token for later requests. The token is one the client owns, so
// Revocable reports true until RevokeSelf.
func (c *Client) Login(ctx context.Context, mount, username, password string) (*Auth, error) {
	path := "auth/" + strings.Trim(mount, "/") + "/login/" + url.PathEscape(username)
	payload, err := json.Marshal(map[string]string{"password": password})
	if err != nil {
		return nil, err
	}
	status, body, err := c.send(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, fmt.Errorf("log in to %s as %q: %w", c.server, username, err)
	}
	if status != http.StatusOK {
		return nil, apiError(http.MethodPost, path, status, body)
	}
	var resp struct {
		Auth struct {
			ClientToken   string   `json:"client_token"`
			Policies      []string `json:"policies"`
			LeaseDuration int      `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Auth.ClientToken == "" {
		return nil, fmt.Errorf("log in to %s as %q: no token in the response", c.server, username)
	}
	c.token = resp.Auth.ClientToken
	c.revocable = true
	return &Auth{
		Policies: resp.Auth.Policies,
		TTL:      time.Duration(resp.Auth.LeaseDuration) * time.Second,
	}, nil
}

// UseToken makes the client send token, which the user supplied. It is theirs,
// so Revocable reports false: it may be in use elsewhere, and in disaster
// recovery it may be the only token there is.
func (c *Client) UseToken(token string) {
	c.token = token
	c.revocable = false
}

// Revocable reports whether the client holds a token it obtained by logging in
// and has not yet revoked.
func (c *Client) Revocable() bool {
	return c.revocable
}

// Token is what Vault says about the token the client holds.
type Token struct {
	DisplayName string        `json:"display_name"`
	Policies    []string      `json:"policies"`
	TTL         time.Duration `json:"-"`
}

// LookupSelf asks Vault about the token the client holds.
func (c *Client) LookupSelf(ctx context.Context) (*Token, error) {
	const path = "auth/token/lookup-self"
	status, body, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("look up token on %s: %w", c.server, err)
	}
	if status != http.StatusOK {
		return nil, apiError(http.MethodGet, path, status, body)
	}
	var resp struct {
		Data struct {
			Token
			TTL int `json:"ttl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("read token lookup from %s: %w", c.server, err)
	}
	tok := resp.Data.Token
	tok.TTL = time.Duration(resp.Data.TTL) * time.Second
	return &tok, nil
}

// PublicKey returns the public key of the SSH CA at mount, as one line in
// authorized_keys form.
//
// It sends no token. Vault serves the key to anyone, which is what lets cash
// find out a CA does not exist before asking for a password, and without a
// token the answers are unambiguous: 403 for a path no SSH mount serves, 404
// for an SSH mount with no signing key. Both are ErrNoCA. With a token, a path
// that does not exist could also be a 403 about the token's policy.
func (c *Client) PublicKey(ctx context.Context, mount string) (string, error) {
	path := escapeMount(mount) + "/public_key"
	status, body, err := c.do(ctx, "", http.MethodGet, path, nil)
	if err != nil {
		return "", fmt.Errorf("read CA key %q on %s: %w", mount, c.server, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusNotFound:
		return "", fmt.Errorf("%w at %q on %s", ErrNoCA, mount, c.server)
	default:
		return "", apiError(http.MethodGet, path, status, body)
	}
	key := strings.TrimSpace(string(body))
	if key == "" {
		return "", fmt.Errorf("%w at %q on %s", ErrNoCA, mount, c.server)
	}
	return key, nil
}

// Mount is a secrets engine mount.
type Mount struct {
	// Path is the mount path, without the trailing "/" Vault adds to it.
	Path        string
	Description string
}

// SSHMounts lists the SSH secrets engines the token can use, sorted by path.
//
// It reads sys/internal/ui/mounts, which lists the mounts the token holds any
// capability on and needs no policy of its own. sys/mounts lists every mount,
// but needs a read grant on it that users may not have.
func (c *Client) SSHMounts(ctx context.Context) ([]Mount, error) {
	const path = "sys/internal/ui/mounts"
	status, body, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list mounts on %s: %w", c.server, err)
	}
	if status != http.StatusOK {
		return nil, apiError(http.MethodGet, path, status, body)
	}
	var resp struct {
		Data struct {
			Secret map[string]struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("read mounts from %s: %w", c.server, err)
	}
	var mounts []Mount
	for p, m := range resp.Data.Secret {
		if m.Type == "ssh" {
			mounts = append(mounts, Mount{Path: strings.TrimSuffix(p, "/"), Description: m.Description})
		}
	}
	slices.SortFunc(mounts, func(a, b Mount) int { return strings.Compare(a.Path, b.Path) })
	return mounts, nil
}

// Roles lists the names of the roles on the SSH CA at mount, which needs the
// list capability on <mount>/roles. A mount with no roles gives an empty list.
func (c *Client) Roles(ctx context.Context, mount string) ([]string, error) {
	path := escapeMount(mount) + "/roles"
	status, body, err := c.send(ctx, http.MethodGet, path+"?list=true", nil)
	if err != nil {
		return nil, fmt.Errorf("list roles on %q on %s: %w", mount, c.server, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		// Vault answers a list with nothing in it as not found, with no
		// message. A not found with a message is something else, such as a
		// path no mount serves.
		if e := apiError("LIST", path, status, body); len(e.Errors) > 0 {
			return nil, e
		}
		return nil, nil
	default:
		return nil, apiError("LIST", path, status, body)
	}
	var resp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("read roles on %q from %s: %w", mount, c.server, err)
	}
	return resp.Data.Keys, nil
}

// Role is what an SSH role says about who it signs for.
type Role struct {
	// AllowedUsers are the principals the role allows, as Vault returns them.
	// "*" allows any, and an entry may be an identity template, such as
	// {{identity.entity.name}}, which only Vault can expand.
	AllowedUsers []string

	// DefaultUser is the principal a certificate is signed for when none is
	// asked for.
	DefaultUser string
}

// Role reads role on the SSH CA at mount, which needs the read capability on
// <mount>/roles/<role>.
func (c *Client) Role(ctx context.Context, mount, role string) (*Role, error) {
	path := escapeMount(mount) + "/roles/" + url.PathEscape(role)
	status, body, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("read role %q on %q on %s: %w", role, mount, c.server, err)
	}
	if status != http.StatusOK {
		return nil, apiError(http.MethodGet, path, status, body)
	}
	var resp struct {
		Data struct {
			AllowedUsers string `json:"allowed_users"`
			DefaultUser  string `json:"default_user"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("read role %q on %q from %s: %w", role, mount, c.server, err)
	}
	r := &Role{DefaultUser: strings.TrimSpace(resp.Data.DefaultUser)}
	for u := range strings.SplitSeq(resp.Data.AllowedUsers, ",") {
		if u = strings.TrimSpace(u); u != "" {
			r.AllowedUsers = append(r.AllowedUsers, u)
		}
	}
	return r, nil
}

// SignCheck is a mount and a role on it, to ask whether the token may sign
// with them.
type SignCheck struct {
	Mount string
	Role  string
}

// CanSign asks Vault, in one request to sys/capabilities-self, whether the
// token may sign with each of checks. The default policy allows the request.
//
// The answer holds only the checks Vault gave an answer for, so a check
// missing from it is one cash cannot tell either way.
func (c *Client) CanSign(ctx context.Context, checks []SignCheck) (map[SignCheck]bool, error) {
	const path = "sys/capabilities-self"
	// Vault matches policies against the path as written, so these are not
	// escaped the way a URL is.
	paths := make([]string, len(checks))
	for i, ch := range checks {
		paths[i] = strings.Trim(ch.Mount, "/") + "/sign/" + ch.Role
	}
	payload, err := json.Marshal(map[string][]string{"paths": paths})
	if err != nil {
		return nil, err
	}
	status, body, err := c.send(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, fmt.Errorf("check capabilities on %s: %w", c.server, err)
	}
	if status != http.StatusOK {
		return nil, apiError(http.MethodPost, path, status, body)
	}
	var resp struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("read capabilities from %s: %w", c.server, err)
	}
	can := make(map[SignCheck]bool, len(checks))
	for i, ch := range checks {
		var caps []string
		if raw, ok := resp.Data[paths[i]]; !ok || json.Unmarshal(raw, &caps) != nil {
			continue
		}
		// Signing is a POST, which Vault checks as update. A root token holds
		// root in place of every other capability, and deny overrides both.
		can[ch] = !slices.Contains(caps, "deny") &&
			(slices.Contains(caps, "update") || slices.Contains(caps, "root"))
	}
	return can, nil
}

// SignRequest is a user key to sign and what to sign it for.
type SignRequest struct {
	// PublicKey is the key to sign, in authorized_keys form.
	PublicKey string

	// Principal is the user the certificate is valid for. Empty leaves it to
	// the role's default_user. Vault reads valid_principals as a list
	// separated by commas, so a principal containing one is sent as several.
	Principal string

	// TTL is the lifetime asked for, rounded up to a whole second. Zero leaves
	// it to the role.
	TTL time.Duration
}

// Sign asks the SSH CA at mount to sign a user key under role, and returns the
// certificate as one line in authorized_keys form. Extensions are not asked
// for, so the certificate carries the role's default_extensions.
func (c *Client) Sign(ctx context.Context, mount, role string, r SignRequest) (string, error) {
	path := escapeMount(mount) + "/sign/" + url.PathEscape(role)
	fields := map[string]string{"public_key": r.PublicKey, "cert_type": "user"}
	if r.Principal != "" {
		fields["valid_principals"] = r.Principal
	}
	if r.TTL > 0 {
		seconds := (r.TTL + time.Second - 1) / time.Second
		fields["ttl"] = strconv.FormatInt(int64(seconds), 10) + "s"
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	status, body, err := c.send(ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", fmt.Errorf("sign with %q on %s: %w", mount, c.server, err)
	}
	if status != http.StatusOK {
		return "", apiError(http.MethodPost, path, status, body)
	}
	var resp struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Data.SignedKey == "" {
		return "", fmt.Errorf("sign with %q on %s: no certificate in the response", mount, c.server)
	}
	return resp.Data.SignedKey, nil
}

// RevokeSelf revokes the token the client holds and forgets it.
func (c *Client) RevokeSelf(ctx context.Context) error {
	const path = "auth/token/revoke-self"
	status, body, err := c.send(ctx, http.MethodPost, path, nil)
	if err != nil {
		return fmt.Errorf("revoke token on %s: %w", c.server, err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return apiError(http.MethodPost, path, status, body)
	}
	c.token = ""
	c.revocable = false
	return nil
}

// send makes one request to path under /v1/ with the client's token, returning
// the status and body. An error means no response arrived: Vault was not
// reached, or the connection failed partway.
func (c *Client) send(ctx context.Context, method, path string, payload []byte) (int, []byte, error) {
	return c.do(ctx, c.token, method, path, payload)
}

// do is send with the token to use given, empty for none.
//
// path arrives escaped, with any query attached. It is appended as text rather
// than through url.JoinPath, which cleans "." and ".." out of its arguments and
// would rewrite a user name that happened to be one.
func (c *Client) do(ctx context.Context, token, method, path string, payload []byte) (int, []byte, error) {
	target := strings.TrimRight(c.base.String(), "/") + "/v1/" + path
	logPath, _, _ := strings.Cut(path, "?")

	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}

	started := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		// The method and URL url.Error adds are already in the wrapping the
		// caller does, so only the cause is kept.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		c.logger.Debug("vault request failed", slog.String("method", method), slog.String("path", logPath),
			slog.Duration("elapsed", time.Since(started)), slog.Any("error", err))
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	c.logger.Debug("vault request", slog.String("method", method), slog.String("path", logPath),
		slog.Int("status", resp.StatusCode), slog.Duration("elapsed", time.Since(started)))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, data, nil
}

// escapeMount escapes each segment of a mount path, which can itself contain
// "/", and drops the slashes at either end.
func escapeMount(mount string) string {
	segments := strings.Split(strings.Trim(mount, "/"), "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}

// APIError is a response from Vault reporting a failure. Vault was reached and
// answered, so sending the same request again would get the same answer.
type APIError struct {
	Method string
	Path   string
	Status int
	Errors []string
}

// Error gives Vault's own messages, then the request that drew them.
func (e *APIError) Error() string {
	msg := "no message"
	if len(e.Errors) > 0 {
		msg = strings.Join(e.Errors, "; ")
	}
	return fmt.Sprintf("%s (%s %s: %d)", msg, e.Method, e.Path, e.Status)
}

func apiError(method, path string, status int, body []byte) *APIError {
	e := &APIError{Method: method, Path: path, Status: status}
	var resp struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &resp) == nil {
		for _, msg := range resp.Errors {
			if msg = flatten(msg); msg != "" {
				e.Errors = append(e.Errors, msg)
			}
		}
	}
	return e
}

// flatten turns a message in the form Vault gives a list of errors, as in
// "1 error occurred:\n\t* permission denied\n\n", into "permission denied",
// so that each message fits on the one line that reports it.
func flatten(msg string) string {
	lines := strings.Split(strings.TrimSpace(msg), "\n")
	if len(lines) < 2 || !strings.HasSuffix(lines[0], "occurred:") {
		return strings.TrimSpace(msg)
	}
	var items []string
	for _, l := range lines[1:] {
		if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "*")); l != "" {
			items = append(items, l)
		}
	}
	return strings.Join(items, "; ")
}
