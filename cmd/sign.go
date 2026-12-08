package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
	"github.com/thomaslaurenson/cash/internal/keys"
	"github.com/thomaslaurenson/cash/internal/signer"
	"github.com/thomaslaurenson/cash/internal/ui"
)

// newSignCmd builds sign, which signs each favourite named and each CA given
// with --ca, asking at a terminal for whatever the run still needs.
func (a *App) newSignCmd() *cobra.Command {
	var f signFlags
	cmd := &cobra.Command{
		Use:   "sign [favourite...]",
		Short: "Sign favourites, or the CAs given with --ca",
		Example: `  # Choose a favourite, or a vault, CA and principal, then sign
  cash sign

  # Sign favourites, logging in once per vault
  cash sign mgmt deploy

  # Sign with a CA on a configured vault
  cash sign --vault prod --ca ssh_ca_management

  # Sign with a one-off vault given by flags, with no config
  cash sign --address https://vault.example.org --auth-method ldap --ca ssh_ca_management`,
		Args:              cobra.ArbitraryArgs,
		ValidArgsFunction: a.completeFavourites,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := noEmptyFlags(cmd.Flags()); err != nil {
				return err
			}
			return a.runSign(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), f, args, reservedNames(cmd.Root()))
		},
	}
	f.register(cmd.Flags())
	_ = cmd.RegisterFlagCompletionFunc("vault", a.completeVaults)
	return cmd
}

// signRun is what one sign does, settled from its flags, the config and the
// favourites before anything connects.
type signRun struct {
	// vaults are the vaults the targets are on, in the order they first
	// appear, which is the order they connect and read --password-stdin in.
	vaults  []vaultSettings
	targets []target

	keyDir string

	// role, principal and ttl are what the flags gave for every target.
	// role may hold {mount}.
	role      string
	principal string
	ttl       time.Duration

	passwordStdin bool
	interactive   bool

	// force signs even a target whose certificate has not expired.
	force bool

	// replace replaces a valid certificate from another CA without asking.
	replace bool

	// save names the favourite cash save keeps the run's one target as, and
	// reserved the names a favourite cannot take. saveVault is the vault it
	// adds to the config first, when the flags gave one the config lacks.
	save      string
	saveVault *config.Vault
	reserved  []string

	// home and flags settle a vault added once a menu has chosen it.
	home  string
	flags vaultFlags

	// recorded holds the CAs the run reached that their vault's known_cas
	// does not have, by vault name and mount path, to be saved once it ends.
	recorded map[string]map[string]string
}

// target is one CA to sign with, resolved as far as it can be before
// connecting. An empty ca is chosen from the CA menu after logging in, and an
// empty role or principal from theirs.
type target struct {
	// label names the target in messages: the favourite's name, or the CA's
	// mount path.
	label string

	// vault is the target's index in signRun.vaults.
	vault int

	ca        string
	role      string
	principal string
	ttl       time.Duration
	key       string
}

// outcome is how signing one target went: the key path, or why it failed.
type outcome struct {
	key string
	err error
}

// runSign signs each target, a vault at a time, for cash sign and cash save.
//
// It prints the key path of every target that signed on out, in target order,
// so that ssh -i "$(cash ...)" works. A target that fails does not stop the
// others, and nor does a vault that fails when there are several: each failure
// is a [!] line, and the run exits 1.
func (a *App) runSign(ctx context.Context, out, errw io.Writer, f signFlags, args, reserved []string) error {
	interactive := ui.IsTerminal(a.in)
	// Colour is only ever drawn in interactive mode, where a person reads the
	// menus at a terminal.
	colour := interactive && isTerminal(errw) && !a.noColour
	u := ui.New(a.in, errw, interactive, terminalSize(errw), ui.NewPalette(colour))

	s, err := a.settle(ctx, f, args, reserved, u, progressWriter(errw))
	if err != nil {
		return err
	}

	outcomes := make([]outcome, len(s.targets))
	defer a.saveKnown(s)
	for vi, v := range s.vaults {
		err := a.signOnVault(ctx, s, vi, u, errw, outcomes)
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err == nil {
			continue
		}
		// With one vault its failure is the run's, reported once by the entry
		// point. With several, the others still sign.
		if errors.Is(err, ErrCancelled) || len(s.vaults) == 1 {
			return err
		}
		fmt.Fprintf(errw, "[!] %s: %v\n", v.label(), err)
		for i, t := range s.targets {
			if t.vault == vi && outcomes[i].key == "" && outcomes[i].err == nil {
				outcomes[i].err = err
			}
		}
	}

	var saveErr error
	if s.save != "" && outcomes[0].err == nil {
		saveErr = a.saveFavourite(s, errw)
	}
	failed := false
	for _, o := range outcomes {
		if o.err != nil {
			failed = true
			continue
		}
		fmt.Fprintln(out, o.key)
	}
	if saveErr != nil {
		return saveErr
	}
	if failed {
		return &ExitCodeError{Code: 1}
	}
	return nil
}

// signOnVault connects to vault vi, logs in once, asks for whatever its
// targets still need and signs each one, recording how each went in outcomes.
// An error is a failure of the vault itself, such as no route to it or a
// refused login, or the person backing out, and applies to all its targets.
func (a *App) signOnVault(ctx context.Context, s *signRun, vi int, u *ui.UI, errw io.Writer, outcomes []outcome) error {
	v := s.vaults[vi]
	var mine []int
	for i, t := range s.targets {
		if t.vault == vi {
			mine = append(mine, i)
		}
	}

	// Each vault takes the next line, read before anything can fail, so the
	// lines stay matched to the vaults whatever happens to an earlier one.
	var secret string
	if s.passwordStdin {
		line, err := u.ReadLine()
		if err != nil {
			return err
		}
		secret = line
	}

	// A target still current is set aside before connecting, so a run where
	// every one is needs no connection and no password.
	progress := progressWriter(errw)
	pending := func(i int) bool { return outcomes[i].err == nil && outcomes[i].key == "" }
	left := 0
	for _, i := range mine {
		t := s.targets[i]
		valid, why := s.current(t, v, time.Now())
		if why != "" {
			a.logger.Debug("signing", slog.String("target", t.label), slog.String("because", why))
			left++
			continue
		}
		outcomes[i].key = t.key
		fmt.Fprintf(progress, "[*] %s is %s, not signing\n", t.ca, valid)
	}
	if left == 0 {
		return nil
	}

	r, err := a.connect(ctx, v, s.interactive, errw)
	if err != nil {
		return err
	}
	defer r.client.Close()

	// Each named CA's key is read before logging in, which needs no token, so
	// that a CA that does not exist fails before a password is asked for.
	caKeys := make(map[int]ssh.PublicKey, len(mine))
	menu, named := -1, 0
	for _, i := range mine {
		t := s.targets[i]
		if !pending(i) {
			continue
		}
		if t.ca == "" {
			menu = i
			continue
		}
		key, err := a.caKey(ctx, r, t.ca)
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			outcomes[i].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", t.label, err)
			continue
		}
		caKeys[i] = key
		s.recordCA(v, t.ca, key)
		named++
	}
	if named == 0 && menu < 0 {
		return nil
	}

	if err := a.login(ctx, r, v, secret, s.passwordStdin, u); err != nil {
		return err
	}
	defer a.revoke(ctx, r, errw)

	if menu >= 0 {
		ca, err := a.chooseCA(ctx, r, v, firstSet(s.role, v.role), u, progress)
		if err != nil {
			return err
		}
		t, err := s.caTarget(ca, vi)
		if err != nil {
			return fmt.Errorf("CA %w", err)
		}
		s.targets[menu] = t
		key, err := a.caKey(ctx, r, ca)
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			outcomes[menu].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", t.label, err)
		} else {
			caKeys[menu] = key
			s.recordCA(v, ca, key)
		}
	}

	// Every question is asked before anything is signed, so they come together
	// rather than between the signs.
	several := len(s.targets) > 1
	for _, i := range mine {
		if !pending(i) {
			continue
		}
		err := a.discover(ctx, r, u, progress, &s.targets[i], several)
		if err == nil {
			err = a.confirmReplace(ctx, s, u, s.targets[i], caKeys[i])
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if errors.Is(err, ErrCancelled) {
			return err
		}
		if err != nil {
			outcomes[i].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", s.targets[i].label, err)
		}
	}

	for _, i := range mine {
		if !pending(i) {
			continue
		}
		t := s.targets[i]
		rctx, cancel := r.requestContext(ctx)
		res, err := signer.Sign(rctx, r.client, signer.Request{
			Key:       t.key,
			Mount:     t.ca,
			Role:      t.role,
			CAKey:     caKeys[i],
			Principal: t.principal,
			TTL:       t.ttl,
		})
		cancel()
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			outcomes[i].err = err
			fmt.Fprintf(errw, "[!] %s: %v\n", t.label, err)
			continue
		}
		outcomes[i].key = res.Key
		fmt.Fprintf(errw, "[+] Signed %s for %s, %s\n",
			t.ca, strings.Join(res.Cert.ValidPrincipals, ", "), validity(res.Cert))
	}
	return nil
}

// caKey reads the public key of the CA at mount.
func (a *App) caKey(ctx context.Context, r *route, mount string) (ssh.PublicKey, error) {
	rctx, cancel := r.requestContext(ctx)
	defer cancel()
	line, err := r.client.PublicKey(rctx, mount)
	if err != nil {
		return nil, err
	}
	key, err := keys.ParsePublicKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("read the key of CA %q: %w", mount, err)
	}
	a.logger.Debug("read CA key", slog.String("mount", mount), slog.String("fingerprint", ssh.FingerprintSHA256(key)))
	return key, nil
}

// current reports whether the certificate already beside t's key can stand
// without signing again, and how long it is valid for. When it cannot, why
// says what stopped it.
//
// It can stand when the run is not forced, and the certificate is for the
// public key now on disk, was signed by the CA its vault's known_cas records
// for t's mount, carries the principal t asks for, and has not expired. A CA
// not yet recorded never can, since nothing then says which CA signed the
// certificate, and so a one-off vault, which has nowhere to record one, always
// signs.
func (s *signRun) current(t target, v vaultSettings, now time.Time) (valid, why string) {
	switch {
	case s.force:
		return "", "--force"
	case t.ca == "":
		return "", "the CA is still to be chosen"
	}
	fp, ok := v.knownCAs[t.ca]
	switch {
	case v.name == "":
		return "", "a one-off vault has no CAs recorded"
	case !ok:
		return "", "no CA recorded for this vault and mount"
	}
	pubData, err := os.ReadFile(keys.PublicPath(t.key))
	if err != nil {
		return "", "no public key"
	}
	pub, err := keys.ParsePublicKey(pubData)
	if err != nil {
		return "", "the public key is unreadable"
	}
	certData, err := os.ReadFile(keys.CertificatePath(t.key))
	if err != nil {
		return "", "no certificate"
	}
	cert, err := keys.ParseCertificate(certData)
	switch {
	case err != nil:
		return "", "the certificate is unreadable"
	case !bytes.Equal(cert.Key.Marshal(), pub.Marshal()):
		return "", "the certificate is for another key"
	case ssh.FingerprintSHA256(cert.SignatureKey) != fp:
		return "", "the certificate is from another CA"
	case t.principal != "" && !slices.Contains(cert.ValidPrincipals, t.principal):
		return "", "the certificate is for other principals"
	case cert.ValidAfter > uint64(now.Unix()):
		return "", "the certificate is not valid yet"
	case cert.ValidBefore == ssh.CertTimeInfinity:
		return "valid until revoked", ""
	}
	rest := time.Unix(int64(cert.ValidBefore), 0).Sub(now)
	if rest <= 0 {
		return "", "the certificate has expired"
	}
	return "valid for another " + timeLeft(rest), ""
}

// confirmReplace asks before t's sign replaces a certificate that is still
// valid and was signed by a CA other than caKey. Two vaults can have CAs at
// the same mount path, and so share a key file, and a sign on one would then
// silently replace the other's certificate.
//
// Without a terminal it fails unless --replace was given. The question is a
// menu rather than a typed answer, so the terminal is in raw mode and Ctrl-C
// leaves the tunnel up for revoking the token.
func (a *App) confirmReplace(ctx context.Context, s *signRun, u *ui.UI, t target, caKey ssh.PublicKey) error {
	valid, ok := fromOtherCA(t.key, caKey, time.Now())
	if !ok || s.replace {
		return nil
	}
	if !s.interactive {
		return fmt.Errorf("the certificate there is from another CA and %s: pass --replace to replace it", valid)
	}
	items := []ui.Item{
		{Label: "Keep it", Detail: valid},
		{Label: "Replace it", Detail: "sign with " + t.ca + " on " + s.vaults[t.vault].label()},
	}
	idx, err := u.Select(ctx, t.label+" has a certificate from another CA", items, 0)
	if err != nil {
		return err
	}
	if idx == 0 {
		return errors.New("kept the certificate from another CA")
	}
	return nil
}

// fromOtherCA reports whether the certificate beside key is still valid at
// now and was signed by a CA other than caKey, and how long it is valid for.
// No certificate, or one that cannot be read, has nothing to lose.
func fromOtherCA(key string, caKey ssh.PublicKey, now time.Time) (string, bool) {
	data, err := os.ReadFile(keys.CertificatePath(key))
	if err != nil {
		return "", false
	}
	cert, err := keys.ParseCertificate(data)
	if err != nil || bytes.Equal(cert.SignatureKey.Marshal(), caKey.Marshal()) {
		return "", false
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return "valid until revoked", true
	}
	rest := time.Unix(int64(cert.ValidBefore), 0).Sub(now)
	if rest <= 0 {
		return "", false
	}
	return "valid for another " + timeLeft(rest), true
}

// recordCA notes key as the CA at mount on v, to be saved in v's known_cas
// when the config does not already have it. A one-off vault has no entry in
// the config to keep it in.
func (s *signRun) recordCA(v vaultSettings, mount string, key ssh.PublicKey) {
	fp := ssh.FingerprintSHA256(key)
	if v.name == "" || v.knownCAs[mount] == fp {
		return
	}
	if s.recorded == nil {
		s.recorded = map[string]map[string]string{}
	}
	if s.recorded[v.name] == nil {
		s.recorded[v.name] = map[string]string{}
	}
	s.recorded[v.name][mount] = fp
}

// saveKnown adds the CAs the run recorded to their vaults' known_cas in the
// config. The file is read again rather than reusing the copy read before
// signing, so whatever another run changed in the meantime is kept, and a
// vault that is not in it, such as one cash save failed to add, is left out.
//
// A failure is a warning: the signs have already happened, and the next run
// that reaches the vault records the CA again.
func (a *App) saveKnown(s *signRun) {
	if len(s.recorded) == 0 {
		return
	}
	path := config.Path(a.home)
	cfg, err := config.Load(path)
	if err != nil {
		a.logger.Warn("could not record the CAs reached", slog.String("path", path), slog.Any("error", err))
		return
	}
	changed := false
	for name, cas := range s.recorded {
		cv, ok := cfg.Vaults[name]
		if !ok {
			continue
		}
		known := maps.Clone(cv.KnownCAs)
		if known == nil {
			known = map[string]string{}
		}
		maps.Copy(known, cas)
		cv.KnownCAs = known
		cfg.Vaults[name] = cv
		changed = true
	}
	if !changed {
		return
	}
	if err := config.Save(path, cfg); err != nil {
		a.logger.Warn("could not record the CAs reached", slog.String("path", path), slog.Any("error", err))
	}
}

// saveVault adds the vault cash save was given by flags to the config,
// creating the file when there is none. The file is read again rather than
// reusing the copy read before signing, so a vault another run added in the
// meantime is kept, and one it added under the same name is not replaced.
func (a *App) saveVault(s *signRun, errw io.Writer) error {
	name := s.vaults[0].name
	path := config.Path(a.home)
	cfg, err := config.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		cfg = &config.Config{Vaults: map[string]config.Vault{}}
	case err != nil:
		return err
	}
	if _, ok := cfg.Vaults[name]; ok {
		return fmt.Errorf("save vault %q: a vault of that name was added while signing", name)
	}
	cfg.Vaults[name] = *s.saveVault
	if err := config.Save(path, cfg); err != nil {
		return fmt.Errorf("save vault %q: %w", name, err)
	}
	fmt.Fprintf(errw, "[+] Saved vault %s\n", name)
	return nil
}

// saveFavourite saves the run's one target, as it signed, under the name cash
// save gave, after its vault when that is new. The file is read again rather
// than reusing the copy read before signing, so a favourite saved by another
// run in the meantime is kept.
func (a *App) saveFavourite(s *signRun, errw io.Writer) error {
	if s.saveVault != nil {
		if err := a.saveVault(s, errw); err != nil {
			return err
		}
	}
	t := s.targets[0]
	fav := favourites.Favourite{
		Name:      s.save,
		Vault:     s.vaults[t.vault].name,
		CA:        t.ca,
		Role:      t.role,
		Principal: t.principal,
	}
	if t.ttl > 0 {
		fav.TTL = shortDuration(t.ttl)
	}
	path := favourites.Path(a.home)
	file, err := favourites.Load(path)
	if err != nil {
		return err
	}
	if err := file.Add(fav, s.reserved); err != nil {
		return fmt.Errorf("save favourite %w", err)
	}
	if err := favourites.Save(path, file); err != nil {
		return fmt.Errorf("save favourite %q: %w", s.save, err)
	}
	fmt.Fprintf(errw, "[+] Saved favourite %s\n", s.save)
	return nil
}

// validity says until when cert is valid, in local time.
func validity(cert *ssh.Certificate) string {
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return "valid until revoked"
	}
	until := time.Unix(int64(cert.ValidBefore), 0)
	return "valid until " + until.Format("2006-01-02 15:04")
}

// shortDuration writes d as a Go duration without the zero units
// time.Duration.String adds, so 8h is "8h" rather than "8h0m0s".
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
