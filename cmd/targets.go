package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
	"github.com/thomaslaurenson/cash/internal/keys"
	"github.com/thomaslaurenson/cash/internal/knowncas"
	"github.com/thomaslaurenson/cash/internal/ui"
)

// somethingElse is the last entry of the favourite menu, which leads to the
// vault and CA menus instead.
const somethingElse = "Something else"

// settle works out what the run signs from f, args and the files under home,
// asking at the terminal for a favourite or a vault when none was named.
// Everything that would stop the run before it connects is found here.
func (a *App) settle(ctx context.Context, f signFlags, args, reserved []string, u *ui.UI, progress io.Writer) (*signRun, error) {
	s := &signRun{
		role:          f.role,
		principal:     strings.TrimSpace(f.principal),
		ttl:           f.ttl,
		passwordStdin: f.passwordStdin,
		interactive:   u.Interactive(),
		save:          f.save,
		reserved:      reserved,
		home:          a.home,
		flags:         f.vault,
	}
	if err := checkPrincipal(s.principal); err != nil {
		return nil, fmt.Errorf("--principal %w", err)
	}
	if s.ttl < 0 {
		return nil, fmt.Errorf("--ttl %s: want a positive duration", s.ttl)
	}
	if f.minValid < 0 {
		return nil, fmt.Errorf("--min-valid %s: want a positive duration, or 0 to always sign", f.minValid)
	}

	// The config's key_dir applies to a one-off vault too, so it is read even
	// then, and only a missing file is no config at all.
	cfgPath := config.Path(a.home)
	cfg, err := config.Load(cfgPath)
	noConfig := errors.Is(err, fs.ErrNotExist)
	if err != nil && !noConfig {
		return nil, err
	}
	cfgKeyDir := ""
	if cfg != nil {
		cfgKeyDir = cfg.KeyDir
		s.minValid = cfg.MinValidDuration()
	}
	if f.minValidSet {
		s.minValid = f.minValid
	}
	s.force = f.force
	s.replace = f.replace
	s.keyDir = expandHome(a.home, firstSet(f.keyDir, cfgKeyDir, filepath.Join(a.home, ".ssh")))
	if s.known, err = knowncas.Load(knowncas.Path(a.home)); err != nil {
		return nil, err
	}

	// The name is checked before anything else, so a bad one fails before any
	// menu or password.
	if s.save != "" {
		favs, err := favourites.Load(favourites.Path(a.home))
		if err != nil {
			return nil, err
		}
		if err := favs.CheckNew(s.save, reserved); err != nil {
			return nil, fmt.Errorf("cannot save %w", err)
		}
	}

	switch {
	case f.vault.address != "" && s.save != "":
		err = s.oneOffSave(cfg, f, progress)
	case f.vault.address != "":
		err = s.oneOff(f, args)
	case noConfig:
		err = fmt.Errorf("no config at %s: write one, or pass --address for a one-off vault", cfgPath)
	default:
		err = s.configured(ctx, cfg, f, args, u, progress)
	}
	if err != nil {
		return nil, err
	}
	return s, s.check()
}

// oneOff settles a run on a vault defined entirely by flags. Favourites and
// --vault name a configured vault, so none of them go with it.
func (s *signRun) oneOff(f signFlags, args []string) error {
	switch {
	case len(args) > 0:
		return fmt.Errorf("favourite %q cannot be used with --address: name the CA with --ca", args[0])
	case f.vaultName != "":
		return errors.New("--vault names a configured vault, so it cannot be used with --address")
	case f.all:
		return errors.New("--all signs favourites, which name a configured vault, so it cannot be used with --address")
	}
	cv := overlay(config.Vault{}, f.vault)
	if err := cv.Check(config.Flag); err != nil {
		return err
	}
	s.vaults = []vaultSettings{s.settings("", cv)}
	return s.addCAs(f.cas, 0)
}

// oneOffSave settles cash save on a vault given by flags, which is saved to
// the config along with the favourite. The favourite goes on the vault --vault
// names, else the one configured vault with the same settings, else a new
// vault named after the favourite. A vault that exists is never changed, so
// one with other settings under the name chosen is an error.
func (s *signRun) oneOffSave(cfg *config.Config, f signFlags, progress io.Writer) error {
	cv := overlay(config.Vault{}, f.vault)
	if err := cv.Check(config.Flag); err != nil {
		return err
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	matching := cfg.Matching(cv)
	name := f.vaultName
	switch {
	case name != "":
		if err := config.CheckName(name); err != nil {
			return fmt.Errorf("--vault %w", err)
		}
		if _, ok := cfg.Vaults[name]; ok && !slices.Contains(matching, name) {
			return fmt.Errorf("vault %q in the config has other settings, and cash never changes a vault: "+
				"pass the settings it has, or another --vault", name)
		}
	case len(matching) == 1:
		name = matching[0]
		fmt.Fprintf(progress, "[*] Using vault %s, which has these settings\n", name)
	case len(matching) > 1:
		return fmt.Errorf("vaults %s have these settings: pass --vault to say which", strings.Join(matching, ", "))
	default:
		name = s.save
		if _, ok := cfg.Vaults[name]; ok {
			return fmt.Errorf("vault %q in the config has other settings: pass --vault to name this one", name)
		}
	}

	// A vault in the config signs with its own settings, its role included.
	if existing, ok := cfg.Vaults[name]; ok {
		cv = existing
	} else {
		s.saveVault = &cv
	}
	s.vaults = []vaultSettings{s.settings(name, cv)}
	return s.addCAs(f.cas, 0)
}

// configured settles a run on the vaults in cfg: the favourites in args, or
// every one with --all, then any --ca targets on --vault. With none of those
// it asks at the terminal.
func (s *signRun) configured(ctx context.Context, cfg *config.Config, f signFlags, args []string, u *ui.UI, progress io.Writer) error {
	// A favourite keeps only its vault's name, so it could not keep what the
	// vault flags change for this one run.
	if s.save != "" && s.flags.anySet() {
		return errors.New("the vault flags change a configured vault for this run only, and a favourite " +
			"cannot keep them: pass --address to save them as a vault")
	}
	favs, err := favourites.Load(favourites.Path(s.home))
	if err != nil {
		return err
	}

	if f.all {
		if len(args) > 0 || len(f.cas) > 0 || f.vaultName != "" {
			return errors.New("--all takes no other targets")
		}
		if len(favs.Favourites) == 0 {
			return errors.New("--all: no favourites are saved")
		}
		args = favs.Names()
	}
	for _, name := range args {
		fav, ok := favs.Get(name)
		if !ok {
			return unknownFavourite(name, favs)
		}
		if err := s.addFavourite(fav, cfg); err != nil {
			return err
		}
	}

	if len(f.cas) > 0 || f.vaultName != "" {
		if len(f.cas) == 0 && len(args) > 0 {
			return errors.New("--vault without --ca opens the CA menu, so it cannot go with favourites: pass --ca")
		}
		name, err := s.vaultFor(f.vaultName, cfg, progress)
		if err != nil {
			return err
		}
		vi, err := s.addVault(name, cfg.Vaults[name])
		if err != nil {
			return err
		}
		return s.addCAs(f.cas, vi)
	}
	if len(s.targets) > 0 {
		return nil
	}
	if !s.interactive {
		if s.save != "" {
			return errors.New("stdin is not a terminal, so pass --ca")
		}
		return errors.New("stdin is not a terminal, so name a favourite, or pass --ca or --all")
	}
	return s.pick(ctx, cfg, favs, u, progress)
}

// vaultFor returns the vault --ca targets are on: the one --vault names, or
// the only one configured, taken and named at a terminal. Without a terminal
// even the only vault needs --vault, so a script keeps working the day a
// second is added.
func (s *signRun) vaultFor(name string, cfg *config.Config, progress io.Writer) (string, error) {
	names := cfg.Names()
	if name != "" {
		if _, ok := cfg.Vaults[name]; !ok {
			return "", fmt.Errorf("no vault %q in the config: the vaults are %s", name, strings.Join(names, ", "))
		}
		return name, nil
	}
	if len(names) > 1 {
		return "", fmt.Errorf("pass --vault to say which vault --ca is on: %s", strings.Join(names, ", "))
	}
	if !s.interactive {
		return "", errors.New("stdin is not a terminal, so pass --vault")
	}
	fmt.Fprintf(progress, "[*] Only one vault: %s\n", names[0])
	return names[0], nil
}

// pick asks for the run's one target at the terminal: a favourite, or a vault
// whose CA is chosen from the CA menu once logged in. With no favourites saved
// it goes straight to the vaults, and so does cash save, which saves a CA
// rather than signing a favourite.
func (s *signRun) pick(ctx context.Context, cfg *config.Config, favs *favourites.File, u *ui.UI, progress io.Writer) error {
	if n := len(favs.Favourites); n > 0 && s.save == "" {
		items := make([]ui.Item, 0, n+1)
		for _, fav := range favs.Favourites {
			items = append(items, ui.Item{Label: fav.Name, Detail: s.describeFavourite(fav, cfg)})
		}
		items = append(items, ui.Item{Label: somethingElse, Detail: "choose a vault and a CA"})
		idx, err := u.Select(ctx, "Select a favourite", items, 0)
		if err != nil {
			return err
		}
		if idx < n {
			return s.addFavourite(favs.Favourites[idx], cfg)
		}
	}

	names := cfg.Names()
	items := make([]ui.Item, len(names))
	for i, name := range names {
		items[i] = ui.Item{Label: name, Detail: describeVault(cfg.Vaults[name])}
	}
	idx, err := choose(ctx, u, progress, "vault", items, 0)
	if err != nil {
		return err
	}
	vi, err := s.addVault(names[idx], cfg.Vaults[names[idx]])
	if err != nil {
		return err
	}
	s.targets = append(s.targets, target{vault: vi})
	return nil
}

// check finds what would stop the run once its targets are known: a save of
// more than one target, vault flags that would change more than one vault, and
// without a terminal, anything that would have been asked for.
func (s *signRun) check() error {
	if s.save != "" && len(s.targets) != 1 {
		return errors.New("cash save signs one target: pass one --ca")
	}
	if len(s.vaults) > 1 && s.flags.anySet() {
		labels := make([]string, len(s.vaults))
		for i, v := range s.vaults {
			labels[i] = v.label()
		}
		return fmt.Errorf("the vault flags change one vault, and these targets are on %s", strings.Join(labels, ", "))
	}
	if s.interactive {
		return nil
	}

	// Without a terminal nothing can be chosen, so every choice needs its flag,
	// even where Vault would offer only one option. A script that works today
	// must not start signing with something else the day a second appears.
	for _, t := range s.targets {
		switch {
		case t.ca == "":
			return errors.New("stdin is not a terminal, so pass --ca")
		case t.role == "":
			return errors.New("stdin is not a terminal, so pass --role")
		case t.principal == "":
			return errors.New("stdin is not a terminal, so pass --principal")
		}
	}
	for _, v := range s.vaults {
		if v.method == config.MethodToken || v.username != "" {
			continue
		}
		if v.name == "" {
			return errors.New("stdin is not a terminal, so pass --username")
		}
		return fmt.Errorf("stdin is not a terminal, so pass --username, or set username for vault %q", v.name)
	}
	if !s.passwordStdin {
		return errors.New("stdin is not a terminal, so pass --password-stdin")
	}
	return nil
}

// addVault adds the configured vault name, with any vault flags laid over its
// settings, and returns its index. A vault already added is not added again.
func (s *signRun) addVault(name string, cv config.Vault) (int, error) {
	if i := slices.IndexFunc(s.vaults, func(v vaultSettings) bool { return v.name == name }); i >= 0 {
		return i, nil
	}
	// The file was checked when it was read, so anything wrong now came from a
	// flag, and is named as one.
	cv = overlay(cv, s.flags)
	if err := cv.Check(config.Flag); err != nil {
		return 0, fmt.Errorf("vault %q: %w", name, err)
	}
	s.vaults = append(s.vaults, s.settings(name, cv))
	return len(s.vaults) - 1, nil
}

// addCAs adds a target on vault vi for each CA in cas, or with none, one whose
// CA is chosen from the CA menu once logged in.
func (s *signRun) addCAs(cas []string, vi int) error {
	if len(cas) == 0 {
		s.targets = append(s.targets, target{vault: vi})
		return nil
	}
	for _, ca := range cas {
		t, err := s.caTarget(ca, vi)
		if err != nil {
			return fmt.Errorf("--ca %w", err)
		}
		s.targets = append(s.targets, t)
	}
	return nil
}

// caTarget resolves the CA at mount path ca on vault vi, signing with what the
// flags and the vault's settings give.
func (s *signRun) caTarget(ca string, vi int) (target, error) {
	v := s.vaults[vi]
	key, err := keyPath(ca, v.keyPrefix, s.keyDir)
	if err != nil {
		return target{}, err
	}
	return target{
		label:     ca,
		vault:     vi,
		ca:        ca,
		role:      roleFor(firstSet(s.role, v.role), ca),
		principal: s.principal,
		ttl:       s.ttl,
		key:       key,
	}, nil
}

// addFavourite adds fav as a target. The flags override what it saved, and
// what it saved overrides its vault's settings.
func (s *signRun) addFavourite(fav favourites.Favourite, cfg *config.Config) error {
	cv, ok := cfg.Vaults[fav.Vault]
	if !ok {
		return fmt.Errorf("favourite %q: no vault %q in the config", fav.Name, fav.Vault)
	}
	vi, err := s.addVault(fav.Vault, cv)
	if err != nil {
		return err
	}
	v := s.vaults[vi]
	key, err := keyPath(fav.CA, v.keyPrefix, s.keyDir)
	if err != nil {
		return fmt.Errorf("favourite %q: ca %w", fav.Name, err)
	}
	if err := checkPrincipal(fav.Principal); err != nil {
		return fmt.Errorf("favourite %q: principal %w", fav.Name, err)
	}
	ttl := s.ttl
	if ttl == 0 && fav.TTL != "" {
		d, err := time.ParseDuration(fav.TTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("favourite %q: ttl %q: want a positive duration, such as 8h", fav.Name, fav.TTL)
		}
		ttl = d
	}
	s.targets = append(s.targets, target{
		label:     fav.Name,
		vault:     vi,
		ca:        fav.CA,
		role:      roleFor(firstSet(s.role, fav.Role, v.role), fav.CA),
		principal: firstSet(s.principal, fav.Principal),
		ttl:       ttl,
		key:       key,
	})
	return nil
}

// settings turns the vault cv, called name, into what a run connects with.
func (s *signRun) settings(name string, cv config.Vault) vaultSettings {
	return vaultSettings{
		name:          name,
		address:       cv.Address,
		caCertPath:    expandHome(s.home, cv.CACert),
		tlsServerName: cv.TLSServerName,
		method:        cv.Method,
		authPath:      firstSet(cv.AuthPath, cv.Method),
		username:      cv.Username,
		keyPrefix:     cv.KeyPrefix,
		role:          cv.Role,
		jump:          cv.Jump,
		jumpKey:       expandHome(s.home, cv.JumpKey),
	}
}

// overlay returns cv with each vault flag that was given in place of the
// setting it names. A flag cannot remove a setting, so an empty one changes
// nothing.
func overlay(cv config.Vault, f vaultFlags) config.Vault {
	set := func(field *string, value string) {
		if value != "" {
			*field = value
		}
	}
	set(&cv.Address, f.address)
	set(&cv.Method, f.method)
	set(&cv.AuthPath, f.authPath)
	set(&cv.Username, f.username)
	set(&cv.CACert, f.caCert)
	set(&cv.TLSServerName, f.tlsServerName)
	set(&cv.KeyPrefix, f.keyPrefix)
	set(&cv.Jump, f.jump)
	set(&cv.JumpKey, f.jumpKey)
	return cv
}

// keyPath returns where the key pair for the CA at mount path ca goes: its
// path with each "/" as "_", with prefix in front, under keyDir.
//
// A mount path becomes both a URL path and a file name, so it is checked as
// both: no empty, "." or ".." segment, which could step outside the mount or
// the key directory, and no backslash, which is a separator on Windows. It is
// never trimmed or rewritten, so a trailing "/" is an error rather than
// quietly dropped.
func keyPath(ca, prefix, keyDir string) (string, error) {
	for seg := range strings.SplitSeq(ca, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%q: want path segments separated by single slashes", ca)
		}
	}
	if strings.Contains(ca, `\`) {
		return "", fmt.Errorf("%q: a backslash cannot be part of a key file name", ca)
	}
	return filepath.Join(keyDir, prefix+strings.ReplaceAll(ca, "/", "_")), nil
}

// checkPrincipal rejects a principal that Vault would read as more than one.
// A certificate is signed for one principal, and valid_principals is a list
// separated by commas, so a comma would ask for several.
func checkPrincipal(p string) error {
	if strings.Contains(p, ",") {
		return fmt.Errorf("%q: name one principal, without commas", p)
	}
	return nil
}

// unknownFavourite reports a bare argument that names no favourite, listing
// the ones there are. A bare argument is never tried as anything else.
func unknownFavourite(name string, favs *favourites.File) error {
	if len(favs.Favourites) == 0 {
		return fmt.Errorf("no favourite %q: none are saved, so name the CA with --vault and --ca", name)
	}
	return fmt.Errorf("no favourite %q: the favourites are %s", name, strings.Join(favs.Names(), ", "))
}

// describeVault is the detail beside a vault in the vault menu: the server it
// reaches, and the jump host it goes through.
func describeVault(cv config.Vault) string {
	server := cv.TLSServerName
	if server == "" {
		if u, err := url.Parse(cv.Address); err == nil {
			server = u.Hostname()
		}
	}
	if cv.Jump != "" {
		return server + " via " + cv.Jump
	}
	return server
}

// describeFavourite is the detail beside a favourite in the favourite menu:
// its vault and CA, and the time its certificate has left.
func (s *signRun) describeFavourite(fav favourites.Favourite, cfg *config.Config) string {
	detail := fav.Vault + " " + fav.CA
	cv, ok := cfg.Vaults[fav.Vault]
	if !ok {
		return detail
	}
	key, err := keyPath(fav.CA, overlay(cv, s.flags).KeyPrefix, s.keyDir)
	if err != nil {
		return detail
	}
	return detail + ", " + certificateLeft(key, time.Now())
}

// certificateLeft says how long the certificate for the key at key has left at
// now, or why there is nothing to say.
func certificateLeft(key string, now time.Time) string {
	data, err := os.ReadFile(keys.CertificatePath(key))
	if errors.Is(err, fs.ErrNotExist) {
		return "no certificate"
	}
	if err != nil {
		return "certificate unreadable"
	}
	cert, err := keys.ParseCertificate(data)
	if err != nil {
		return "certificate unreadable"
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return "valid until revoked"
	}
	left := time.Unix(int64(cert.ValidBefore), 0).Sub(now)
	if left <= 0 {
		return "expired"
	}
	return timeLeft(left) + " left"
}

// timeLeft writes d to the minute, as "9h 12m", or in days and hours past a
// day.
func timeLeft(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd %dh", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
	}
}
