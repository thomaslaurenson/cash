package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/thomaslaurenson/cash/internal/config"
	"github.com/thomaslaurenson/cash/internal/favourites"
)

// runList is the bare invocation: a table of the favourites on out, with the
// time each one's certificate has left. It reads only local files, so it
// needs no connection and no password.
func (a *App) runList(out, errw io.Writer) error {
	cfg, err := config.Load(config.Path(a.home))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cfgKeyDir := ""
	if cfg != nil {
		cfgKeyDir = cfg.KeyDir
	}
	keyDir := expandHome(a.home, firstSet(cfgKeyDir, filepath.Join(a.home, ".ssh")))

	favs, err := favourites.Load(favourites.Path(a.home))
	if err != nil {
		return err
	}
	if len(favs.Favourites) == 0 {
		fmt.Fprintln(progressWriter(errw), "[*] No favourites saved: cash save <name> signs one and saves it")
		return nil
	}

	now := time.Now()
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVAULT\tCA\tPRINCIPAL\tCERTIFICATE")
	for _, fav := range favs.Favourites {
		left := "bad CA name"
		if key, err := keyPath(fav.CA, keyDir); err == nil {
			left = certificateLeft(key, fav.Principal, now)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", fav.Name, fav.Vault, fav.CA, firstSet(fav.Principal, "-"), left)
	}
	return tw.Flush()
}
