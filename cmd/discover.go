package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/thomaslaurenson/cash/internal/ui"
	"github.com/thomaslaurenson/cash/internal/vault"
)

// anotherPrincipal is the last entry of the principal menu, for a principal
// the role allows but the menu cannot list, such as one a template expands to.
const anotherPrincipal = "Another principal"

// chooseCA asks which SSH CA on vault v to sign with, and returns its mount
// path. role is the role the run signs with, where {mount} stands for the
// mount path, and empty when it is not known.
//
// When the role is known, a CA the token cannot sign with is left out, using
// one capability check for them all. Without a role there is no sign path to
// check, so every SSH CA the token can see is offered.
func (a *App) chooseCA(ctx context.Context, r *route, v vaultSettings, role string, u *ui.UI, progress io.Writer) (string, error) {
	rctx, cancel := r.requestContext(ctx)
	mounts, err := r.client.SSHMounts(rctx)
	cancel()
	if err != nil {
		return "", fmt.Errorf("list the SSH CAs: %w; pass --ca", err)
	}
	if role != "" {
		if mounts, err = a.signable(ctx, r, role, mounts); err != nil {
			return "", err
		}
	}
	if len(mounts) == 0 {
		if role != "" {
			return "", fmt.Errorf("no SSH CA on %s lets this token sign with role %q", v.label(), role)
		}
		return "", fmt.Errorf("no SSH CA on %s that this token can use", v.label())
	}

	items := make([]ui.Item, len(mounts))
	for i, m := range mounts {
		items[i] = ui.Item{Label: m.Path, Detail: m.Description}
	}
	idx, err := choose(ctx, u, progress, "CA", items, 0)
	if err != nil {
		return "", err
	}
	return mounts[idx].Path, nil
}

// signable keeps the mounts whose sign path, under role, the token may use,
// along with any Vault gives no answer for, since cash cannot tell.
//
// A check Vault refuses leaves every mount in, for the same reason: the sign
// itself will say whether it is allowed.
func (a *App) signable(ctx context.Context, r *route, role string, mounts []vault.Mount) ([]vault.Mount, error) {
	checks := make([]vault.SignCheck, len(mounts))
	for i, m := range mounts {
		checks[i] = vault.SignCheck{Mount: m.Path, Role: roleFor(role, m.Path)}
	}
	rctx, cancel := r.requestContext(ctx)
	can, err := r.client.CanSign(rctx, checks)
	cancel()
	var apiErr *vault.APIError
	switch {
	case errors.As(err, &apiErr):
		a.logger.Debug("cannot check capabilities, so every SSH CA is offered", slog.Any("error", err))
		return mounts, nil
	case err != nil:
		return nil, err
	}

	var kept []vault.Mount
	for i, m := range mounts {
		if ok, known := can[checks[i]]; known && !ok {
			a.logger.Debug("left out a CA the token cannot sign with",
				slog.String("mount", m.Path), slog.String("role", checks[i].Role))
			continue
		}
		kept = append(kept, m)
	}
	return kept, nil
}

// discover fills in the role and principal t still needs, asking at the
// terminal. It runs only at one, since without a terminal signSettings has
// already required the flags that make it unnecessary.
//
// several says whether the run has more than one target, so each question
// names the target it is about.
func (a *App) discover(ctx context.Context, r *route, u *ui.UI, progress io.Writer, t *target, several bool) error {
	if t.role == "" {
		role, err := a.chooseRole(ctx, r, u, progress, *t, several)
		if err != nil {
			return err
		}
		t.role = role
	}
	if t.principal == "" {
		principal, err := a.choosePrincipal(ctx, r, u, progress, *t, several)
		if err != nil {
			return err
		}
		t.principal = principal
	}
	return nil
}

// chooseRole asks which of the roles on t's mount to sign with.
//
// cash never guesses a role from its name, so a mount whose roles cannot be
// listed stops here, with an error naming both ways round it.
func (a *App) chooseRole(ctx context.Context, r *route, u *ui.UI, progress io.Writer, t target, several bool) (string, error) {
	rctx, cancel := r.requestContext(ctx)
	roles, err := r.client.Roles(rctx, t.ca)
	cancel()
	var apiErr *vault.APIError
	switch {
	case errors.As(err, &apiErr):
		return "", fmt.Errorf("list roles: %w; pass --role, or have the list capability granted on %s/roles", err, t.ca)
	case err != nil:
		return "", err
	case len(roles) == 0:
		return "", errors.New("no roles to sign with")
	}

	items := make([]ui.Item, len(roles))
	for i, role := range roles {
		items[i] = ui.Item{Label: role}
	}
	idx, err := choose(ctx, u, progress, about("role", t, several), items, 0)
	if err != nil {
		return "", err
	}
	return roles[idx], nil
}

// choosePrincipal asks which principal to sign t for, from the users its role
// allows, with the role's default user selected.
//
// An identity template is left out, since only Vault knows what it expands
// to. Where the role cannot be read, allows any user, or lists nothing but
// templates, the principal is typed instead. Vault has the last word either
// way.
func (a *App) choosePrincipal(ctx context.Context, r *route, u *ui.UI, progress io.Writer, t target, several bool) (string, error) {
	rctx, cancel := r.requestContext(ctx)
	role, err := r.client.Role(rctx, t.ca, t.role)
	cancel()
	var apiErr *vault.APIError
	switch {
	case errors.As(err, &apiErr):
		a.logger.Debug("cannot read the role, so the principal is typed",
			slog.String("mount", t.ca), slog.String("role", t.role), slog.Any("error", err))
		return askPrincipal(ctx, u, t, several)
	case err != nil:
		return "", err
	}

	var items []ui.Item
	initial := 0
	for _, user := range role.AllowedUsers {
		if user == "*" {
			return askPrincipal(ctx, u, t, several)
		}
		if strings.Contains(user, "{{") {
			continue
		}
		item := ui.Item{Label: user}
		if user == role.DefaultUser {
			initial = len(items)
			item.Detail = "default"
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return askPrincipal(ctx, u, t, several)
	}
	items = append(items, ui.Item{Label: anotherPrincipal, Detail: "type one in"})

	idx, err := choose(ctx, u, progress, about("principal", t, several), items, initial)
	if err != nil {
		return "", err
	}
	if idx == len(items)-1 {
		return askPrincipal(ctx, u, t, several)
	}
	return items[idx].Label, nil
}

// askPrincipal asks for the principal to sign t for, typed in.
func askPrincipal(ctx context.Context, u *ui.UI, t target, several bool) (string, error) {
	prompt := "Principal: "
	if several {
		prompt = "Principal for " + t.label + ": "
	}
	line, err := u.Line(ctx, prompt)
	if err != nil {
		return "", err
	}
	principal := strings.TrimSpace(line)
	if principal == "" {
		return "", errors.New("no principal given")
	}
	if err := checkPrincipal(principal); err != nil {
		return "", fmt.Errorf("principal %w", err)
	}
	return principal, nil
}

// choose asks for one of items, under the question "Select a <what>". A
// choice with only one option is taken without a menu, and a progress line
// names it.
func choose(ctx context.Context, u *ui.UI, progress io.Writer, what string, items []ui.Item, initial int) (int, error) {
	if len(items) == 1 {
		fmt.Fprintf(progress, "[*] Only one %s: %s\n", what, items[0].Label)
		return 0, nil
	}
	return u.Select(ctx, "Select a "+what, items, initial)
}

// about names what is being chosen, adding the target it is for when the run
// has more than one, so each question says which target it belongs to.
func about(what string, t target, several bool) string {
	if several {
		return what + " for " + t.label
	}
	return what
}
