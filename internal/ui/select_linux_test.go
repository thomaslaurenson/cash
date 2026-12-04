//go:build linux

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// newPTY opens a pseudo terminal and returns both ends. Select puts its input
// into raw mode, which needs a real terminal: on a pipe it fails before the
// first key is read.
func newPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminals: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock the pty: %v", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("find the pty number: %v", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pty: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

// selection is how one Select call went, and what it drew.
type selection struct {
	index int
	err   error
	drawn string
}

// runSelect drives Select over a pseudo terminal, sending each element of keys
// as one burst, and returns what it chose.
//
// The bursts are kept apart because Select tells a bare Escape from the start
// of an arrow key by whether more input waits behind it.
func runSelect(t *testing.T, ctx context.Context, items []Item, initial int, keys ...string) selection {
	t.Helper()
	master, slave := newPTY(t)
	var out strings.Builder
	u := New(slave, &out, true, Size{Width: 80, Height: 24}, NewPalette(true))

	done := make(chan selection, 1)
	go func() {
		idx, err := u.Select(ctx, "Pick one", items, initial)
		done <- selection{index: idx, err: err}
	}()
	for _, k := range keys {
		// The menu has to have asked for a key before the next burst arrives,
		// or two bursts arrive as one and an Escape stops looking bare.
		time.Sleep(20 * time.Millisecond)
		if _, err := master.WriteString(k); err != nil {
			t.Fatalf("write %q: %v", k, err)
		}
	}
	select {
	case got := <-done:
		got.drawn = ansi.ReplaceAllString(out.String(), "")
		if !canonical(t, slave) {
			t.Error("the terminal is still in raw mode after Select returned")
		}
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("Select did not return")
		return selection{}
	}
}

// ansi matches the escape sequences the menu moves the cursor and wipes lines
// with.
var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// canonical reports whether f is back in the terminal's normal line mode.
func canonical(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("read the terminal mode: %v", err)
	}
	return tio.Lflag&unix.ICANON != 0
}

var threeItems = []Item{
	{Label: "ssh_ca_management", Detail: "management hosts"},
	{Label: "ssh_ca_deploy", Detail: "deploy targets"},
	{Label: "team/infra"},
}

func TestSelectChooses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		initial int
		keys    []string
		want    int
	}{
		{name: "enter takes the first", keys: []string{"\r"}, want: 0},
		{name: "line feed takes it too", keys: []string{"\n"}, want: 0},
		{name: "cursor starts on the initial item", initial: 2, keys: []string{"\r"}, want: 2},
		{name: "initial past the end clamps", initial: 7, keys: []string{"\r"}, want: 2},
		{name: "filter returns the original index", keys: []string{"infra", "\r"}, want: 2},
		{name: "filter on the detail", keys: []string{"targets", "\r"}, want: 1},
		{name: "backspace widens the filter", keys: []string{"teamX", "\x7f", "\r"}, want: 2},
		{name: "ctrl-u clears the filter", keys: []string{"zzz", "\x15", "\r"}, want: 0},
		{name: "down arrow", keys: []string{"\x1b[B", "\r"}, want: 1},
		{name: "down then up arrow", keys: []string{"\x1b[B", "\x1b[A", "\r"}, want: 0},
		{name: "application mode arrow", keys: []string{"\x1bOB", "\r"}, want: 1},
		{name: "other sequences ignored", keys: []string{"\x1b[C", "\r"}, want: 0},
		{name: "ctrl-n and ctrl-p", keys: []string{"\x0e", "\x0e", "\x10", "\r"}, want: 1},
		{name: "down past the end clamps", keys: []string{"\x1b[B", "\x1b[B", "\x1b[B", "\x1b[B", "\r"}, want: 2},
		{name: "enter with no match waits", keys: []string{"zzz", "\r", "\x7f\x7f\x7f", "\r"}, want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := runSelect(t, t.Context(), threeItems, tc.initial, tc.keys...)
			if got.err != nil {
				t.Fatalf("Select() error = %v", got.err)
			}
			if got.index != tc.want {
				t.Errorf("Select() = %d, want %d", got.index, tc.want)
			}
			// The list is wiped, and the answer left in its place.
			want := "[?] Pick one: " + threeItems[tc.want].Label + "\n"
			if !strings.HasSuffix(got.drawn, want) {
				t.Errorf("drawn ends %q, want it to end with the answer %q", tail(got.drawn), want)
			}
		})
	}
}

func TestSelectCancels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		key  string
	}{
		{name: "ctrl-c", key: "\x03"},
		{name: "ctrl-d", key: "\x04"},
		{name: "bare escape", key: "\x1b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := runSelect(t, t.Context(), threeItems, 0, tc.key)
			if !errors.Is(got.err, ErrCancelled) || got.index != -1 {
				t.Errorf("Select() = %d, %v; want -1, %v", got.index, got.err, ErrCancelled)
			}
			if strings.Contains(got.drawn, "[?] Pick one: ") {
				t.Errorf("drawn = %q, want no answer left after backing out", tail(got.drawn))
			}
		})
	}
}

// TestSelectContextCancelled checks a cancelled context ends the menu with
// nobody pressing a key, since the work it asks about has already stopped.
func TestSelectContextCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	got := runSelect(t, ctx, threeItems, 0)
	if !errors.Is(got.err, context.DeadlineExceeded) {
		t.Errorf("Select() error = %v, want the context's error", got.err)
	}
}

func TestSelectNothingToChoose(t *testing.T) {
	t.Parallel()
	_, slave := newPTY(t)
	u := New(slave, &strings.Builder{}, true, Size{}, Palette{})
	if _, err := u.Select(t.Context(), "Pick one", nil, 0); !errors.Is(err, ErrNoItems) {
		t.Errorf("Select() error = %v, want %v", err, ErrNoItems)
	}
}

// tail returns the end of s, for a failure message that would otherwise print
// every repaint of the menu.
func tail(s string) string {
	if len(s) > 120 {
		return "..." + s[len(s)-120:]
	}
	return s
}
