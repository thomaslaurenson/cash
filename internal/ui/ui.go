// Package ui draws the prompts cash puts in front of a person, reading the
// answers so that ssh can still use the same terminal between them.
package ui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// markQuestion marks a line that asks for an answer.
const markQuestion = "[?]"

// Errors reported when a prompt cannot run or the person backs out of it.
var (
	ErrCancelled   = errors.New("cancelled")
	ErrNotTerminal = errors.New("stdin is not a terminal")
	ErrNoItems     = errors.New("nothing to choose from")
)

// Default terminal size, for a dimension that cannot be measured.
const (
	defaultWidth  = 80
	defaultHeight = 24
)

// Size is the terminal size a menu is laid out within.
type Size struct {
	Width  int
	Height int
}

// TerminalSize returns the size of f, or the default for anything it cannot
// measure, such as when f is not a terminal. Ask it of the stream the menus
// are drawn on, which decides how much room a line has.
func TerminalSize(f *os.File) Size {
	w, h, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return Size{}.orDefault()
	}
	return Size{Width: w, Height: h}.orDefault()
}

// orDefault fills in a dimension that is missing or nonsensical. A width of
// zero would clip every line to nothing rather than fail visibly.
func (s Size) orDefault() Size {
	if s.Width <= 0 {
		s.Width = defaultWidth
	}
	if s.Height <= 0 {
		s.Height = defaultHeight
	}
	return s
}

// UI draws prompts on one stream and reads the answers from another.
//
// It is built in cmd, which has settled whether the process can prompt at all,
// and passed down, so nothing here asks the process about its streams.
type UI struct {
	file *os.File

	// in is the one buffered reader over file, shared by every prompt. A fresh
	// one per prompt would throw away whatever the last one read ahead, such as
	// the rest of a piped answer.
	in *bufio.Reader

	out         io.Writer
	size        Size
	palette     Palette
	interactive bool
}

// New returns a UI reading answers from in and drawing prompts on out, with
// menus laid out within size and styled with palette. interactive says
// whether a person is there to answer.
func New(in *os.File, out io.Writer, interactive bool, size Size, palette Palette) *UI {
	return &UI{
		file:        in,
		in:          bufio.NewReader(in),
		out:         out,
		size:        size.orDefault(),
		palette:     palette,
		interactive: interactive,
	}
}

// Palette styles the text of a menu with ANSI escapes, or leaves it plain.
//
// The styles are muted, bold and dim only. They are decoration on what the
// words already say, so a menu reads the same without them. The zero Palette
// writes nothing, which is right for any stream nothing has said can show
// styling.
type Palette struct {
	enabled bool
}

// NewPalette returns a palette that styles text only when enabled.
func NewPalette(enabled bool) Palette {
	return Palette{enabled: enabled}
}

// Bold renders text worth picking out of a line, such as what a filter
// matched.
func (p Palette) Bold(s string) string {
	return p.wrap("1", s)
}

// Dim renders secondary text, such as the detail beside a menu label.
func (p Palette) Dim(s string) string {
	return p.wrap("2", s)
}

// wrap styles s, leaving it bare when styling is off or s is empty, so that a
// padded column never gains escapes around nothing.
func (p Palette) wrap(code, s string) string {
	if !p.enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

// Interactive reports whether a person is there to answer prompts.
func (u *UI) Interactive() bool {
	return u.interactive
}

// ReadLine reads one line without a prompt, for an answer piped on stdin. It
// works whether or not the UI is interactive.
func (u *UI) ReadLine() (string, error) {
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read a line from stdin: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// Line asks a question and reads the answer in the terminal's normal mode, so
// its own line editing works.
//
// In that mode Ctrl-C is a signal to the whole foreground process group, ssh
// included, and reaches cash as a cancelled ctx, which Line returns.
func (u *UI) Line(ctx context.Context, prompt string) (string, error) {
	if !u.interactive {
		return "", ErrNotTerminal
	}
	fmt.Fprint(u.out, markQuestion+" "+prompt)
	answer, err := u.await(ctx, nil, func() (string, error) {
		line, err := u.in.ReadString('\n')
		if err != nil && line == "" {
			return "", ErrCancelled
		}
		return strings.TrimRight(line, "\r\n"), nil
	})
	if err != nil {
		fmt.Fprintln(u.out)
	}
	return answer, err
}

// Password asks for a secret and reads it without echoing it.
func (u *UI) Password(ctx context.Context, prompt string) (string, error) {
	if !u.interactive {
		return "", ErrNotTerminal
	}
	fd := int(u.file.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read terminal state: %w", err)
	}
	fmt.Fprint(u.out, markQuestion+" "+prompt)
	answer, err := u.await(ctx, state, func() (string, error) {
		b, err := term.ReadPassword(fd)
		return string(b), err
	})
	// The newline the person typed was not echoed either.
	fmt.Fprintln(u.out)
	return answer, err
}

// await runs read in a goroutine and returns its answer, or ctx's error once
// ctx is cancelled.
//
// A read from a terminal cannot be interrupted, so a cancelled prompt leaves
// its goroutine blocked on the terminal. That is safe only because
// cancellation means the process is on its way out, and it is why the
// terminal is put back to state, when there is one, before returning: the
// abandoned read would otherwise leave echo off after cash exits.
func (u *UI) await(ctx context.Context, state *term.State, read func() (string, error)) (string, error) {
	type result struct {
		answer string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		answer, err := read()
		done <- result{answer, err}
	}()
	select {
	case r := <-done:
		return r.answer, r.err
	case <-ctx.Done():
		if state != nil {
			_ = term.Restore(int(u.file.Fd()), state)
		}
		return "", ctx.Err()
	}
}
