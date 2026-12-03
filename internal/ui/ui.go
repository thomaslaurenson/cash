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
	"sync"

	"golang.org/x/term"
)

// markQuestion marks a line that asks for an answer.
const markQuestion = "[?]"

// Key codes read in raw mode, where the terminal driver stops turning Ctrl-C
// into a signal and hands it over as a byte.
const (
	keyCtrlC    = 3
	keyCtrlD    = 4
	keyLineFeed = 10
	keyEnter    = 13
)

// Errors reported when a prompt cannot run or the person backs out of it.
var (
	ErrCancelled   = errors.New("cancelled")
	ErrNotTerminal = errors.New("stdin is not a terminal")
)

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
	interactive bool
}

// New returns a UI reading answers from in and drawing prompts on out.
// interactive says whether a person is there to answer.
func New(in *os.File, out io.Writer, interactive bool) *UI {
	return &UI{file: in, in: bufio.NewReader(in), out: out, interactive: interactive}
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

// Proceed shows prompt and waits for Enter with the terminal in raw mode, as
// the pickers do. It returns ErrCancelled for Ctrl-C, Ctrl-D or q.
//
// Raw mode is the point. The driver hands Ctrl-C over as a byte rather than
// signalling the foreground process group, so ssh carrying a tunnel to Vault
// never hears it, and the tunnel is still there for revoking the token.
func (u *UI) Proceed(ctx context.Context, prompt string) error {
	if !u.interactive {
		return ErrNotTerminal
	}
	fd := int(u.file.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("switch the terminal to raw mode: %w", err)
	}
	fmt.Fprint(u.out, markQuestion+" "+prompt)

	err = u.waitForEnter(ctx)
	_ = term.Restore(fd, state)
	fmt.Fprintln(u.out)
	return err
}

func (u *UI) waitForEnter(ctx context.Context) error {
	keys := newKeySource(u.in)
	defer keys.close()
	for {
		r, ok := keys.next(ctx)
		if !ok {
			if err := ctx.Err(); err != nil {
				return err
			}
			return ErrCancelled
		}
		switch r {
		case keyEnter, keyLineFeed:
			return nil
		case keyCtrlC, keyCtrlD, 'q':
			return ErrCancelled
		}
	}
}

// keySource reads runes one at a time on request.
//
// The reading happens in a goroutine, because a terminal read cannot be
// interrupted and a prompt still has to return when its context is cancelled.
// It must not be left reading once the prompt has returned, though: the next
// thing to want the terminal may be ssh asking for a passphrase, and a read
// still waiting here would take the keystrokes. Reading one rune per request,
// rather than reading ahead in a loop, is what bounds it: between requests the
// goroutine waits on a channel rather than on the terminal.
type keySource struct {
	// req asks for one rune. It is unbuffered, so a read starts only once next
	// is committed to waiting for the answer.
	req  chan struct{}
	keys chan rune

	// stop ends the goroutine; done is closed once it has ended.
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

func newKeySource(in *bufio.Reader) *keySource {
	s := &keySource{
		req:  make(chan struct{}),
		keys: make(chan rune),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	go s.run(in)
	return s
}

func (s *keySource) run(in *bufio.Reader) {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case <-s.req:
		}
		r, _, err := in.ReadRune()
		if err != nil {
			return
		}
		select {
		case s.keys <- r:
		case <-s.stop:
			return
		}
	}
}

// close stops the reader. A read already in flight is one a prompt asked for
// and then abandoned, which happens only when its context was cancelled.
func (s *keySource) close() {
	s.once.Do(func() { close(s.stop) })
}

// next asks for the following rune, reporting false when the reader has
// stopped or ctx is cancelled.
func (s *keySource) next(ctx context.Context) (rune, bool) {
	select {
	case s.req <- struct{}{}:
	case <-s.done:
		return 0, false
	case <-ctx.Done():
		return 0, false
	}
	select {
	case r := <-s.keys:
		return r, true
	case <-s.done:
		return 0, false
	case <-ctx.Done():
		return 0, false
	}
}
