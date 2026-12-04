package ui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// pipeWith returns the read end of a pipe holding input. With open set the
// write end stays open, so a read waits for more rather than seeing the end.
func pipeWith(t *testing.T, input string, open bool) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error = %v", err)
	}
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})
	if _, err := w.WriteString(input); err != nil {
		t.Fatalf("write to pipe: %v", err)
	}
	if !open {
		_ = w.Close()
	}
	return r
}

func TestReadLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "line", input: "secret\n", want: "secret"},
		{name: "windows line ending", input: "secret\r\n", want: "secret"},
		{name: "last line without newline", input: "secret", want: "secret"},
		{name: "nothing", input: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := New(pipeWith(t, tc.input, false), &bytes.Buffer{}, false, Size{}, Palette{})
			got, err := u.ReadLine()
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Errorf("ReadLine() = %q, %v; want %q, wantErr %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// TestNotInteractive checks that nothing prompts without a person to answer.
func TestNotInteractive(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "answer\n", false), &bytes.Buffer{}, false, Size{}, Palette{})
	if _, err := u.Line(t.Context(), "Name: "); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Line() error = %v, want ErrNotTerminal", err)
	}
	if _, err := u.Password(t.Context(), "Password: "); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Password() error = %v, want ErrNotTerminal", err)
	}
	if _, err := u.Select(t.Context(), "Select a CA", []Item{{Label: "a"}}, 0); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Select() error = %v, want ErrNotTerminal", err)
	}
}

func TestLine(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	u := New(pipeWith(t, "admin\n", false), &out, true, Size{}, Palette{})

	got, err := u.Line(t.Context(), "Principal: ")
	if err != nil || got != "admin" {
		t.Fatalf("Line() = %q, %v; want admin", got, err)
	}
	if !strings.HasPrefix(out.String(), "[?] Principal: ") {
		t.Errorf("prompt = %q, want it marked as a question", out.String())
	}
}

func TestLineEndOfInput(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "", false), &bytes.Buffer{}, true, Size{}, Palette{})
	if _, err := u.Line(t.Context(), "Principal: "); !errors.Is(err, ErrCancelled) {
		t.Errorf("Line() error = %v, want ErrCancelled", err)
	}
}

// TestLineCancelled checks a prompt returns when its context is cancelled,
// although the read behind it never finishes.
func TestLineCancelled(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "", true), &bytes.Buffer{}, true, Size{}, Palette{})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := u.Line(ctx, "Principal: "); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Line() error = %v, want the context's error", err)
	}
}

// TestKeySourceLeavesTheRest checks a menu stops reading at the key that ended
// it. Anything typed after belongs to whatever asks next, which through a jump
// host can be ssh asking for a passphrase.
func TestKeySourceLeavesTheRest(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "\rnext answer\n", false), &bytes.Buffer{}, true, Size{}, Palette{})
	keys := newKeySource(u.in)
	k, ok := keys.next(t.Context())
	keys.close()
	if !ok || k.r != keyEnter {
		t.Fatalf("next() = %q, %t; want Enter", k.r, ok)
	}
	got, err := u.ReadLine()
	if err != nil || got != "next answer" {
		t.Errorf("ReadLine() after the menu = %q, %v; want %q", got, err, "next answer")
	}
}

// TestKeySourceMore checks a key reports whether more input waits behind it,
// which is how a bare Escape is told from the start of an arrow key.
func TestKeySourceMore(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "\x1b[A", false), &bytes.Buffer{}, true, Size{}, Palette{})
	keys := newKeySource(u.in)
	defer keys.close()
	k, ok := keys.next(t.Context())
	if !ok || k.r != keyEscape || !k.more {
		t.Errorf("next() = %q, more %t, ok %t; want Escape with more behind it", k.r, k.more, ok)
	}
}

func TestKeySourceCancelled(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "", true), &bytes.Buffer{}, true, Size{}, Palette{})
	keys := newKeySource(u.in)
	defer keys.close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, ok := keys.next(ctx); ok {
		t.Error("next() ok = true, want false once the context is cancelled")
	}
}
