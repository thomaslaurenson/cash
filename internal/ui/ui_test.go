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
			u := New(pipeWith(t, tc.input, false), &bytes.Buffer{}, false)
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
	u := New(pipeWith(t, "answer\n", false), &bytes.Buffer{}, false)
	if _, err := u.Line(t.Context(), "Name: "); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Line() error = %v, want ErrNotTerminal", err)
	}
	if _, err := u.Password(t.Context(), "Password: "); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Password() error = %v, want ErrNotTerminal", err)
	}
	if err := u.Proceed(t.Context(), "Continue? "); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Proceed() error = %v, want ErrNotTerminal", err)
	}
}

func TestLine(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	u := New(pipeWith(t, "admin\n", false), &out, true)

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
	u := New(pipeWith(t, "", false), &bytes.Buffer{}, true)
	if _, err := u.Line(t.Context(), "Principal: "); !errors.Is(err, ErrCancelled) {
		t.Errorf("Line() error = %v, want ErrCancelled", err)
	}
}

// TestLineCancelled checks a prompt returns when its context is cancelled,
// although the read behind it never finishes.
func TestLineCancelled(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "", true), &bytes.Buffer{}, true)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := u.Line(ctx, "Principal: "); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Line() error = %v, want the context's error", err)
	}
}

// TestWaitForEnter drives what Proceed does once the terminal is in raw mode.
// Raw mode itself needs a terminal, so it is left to the spike.
func TestWaitForEnter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		input   string
		wantErr error
	}{
		{name: "carriage return", input: "\r"},
		{name: "line feed", input: "\n"},
		{name: "other keys ignored", input: "xyz\r"},
		{name: "ctrl-c", input: "\x03", wantErr: ErrCancelled},
		{name: "ctrl-d", input: "\x04", wantErr: ErrCancelled},
		{name: "q", input: "q", wantErr: ErrCancelled},
		{name: "end of input", input: "", wantErr: ErrCancelled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := New(pipeWith(t, tc.input, false), &bytes.Buffer{}, true)
			if err := u.waitForEnter(t.Context()); !errors.Is(err, tc.wantErr) {
				t.Errorf("waitForEnter() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestWaitForEnterCancelled(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "", true), &bytes.Buffer{}, true)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := u.waitForEnter(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waitForEnter() error = %v, want the context's error", err)
	}
}

// TestWaitForEnterLeavesTheRest checks the menu stops reading at the key that
// ended it. Anything typed after belongs to whatever asks next, which through
// a jump host can be ssh asking for a passphrase.
func TestWaitForEnterLeavesTheRest(t *testing.T) {
	t.Parallel()
	u := New(pipeWith(t, "\rnext answer\n", false), &bytes.Buffer{}, true)
	if err := u.waitForEnter(t.Context()); err != nil {
		t.Fatalf("waitForEnter() error = %v", err)
	}
	got, err := u.ReadLine()
	if err != nil || got != "next answer" {
		t.Errorf("ReadLine() after the menu = %q, %v; want %q", got, err, "next answer")
	}
}
