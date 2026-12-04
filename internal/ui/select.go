package ui

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

// Key codes read from a terminal in raw mode. In raw mode the driver stops
// translating these, so Ctrl-C arrives as a byte rather than a signal and has
// to be handled like any other key.
const (
	keyCtrlC      = 3
	keyCtrlD      = 4
	keyBackspaceH = 8
	keyLineFeed   = 10
	keyEnter      = 13
	keyCtrlN      = 14
	keyCtrlP      = 16
	keyCtrlU      = 21
	keyEscape     = 27
	keyDelete     = 127
)

// maxVisible caps how many matches are listed at once, so a long list does not
// scroll the rest of the terminal away.
const maxVisible = 10

// maxLabelShare is the percentage of the row the label column may take when
// there are details beside it.
//
// The column is sized from every item rather than the ones on screen, so that
// it holds still while the list scrolls. Sizing it to the longest label alone
// would let one outlier pad every short label in the list, so it is capped here
// and the few labels past the cap are clipped instead.
const maxLabelShare = 35

// ellipsis marks text clipped to fit.
const ellipsis = "..."

// Item is one row of a menu.
type Item struct {
	Label  string
	Detail string
}

// Select shows title over a filterable list of items, with the cursor on
// items[initial], and returns the index of the item chosen.
//
// The list runs with the terminal in raw mode, which is the point of it. The
// driver hands Ctrl-C over as a byte rather than signalling the foreground
// process group, so ssh carrying a tunnel to Vault never hears it and is still
// there for revoking the token. Ctrl-C, Ctrl-D and Escape return ErrCancelled;
// a cancelled ctx returns its error.
//
// Once a choice is made the list is wiped and one line is left in its place,
// the title and the chosen label, so the terminal keeps a record of each
// answer. A list backed out of leaves nothing.
func (u *UI) Select(ctx context.Context, title string, items []Item, initial int) (int, error) {
	if len(items) == 0 {
		return -1, ErrNoItems
	}
	if !u.interactive {
		return -1, ErrNotTerminal
	}
	fd := int(u.file.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return -1, fmt.Errorf("switch the terminal to raw mode: %w", err)
	}

	s := &selector{title: title, items: items, out: u.out, palette: u.palette}
	s.measure(u.size)
	s.refilter()
	s.move(initial)

	keys := newKeySource(u.in)
	idx, err := s.run(ctx, keys)
	// Stopped before the terminal is restored, so that no read of the shared
	// reader is still waiting once this returns. The next thing to read the
	// terminal may be ssh asking for a passphrase.
	keys.close()
	s.clear()
	_ = term.Restore(fd, state)
	if err != nil {
		return -1, err
	}
	fmt.Fprintf(u.out, "%s %s: %s\n", markQuestion, title, items[idx].Label)
	return idx, nil
}

// run reads keys until an item is chosen or the list is backed out of.
func (s *selector) run(ctx context.Context, keys *keySource) (int, error) {
	for {
		s.redraw()
		k, ok := keys.next(ctx)
		if !ok {
			if err := ctx.Err(); err != nil {
				return -1, err
			}
			return -1, ErrCancelled
		}

		switch k.r {
		case keyCtrlC, keyCtrlD:
			return -1, ErrCancelled
		case keyEnter, keyLineFeed:
			if len(s.matches) > 0 {
				return s.matches[s.cursor], nil
			}
		case keyDelete, keyBackspaceH:
			if n := len(s.filter); n > 0 {
				s.filter = s.filter[:n-1]
				s.refilter()
			}
		case keyCtrlU:
			s.filter = nil
			s.refilter()
		case keyCtrlN:
			s.move(1)
		case keyCtrlP:
			s.move(-1)
		case keyEscape:
			// A bare Escape and the start of an arrow key sequence are the same
			// byte. Terminals send a sequence as one burst, so anything already
			// waiting behind this rune is more of a sequence rather than a lone
			// keypress.
			if !k.more {
				return -1, ErrCancelled
			}
			s.escape(ctx, keys)
		default:
			if k.r >= ' ' && k.r != keyDelete {
				s.filter = append(s.filter, k.r)
				s.refilter()
			}
		}
	}
}

// key is one rune read from the terminal, with whether more input was already
// waiting behind it when it was read.
type key struct {
	r    rune
	more bool
}

// keySource serves runes from a reader one at a time, and only while it is
// asked for them.
//
// The read happens in a goroutine, because a terminal read cannot be
// interrupted and a menu still has to return when its context is cancelled. It
// must not be left reading once the menu has returned, though: the reader is
// shared by every prompt, and the terminal by ssh, so a read still waiting
// would take the keystrokes meant for the next prompt or for an ssh
// passphrase. Reading one rune per request, rather than reading ahead in a
// loop, is what bounds it: between requests the goroutine waits on a channel
// rather than on the terminal.
type keySource struct {
	// req asks for one rune. It is unbuffered, so a read starts only once next
	// is committed to waiting for the answer.
	req  chan struct{}
	keys chan key

	// stop ends the goroutine; done is closed once it has ended, so next can
	// tell a finished reader from a slow one.
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// newKeySource starts a reader over in. Call close when the menu is finished
// with it.
func newKeySource(in *bufio.Reader) *keySource {
	s := &keySource{
		req:  make(chan struct{}),
		keys: make(chan key),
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
		// more is recorded here, by the one goroutine that owns the reader,
		// because asking the reader from the other side would race with it.
		select {
		case s.keys <- key{r: r, more: in.Buffered() > 0}:
		case <-s.stop:
			return
		}
	}
}

// close stops the reader. It is safe to call more than once. A read already in
// flight is one a menu asked for and then abandoned, which happens only when
// its context was cancelled and the process is on its way out.
func (s *keySource) close() {
	s.once.Do(func() { close(s.stop) })
}

// next asks for the following key, reporting false when the reader has stopped
// or ctx is cancelled.
func (s *keySource) next(ctx context.Context) (key, bool) {
	select {
	case s.req <- struct{}{}:
	case <-s.done:
		return key{}, false
	case <-ctx.Done():
		return key{}, false
	}
	select {
	case k := <-s.keys:
		return k, true
	case <-s.done:
		return key{}, false
	case <-ctx.Done():
		return key{}, false
	}
}

// selector holds the state of one Select call.
type selector struct {
	title   string
	items   []Item
	matches []int
	filter  []rune
	cursor  int
	offset  int
	drawn   int
	width   int
	visible int

	// labelWidth is the column the labels are laid out in, fixed for the whole
	// menu so that the details beside them do not move while scrolling.
	labelWidth int

	out     io.Writer
	palette Palette
}

// measure fits the list to the terminal size.
func (s *selector) measure(size Size) {
	s.width = size.Width
	s.visible = maxVisible
	// Three lines of title, filter and status, plus one spare, so the list
	// never pushes its own title off the top of a short window.
	if room := size.Height - 4; room < s.visible {
		s.visible = room
	}
	if s.visible < 1 {
		s.visible = 1
	}
	s.labelWidth = labelColumn(s.items, s.width)
}

// labelColumn returns the width to lay the labels out in: the longest of them,
// capped to a share of the row where there are details to leave room for.
// With no detail on any item there is nothing to leave room for, and the
// labels may have the whole row.
func labelColumn(items []Item, cols int) int {
	longest, detailed := 0, false
	for _, item := range items {
		longest = max(longest, width(item.Label))
		if item.Detail != "" {
			detailed = true
		}
	}
	if !detailed {
		return longest
	}
	limit := max(cols*maxLabelShare/100, 1)
	return min(longest, limit)
}

// escape consumes the rest of an ANSI escape sequence, acting on the up and
// down arrows and ignoring everything else.
func (s *selector) escape(ctx context.Context, keys *keySource) {
	k, ok := keys.next(ctx)
	if !ok || (k.r != '[' && k.r != 'O') {
		return
	}
	// A sequence runs through its parameter bytes and ends at the first byte
	// from @ to ~, which is the one that says what it was.
	for {
		k, ok = keys.next(ctx)
		if !ok {
			return
		}
		if k.r >= '@' && k.r <= '~' {
			break
		}
	}
	switch k.r {
	case 'A':
		s.move(-1)
	case 'B':
		s.move(1)
	}
}

// move shifts the cursor by delta, within the matches, and scrolls the list to
// keep it in view.
func (s *selector) move(delta int) {
	if len(s.matches) == 0 {
		return
	}
	s.cursor = min(max(s.cursor+delta, 0), len(s.matches)-1)
	if s.cursor < s.offset {
		s.offset = s.cursor
	}
	if s.cursor >= s.offset+s.visible {
		s.offset = s.cursor - s.visible + 1
	}
}

// refilter recomputes the matches, best first, and puts the cursor on the top
// one, so the best match is selected as soon as the filter narrows.
func (s *selector) refilter() {
	pattern := string(s.filter)
	type scored struct {
		index int
		score int
	}
	var hits []scored
	for i, item := range s.items {
		if score, ok := itemScore(item, pattern); ok {
			hits = append(hits, scored{index: i, score: score})
		}
	}
	slices.SortStableFunc(hits, func(a, b scored) int { return cmp.Compare(a.score, b.score) })

	s.matches = s.matches[:0]
	for _, h := range hits {
		s.matches = append(s.matches, h.index)
	}
	s.cursor = 0
	s.offset = 0
}

// lines renders the current state as the rows to print.
func (s *selector) lines() []string {
	out := make([]string, 0, s.visible+3)
	// The title is the question the list asks, so it carries the same marker
	// a typed prompt does.
	out = append(out, truncate(markQuestion+" "+s.title, s.width))
	out = append(out, truncate("> "+string(s.filter), s.width))

	end := min(s.offset+s.visible, len(s.matches))
	for i := s.offset; i < end; i++ {
		marker := "  "
		if i == s.cursor {
			marker = "> "
		}
		out = append(out, marker+row(s.palette, s.items[s.matches[i]], string(s.filter), s.labelWidth,
			s.width-len(marker)))
	}
	if len(s.matches) == 0 {
		out = append(out, "  no match")
	}

	status := fmt.Sprintf("  %d/%d  up/down move, enter select, esc cancel", len(s.matches), len(s.items))
	if len(status) > s.width {
		// The counts are the part worth keeping in a narrow window; the key
		// hints are only a reminder.
		status = fmt.Sprintf("  %d/%d", len(s.matches), len(s.items))
	}
	return append(out, truncate(status, s.width))
}

// row renders one item, giving the label a fixed column so the details line up,
// and clipping each part to the room there is. What pattern matched is
// picked out in bold, and the detail is dimmed.
//
// Every width is measured on the plain text and the styling applied last, so
// the escapes never count towards a column.
func row(p Palette, item Item, pattern string, labelWidth, budget int) string {
	budget = max(budget, 1)
	labelWidth = min(labelWidth, budget)
	// Clipped in the middle, because mount paths that share a long prefix are
	// told apart by their tails.
	label := middleTruncate(item.Label, labelWidth)
	shown := highlightRuns(p, label, pattern, func(s string) string { return s })
	if item.Detail == "" {
		return shown
	}
	rest := budget - labelWidth - 2
	if rest < 1 {
		return shown
	}
	pad := strings.Repeat(" ", max(labelWidth-width(label), 0))
	// The detail is searched as well as the label, so what matched there is
	// picked out too. A row in the list for its detail would otherwise show
	// nothing to say why.
	return shown + pad + "  " + highlightRuns(p, truncate(item.Detail, rest), pattern, p.Dim)
}

// highlightRuns emboldens the runes of pattern within text, matched in order
// and ignoring case, and renders the rest through plain.
//
// It runs on the text as shown, after any clipping, so a highlight never lands
// on a character the row does not show. Text that does not hold the whole
// pattern is left unmarked: the row may be in the list for its other part, or
// for characters clipped away, and marking what is found here would point at
// characters that had nothing to do with it.
//
// Each run is styled on its own rather than inside a style around the whole
// text, because a bold run ends by resetting every attribute and would take
// the surrounding dim off with it.
func highlightRuns(p Palette, text, pattern string, plain func(string) string) string {
	if pattern == "" || !p.enabled {
		return plain(text)
	}
	want := []rune(strings.ToLower(pattern))
	at := 0
	var b strings.Builder
	var run, rest []rune
	flushRun := func() {
		if len(run) > 0 {
			b.WriteString(p.Bold(string(run)))
			run = run[:0]
		}
	}
	flushRest := func() {
		if len(rest) > 0 {
			b.WriteString(plain(string(rest)))
			rest = rest[:0]
		}
	}
	for _, r := range text {
		if at < len(want) && unicode.ToLower(r) == want[at] {
			flushRest()
			run = append(run, r)
			at++
			continue
		}
		flushRun()
		rest = append(rest, r)
	}
	if at < len(want) {
		return plain(text)
	}
	flushRun()
	flushRest()
	return b.String()
}

// redraw repaints the list in place by moving back over the rows drawn last
// time. Lines end in "\r\n" because raw mode turns off the driver's own
// translation of "\n".
func (s *selector) redraw() {
	var b strings.Builder
	if s.drawn > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", s.drawn)
	}
	lines := s.lines()
	for _, line := range lines {
		b.WriteString("\x1b[2K")
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	// A shorter list than last time leaves rows below to be wiped, then
	// stepped back over so the next repaint starts in the right place.
	for i := len(lines); i < s.drawn; i++ {
		b.WriteString("\x1b[2K\r\n")
	}
	if extra := s.drawn - len(lines); extra > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", extra)
	}
	s.drawn = len(lines)
	fmt.Fprint(s.out, b.String())
}

// clear wipes the list, leaving the cursor where the list began.
func (s *selector) clear() {
	if s.drawn == 0 {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\x1b[%dA", s.drawn)
	for range s.drawn {
		b.WriteString("\x1b[2K\r\n")
	}
	fmt.Fprintf(&b, "\x1b[%dA", s.drawn)
	s.drawn = 0
	fmt.Fprint(s.out, b.String())
}

// width returns how many columns s takes, counting runes rather than bytes.
// A full-width character still counts as one, which would need an East Asian
// width table to correct; mount paths and principals do not use them.
func width(s string) int {
	return utf8.RuneCountInString(s)
}

// truncate clips s to cols columns, keeping the head and marking the cut. The
// parameter is not named width, which is the function above.
func truncate(s string, cols int) string {
	if cols <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= cols {
		return s
	}
	if cols <= len(ellipsis) {
		return strings.Repeat(".", cols)
	}
	return string(r[:cols-len(ellipsis)]) + ellipsis
}

// middleTruncate clips s to cols columns, keeping both ends and marking the
// cut in the middle.
func middleTruncate(s string, cols int) string {
	if cols <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= cols {
		return s
	}
	if cols <= len(ellipsis) {
		return strings.Repeat(".", cols)
	}
	keep := cols - len(ellipsis)
	head := (keep + 1) / 2
	return string(r[:head]) + ellipsis + string(r[len(r)-(keep-head):])
}

// detailPenalty puts every detail match below every label match. It only has
// to clear the worst score a label can get, which is the subsequence band at
// 10000 plus the spread across the label.
const detailPenalty = 1_000_000

// itemScore scores pattern against one item, preferring its label.
//
// The detail is searched as well because it is on screen, and a row that
// cannot be found by typing what is written beside it makes the filter look
// broken. A detail match ranks below every label match, so typing a name never
// buries the item it names under items that merely mention it.
func itemScore(item Item, pattern string) (int, bool) {
	if score, ok := match(item.Label, pattern); ok {
		return score, true
	}
	if score, ok := match(item.Detail, pattern); ok {
		return detailPenalty + score, true
	}
	return 0, false
}

// match scores pattern against text, reporting whether it matches at all.
// Lower scores rank higher: a prefix match beats a substring match, which
// beats a subsequence match.
func match(text, pattern string) (int, bool) {
	if pattern == "" {
		return 0, true
	}
	lowerText := strings.ToLower(text)
	lowerPattern := strings.ToLower(pattern)

	if strings.HasPrefix(lowerText, lowerPattern) {
		return 0, true
	}
	if i := strings.Index(lowerText, lowerPattern); i >= 0 {
		return 100 + i, true
	}
	if spread, ok := subsequence(lowerText, lowerPattern); ok {
		return 10000 + spread, true
	}
	return 0, false
}

// subsequence reports whether every rune of pattern appears in text in order,
// and how far apart the first and last matched runes are. A tight run of
// matches ranks above the same letters scattered across a longer name.
func subsequence(text, pattern string) (int, bool) {
	runes := []rune(text)
	want := []rune(pattern)
	if len(want) == 0 {
		return 0, true
	}
	first, at := -1, 0
	for i, r := range runes {
		if r != want[at] {
			continue
		}
		if first < 0 {
			first = i
		}
		at++
		if at == len(want) {
			return i - first, true
		}
	}
	return 0, false
}
