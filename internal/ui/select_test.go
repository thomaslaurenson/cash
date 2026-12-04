package ui

import (
	"slices"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		text    string
		pattern string
		want    bool
	}{
		{name: "empty pattern matches", text: "ssh_ca_management", pattern: "", want: true},
		{name: "prefix", text: "ssh_ca_management", pattern: "ssh_ca_m", want: true},
		{name: "substring", text: "ssh_ca_management", pattern: "manage", want: true},
		{name: "case insensitive", text: "SSH_CA_Management", pattern: "management", want: true},
		{name: "subsequence", text: "ssh_ca_deploy", pattern: "sdp", want: true},
		{name: "no match", text: "ssh_ca_deploy", pattern: "zzz", want: false},
		{name: "out of order is not a subsequence", text: "abc", pattern: "cb", want: false},
		{name: "pattern longer than text", text: "ab", pattern: "abc", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, got := match(tc.text, tc.pattern); got != tc.want {
				t.Errorf("match(%q, %q) matched = %v, want %v", tc.text, tc.pattern, got, tc.want)
			}
		})
	}
}

// TestMatchRanking pins the order the picker depends on: among many similar
// mount paths, the one that starts with what was typed comes first.
func TestMatchRanking(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		better  string
		worse   string
		pattern string
	}{
		{name: "prefix beats substring", better: "deploy_ca", worse: "ssh_deploy", pattern: "dep"},
		{name: "substring beats subsequence", better: "ssh_deploy", worse: "d_e_p", pattern: "dep"},
		{name: "earlier substring wins", better: "a_dep", worse: "aaaa_dep", pattern: "dep"},
		{name: "tighter subsequence wins", better: "xdxexpx", worse: "d1e22p", pattern: "dep"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			better, ok := match(tc.better, tc.pattern)
			if !ok {
				t.Fatalf("match(%q, %q) did not match", tc.better, tc.pattern)
			}
			worse, ok := match(tc.worse, tc.pattern)
			if !ok {
				t.Fatalf("match(%q, %q) did not match", tc.worse, tc.pattern)
			}
			if better >= worse {
				t.Errorf("match(%q) = %d, want a lower score than match(%q) = %d", tc.better, better, tc.worse, worse)
			}
		})
	}
}

func TestSubsequence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		text       string
		pattern    string
		wantSpread int
		wantOK     bool
	}{
		{name: "adjacent", text: "abcd", pattern: "abc", wantSpread: 2, wantOK: true},
		{name: "spread out", text: "a1b2c", pattern: "abc", wantSpread: 4, wantOK: true},
		{name: "empty pattern", text: "abc", pattern: "", wantSpread: 0, wantOK: true},
		{name: "missing rune", text: "abc", pattern: "abd", wantOK: false},
		{name: "wrong order", text: "abc", pattern: "cba", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spread, ok := subsequence(tc.text, tc.pattern)
			if ok != tc.wantOK || (ok && spread != tc.wantSpread) {
				t.Errorf("subsequence(%q, %q) = %d, %v; want %d, %v",
					tc.text, tc.pattern, spread, ok, tc.wantSpread, tc.wantOK)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		input      string
		cols       int
		wantHead   string
		wantMiddle string
	}{
		{name: "fits", input: "admin", cols: 10, wantHead: "admin", wantMiddle: "admin"},
		{name: "exact fit", input: "admin", cols: 5, wantHead: "admin", wantMiddle: "admin"},
		{name: "clipped", input: "ssh_ca_deploy", cols: 9, wantHead: "ssh_ca...", wantMiddle: "ssh...loy"},
		{name: "no room for the ellipsis", input: "admin", cols: 2, wantHead: "..", wantMiddle: ".."},
		{name: "no room", input: "admin", cols: 0, wantHead: "", wantMiddle: ""},
		{name: "negative width", input: "admin", cols: -3, wantHead: "", wantMiddle: ""},
		{name: "counted by rune", input: "\u00e9\u00e9\u00e9\u00e9\u00e9", cols: 4, wantHead: "\u00e9...",
			wantMiddle: "\u00e9..."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := truncate(tc.input, tc.cols); got != tc.wantHead {
				t.Errorf("truncate(%q, %d) = %q, want %q", tc.input, tc.cols, got, tc.wantHead)
			}
			if got := middleTruncate(tc.input, tc.cols); got != tc.wantMiddle {
				t.Errorf("middleTruncate(%q, %d) = %q, want %q", tc.input, tc.cols, got, tc.wantMiddle)
			}
		})
	}
}

var mounts = []Item{
	{Label: "ssh_ca_management", Detail: "management hosts"},
	{Label: "ssh_ca_deploy", Detail: "deploy targets"},
	{Label: "team/infra"},
}

func TestRefilter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		filter string
		want   []int
	}{
		{name: "no filter keeps the order", filter: "", want: []int{0, 1, 2}},
		{name: "prefix first", filter: "ssh", want: []int{0, 1}},
		{name: "label before detail", filter: "deploy", want: []int{1}},
		{name: "detail matches", filter: "hosts", want: []int{0}},
		{name: "nothing matches", filter: "zzz", want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &selector{items: mounts, visible: 10, cursor: 2, offset: 1, filter: []rune(tc.filter)}
			s.refilter()
			if !slices.Equal(s.matches, tc.want) {
				t.Errorf("matches = %v, want %v", s.matches, tc.want)
			}
			if s.cursor != 0 || s.offset != 0 {
				t.Errorf("cursor, offset = %d, %d; want both back at the top", s.cursor, s.offset)
			}
		})
	}
}

func TestItemScorePrefersTheLabel(t *testing.T) {
	t.Parallel()
	label, _ := itemScore(Item{Label: "a_deploy_b"}, "deploy")
	detail, ok := itemScore(Item{Label: "zzz", Detail: "deploy"}, "deploy")
	if !ok || label >= detail {
		t.Errorf("label score %d, detail score %d (ok %t); want any label match first", label, detail, ok)
	}
}

func TestMove(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		moves      []int
		wantCursor int
		wantOffset int
	}{
		{name: "down", moves: []int{1}, wantCursor: 1},
		{name: "up past the top clamps", moves: []int{-3}, wantCursor: 0},
		{name: "down past the end clamps", moves: []int{9}, wantCursor: 4, wantOffset: 2},
		{name: "scrolls to keep the cursor in view", moves: []int{3}, wantCursor: 3, wantOffset: 1},
		{name: "scrolls back up", moves: []int{4, -4}, wantCursor: 0, wantOffset: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &selector{items: make([]Item, 5), visible: 3}
			s.refilter()
			for _, d := range tc.moves {
				s.move(d)
			}
			if s.cursor != tc.wantCursor || s.offset != tc.wantOffset {
				t.Errorf("cursor, offset = %d, %d; want %d, %d", s.cursor, s.offset, tc.wantCursor, tc.wantOffset)
			}
		})
	}
}

func TestMoveWithNoMatches(t *testing.T) {
	t.Parallel()
	s := &selector{visible: 3}
	s.move(1)
	if s.cursor != 0 {
		t.Errorf("cursor = %d, want 0 with nothing to move over", s.cursor)
	}
}

func TestMeasure(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		size        Size
		wantVisible int
	}{
		{name: "a tall window shows the maximum", size: Size{Width: 80, Height: 40}, wantVisible: maxVisible},
		{name: "a short window shows fewer", size: Size{Width: 80, Height: 8}, wantVisible: 4},
		{name: "a tiny window still shows one", size: Size{Width: 80, Height: 2}, wantVisible: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &selector{items: mounts}
			s.measure(tc.size)
			if s.visible != tc.wantVisible {
				t.Errorf("visible = %d, want %d", s.visible, tc.wantVisible)
			}
		})
	}
}

func TestLabelColumn(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 60)
	tests := []struct {
		name  string
		items []Item
		cols  int
		want  int
	}{
		{name: "longest label", items: mounts, cols: 80, want: len("ssh_ca_management")},
		{name: "capped with details", items: []Item{{Label: long, Detail: "d"}}, cols: 80, want: 28},
		{name: "uncapped without details", items: []Item{{Label: long}}, cols: 80, want: 60},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := labelColumn(tc.items, tc.cols); got != tc.want {
				t.Errorf("labelColumn() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		item       Item
		labelWidth int
		budget     int
		want       string
	}{
		{name: "label alone", item: Item{Label: "admin"}, labelWidth: 8, budget: 40, want: "admin"},
		{name: "detail lined up", item: Item{Label: "admin", Detail: "default"}, labelWidth: 8, budget: 40,
			want: "admin     default"},
		{name: "detail clipped at its end", item: Item{Label: "a", Detail: "management hosts"}, labelWidth: 1,
			budget: 10, want: "a  mana..."},
		{name: "no room for the detail", item: Item{Label: "admin", Detail: "default"}, labelWidth: 5, budget: 6,
			want: "admin"},
		{name: "label clipped in the middle", item: Item{Label: "ssh_ca_management"}, labelWidth: 9, budget: 40,
			want: "ssh...ent"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := row(Palette{}, tc.item, "", tc.labelWidth, tc.budget); got != tc.want {
				t.Errorf("row() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHighlightRuns(t *testing.T) {
	t.Parallel()
	on := NewPalette(true)
	tests := []struct {
		name    string
		p       Palette
		text    string
		pattern string
		want    string
	}{
		{name: "prefix", p: on, text: "ssh_ca_deploy", pattern: "ssh", want: "\x1b[1mssh\x1b[0m_ca_deploy"},
		{name: "case ignored", p: on, text: "Admin", pattern: "ad", want: "\x1b[1mAd\x1b[0mmin"},
		{name: "subsequence in runs", p: on, text: "deploy", pattern: "dpy",
			want: "\x1b[1md\x1b[0me\x1b[1mp\x1b[0mlo\x1b[1my\x1b[0m"},
		{name: "not all of the pattern", p: on, text: "admin", pattern: "adz", want: "admin"},
		{name: "no pattern", p: on, text: "admin", pattern: "", want: "admin"},
		{name: "colour off", p: Palette{}, text: "admin", pattern: "ad", want: "admin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := highlightRuns(tc.p, tc.text, tc.pattern, func(s string) string { return s })
			if got != tc.want {
				t.Errorf("highlightRuns(%q, %q) = %q, want %q", tc.text, tc.pattern, got, tc.want)
			}
		})
	}
}

// TestRowWithColour checks the detail is dimmed around what matched in it,
// and that the escapes take no room: the detail starts in the same column
// either way.
func TestRowWithColour(t *testing.T) {
	t.Parallel()
	item := Item{Label: "admin", Detail: "default"}
	got := row(NewPalette(true), item, "def", 8, 40)
	want := "admin     \x1b[1mdef\x1b[0m\x1b[2mault\x1b[0m"
	if got != want {
		t.Errorf("row() = %q, want %q", got, want)
	}
	if plain := row(Palette{}, item, "def", 8, 40); plain != "admin     default" {
		t.Errorf("row() without colour = %q, want the same columns plain", plain)
	}
}

func TestPalette(t *testing.T) {
	t.Parallel()
	on, off := NewPalette(true), Palette{}
	if got := on.Dim("x"); got != "\x1b[2mx\x1b[0m" {
		t.Errorf("Dim() = %q, want it dimmed", got)
	}
	if got := on.Bold(""); got != "" {
		t.Errorf("Bold(\"\") = %q, want no escapes around nothing", got)
	}
	if got := off.Bold("x"); got != "x" {
		t.Errorf("Bold() with colour off = %q, want it plain", got)
	}
}

func TestLinesFitTheWidth(t *testing.T) {
	t.Parallel()
	s := &selector{title: "Select a CA from the list of every SSH CA this token can use", items: mounts}
	s.measure(Size{Width: 20, Height: 24})
	s.refilter()
	for _, line := range s.lines() {
		if width(line) > 20 {
			t.Errorf("line %q is %d columns, want at most 20", line, width(line))
		}
	}
}

func TestLinesSayNothingMatched(t *testing.T) {
	t.Parallel()
	s := &selector{title: "Select a CA", items: mounts, filter: []rune("zzz")}
	s.measure(Size{Width: 80, Height: 24})
	s.refilter()
	lines := s.lines()
	if !slices.Contains(lines, "  no match") {
		t.Errorf("lines = %q, want a no match line", lines)
	}
	if got := lines[len(lines)-1]; !strings.HasPrefix(got, "  0/3") {
		t.Errorf("status = %q, want the counts", got)
	}
}
