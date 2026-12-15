package console

import (
	"strings"
	"sync"
	"time"

	"github.com/MikeRoss27/scanforge/internal/orchestrator"
	"github.com/charmbracelet/x/ansi"
)

// activeModule is one module currently running, with the last progress
// update it published (zero values when the module does not emit metrics).
type activeModule struct {
	start time.Time

	// Last reported counter (Total > 0) and free-form message.
	current int
	total   int
	unit    string
	message string

	// First counter observation, the base of the ETA rate. The rate is
	// measured from the first update rather than the module start so a
	// slow warm-up (template loading, DNS) does not skew the estimate.
	firstAt      time.Time
	firstCurrent int
	updatedAt    time.Time
}

// progressTracker holds the state behind the volatile progress line: which
// modules are running, when they started and any real progress they exposed.
// It never invents numbers: the line only shows what modules report, plus an
// ETA extrapolated from the observed rate once there is enough signal.
type progressTracker struct {
	mu      sync.Mutex
	order   []string
	active  map[string]*activeModule
	spinner SpinnerStyle

	// expected is the number of modules the run selected (0 when unknown);
	// done counts modules that reached a final state (completed, failed or
	// skipped), so the line can show overall progress as done/expected.
	expected int
	done     int
}

func newProgressTracker(spinner SpinnerStyle) *progressTracker {
	return &progressTracker{
		active:  map[string]*activeModule{},
		spinner: spinner,
	}
}

// setExpected records how many modules the run will execute.
func (p *progressTracker) setExpected(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expected = n
}

func (p *progressTracker) start(name string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.active[name]; ok {
		return
	}
	p.active[name] = &activeModule{start: now}
	p.order = append(p.order, name)
}

// finish records a module's final state. Skipped modules never started, but
// they still count towards overall progress.
func (p *progressTracker) finish(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done++
	delete(p.active, name)
	for i, n := range p.order {
		if n == name {
			p.order = append(p.order[:i], p.order[i+1:]...)
			break
		}
	}
}

// update records a ModuleProgressEvent: a real count (current/total + unit),
// a plain message, or both, as published by the module itself.
func (p *progressTracker) update(e orchestrator.ModuleProgressEvent, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.active[e.Name]
	if !ok {
		return
	}
	m.message = singleLine(strings.TrimSpace(e.Message))
	m.updatedAt = now
	if e.Total <= 0 {
		m.current, m.total, m.unit = 0, 0, ""
		return
	}
	current := min(max(e.Current, 0), e.Total)
	if m.firstAt.IsZero() || m.total != e.Total || current < m.current {
		// New or restarted counter (another pass, another total): the old
		// rate no longer applies.
		m.firstAt, m.firstCurrent = now, current
	}
	m.current, m.total, m.unit = current, e.Total, strings.TrimSpace(e.Unit)
}

// running reports whether any module is still active.
func (p *progressTracker) running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active) > 0
}

// focusLocked picks the module the line details: the first running module
// that reports a real counter, else the longest-running one. Picking by
// start order keeps the focus stable between redraws instead of jumping.
func (p *progressTracker) focusLocked() string {
	for _, name := range p.order {
		if p.active[name].total > 0 {
			return name
		}
	}
	return p.order[0]
}

// view renders the status line, e.g.
//
//	◐ [0/32]  subfinder · ctlogs · gau   00:10
//	◐ [7/32]  nuclei ▕██░░░░░░░░▏ 24% 1240/5000 requests · ETA 06:40  │  katana · ffuf   02:13
//
// Overall progress (modules done/selected) leads, the running modules
// follow, and one timer (the oldest running module) closes the line. When a
// module reports a real counter it is detailed first and the others are
// listed after a divider; otherwise every running module is a peer. The
// line never invents numbers and stays within the width: the counter
// details are kept by priority (percent, counts, message, ETA, bar) and the
// other names collapse into "+N".
func (p *progressTracker) view(now time.Time, width int, th theme) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.active) == 0 {
		return ""
	}

	prefix := p.spinner.styledFrame(now, th)
	avail := max(10, width-1)
	if p.spinner == SpinnerForge && width >= 50 {
		prefix = ""
		// The renderer draws the forge sprite left of this text.
		avail = max(10, width-forgeWidth-3)
	}

	tail := "   " + th.Dim(formatElapsed(now.Sub(p.active[p.order[0]].start)))
	b := lineBuilder{avail: avail - ansi.StringWidth(tail)}
	b.mandatory(prefix)
	if p.expected > 0 {
		b.mandatory(th.Subtle("["+itoa(min(p.done, p.expected))+"/"+itoa(p.expected)+"]") + "  ")
	}

	focus := p.focusLocked()
	others := make([]string, 0, len(p.order)-1)
	for _, name := range p.order {
		if name != focus {
			others = append(others, name)
		}
	}
	if m := p.active[focus]; m.total > 0 {
		lead := "  " + th.Dim("│") + "  "
		p.counterBlockLocked(&b, focus, m, now, th, reserveFor(lead, others))
		appendNames(&b, others, lead, lead, th)
	} else {
		b.mandatory(focus)
		if m.message != "" {
			b.optional(" " + th.Dim(m.message))
		}
		appendNames(&b, others, th.Dim(" · "), " ", th)
	}
	b.avail = avail
	b.mandatory(tail)
	return ansi.Truncate(b.String(), avail, "…")
}

// reserveFor is the width kept free for the shortest form of the other
// running modules ("  │  +3"), so counter details never push them out.
func reserveFor(lead string, others []string) int {
	if len(others) == 0 {
		return 0
	}
	return ansi.StringWidth(lead + "+" + itoa(len(others)))
}

// counterBlockLocked renders the focus module with its real counter:
// "nuclei ▕██░░░░░░░░▏ 24% 1240/5000 requests · 1 matched · ETA 06:40".
// The name and percentage always show; the other parts are added by
// priority while they fit (the module's own message, such as matches or
// rate, says more than the bar), then printed in reading order.
func (p *progressTracker) counterBlockLocked(b *lineBuilder, name string, m *activeModule, now time.Time, th theme, reserve int) {
	percent := m.current * 100 / m.total
	pct := itoa(percent) + "%"
	room := b.avail - b.used - reserve - ansi.StringWidth(name+" "+pct)

	counts := " " + itoa(m.current) + "/" + itoa(m.total) + unitSuffix(m.unit)
	eta := ""
	if d := m.eta(now); d > 0 {
		eta = th.Dim(" · ") + "ETA " + formatElapsed(d)
	}
	bar := progressBar(percent, th) + " "
	// We print our own percentage, so drop the module's copy to avoid
	// "34% · 34%".
	message := ""
	if msg := stripPercents(m.message); msg != "" {
		message = th.Dim(" · ") + msg
	}
	keep := map[*string]bool{}
	for _, part := range []*string{&counts, &message, &eta, &bar} {
		if w := ansi.StringWidth(*part); *part != "" && w <= room {
			keep[part], room = true, room-w
		}
	}
	use := func(part *string) string {
		if keep[part] {
			return *part
		}
		return ""
	}
	b.mandatory(name + " " + use(&bar) + pct + use(&counts) + use(&message) + use(&eta))
}

// appendNames lists the other running modules after lead, dropping names
// from the end into a "+N" count when the full list does not fit; a fully
// collapsed list ("+3") follows collapsedLead instead.
func appendNames(b *lineBuilder, names []string, lead, collapsedLead string, th theme) {
	if len(names) == 0 {
		return
	}
	for shown := len(names); shown > 0; shown-- {
		text := lead + strings.Join(names[:shown], th.Dim(" · "))
		if shown < len(names) {
			text += th.Dim(" +" + itoa(len(names)-shown))
		}
		if b.optional(text) {
			return
		}
	}
	b.optional(collapsedLead + th.Dim("+"+itoa(len(names))))
}

// eta extrapolates the remaining time from the rate observed since the first
// counter update. It returns 0 (no ETA shown) until there is enough signal:
// a few seconds of history and actual movement.
func (m *activeModule) eta(now time.Time) time.Duration {
	if m.total <= 0 || m.current >= m.total || m.firstAt.IsZero() {
		return 0
	}
	window := now.Sub(m.firstAt)
	done := m.current - m.firstCurrent
	if window < 5*time.Second || done <= 0 {
		return 0
	}
	remaining := time.Duration(float64(window) * float64(m.total-m.current) / float64(done))
	return remaining.Round(time.Second)
}

// lineBuilder assembles the volatile line within a width budget. Mandatory
// parts are always appended (the final Truncate bounds them); optional parts
// are appended only when they still fit.
type lineBuilder struct {
	strings.Builder
	avail int
	used  int
}

func (b *lineBuilder) mandatory(s string) {
	b.WriteString(s)
	b.used += ansi.StringWidth(s)
}

func (b *lineBuilder) optional(s string) bool {
	if !b.fits(s) {
		return false
	}
	b.mandatory(s)
	return true
}

// fits reports whether s can still be appended within the budget.
func (b *lineBuilder) fits(s string) bool {
	return b.used+ansi.StringWidth(s) <= b.avail
}

// progressBarCells is the width of the bar interior, kept small so the bar
// complements the counters instead of crowding them out.
const progressBarCells = 10

// progressBar renders a compact bar such as "▕████░░░░░░▏". Only the filled
// part is colored, so a colorless theme yields plain glyphs.
func progressBar(percent int, th theme) string {
	percent = min(max(percent, 0), 100)
	filled := percent * progressBarCells / 100
	return "▕" + th.Accent(strings.Repeat("█", filled)) +
		th.Dim(strings.Repeat("░", progressBarCells-filled)) + "▏"
}

// stripPercents removes standalone percentage tokens ("34%", "45.2%") from a
// " · "-separated progress message, dropping segments left empty.
func stripPercents(message string) string {
	if message == "" {
		return ""
	}
	var segments []string
	for _, segment := range strings.Split(message, "·") {
		var words []string
		for _, word := range strings.Fields(segment) {
			if !isPercent(word) {
				words = append(words, word)
			}
		}
		if len(words) > 0 {
			segments = append(segments, strings.Join(words, " "))
		}
	}
	return strings.Join(segments, " · ")
}

func isPercent(word string) bool {
	digits := strings.TrimSuffix(word, "%")
	if digits == word || digits == "" {
		return false
	}
	for _, r := range digits {
		if (r < '0' || r > '9') && r != '.' && r != ',' {
			return false
		}
	}
	return true
}

func unitSuffix(unit string) string {
	if unit == "" {
		return ""
	}
	return " " + unit
}

// formatElapsed renders the volatile line timer as mm:ss (h:mm:ss beyond an
// hour) without fractions, since it refreshes every tick anyway.
func formatElapsed(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	seconds := int(d.Seconds())
	mm := seconds / 60
	ss := seconds % 60
	if mm >= 60 {
		return itoa(mm/60) + ":" + twoDigits(mm%60) + ":" + twoDigits(ss)
	}
	return twoDigits(mm) + ":" + twoDigits(ss)
}

func twoDigits(n int) string {
	if n < 10 {
		return "0" + itoa(n)
	}
	return itoa(n)
}
