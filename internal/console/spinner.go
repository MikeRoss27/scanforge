package console

import (
	"os"
	"strings"
	"time"
)

// SpinnerStyle selects the animation drawn at the start of the volatile
// progress line. The line only exists on interactive terminals, so these
// styles never reach pipes, CI logs or report files.
type SpinnerStyle int

const (
	// SpinnerForge uses the generated hammer/anvil sprite (opt-in via
	// SCANFORGE_SPINNER=forge); narrow terminals use dots.
	SpinnerForge SpinnerStyle = iota
	// SpinnerDots is the classic quarter-circle spinner (SCANFORGE_SPINNER=dots).
	SpinnerDots
	// SpinnerOff hides the animation entirely.
	SpinnerOff
	// SpinnerComet is the default: an ember comet sweeping a short track
	// back and forth, like a scanner beam.
	SpinnerComet
)

// SpinnerChomp remains a source-compatible alias; the old animation is gone.
const SpinnerChomp = SpinnerForge

// dotFrames is the classic quarter-circle rotation.
var dotFrames = []string{"◐", "◓", "◑", "◒"}

// spinnerInterval is one animation tick. The volatile line redraws on the
// same cadence, so frames advance smoothly without extra timers.
const spinnerInterval = 100 * time.Millisecond

// cometTrack is the number of cells the comet sweeps; one full back-and-forth
// takes 2*(cometTrack-1) ticks.
const cometTrack = 6

// Comet intensity levels, from the empty track to the head.
const (
	cometTrackLevel = iota
	cometTailLevel
	cometBodyLevel
	cometHeadLevel
)

// cometColors fade from a hot head to dark embers on a barely visible track.
// Without colors the glyphs alone still draw the comet: "━" on "─".
var cometColors = [...]color{
	cometTrackLevel: {"38;2;58;54;64", "38;5;237"},
	cometTailLevel:  {"38;2;150;98;48", "38;5;130"},
	cometBodyLevel:  colAccent,
	cometHeadLevel:  {"38;2;255;214;140", "38;5;222"},
}

// cometLevels returns the intensity of every track cell at now: the head
// bounces between both ends and its two-cell trail follows behind it. On
// the frame where the head reaches a wall it is still arriving, so the
// trail stays on the side it came from instead of vanishing.
func cometLevels(now time.Time) [cometTrack]int {
	period := 2 * (cometTrack - 1)
	step := int(now.UnixNano()/int64(spinnerInterval)) % period
	head, dir := step, 1
	if step >= cometTrack {
		head, dir = period-step, -1
	}
	if step == 0 {
		dir = -1 // arriving at the left wall from the right
	}
	var levels [cometTrack]int
	levels[head] = cometHeadLevel
	for i, level := range []int{cometBodyLevel, cometTailLevel} {
		if cell := head - dir*(i+1); cell >= 0 && cell < cometTrack {
			levels[cell] = level
		}
	}
	return levels
}

func cometGlyph(level int) string {
	if level == cometTrackLevel {
		return "─"
	}
	return "━"
}

// frame returns the single-row prefix, including its separating space.
// The generated forge sprite is rendered separately alongside the status.
func (s SpinnerStyle) frame(now time.Time) string {
	tick := int(now.UnixNano() / int64(spinnerInterval))
	switch s {
	case SpinnerOff:
		return ""
	case SpinnerComet:
		var b strings.Builder
		for _, level := range cometLevels(now) {
			b.WriteString(cometGlyph(level))
		}
		return b.String() + " "
	default:
		return dotFrames[tick%len(dotFrames)] + " "
	}
}

// styledFrame colors the prefix: the comet cell by cell along its fade,
// the dots in ember amber.
func (s SpinnerStyle) styledFrame(now time.Time, th theme) string {
	frame := s.frame(now)
	if frame == "" || !th.enabled {
		return frame
	}
	if s == SpinnerComet {
		var b strings.Builder
		for _, level := range cometLevels(now) {
			b.WriteString(th.paint(cometColors[level], "", cometGlyph(level)))
		}
		return b.String() + " "
	}
	return th.Accent(strings.TrimSuffix(frame, " ")) + " "
}

// ResolveSpinner resolves SCANFORGE_SPINNER:
// "off"/"none"/"0"/"false" hides the animation, "dots"/"classic" selects the
// quarter-circle spinner, "forge" (and its legacy names) opts into the
// multi-row hammer/anvil sprite, and an unset or unknown value keeps the
// default comet. The sprite is opt-in because redrawing six rows several
// times a second makes the scrollback jump on terminals without synchronized
// updates.
func ResolveSpinner() SpinnerStyle {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SCANFORGE_SPINNER"))) {
	case "off", "none", "0", "false", "no":
		return SpinnerOff
	case "dots", "classic", "spinner", "braille":
		return SpinnerDots
	case "forge", "smith", "anvil", "chomp", "muncher", "pacman", "fun":
		return SpinnerForge
	default:
		return SpinnerComet
	}
}
