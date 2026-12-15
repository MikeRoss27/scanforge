package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/MikeRoss27/scanforge/internal/orchestrator"
)

func TestRunLineOnlyWithoutLiveStatusLine(t *testing.T) {
	tests := []struct {
		name      string
		volatile  bool
		verbosity Verbosity
		wantRun   bool
	}{
		{"live terminal relies on the status line", true, Normal, false},
		{"live terminal at -v keeps the lifecycle", true, Verbose, true},
		{"pipe or CI has no status line", false, Normal, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			r := newTestRenderer(t, &buf, func(o *Options) {
				o.Terminal = Terminal{Tty: tt.volatile, Volatile: tt.volatile, Width: DefaultWidth}
				o.Verbosity = tt.verbosity
				o.Spinner = SpinnerOff
			})
			r.Handle(orchestrator.ModuleStartEvent{Name: "nuclei"})
			r.finish()
			if got := strings.Contains(buf.String(), "[RUN] nuclei"); got != tt.wantRun {
				t.Errorf("[RUN] line shown = %v, want %v:\n%q", got, tt.wantRun, buf.String())
			}
			// Without a [RUN] line, the status line must still appear at once.
			if tt.volatile && !strings.Contains(buf.String(), "\r\x1b[2Knuclei") {
				t.Errorf("status line not drawn when the module started:\n%q", buf.String())
			}
		})
	}
}

func TestWarningWrapsInsteadOfTruncating(t *testing.T) {
	var buf bytes.Buffer
	r := newTestRenderer(t, &buf, func(o *Options) { o.Terminal.Width = 60 })
	r.Warn("techcve: no vulnintel cache found; CVE correlation uses the embedded dataset only (run `scanforge intel update`)")
	r.Info("this informational line is long enough that it has to be cut at the terminal edge")
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	out := buf.String()
	if !strings.Contains(out, "intel update`)") {
		t.Errorf("warning tail was lost:\n%s", out)
	}
	if !strings.HasPrefix(lines[1], strings.Repeat(" ", tagIndent)) {
		t.Errorf("warning continuation should align under the message column:\n%s", out)
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "[") || !strings.HasSuffix(last, "…") {
		t.Errorf("info lines should still truncate to one grep-able line: %q", last)
	}
}

func TestDryRunCommandsShortenRunDir(t *testing.T) {
	tests := []struct {
		name, dir, wantAssign string
	}{
		{"plain path", "runs/example.com/2026-11-28_18-11-12", "$ RUN=runs/example.com/2026-11-28_18-11-12"},
		{"path with spaces is quoted", "my runs/example.com/x", "$ RUN='my runs/example.com/x'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			r := newTestRenderer(t, &buf, func(o *Options) { o.DryRun = true })
			r.PrintHeader(RunHeader{Target: "example.com", Modules: 2, OutputDir: tt.dir})
			buf.Reset()
			r.Command("subfinder -d example.com -silent")
			r.Command("dnsx -l " + tt.dir + "/01_subdomains/subfinder.txt -silent")
			r.Command("httpx -l " + tt.dir + "/01_subdomains/dnsx.txt")
			out := buf.String()
			if strings.Count(out, "RUN=") != 1 || !strings.Contains(out, tt.wantAssign) {
				t.Errorf("want exactly one %q line:\n%s", tt.wantAssign, out)
			}
			if !strings.Contains(out, "$ dnsx -l $RUN/01_subdomains/subfinder.txt -silent") || strings.Contains(out, tt.dir+"/") {
				t.Errorf("run directory not shortened:\n%s", out)
			}
			if strings.Index(out, "RUN=") > strings.Index(out, "$RUN/") || strings.Index(out, "RUN=") < strings.Index(out, "subfinder") {
				t.Errorf("RUN= must come right before its first use:\n%s", out)
			}
		})
	}
}
