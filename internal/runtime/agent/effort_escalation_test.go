package agent

import (
	"slices"
	"strings"
	"testing"

	"reasonix/internal/contract/event"
	"reasonix/internal/contract/tool"
	"reasonix/internal/safety/evidence"
	"reasonix/internal/state/sessionstore"
)

func edited() evidence.Receipt {
	return evidence.Receipt{ToolName: "edit_file", Success: true, Write: true, Mutation: true}
}

func checked(verdict string) evidence.Receipt {
	return evidence.Receipt{ToolName: "bash", Command: "go test ./...", Success: verdict == evidence.VerificationPassed, Verification: verdict}
}

func ran(command string, exit int) evidence.Receipt {
	return evidence.Receipt{ToolName: "bash", Command: command, Success: exit == 0, ExitCode: &exit, Verification: evidence.VerificationNotVerification}
}

func TestEffortRisesOnceWhenChangesKeepFailingTheirCheck(t *testing.T) {
	const failed, passed = evidence.VerificationFailed, evidence.VerificationPassed
	cases := []struct {
		name   string
		rounds [][]evidence.Receipt
		idle   int
		want   string
	}{
		{"two failed changes", [][]evidence.Receipt{{edited()}, {checked(failed)}, {edited(), checked(failed)}}, 0, "max"},
		{"one failed change", [][]evidence.Receipt{{edited()}, {checked(failed)}}, 0, ""},
		{"the same check re-run without a change", [][]evidence.Receipt{{edited(), checked(failed)}, {checked(failed)}, {checked(failed)}}, 0, ""},
		{"failures before any change", [][]evidence.Receipt{{checked(failed)}, {checked(failed)}, {checked(failed)}}, 0, ""},
		{"a pass between failures", [][]evidence.Receipt{{edited(), checked(failed)}, {edited(), checked(passed)}, {edited(), checked(failed)}}, 0, ""},
		{"a check the host cannot read", [][]evidence.Receipt{{edited(), checked(evidence.VerificationInconclusive)}, {edited(), checked(evidence.VerificationInconclusive)}}, 0, ""},
		{"a project's own runner", [][]evidence.Receipt{{edited(), ran("tests/run.py a", 1)}, {edited(), ran("tests/run.py a", 1)}}, 0, "max"},
		{"different commands exiting non-zero", [][]evidence.Receipt{{edited(), ran("grep x a", 1)}, {edited(), ran("grep y a", 1)}, {edited(), ran("ls z", 2)}}, 0, ""},
		{"a project's own runner that passed between", [][]evidence.Receipt{{edited(), ran("tests/run.py a", 1)}, {edited(), ran("tests/run.py a", 0)}, {edited(), ran("tests/run.py a", 1)}}, 0, ""},
		{"rounds without progress", [][]evidence.Receipt{{}}, escalateAfterIdleRounds, "max"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, notices := escalatingAgent([]string{"low", "high", "max"}, "max")
			playRounds(a, tc.rounds, tc.idle)
			if got := a.requestEffortNow(); got != tc.want {
				t.Fatalf("effort = %q, want %q", got, tc.want)
			}
			if raised := len(*notices) == 1; raised != (tc.want != "") {
				t.Fatalf("notices = %v", *notices)
			}
		})
	}
}

func TestEffortStaysRaisedAndIsSaidOnce(t *testing.T) {
	a, notices := escalatingAgent([]string{"low", "high", "max"}, "max")
	bad := []evidence.Receipt{edited(), checked(evidence.VerificationFailed)}
	good := []evidence.Receipt{edited(), checked(evidence.VerificationPassed)}
	playRounds(a, [][]evidence.Receipt{bad, bad, good, bad, bad}, 0)
	if got := a.requestEffortNow(); got != "max" {
		t.Fatalf("effort = %q, want max to hold through a pass", got)
	}
	if len(*notices) != 1 || !strings.Contains((*notices)[0], "max") {
		t.Fatalf("notices = %v, want one naming max", *notices)
	}
	a.turn = turnRuntime{}
	if got := a.requestEffortNow(); got != "" {
		t.Fatalf("the next turn starts at %q, want the built effort", got)
	}
}

func TestEffortIsNotRaisedOverTheUserOrTheProvider(t *testing.T) {
	bad := []evidence.Receipt{edited(), checked(evidence.VerificationFailed)}
	rounds := [][]evidence.Receipt{bad, bad, bad}

	a, _ := escalatingAgent([]string{"low", "high", "max"}, "max")
	a.SetRequestEffort("low")
	playRounds(a, rounds, 0)
	if got := a.requestEffortNow(); got != "low" {
		t.Fatalf("a chosen level became %q", got)
	}
	a, _ = escalatingAgent([]string{"low", "high"}, "max")
	playRounds(a, rounds, 0)
	if got := a.requestEffortNow(); got != "" {
		t.Fatalf("raised to %q, which the provider does not list", got)
	}
	a, _ = escalatingAgent([]string{"low", "max"}, "")
	playRounds(a, rounds, 0)
	if got := a.requestEffortNow(); got != "" {
		t.Fatalf("raised to %q while switched off", got)
	}
}

func escalatingAgent(levels []string, target string) (*Agent, *[]string) {
	notices := &[]string{}
	sink := event.FuncSink(func(e event.Event) {
		if e.Kind == event.Notice {
			*notices = append(*notices, e.Text)
		}
	})
	a := New(&effortProbe{levels: slices.Clone(levels)}, tool.NewRegistry(), sessionstore.NewSession("sys"), Options{EscalatedEffort: target}, sink)
	a.task.ledger = evidence.NewLedger()
	return a, notices
}

func playRounds(a *Agent, rounds [][]evidence.Receipt, idle int) {
	a.turn.watch.idle = idle
	for _, round := range rounds {
		mark := a.markProgressRound()
		for _, r := range round {
			a.task.ledger.Record(r)
		}
		a.settleEffortEscalation(&a.turn, mark)
	}
}
