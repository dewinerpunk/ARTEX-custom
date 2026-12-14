package agent

import (
	"context"
	"sync/atomic"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Cadence guard: the engine-side version of two upstream rails that cannot be
// expressed as a skill — the anti-solo-grind dispatch counter and the per-class
// step cap. A skill can say "record as you go"; nothing in a prompt stops a model
// from running forty tool calls that write nothing, which is how a wave burns its
// budget and returns no verdict.
//
// The counter is consecutive *unproductive* tool calls: a call that is not one of
// the recording verbs. Any recorded result resets it. A worker's run is one intent,
// which is one class, so the same counter is the per-class step cap.
const (
	// CadenceWarnAt is where the guard interrupts once to ask for the evidence so far.
	CadenceWarnAt = 12
	// CadenceStopAt is where it refuses the next sweep and demands a verdict.
	CadenceStopAt = 25
)

// cadenceWarnMsg is handed back to the model instead of a tool result at CadenceWarnAt.
const cadenceWarnMsg = "[Cadence reminder] 12 tool calls in a row without recording anything. " +
	"Write what you have learned now with record_fact / record_coverage / report_finding " +
	"(or add_intent / prove_goal / TodoWrite when planning) before continuing — work that is " +
	"not written does not exist after compaction, for you or for the planner."

// cadenceStopMsg is handed back instead of a tool result at CadenceStopAt.
const cadenceStopMsg = "[Cadence stop] 25 consecutive tool calls with no recorded result — this route is " +
	"grinding without evidence. Stop sweeping. Do exactly one of these now, through a tool call: " +
	"(1) record the verdict you already have — record_coverage needs the technique and the control " +
	"request that ruled the class in or out, and a ruled_out without its control is not a verdict; " +
	"(2) report the confirmed defect with report_finding; or (3) change hypothesis class and say why. " +
	"Then finish the intent."

// CadenceProductive reports whether a tool call produces a recorded result — the
// verbs a worker or planner uses to write fact, coverage, finding, asset, intent or goal.
func CadenceProductive(name string) bool {
	switch name {
	case "record_fact", "record_coverage", "report_finding", "insert_assets",
		"add_intent", "prove_goal", "TodoWrite", "report_planning_wait",
		"kill_work", "update_goal":
		return true
	}
	return false
}

// cadenceHooks implements harness.HookRunner around an inner runner (which may be
// nil). The counters are pointers: the harness holds a copy of the struct, and the
// count must be shared across the copies.
type cadenceHooks struct {
	inner  harness.HookRunner
	streak *atomic.Int64
	warned *atomic.Bool
}

// CadenceHooks wraps hooks with the cadence guard. Nil is allowed and yields a
// guard with no inner runner.
func CadenceHooks(hooks harness.HookRunner) harness.HookRunner {
	return cadenceHooks{inner: hooks, streak: &atomic.Int64{}, warned: &atomic.Bool{}}
}

func (h cadenceHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if !CadenceProductive(name) {
		if s := h.streak.Load(); s >= CadenceStopAt {
			// Refuse this one call and give the streak back: the point is a
			// re-plan, not a dead run. The model gets the instruction as the result
			// of the call it just made.
			h.streak.Store(0)
			h.warned.Store(false)
			return true, cadenceStopMsg, nil
		} else if s >= CadenceWarnAt && h.warned.CompareAndSwap(false, true) {
			return true, cadenceWarnMsg, nil
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h cadenceHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if CadenceProductive(name) && !isErr {
		h.streak.Store(0)
		h.warned.Store(false)
	} else {
		h.streak.Add(1)
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h cadenceHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
