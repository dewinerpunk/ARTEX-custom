package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCadenceWarnsOnceThenAllows(t *testing.T) {
	h := CadenceHooks(nil)
	ctx := context.Background()
	for i := 0; i < CadenceWarnAt; i++ {
		h.PostToolUse(ctx, "Bash", nil, nil, false)
	}
	block, msg, _ := h.PreToolUse(ctx, "Bash", nil)
	if !block || !strings.Contains(msg, "Cadence reminder") {
		t.Fatalf("want the warning to block once, got block=%v msg=%q", block, msg)
	}
	if block, _, _ := h.PreToolUse(ctx, "Bash", nil); block {
		t.Fatal("the warning must fire once, not block the retry")
	}
}

func TestCadenceStopsAndResets(t *testing.T) {
	h := CadenceHooks(nil)
	ctx := context.Background()
	for i := 0; i < CadenceStopAt; i++ {
		h.PostToolUse(ctx, "Bash", nil, nil, false)
	}
	block, msg, _ := h.PreToolUse(ctx, "Bash", nil)
	if !block || !strings.Contains(msg, "Cadence stop") {
		t.Fatalf("want the stop to refuse the call, got block=%v msg=%q", block, msg)
	}
	if block, _, _ := h.PreToolUse(ctx, "Bash", nil); block {
		t.Fatal("after the refusal the streak resets; the next call must pass")
	}
}

func TestCadenceResetsOnRecordedResult(t *testing.T) {
	h := CadenceHooks(nil)
	ctx := context.Background()
	for i := 0; i < CadenceStopAt; i++ {
		h.PostToolUse(ctx, "Bash", nil, nil, false)
	}
	h.PostToolUse(ctx, "record_fact", nil, nil, false)
	if block, msg, _ := h.PreToolUse(ctx, "Bash", nil); block {
		t.Fatalf("a recorded fact resets the streak; got block with %q", msg)
	}
}

func TestCadenceFailedRecordDoesNotReset(t *testing.T) {
	h := CadenceHooks(nil)
	ctx := context.Background()
	for i := 0; i < CadenceStopAt; i++ {
		h.PostToolUse(ctx, "Bash", nil, nil, false)
	}
	h.PostToolUse(ctx, "record_coverage", nil, nil, true) // the call errored
	if block, _, _ := h.PreToolUse(ctx, "Bash", nil); !block {
		t.Fatal("a failed record is not a record; the stop must still fire")
	}
}

func TestCadenceInnerIsForwarded(t *testing.T) {
	inner := &countingHooks{}
	h := CadenceHooks(inner)
	ctx := context.Background()
	h.PreToolUse(ctx, "Bash", nil)
	h.PostToolUse(ctx, "Bash", nil, nil, false)
	h.Stop(ctx, nil)
	if inner.pre != 1 || inner.post != 1 || inner.stop != 1 {
		t.Fatalf("inner not forwarded: pre=%d post=%d stop=%d", inner.pre, inner.post, inner.stop)
	}
}

func TestCadenceProductiveVocab(t *testing.T) {
	for _, n := range []string{"record_fact", "record_coverage", "report_finding", "insert_assets", "add_intent", "prove_goal"} {
		if !CadenceProductive(n) {
			t.Errorf("%s must count as productive", n)
		}
	}
	for _, n := range []string{"Bash", "curl", "Read", "Grep", "skill", "Skill"} {
		if CadenceProductive(n) {
			t.Errorf("%s must not count as productive", n)
		}
	}
}

type countingHooks struct {
	pre, post, stop int
}

func (c *countingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	c.pre++
	return false, "", nil
}
func (c *countingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) { c.post++ }
func (c *countingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	c.stop++
	return false, nil, ""
}
