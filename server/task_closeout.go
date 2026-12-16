package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Closeout is the end-of-task operator summary: what was confirmed, how strongly
// it was proven, and what is still owed. It is pure Go over the findings table —
// no LLM call — so it runs on every settle path, including a budget-exhausted one
// where a final planner round is deliberately skipped.
//
// The point is the last line of the goal: an enterprise runs this to find the
// exploitable chains and patch them. A task that ends without saying which
// findings are verified and which still lack a fix is not done, however the
// planner judged the goals.
type Closeout struct {
	Total      int
	Verified   int
	Unverified int
	Blocked    int
	BySeverity map[string]int
	// MissingRemediation counts confirmed findings whose fix advice was never
	// written: the report cannot tell the operator how to patch them.
	MissingRemediation int
	// Unbound counts findings with no bound traffic evidence, so they cannot
	// prove a goal and cannot be re-verified later.
	Unbound int
}

// CloseoutSummary renders the operator-facing summary. An empty task says so
// explicitly rather than printing an empty list.
func (c Closeout) CloseoutSummary() string {
	if c.Total == 0 {
		return "Closeout: no findings were recorded this task."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Closeout: %d finding(s) — %d verified, %d unverified, %d blocked",
		c.Total, c.Verified, c.Unverified, c.Blocked)
	if c.BySeverity != nil {
		var parts []string
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			if n := c.BySeverity[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, sev))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
		}
	}
	b.WriteString(".")
	var owed []string
	if c.MissingRemediation > 0 {
		owed = append(owed, fmt.Sprintf("%d without remediation advice", c.MissingRemediation))
	}
	if c.Unbound > 0 {
		owed = append(owed, fmt.Sprintf("%d without bound traffic evidence", c.Unbound))
	}
	if len(owed) > 0 {
		fmt.Fprintf(&b, " Still owed: %s.", strings.Join(owed, "; "))
	}
	return b.String()
}

// TaskCloseout reads the task's findings and reduces them to the closeout counts.
// A database failure returns an error: the summary is a claim about the task, and
// an unreadable table must not be rendered as "no findings".
func TaskCloseout(pg *db.DB, taskID int64) (Closeout, error) {
	c := Closeout{BySeverity: map[string]int{}}
	if taskID <= 0 || pg == nil {
		return c, nil
	}
	rows, err := pg.Query(`
SELECT COALESCE(NULLIF(severity,''),'unknown'),
       COALESCE(verification_status,'unverified'),
       COALESCE(remediation,'') = '',
       NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id)
FROM findings f WHERE task_id=$1`, taskID)
	if err != nil {
		return c, err
	}
	for rows.Next() {
		var sev, verif string
		var noRemediation, unbound bool
		if err := rows.Scan(&sev, &verif, &noRemediation, &unbound); err != nil {
			return c, err
		}
		c.Total++
		c.BySeverity[sev]++
		switch verif {
		case "verified":
			c.Verified++
		case "blocked":
			c.Blocked++
		default:
			c.Unverified++
		}
		if noRemediation {
			c.MissingRemediation++
		}
		if unbound {
			c.Unbound++
		}
	}
	return c, rows.Err()
}

// emitCloseout records the operator summary as a system activity on the task. It
// never fails the settle: a closeout that cannot be read is logged, not fatal, and
// the task still reaches its terminal state.
//
// The counts ride along as structured metadata, not only as prose: the transcript
// renders the sentence, and a panel can read the numbers without re-parsing text
// that is written for humans and may be reworded.
func (e *Engine) emitCloseout(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	c, err := TaskCloseout(e.m.pg, taskID)
	if err != nil {
		log.Printf("[closeout] task %s: findings unreadable, no summary emitted: %v", t.ID, err)
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"closeout": map[string]any{
			"total":                c.Total,
			"verified":             c.Verified,
			"unverified":           c.Unverified,
			"blocked":              c.Blocked,
			"by_severity":          c.BySeverity,
			"missing_remediation":  c.MissingRemediation,
			"unbound_evidence":     c.Unbound,
		},
	})
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: c.CloseoutSummary(), Metadata: meta})
}
