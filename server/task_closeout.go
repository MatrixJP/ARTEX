package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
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
			"total":               c.Total,
			"verified":            c.Verified,
			"unverified":          c.Unverified,
			"blocked":             c.Blocked,
			"by_severity":         c.BySeverity,
			"missing_remediation": c.MissingRemediation,
			"unbound_evidence":    c.Unbound,
		},
	})
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: c.CloseoutSummary(), Metadata: meta})
}

// taskCloseout serves the end-of-task tally on demand. The settle path emits it
// once as an activity, but the overview reads it live: a finding's remediation can
// be written after the task settled, and the numbers must not go stale behind a
// one-shot log line.
func (s *Server) taskCloseout(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	c, err := TaskCloseout(s.m.PG(), id)
	if err != nil {
		log.Printf("[closeout] task %d: findings unreadable: %v", id, err)
		writeErr(w, 500, "closeout unavailable: could not read findings, retry")
		return
	}
	owed, err := closeoutOwedFindings(s.m.PG(), id)
	if err != nil {
		// The counts stand on their own; a failed id lookup only costs the links.
		log.Printf("[closeout] task %d: owed finding ids unreadable: %v", id, err)
		owed = []closeoutOwedFinding{}
	}
	writeJSON(w, 200, map[string]any{
		"summary":             c.CloseoutSummary(),
		"total":               c.Total,
		"verified":            c.Verified,
		"unverified":          c.Unverified,
		"blocked":             c.Blocked,
		"by_severity":         c.BySeverity,
		"missing_remediation": c.MissingRemediation,
		"unbound_evidence":    c.Unbound,
		"owed":                owed,
	})
}

// closeoutOwedFinding is one finding the closeout still owes work on, with the
// reason so the UI can link straight to it.
type closeoutOwedFinding struct {
	ID            string `json:"id"`      // standalone findings-table id
	Summary       string `json:"summary"` // truncated, for the row label
	Severity      string `json:"severity"`
	NoRemediation bool   `json:"no_remediation"`
	Unbound       bool   `json:"unbound"`
}

// closeoutOwedFindings lists the findings missing remediation advice or bound
// traffic evidence, worst severity first.
func closeoutOwedFindings(pg *db.DB, taskID int64) ([]closeoutOwedFinding, error) {
	if taskID <= 0 || pg == nil {
		return nil, nil
	}
	rows, err := pg.Query(`
SELECT id, COALESCE(NULLIF(name,''), NULLIF(vulnclass,''), summary), COALESCE(severity,''),
       COALESCE(remediation,'') = '',
       NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)
FROM findings
WHERE task_id=$1 AND (COALESCE(remediation,'') = ''
   OR NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=findings.id))
ORDER BY CASE COALESCE(severity,'low') WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []closeoutOwedFinding{}
	for rows.Next() {
		var f closeoutOwedFinding
		var id int64
		if err := rows.Scan(&id, &f.Summary, &f.Severity, &f.NoRemediation, &f.Unbound); err != nil {
			return nil, err
		}
		f.ID = i64s(id)
		f.Summary = closeoutTruncate(f.Summary, 120)
		out = append(out, f)
	}
	return out, rows.Err()
}

// closeoutTruncate clips a row label to n runes with an ellipsis. Rune-based so a
// multibyte summary never splits mid-character.
func closeoutTruncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
