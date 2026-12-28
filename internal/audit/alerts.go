package audit

import (
	"fmt"
	"time"
)

// Rules are the thresholds for Alerts. Plain rules, not a model: every alert
// says exactly why it fired, and security teams can tune them.
type Rules struct {
	FailBurst   int           // this many failures by one person within Window
	UnlockBurst int           // this many files opened by one person within Window
	Window      time.Duration // sliding window for both bursts
	WorkStart   int           // working hours [WorkStart, WorkEnd) in Location
	WorkEnd     int
	Location    *time.Location
}

// DefaultRules: 5 failures or 100 opened files in 10 minutes; 08:00-20:00.
func DefaultRules() Rules {
	return Rules{FailBurst: 5, UnlockBurst: 100, Window: 10 * time.Minute, WorkStart: 8, WorkEnd: 20, Location: time.Local}
}

// Alert is one suspicious pattern.
type Alert struct {
	Severity string `json:"severity"` // "high" or "medium"
	Rule     string `json:"rule"`
	Time     string `json:"time"`
	Who      string `json:"who"` // user@host
	Remote   string `json:"remote,omitempty"`
	What     string `json:"what"`
}

// accessActions change who can read what, or open files.
var accessActions = map[string]bool{"unlock": true, "share": true, "revoke": true, "protect-key": true}

// Alerts checks events (sorted by time) against the rules.
func Alerts(events []Event, r Rules) []Alert {
	var out []Alert
	type window struct {
		times []time.Time
		quiet time.Time // after an alert: no more for this person until then
	}
	fails, opens := map[string]*window{}, map[string]*window{}
	oddSeen := map[string]bool{}
	burst := func(m map[string]*window, who string, t time.Time, limit int) bool {
		w := m[who]
		if w == nil {
			w = &window{}
			m[who] = w
		}
		if t.Before(w.quiet) {
			return false // a flood of attempts is one alert, not thousands
		}
		w.times = append(w.times, t)
		for len(w.times) > 0 && t.Sub(w.times[0]) > r.Window {
			w.times = w.times[1:]
		}
		if len(w.times) >= limit {
			w.times, w.quiet = nil, t.Add(r.Window)
			return true
		}
		return false
	}
	for _, e := range events {
		t, err := time.Parse(time.RFC3339Nano, e.Time)
		if err != nil {
			continue
		}
		who := e.User + "@" + e.Host
		add := func(sev, rule, what string) {
			out = append(out, Alert{sev, rule, e.Time, who, e.Remote, what})
		}
		if e.Result == Fail {
			if e.Action == "verify" {
				add("high", "verification-failed", "a document or proof failed verification: "+e.Target+" ("+e.Detail+")")
			}
			if burst(fails, who, t, r.FailBurst) {
				add("high", "repeated-failures", fmt.Sprintf("%d or more failures within %v (wrong passphrase or PIN, files not shared with this key?); last: %s %s",
					r.FailBurst, r.Window, e.Action, e.Detail))
			}
		}
		if e.Action == "unlock-file" && e.Result == OK && burst(opens, who, t, r.UnlockBurst) {
			add("high", "mass-unlock", fmt.Sprintf("%d or more locked files opened within %v (possible data theft)", r.UnlockBurst, r.Window))
		}
		if accessActions[e.Action] {
			lt := t.In(r.Location)
			if h := lt.Hour(); h < r.WorkStart || h >= r.WorkEnd {
				key := who + lt.Format("2006-01-02") + e.Action
				if !oddSeen[key] {
					oddSeen[key] = true
					add("medium", "outside-working-hours", fmt.Sprintf("%s at %s local time", e.Action, lt.Format("15:04")))
				}
			}
		}
	}
	return out
}
