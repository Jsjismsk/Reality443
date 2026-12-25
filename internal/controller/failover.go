package controller

import (
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// FailoverState tracks runtime switching state for one HK IX relay line.
type FailoverState struct {
	LineID           string
	PrimaryID        string
	PrimaryCountry   string
	ActiveID         string // "reject" when all valid backups are down (NEVER "direct"!)
	BackupIDs        []string
	Policy           protocol.FailoverPolicy
	FailStreak       int
	RecoverStreak    int
	LastSwitchAt     time.Time
	Status           string // healthy, failover, down
}

// FailoverDecision describes the outcome of evaluating one probe result against a line.
type FailoverDecision struct {
	Changed   bool
	OldTarget string
	NewTarget string
	Status    string
	Reason    string
}

// EvaluateFailover applies the R4 v2.0 automatic failover policy:
//   - Switch only after FailThreshold consecutive failures (default 3)
//   - Fail back only after RecoverThreshold consecutive successes (default 5)
//   - Respect CooldownSeconds to prevent flapping
//   - Respect AllowCrossCountry (default false)
//   - If all eligible backups are down, switch to "reject" (blackhole) — NEVER direct egress!
func EvaluateFailover(st *FailoverState, primaryHealthy bool, targetHealthy map[string]bool, countryOf map[string]string, now time.Time) FailoverDecision {
	if st.Policy.FailThreshold <= 0 {
		st.Policy.FailThreshold = 3
	}
	if st.Policy.RecoverThreshold <= 0 {
		st.Policy.RecoverThreshold = 5
	}
	if st.Policy.CooldownSeconds < 0 {
		st.Policy.CooldownSeconds = 180
	}
	old := st.ActiveID
	if !st.Policy.Enabled {
		return FailoverDecision{OldTarget: old, NewTarget: old, Status: st.Status}
	}

	cooldownElapsed := st.LastSwitchAt.IsZero() || now.Sub(st.LastSwitchAt) >= time.Duration(st.Policy.CooldownSeconds)*time.Second

	if st.ActiveID == st.PrimaryID {
		if primaryHealthy {
			st.FailStreak = 0
			st.Status = "healthy"
			return FailoverDecision{OldTarget: old, NewTarget: old, Status: "healthy"}
		}
		st.FailStreak++
		st.RecoverStreak = 0
		if st.FailStreak < st.Policy.FailThreshold || !cooldownElapsed {
			return FailoverDecision{OldTarget: old, NewTarget: old, Status: st.Status}
		}
		// Pick first healthy eligible backup.
		next := pickBackup(st, targetHealthy, countryOf)
		st.ActiveID = next
		st.LastSwitchAt = now
		st.FailStreak = 0
		st.RecoverStreak = 0
		if next == "reject" {
			st.Status = "down"
			return FailoverDecision{Changed: true, OldTarget: old, NewTarget: "reject", Status: "down", Reason: "All eligible backups failed; failing closed to REJECT"}
		}
		st.Status = "failover"
		return FailoverDecision{Changed: true, OldTarget: old, NewTarget: next, Status: "failover", Reason: "Primary failed threshold reached; switched to backup"}
	}

	// Currently on a backup or "reject".
	if primaryHealthy {
		st.RecoverStreak++
		st.FailStreak = 0
		if st.Policy.AutoFailback && st.RecoverStreak >= st.Policy.RecoverThreshold && cooldownElapsed {
			st.ActiveID = st.PrimaryID
			st.LastSwitchAt = now
			st.RecoverStreak = 0
			st.FailStreak = 0
			st.Status = "healthy"
			return FailoverDecision{Changed: true, OldTarget: old, NewTarget: st.PrimaryID, Status: "healthy", Reason: "Primary recovered; failed back to primary"}
		}
		return FailoverDecision{OldTarget: old, NewTarget: old, Status: st.Status}
	}

	// Primary is still unhealthy: verify current backup is still healthy.
	st.RecoverStreak = 0
	if st.ActiveID != "reject" && targetHealthy[st.ActiveID] {
		st.FailStreak = 0
		return FailoverDecision{OldTarget: old, NewTarget: old, Status: "failover"}
	}
	// If already on "reject", try to promote a healthy backup immediately if cooldown passed.
	if st.ActiveID == "reject" {
		if !cooldownElapsed {
			return FailoverDecision{OldTarget: old, NewTarget: "reject", Status: "down"}
		}
		next := pickBackup(st, targetHealthy, countryOf)
		if next != "reject" {
			st.ActiveID = next
			st.LastSwitchAt = now
			st.Status = "failover"
			return FailoverDecision{Changed: true, OldTarget: "reject", NewTarget: next, Status: "failover", Reason: "Backup recovered; resumed forwarding"}
		}
		return FailoverDecision{OldTarget: "reject", NewTarget: "reject", Status: "down"}
	}

	st.FailStreak++
	if st.FailStreak >= st.Policy.FailThreshold && cooldownElapsed {
		next := pickBackup(st, targetHealthy, countryOf)
		if next != old {
			st.ActiveID = next
			st.LastSwitchAt = now
			st.FailStreak = 0
			if next == "reject" {
				st.Status = "down"
				return FailoverDecision{Changed: true, OldTarget: old, NewTarget: "reject", Status: "down", Reason: "Active backup and all alternatives failed; failing closed to REJECT"}
			}
			st.Status = "failover"
			return FailoverDecision{Changed: true, OldTarget: old, NewTarget: next, Status: "failover", Reason: "Active backup failed; rotated to next healthy backup"}
		}
	}
	return FailoverDecision{OldTarget: old, NewTarget: old, Status: st.Status}
}

func pickBackup(st *FailoverState, healthy map[string]bool, countryOf map[string]string) string {
	for _, bid := range st.BackupIDs {
		if bid == "" || bid == "direct" {
			// Hard invariant: relay failover may NEVER select direct egress.
			continue
		}
		if !st.Policy.AllowCrossCountry && st.PrimaryCountry != "" {
			bc := countryOf[bid]
			if bc != "" && bc != st.PrimaryCountry {
				continue
			}
		}
		if healthy[bid] {
			return bid
		}
	}
	return "reject"
}
