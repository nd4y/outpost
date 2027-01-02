package management

import (
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// PeerDiscoveryObservation records a scan before transfer. Peer identity and
// direction come from the matching signed policy, never from this row.
type PeerDiscoveryObservation struct {
	RuleID      string `json:"ruleId"`
	Phase       string `json:"phase"`
	Generations int    `json:"generations"`
	CheckedUnix int64  `json:"checkedUnix"`
	ErrorCode   string `json:"errorCode,omitempty"`
}

func (o PeerDiscoveryObservation) Valid(observedUnix int64) bool {
	if !storage.ID(o.RuleID) || !validTime(observedUnix) || o.Generations < 0 || o.Generations > generation.MaxGenerations {
		return false
	}
	if o.Phase == "PENDING" {
		return o.CheckedUnix == 0 && o.Generations == 0 && o.ErrorCode == ""
	}
	if !validTime(o.CheckedUnix) || o.CheckedUnix > observedUnix {
		return false
	}
	switch o.Phase {
	case "DISCOVERED":
		return o.ErrorCode == ""
	case "RETRY_WAIT":
		return oneOf(o.ErrorCode, "CANCELED", "DEADLINE", "POLICY_EXPIRED", "RETRY_REQUIRED")
	case "BLOCKED":
		return oneOf(o.ErrorCode, "CAPACITY_BLOCKED", "POLICY_BLOCKED", "CONFLICT", "DATA_INCOMPLETE", "UPGRADE_REQUIRED")
	default:
		return false
	}
}

// The registry checks completeness against the matching configuration.
// Version 7 requires discovery. Later versions may omit it.
func (r Report) validPeerDiscovery() bool {
	if r.PeerDiscoveryState == "" {
		return r.Format != PeerDiscoveryReportFormat && r.PeerDiscovery == nil
	}
	if !oneOf(r.Format, PeerDiscoveryReportFormat, RestoreControlReportFormat, PeerCapacityReportFormat, ExternalHistoryReportFormat) || r.ConfigurationRevision == 0 {
		return false
	}
	if r.PeerDiscoveryState == "UNAVAILABLE" {
		return r.PeerDiscovery == nil
	}
	if r.PeerDiscoveryState != "OBSERVED" || len(r.PeerDiscovery) == 0 || len(r.PeerDiscovery) > 128 {
		return false
	}
	last := ""
	for _, row := range r.PeerDiscovery {
		if row.RuleID <= last || !row.Valid(r.ObservedUnix) {
			return false
		}
		last = row.RuleID
	}
	return true
}
