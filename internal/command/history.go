package command

// EmergencyPauseSlots bounds the additional durable history for pause requests
// after the ordinary journal limit. It does not reserve disk space, authorize
// a request or admit other control operations such as resume.
const EmergencyPauseSlots = 32

// CanAdmitHistory is for new command intents only. Look up exact replays before
// checking the quota. Both the registry and worker count failed intents, too.
func CanAdmitHistory(kind string, total, limit int) bool {
	if total < 0 || limit < 1 || !Kind(kind) {
		return false
	}
	return total < limit || kind == "pause" && total-limit < EmergencyPauseSlots
}

// ValidHistory checks the persisted aggregate without weakening the ordinary
// limit. The caller counts pauses from verified command records.
func ValidHistory(total, pauses, limit int) bool {
	return limit > 0 && pauses >= 0 && pauses <= total &&
		total-pauses <= limit && total-limit <= EmergencyPauseSlots
}
