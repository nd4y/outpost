package management

import "strconv"

// PeerCapacity is the shortfall at a particular failed admission. The shared
// allowance overlaps both classes. Decimal strings keep byte counts exact in
// clients whose JSON numbers cannot represent every integer above 2^53.
type PeerCapacity struct {
	Direction   string `json:"direction"`
	Attempt     uint64 `json:"attempt"`
	DataBytes   string `json:"dataBytes"`
	SpoolBytes  string `json:"spoolBytes"`
	SharedBytes string `json:"sharedBytes"`
}

func validShortfall(s string, max uint64) bool {
	if len(s) == 0 || len(s) > 19 || len(s) > 1 && s[0] == '0' {
		return false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n <= max
}

func (j Job) validPeerCapacity() bool {
	c := j.PeerCapacity
	if c == nil {
		return true
	}
	return j.Kind == "PEER" && j.Phase == "BLOCKED" && j.ErrorCode == "CAPACITY_BLOCKED" &&
		j.UpdatedUnix > 0 && j.CompletedBytes == nil && j.TotalBytes == nil &&
		oneOf(c.Direction, "PUSH", "PULL") && c.Attempt > 0 && safe(c.Attempt) &&
		validShortfall(c.DataBytes, 1<<60) && validShortfall(c.SpoolBytes, 1<<60) && validShortfall(c.SharedBytes, 1<<61) &&
		(c.DataBytes != "0" || c.SpoolBytes != "0" || c.SharedBytes != "0")
}

func (r Report) hasPeerCapacity() bool {
	for _, j := range r.Jobs {
		if j.PeerCapacity != nil {
			return true
		}
	}
	return false
}
