package main

import (
	"encoding/json"

	"golang.org/x/sys/unix"
)

const restoreProgressFormat = "outpost-restore-progress-1"

// Reuse the capture observer's socketpair, credential and descriptor checks.
// Counts describe authenticated blocks in staging, not final publication.
type restoreProgressSocket captureProgressSocket

func (p *restoreProgressSocket) set(value string) error {
	return (*captureProgressSocket)(p).set(value)
}

func (p restoreProgressSocket) observer() func(int, int) error {
	if p == 0 {
		return nil
	}
	return func(checked, total int) error {
		raw, err := json.Marshal(struct {
			Format  string `json:"format"`
			Checked int    `json:"checked"`
			Total   int    `json:"total"`
		}{restoreProgressFormat, checked, total})
		if err == nil {
			_ = unix.Send(int(p), raw, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		}
		return nil
	}
}
