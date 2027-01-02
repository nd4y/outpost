package peer

import (
	"context"
	"net/http"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func sendPin(b Binding) string {
	return generation.Hash([]byte(Format + "/send/" + jobKey(b)))
}

func (c *Client) releaseLease(ctx context.Context, b Binding) error {
	reply, err := c.request(ctx, b.Operation, b.Generation, "pull", http.MethodDelete, "lease", nil, 1024, nil)
	if err != nil {
		return err
	}
	var ack struct {
		Generation string `json:"generation"`
		State      string `json:"state"`
	}
	if decode(reply.data, &ack, 1024) != nil || ack.Generation != b.Generation || ack.State != "RELEASED" {
		return ErrProtocol
	}
	return nil
}

// Called with the transfer lock held. request rechecks the grant for each
// DELETE. Bound a local pin release by the same authority while it waits.
func (c *Client) releaseTransferHold(ctx context.Context, b Binding, local *generation.Replica) error {
	if b.Kind == "pull" {
		return c.releaseLease(ctx, b)
	}
	if err := c.authorized(true); err != nil {
		return err
	}
	until := time.Unix(c.policy.Peers[c.peer].ExpiresUnix, 0)
	if c.certificate.NotAfter.Before(until) {
		until = c.certificate.NotAfter
	}
	bounded, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	return local.ReleaseGenerationPin(bounded, b.Generation, sendPin(b))
}

// RetryCleanup finishes only the hold release of a completed transfer.
// The caller retains the original result and clears CleanupPending on success.
func (c *Client) RetryCleanup(ctx context.Context, operation, id, kind, repair string, local *generation.Replica, previous Result) error {
	if kind != "pull" && kind != "push" || !validID(operation) || !validID(id) || !previous.CleanupPending || !c.matchesLocal(local) {
		return ErrDenied
	}
	// A completed repair no longer has a live damage incarnation. Its exact
	// repair identifier remains bound in the journal and on the remote lease.
	client := *c
	client.repair = repair
	if err := client.authorized(kind == "push"); err != nil {
		return err
	}
	b := client.binding(operation, id, kind)
	if !validReceipt(previous.Receipt, b) {
		return ErrConflict
	}
	unlock, err := lockFile(ctx, client.journal.root, ".job-"+jobKey(b))
	if err != nil {
		return err
	}
	defer unlock()
	job, err := client.journal.Read(ctx, b)
	if err != nil {
		return err
	}
	if job.Phase != "COMPLETE" || job.LastReceipt == nil || *job.LastReceipt != previous.Receipt || job.Counters != previous.Counters {
		return ErrConflict
	}
	return client.releaseTransferHold(ctx, b, local)
}
