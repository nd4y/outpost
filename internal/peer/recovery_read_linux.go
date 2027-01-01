package peer

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// RecoveryRead counts verified object bodies returned to the caller. Neither
// this count nor a released lease proves that a replica or restore is complete.
type RecoveryRead struct {
	ObjectBytesReceived int64
	CleanupPending      bool
}

func (c *Client) recoveryBinding(operation, id string) (Binding, error) {
	if c == nil || c.journal == nil || c.certificate == nil || c.policy.Class != "trusted" ||
		c.repair != "" || c.policy.validate(c.trust) != nil {
		return Binding{}, ErrDenied
	}
	g := c.policy.Peers[c.peer]
	b := c.binding(operation, id, "recover")
	if !g.Pull || g.Push || g.Repair || g.History || !c.journal.binding(b) {
		return Binding{}, ErrDenied
	}
	return b, c.authorized(false)
}

// Both acknowledgements use the holder's ordinary PULL lease protocol.
// request checks the grant, certificate and deadlines on every HTTP attempt.
func (c *Client) recoveryLease(ctx context.Context, b Binding, method, state string) error {
	reply, err := c.request(ctx, b.Operation, b.Generation, "pull", method, "lease", nil, 1024, nil)
	if err != nil {
		return err
	}
	var ack struct {
		Generation string `json:"generation"`
		State      string `json:"state"`
	}
	if storage.Decode(bytes.TrimSpace(reply.data), &ack, 1024) != nil || ack.Generation != b.Generation || ack.State != state {
		return ErrProtocol
	}
	return nil
}

func (c *Client) releaseRecovery(ctx context.Context, b Binding, counts Counters) error {
	if err := c.recoveryLease(ctx, b, http.MethodDelete, "RELEASED"); err != nil {
		return err
	}
	return c.journal.Update(ctx, b, "RELEASED", nil, counts)
}

// ReleaseRecovery retries only the release of an existing local recovery
// binding. An absent binding never authorizes a request to the holder.
func (c *Client) ReleaseRecovery(ctx context.Context, operation, id string) error {
	b, err := c.recoveryBinding(operation, id)
	if err != nil {
		return err
	}
	previous, err := c.journal.Read(ctx, b)
	if err != nil || previous.Phase == "RELEASED" {
		return err
	}
	unlock, err := lockFile(ctx, c.journal.root, ".job-"+jobKey(b))
	if err != nil {
		return err
	}
	defer unlock()
	job, err := c.journal.Read(ctx, b)
	if err != nil || job.Phase == "RELEASED" {
		return err
	}
	if job.Attempt != previous.Attempt {
		return ErrConflict
	}
	return c.releaseRecovery(ctx, b, job.Counters)
}

// ReadForRecovery serves one explicitly authorized operation and generation.
// The caller checks the signed pull job before opening the client. The callback
// selects which dependencies it needs and is responsible for restore validation.
// It must not reenter this operation while the local operation lock is held.
// A failed cleanup is reported separately so a successful use is never replayed
// merely because its DELETE reply was lost.
func (c *Client) ReadForRecovery(ctx context.Context, operation, id string, use func(context.Context, []byte, func(context.Context, generation.Object) ([]byte, error)) error) (result RecoveryRead, err error) {
	if use == nil {
		return result, ErrDenied
	}
	b, err := c.recoveryBinding(operation, id)
	if err != nil {
		return result, err
	}
	unlock, err := lockFile(ctx, c.journal.root, ".job-"+jobKey(b))
	if err != nil {
		return result, err
	}
	defer unlock()
	if err = c.authorized(false); err != nil {
		return result, err
	}
	job, err := c.journal.Begin(ctx, b)
	if err != nil {
		// On failure Begin returns only the previous unresolved recovery,
		// if any. This attempt has not yet sent a request.
		result.CleanupPending = job.Binding == b && job.Phase != "RELEASED"
		return result, err
	}
	// The holder can pin before the POST response reaches us. Try DELETE
	// even on a failed POST or a failed local transition.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		counts := Counters{ObjectBytesReceived: result.ObjectBytesReceived}
		result.CleanupPending = c.releaseRecovery(cleanup, b, counts) != nil
	}()
	if err = c.recoveryLease(ctx, b, http.MethodPost, "PINNED"); err != nil {
		return result, err
	}
	// Once any read is possible, an uncertain release requires an explicit
	// ReleaseRecovery. Never replay a possibly committed restore via Begin.
	if err = c.journal.Update(ctx, b, "TRANSFERRING", nil, Counters{}); err != nil {
		return result, err
	}
	catalog, err := c.request(ctx, operation, id, "pull", http.MethodGet, "catalog", nil, generation.MaxCatalog, nil)
	if err != nil {
		return result, err
	}
	if generation.Hash(catalog.data) != id {
		return result, ErrProtocol
	}
	refs, err := generation.Dependencies(catalog.data, c.trust)
	if err != nil {
		return result, err
	}
	allowed := make(map[generation.Object]bool, len(refs))
	for _, ref := range refs {
		allowed[ref] = true
	}

	// Serialize object reads. Revoke the callback and drain any in-flight read
	// before releasing the remote pin, even if a caller kept the closure.
	until := time.Unix(c.policy.Peers[c.peer].ExpiresUnix, 0)
	if c.certificate.NotAfter.Before(until) {
		until = c.certificate.NotAfter
	}
	session, stop := context.WithDeadline(ctx, until)
	var mu sync.Mutex
	var received int64
	defer func() {
		stop()
		mu.Lock()
		result.ObjectBytesReceived = received
		mu.Unlock()
	}()
	fetch := func(request context.Context, ref generation.Object) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if session.Err() != nil || request == nil || !allowed[ref] {
			return nil, ErrDenied
		}
		if err := request.Err(); err != nil {
			return nil, err
		}
		read, cancel := context.WithCancel(session)
		stopRequest := context.AfterFunc(request, cancel)
		defer stopRequest()
		defer cancel()
		data, err := c.getObject(read, operation, id, "pull", ref)
		if err != nil {
			return nil, err
		}
		if err := read.Err(); err != nil {
			return nil, err
		}
		received += int64(len(data))
		return data, nil
	}
	if err = session.Err(); err != nil {
		return result, err
	}
	return result, use(session, catalog.data, fetch)
}
