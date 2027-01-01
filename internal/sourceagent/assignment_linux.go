package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const AssignmentInputFormat = "outpost-source-assignment-input-1"
const AssignmentReviewFormat = "outpost-source-assignment-review-1"
const AssignmentResultFormat = "outpost-source-assignment-result-1"
const MaxAssignmentInput = 16384
const maxAssignmentRevision = 1<<53 - 1
const defaultAssignmentAttempt int64 = 600

type AssignmentInput struct {
	Format            string   `json:"format"`
	Service           string   `json:"service"`
	ConfigurationFile string   `json:"configurationFile"`
	MinimumMinutes    int64    `json:"minimumMinutes"`
	AllowImmediate    bool     `json:"allowImmediate,omitempty"`
	Document          []byte   `json:"document"`
	Expected          Schedule `json:"expected"`
}

type AssignmentReview struct {
	Format              string `json:"format"`
	OrderDigest         string `json:"orderDigest"`
	Revision            uint64 `json:"revision"`
	ConfigurationDigest string `json:"configurationDigest"`
}

type AssignmentResult struct {
	Format  string         `json:"format"`
	Status  ScheduleStatus `json:"status"`
	Receipt []byte         `json:"receipt"`
}

func (s Schedule) managed() bool { return s.AssignmentService != "" }

func validAssignmentAttempt(seconds int64) bool {
	return seconds >= defaultAssignmentAttempt && seconds <= 86400 && seconds%60 == 0
}

func (s Schedule) validAssignment() bool {
	if !s.managed() {
		return s.AssignmentPolicy == "" && s.AssignmentDigest == "" && s.AssignmentRevision == 0 &&
			s.AssignmentAppliedUnix == 0 && s.AssignmentUntilUnix == 0 && !s.AssignmentStartNow
	}
	return storage.ID(s.AssignmentService) && storage.ID(s.AssignmentPolicy) && storage.ID(s.AssignmentDigest) &&
		s.Revision > 1 && s.Revision <= maxAssignmentRevision && s.AssignmentRevision > 0 && s.AssignmentRevision <= maxAssignmentRevision &&
		s.AssignmentAppliedUnix > 0 && s.AssignmentAppliedUnix < s.AssignmentUntilUnix && s.AssignmentUntilUnix <= 1<<40 &&
		s.StartUnix == assignmentStart(s.AssignmentAppliedUnix, s.IntervalSeconds, s.AssignmentStartNow) && s.IntervalSeconds >= 900 && s.IntervalSeconds <= 525600*60 &&
		s.IntervalSeconds%60 == 0 && s.RetrySeconds == 60 && validAssignmentAttempt(s.AttemptSeconds) &&
		s.RelayAuthorityFile == "" && s.RelayAuthoritySHA256 == ""
}

func (in AssignmentInput) valid() bool {
	return in.Format == AssignmentInputFormat && storage.ID(in.Service) && filepath.IsAbs(in.ConfigurationFile) &&
		filepath.Clean(in.ConfigurationFile) == in.ConfigurationFile && len(in.ConfigurationFile) <= 4096 &&
		in.MinimumMinutes >= 15 && in.MinimumMinutes <= 525600 && len(in.Document) > 0 && len(in.Document) <= sourceorder.MaxDocument &&
		in.Expected.valid() && in.Expected.Revision <= maxAssignmentRevision && in.Expected.RelayAuthorityFile == ""
}

// Match the local envelope's field set exactly, including nested schedule
// fields. Ordinary JSON order and whitespace are permitted. Case aliases,
// duplicate properties and omitted zero-valued required fields are not.
func assignmentFields(raw, canonical []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		expected, known := fields[name]
		var value json.RawMessage
		if err != nil || !ok || !known || d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return false
		}
		if name == "expected" && !assignmentFields(value, expected) || name == "document" && !bytes.Equal(value, expected) {
			return false
		}
		delete(fields, name)
	}
	return len(fields) == 0
}

func DecodeAssignmentInput(raw []byte) (AssignmentInput, error) {
	var in AssignmentInput
	if worker.DecodeInput(raw, &in, MaxAssignmentInput) != nil || !in.valid() {
		return AssignmentInput{}, ErrInvalid
	}
	normalized, err := json.Marshal(in)
	if err != nil || !assignmentFields(raw, normalized) {
		return AssignmentInput{}, ErrInvalid
	}
	return in, nil
}

// An order must fit the authority window from issuance. For an installed
// schedule the signed local record retains its application time and expiry.
func (a *Agent) assignmentPolicy(file, digest string, from, until int64) (control.Config, error) {
	g := a.grant
	if g.Source != a.b.Local.Node || g.Profile != a.b.Profile.ID ||
		g.Revision != a.anchor.Revision || a.b.Companion != nil || a.b.Reserve != nil || a.b.Profile.MinimumCopies != 1 ||
		len(a.b.Profile.CopyTargets) != 1 || a.b.Profile.CopyTargets[0] != g.Ingress {
		return control.Config{}, ingress.ErrDenied
	}
	raw, err := worker.ReadPrivate(file, control.MaxConfig)
	if err != nil {
		return control.Config{}, err
	}
	if storage.Hash(raw) != digest {
		return control.Config{}, ingress.ErrDenied
	}
	cfg, err := control.Verify(raw, a.b.Local.Owner, g.Ingress)
	if err != nil {
		return control.Config{}, err
	}
	source, sourceOK := cfg.NodeByID(g.Source)
	node, nodeOK := cfg.NodeByID(g.Ingress)
	domain, domainOK := cfg.DomainByID(g.Trust.Domain)
	if !sourceOK || !nodeOK || !domainOK || source.Class != "trusted" || node.Class != "trusted" ||
		node.Endpoint != a.b.Endpoint || !domain.Placement.HasEdge(g.Source, g.Ingress, "push") ||
		from < max(g.NotBefore, cfg.NotBefore) || until > min(g.ExpiresUnix, cfg.DomainDeadlineUnix(g.Trust.Domain)) {
		return control.Config{}, ingress.ErrDenied
	}
	// Match the single direct grant pinned by both the console and registry.
	if len(cfg.Ingress) != 1 || !bytes.Equal(cfg.Ingress[0], a.authority) {
		return control.Config{}, ingress.ErrDenied
	}
	return cfg, nil
}

func assignmentStart(applied, interval int64, immediate bool) int64 {
	if immediate {
		return applied
	}
	return applied + interval
}

func assignmentSchedule(order sourceorder.Order, digest string, revision uint64, applied int64) Schedule {
	return Schedule{
		Format: ScheduleFormat, Revision: revision, Enabled: order.Enabled, IntervalSeconds: order.IntervalMinutes * 60,
		RetrySeconds: 60, AttemptSeconds: defaultAssignmentAttempt, StartUnix: assignmentStart(applied, order.IntervalMinutes*60, order.StartNow), AssignmentStartNow: order.StartNow,
		AssignmentService: order.Service, AssignmentPolicy: order.ConfigurationDigest, AssignmentDigest: digest,
		AssignmentRevision: order.Revision, AssignmentAppliedUnix: applied, AssignmentUntilUnix: order.ExpiresUnix,
	}
}

// Short legacy CLI schedules still delegate with the original ten-minute
// window. A longer window comes only from the signed local schedule.
func (s Schedule) assigned(order sourceorder.Order, digest string, revision uint64, applied int64) Schedule {
	next := assignmentSchedule(order, digest, revision, applied)
	next.AttemptSeconds = max(next.AttemptSeconds, s.AttemptSeconds)
	return next
}

// Installation, review and observation share the same identity, policy and
// writer-fence checks. The callback runs under the short local control lock.
func (a *Agent) withAssignmentState(ctx context.Context, file, policy string, from, until int64, use func(scheduleState, int64, ed25519.PrivateKey) error) error {
	key, ok := a.cert.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize || len(a.cert.Certificate) == 0 {
		return ingress.ErrDenied
	}
	leaf, err := x509.ParseCertificate(a.cert.Certificate[0])
	if err != nil || peer.Identity(leaf) != a.b.Local.Node || !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return ingress.ErrDenied
	}
	return a.store.WithLock(ctx, func() error {
		if err := a.guard(ctx); err != nil {
			return err
		}
		s, err := a.loadSchedule()
		if err != nil {
			return err
		}
		// The signed schedule binding includes the bootstrap profile. Neither
		// the service order nor a caller-supplied Expected can enlarge it.
		if s.Config.AttemptSeconds > defaultAssignmentAttempt && (!validAssignmentAttempt(s.Config.AttemptSeconds) ||
			a.b.Profile.MaxSourceBytes <= 64<<20 || a.b.Profile.MaxSourceBytes > 1<<60) {
			return ingress.ErrDenied
		}
		head, err := a.load()
		if err != nil {
			return err
		}
		if len(head.WriterFence) != 0 {
			return ErrWriterFenced
		}
		cfg, err := a.assignmentPolicy(file, policy, from, until)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if now.Unix() < from || now.Unix() >= until || cfg.Active(now) != nil ||
			!cfg.DomainActive(a.grant.Trust.Domain, now) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return ingress.ErrDenied
		}
		return use(s, now.Unix(), key)
	})
}

// All responses require the same current authority and revision chain.
// Only the apply callback signs a receipt or changes the schedule.
func (c *ScheduleControl) withAssignment(ctx context.Context, in AssignmentInput, refusing bool, use func(scheduleState, sourceorder.Order, string, int64, ed25519.PrivateKey) error) error {
	if !in.valid() {
		return ErrInvalid
	}
	a := c.agent
	order, err := sourceorder.VerifyOrder(in.Document, in.Service)
	if err != nil {
		return err
	}
	g := a.grant
	if order.Service != in.Service || order.Node != g.Ingress || order.Source != g.Source ||
		order.Profile != g.Profile || order.Tenant != g.Tenant || order.Domain != g.Trust.Domain ||
		(order.IntervalMinutes < in.MinimumMinutes) != refusing || order.IntervalMinutes > 525600 {
		return ingress.ErrDenied
	}
	digest := storage.Hash(in.Document)
	return a.withAssignmentState(ctx, in.ConfigurationFile, order.ConfigurationDigest, order.IssuedUnix, order.ExpiresUnix, func(s scheduleState, now int64, key ed25519.PrivateKey) error {
		current := s.Config
		if !current.managed() && (current.Enabled || s.Phase != "PAUSED") || current.managed() &&
			(current.AssignmentService != order.Service || current.AssignmentPolicy != order.ConfigurationDigest) {
			return ingress.ErrDenied
		}
		if current.AssignmentDigest == digest {
			if refusing {
				return ingress.ErrConflict
			}
			installed := current.assigned(order, digest, current.Revision, current.AssignmentAppliedUnix)
			// A local emergency pause changes only the local revision and
			// enabled bit. It may be reviewed but never replayed to resume.
			if !current.Enabled {
				installed.Enabled = false
			}
			if current != installed || s.AssignmentOperation != order.OperationID {
				return ingress.ErrConflict
			}
		} else if current != in.Expected || current.Revision >= maxAssignmentRevision ||
			order.Revision <= current.AssignmentRevision || s.AssignmentOperation == order.OperationID {
			return ingress.ErrConflict
		}
		return use(s, order, digest, now, key)
	})
}

// ReviewAssignment establishes the signed remote revision visible when the
// owner releases a local hold. It never installs or acknowledges that order.
func (c *ScheduleControl) ReviewAssignment(ctx context.Context, in AssignmentInput) (AssignmentReview, error) {
	var review AssignmentReview
	err := c.withAssignment(ctx, in, false, func(s scheduleState, order sourceorder.Order, digest string, _ int64, _ ed25519.PrivateKey) error {
		if s.Config != in.Expected {
			return ingress.ErrConflict
		}
		if s.Config.Enabled || s.Phase != "PAUSED" {
			return ingress.ErrDenied
		}
		review = AssignmentReview{Format: AssignmentReviewFormat, OrderDigest: digest, Revision: order.Revision, ConfigurationDigest: order.ConfigurationDigest}
		return nil
	})
	return review, err
}

// RefuseAssignment reports only the local minimum for an otherwise admissible
// successor. The signed schedule and its current installation remain intact.
func (c *ScheduleControl) RefuseAssignment(ctx context.Context, in AssignmentInput) ([]byte, error) {
	var raw []byte
	err := c.withAssignment(ctx, in, true, func(s scheduleState, order sourceorder.Order, digest string, now int64, key ed25519.PrivateKey) error {
		if !s.Config.assigned(order, digest, s.Config.Revision+1, now).valid() {
			return ErrInvalid
		}
		var err error
		raw, err = sourceorder.SignRefusal(sourceorder.Refusal{
			Tenant: order.Tenant, Node: order.Node, Domain: order.Domain, Source: order.Source, Profile: order.Profile,
			OperationID: order.OperationID, Revision: order.Revision, OrderDigest: digest,
			Reason: sourceorder.IntervalBelowLocalMinimum, MinimumMinutes: in.MinimumMinutes,
		}, key)
		return err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// ApplyAssignment only uses the short control lock. The execution lease can
// remain held by a capture while its owner installs a new revision or pause.
func (c *ScheduleControl) ApplyAssignment(ctx context.Context, in AssignmentInput) (AssignmentResult, error) {
	var result AssignmentResult
	a := c.agent
	err := c.withAssignment(ctx, in, false, func(s scheduleState, order sourceorder.Order, digest string, now int64, key ed25519.PrivateKey) error {
		return a.installAssignment(ctx, in, s, order, digest, now, key, &result)
	})
	return result, err
}

// Installation is shared with the separately approved paused policy transition.
// Callers hold the source control lock and have verified the signed order.
func (a *Agent) installAssignment(ctx context.Context, in AssignmentInput, s scheduleState, order sourceorder.Order, digest string, now int64, key ed25519.PrivateKey, result *AssignmentResult) error {
	raw, err := json.Marshal(in.Expected)
	if err != nil {
		return err
	}
	// Local permission is separate from the signed order. Legacy delegation
	// allowed a full initial interval only. Review does not grant permission.
	if in.AllowImmediate != order.StartNow {
		return ingress.ErrDenied
	}
	previous := storage.Hash(raw)
	current := s.Config
	replay := current.AssignmentDigest == digest
	if replay {
		if current.Enabled != order.Enabled || current != in.Expected && s.AssignmentPrevious != previous {
			return ingress.ErrConflict
		}
	} else {
		if order.StartNow && (current.Enabled || s.Phase != "PAUSED") {
			return ingress.ErrDenied
		}
		next := current.assigned(order, digest, current.Revision+1, now)
		if !next.valid() {
			return ErrInvalid
		}
		s.AssignmentPrevious = previous
		s.AssignmentOperation = order.OperationID
		s.configure(next, now)
		// An owner cannot use pause and immediate enable to shorten the
		// minimum interval authorized here, even across a process restart.
		if order.StartNow && s.LastCompletedUnix != 0 {
			s.NextUnix = max(s.NextUnix, s.LastCompletedUnix+in.MinimumMinutes*60)
		}
	}
	receipt, err := sourceorder.SignReceipt(sourceorder.Receipt{
		Tenant: order.Tenant, Node: order.Node, Domain: order.Domain, Source: order.Source, Profile: order.Profile,
		OperationID: order.OperationID, Revision: order.Revision, OrderDigest: digest,
		LocalRevision: s.Config.Revision, AppliedUnix: s.Config.AssignmentAppliedUnix,
	}, key)
	if err != nil {
		return err
	}
	if !replay {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Now().Unix() >= order.ExpiresUnix {
			return ingress.ErrDenied
		}
		if err := a.saveSchedule(s); err != nil {
			return err
		}
		if err := a.point("source-assignment-durable"); err != nil {
			return err
		}
		s, err = a.loadSchedule()
		if err != nil {
			return err
		}
	}
	*result = AssignmentResult{Format: AssignmentResultFormat, Status: s.ScheduleStatus, Receipt: receipt}
	return nil
}
