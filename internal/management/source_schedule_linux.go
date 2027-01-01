package management

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// Assignments and their signed responses are small, self-contained
// registry events. They share registry admission and its atomic commit.
const maxSourceAssignments = 256

const (
	sourceScheduleControl         = "outpost-source-schedule-control-1"
	sourceScheduleImmediate       = "outpost-source-schedule-control-2"
	sourceScheduleImmediateStatus = "outpost-source-schedule-status-2"
)

type SourceScheduleControl struct {
	Format              string `json:"format"`
	OperationID         string `json:"operationId"`
	ExpectedRevision    uint64 `json:"expectedRevision"`
	Source              string `json:"source"`
	Profile             string `json:"profile"`
	ConfigurationDigest string `json:"configurationDigest"`
	Enabled             bool   `json:"enabled"`
	IntervalMinutes     int64  `json:"intervalMinutes"`
	StartNow            bool   `json:"startNow,omitempty"`
}

func (c SourceScheduleControl) valid() bool {
	validMode := c.Format == sourceScheduleControl && !c.StartNow ||
		c.Format == sourceScheduleImmediate && c.StartNow && c.Enabled
	return validMode && storage.ID(c.OperationID) &&
		safe(c.ExpectedRevision) && storage.ID(c.Source) && storage.ID(c.Profile) && storage.ID(c.ConfigurationDigest) &&
		c.IntervalMinutes >= 15 && c.IntervalMinutes <= 525600
}

type SourceScheduleStatus struct {
	Format              string `json:"format"`
	Tenant              string `json:"tenant"`
	Node                string `json:"node"`
	Domain              string `json:"domain"`
	Source              string `json:"source"`
	Profile             string `json:"profile"`
	Service             string `json:"service"`
	ConfigurationDigest string `json:"configurationDigest"`
	ExpiresUnix         int64  `json:"expiresUnix"`
	Revision            uint64 `json:"revision"`
	Phase               string `json:"phase"`
	Enabled             bool   `json:"enabled"`
	IntervalMinutes     int64  `json:"intervalMinutes"`
	StartNow            bool   `json:"startNow,omitempty"`
	OperationID         string `json:"operationId,omitempty"`
	OrderDigest         string `json:"orderDigest,omitempty"`
	IssuedUnix          int64  `json:"issuedUnix,omitempty"`
	AppliedUnix         int64  `json:"appliedUnix,omitempty"`
	LocalRevision       uint64 `json:"localRevision,omitempty"`
	RefusalReason       string `json:"refusalReason,omitempty"`
	MinimumMinutes      int64  `json:"minimumMinutes,omitempty"`
}

type sourceAssignment struct {
	Sequence           uint64               `json:"sequence"`
	ReceiverEnrollment uint64               `json:"receiverEnrollment"`
	SourceEnrollment   uint64               `json:"sourceEnrollment"`
	Order              sourceorder.Order    `json:"order"`
	Receipt            *sourceorder.Receipt `json:"receipt,omitempty"`
	ReceiptSequence    uint64               `json:"receiptSequence,omitempty"`
	ReceivedUnix       int64                `json:"receivedUnix,omitempty"`
	Refusal            *sourceorder.Refusal `json:"refusal,omitempty"`
	RefusalSequence    uint64               `json:"refusalSequence,omitempty"`
}

func (a sourceAssignment) control() SourceScheduleControl {
	o := a.Order
	format := sourceScheduleControl
	if o.StartNow {
		format = sourceScheduleImmediate
	}
	return SourceScheduleControl{Format: format, StartNow: o.StartNow, OperationID: o.OperationID,
		ExpectedRevision: o.Revision - 1, Source: o.Source, Profile: o.Profile, ConfigurationDigest: o.ConfigurationDigest,
		Enabled: o.Enabled, IntervalMinutes: o.IntervalMinutes}
}

// A fresh first run may only start from an unassigned scope, an acknowledged
// pause or a signed refusal. Replaying a request is handled separately.
func (a sourceAssignment) allowsFirstRun() bool {
	return a.Sequence == 0 || a.Receipt != nil && !a.Order.Enabled || a.Refusal != nil
}

// Keep schedule operation IDs out of the legacy command/intent namespace.
// The order and its response are separate immutable audit events.
func sourceEventID(action, operation string) string {
	return storage.Hash([]byte(action + "\x00" + operation))
}

func (a sourceAssignment) auditEvents() []Audit {
	o := a.Order
	orderDigest := configDigest(o)
	events := []Audit{{Sequence: a.Sequence, Actor: o.Actor, Tenant: o.Tenant, Domain: o.Domain,
		Operation: sourceEventID("SOURCE_SCHEDULE", o.OperationID), Reason: "POLICY_CHANGE", Action: "SOURCE_SCHEDULE",
		State: "COMPLETE", ObservedUnix: o.IssuedUnix, RequestDigest: configDigest(a.control()), ResultDigest: orderDigest}}
	if a.Receipt != nil {
		events = append(events, Audit{Sequence: a.ReceiptSequence, Actor: o.Source, Tenant: o.Tenant, Domain: o.Domain,
			Operation: sourceEventID("SOURCE_SCHEDULE_RECEIPT", o.OperationID), Reason: "POLICY_CHANGE", Action: "SOURCE_SCHEDULE_RECEIPT",
			State: "COMPLETE", ObservedUnix: a.ReceivedUnix, RequestDigest: orderDigest, ResultDigest: configDigest(a.Receipt)})
	} else if a.Refusal != nil {
		events = append(events, Audit{Sequence: a.RefusalSequence, Actor: o.Source, Tenant: o.Tenant, Domain: o.Domain,
			Operation: sourceEventID("SOURCE_SCHEDULE_REFUSAL", o.OperationID), Reason: "POLICY_CHANGE", Action: "SOURCE_SCHEDULE_REFUSAL",
			State: "COMPLETE", ObservedUnix: a.ReceivedUnix, RequestDigest: orderDigest, ResultDigest: configDigest(a.Refusal)})
	}
	return events
}

type sourceScheduleKey struct {
	tenant, node, domain, source, profile string
}

func (a sourceAssignment) key() sourceScheduleKey {
	o := a.Order
	return sourceScheduleKey{o.Tenant, o.Node, o.Domain, o.Source, o.Profile}
}

// Validate historical signatures, chronology and the monotonic revision chain.
// Current authority is checked separately, so a revoked source's history
// survives enrollment changes, key rotation and offline snapshot inspection.
func validateSourceAssignments(s registryState) error {
	if len(s.SourceAssignments) > maxSourceAssignments {
		return ErrInvalid
	}
	if len(s.SourceAssignments) == 0 {
		return nil
	}
	service := identity(s.Signer)
	history := make([]sourceAssignment, 0, len(s.SourceAssignments))
	seen := map[uint64]bool{}
	for id, a := range s.SourceAssignments {
		raw, err := json.Marshal(a.Order)
		if err != nil {
			return ErrInvalid
		}
		o, err := sourceorder.VerifyOrder(raw, service)
		if err != nil || id != o.OperationID || !a.control().valid() || a.Sequence == 0 || a.Sequence > s.Revision ||
			seen[a.Sequence] || o.IssuedUnix > s.ObservedUnix || a.SourceEnrollment == 0 || a.ReceiverEnrollment == 0 {
			return ErrInvalid
		}
		seen[a.Sequence] = true
		// The registry has already verified the latest enrollment for each node.
		var source, receiver Enrollment
		if json.Unmarshal(s.Enrollments[o.Source], &source) != nil || json.Unmarshal(s.Enrollments[o.Node], &receiver) != nil ||
			source.Tenant != o.Tenant || receiver.Tenant != o.Tenant || source.Revision < a.SourceEnrollment || receiver.Revision < a.ReceiverEnrollment {
			return ErrInvalid
		}
		if a.Receipt != nil && a.Refusal != nil || (a.Receipt != nil) != (a.ReceiptSequence != 0) ||
			(a.Refusal != nil) != (a.RefusalSequence != 0) {
			return ErrInvalid
		}
		responseSequence := max(a.ReceiptSequence, a.RefusalSequence)
		if responseSequence == 0 {
			if a.ReceivedUnix != 0 {
				return ErrInvalid
			}
		} else {
			if responseSequence <= a.Sequence || responseSequence > s.Revision || seen[responseSequence] ||
				a.ReceivedUnix < o.IssuedUnix || a.ReceivedUnix >= o.ExpiresUnix || a.ReceivedUnix > s.ObservedUnix {
				return ErrInvalid
			}
			if a.Receipt != nil {
				raw, err := json.Marshal(a.Receipt)
				if err != nil || a.ReceivedUnix < a.Receipt.AppliedUnix {
					return ErrInvalid
				}
				_, err = sourceorder.VerifyReceipt(raw, source.PublicKey, o)
				if err != nil {
					return ErrInvalid
				}
			} else {
				raw, err := json.Marshal(a.Refusal)
				if err != nil {
					return ErrInvalid
				}
				if _, err = sourceorder.VerifyRefusal(raw, source.PublicKey, o); err != nil {
					return ErrInvalid
				}
			}
			seen[responseSequence] = true
		}
		history = append(history, a)
	}
	sort.Slice(history, func(i, j int) bool { return history[i].Sequence < history[j].Sequence })
	latest := map[sourceScheduleKey]sourceAssignment{}
	for _, a := range history {
		previous := latest[a.key()]
		if a.Order.StartNow && previous.SourceEnrollment == a.SourceEnrollment && previous.ReceiverEnrollment == a.ReceiverEnrollment &&
			previous.Order.ConfigurationDigest == a.Order.ConfigurationDigest && previous.Order.ExpiresUnix == a.Order.ExpiresUnix &&
			!previous.allowsFirstRun() {
			return ErrInvalid
		}
		if a.Order.Revision != previous.Order.Revision+1 || max(previous.ReceiptSequence, previous.RefusalSequence) >= a.Sequence ||
			a.Order.IssuedUnix < max(previous.Order.IssuedUnix, previous.ReceivedUnix) ||
			a.SourceEnrollment < previous.SourceEnrollment || a.ReceiverEnrollment < previous.ReceiverEnrollment {
			return ErrInvalid
		}
		latest[a.key()] = a
	}
	return nil
}

type sourceScheduleAccess struct {
	tenant, node, domain string
	principal            Principal
	fromSource           bool
	refusal              bool
	permitsSource        func(string) bool
}

type sourceScheduleBinding struct {
	status           SourceScheduleStatus
	source, receiver Enrollment
}

func (r *Registry) sourceBinding(ctx context.Context, s registryState, access sourceScheduleAccess) (sourceScheduleBinding, error) {
	var b sourceScheduleBinding
	tenant, node, domain := access.tenant, access.node, access.domain
	p := access.principal
	if !storage.ID(tenant) || !storage.ID(node) || !storage.ID(domain) || p.Validate() != nil || !p.Allows(tenant, domain) ||
		access.fromSource && !p.Role("node") || !access.fromSource && !p.Role("owner") {
		return b, ErrDenied
	}
	for _, op := range s.ConfigOperations {
		if op.Node == node && op.Receipt.State == "ADMITTED" && !resolved(s, op.Receipt.Operation) {
			return b, ErrUnavailable
		}
	}
	cfg, raw, err := r.configuration(ctx, s, node)
	if err != nil {
		return b, err
	}
	now := time.Now()
	d, ok := cfg.DomainByID(domain)
	if !ok || len(cfg.Ingress) != 1 {
		return b, ErrUnavailable
	}
	if !cfg.DomainActive(domain, now) {
		return b, ErrDenied
	}
	g, err := ingress.VerifyAuthority(cfg.Ingress[0], r.owner, now)
	if err != nil || g.Ingress != node || g.Tenant != tenant || g.Trust.Domain != domain ||
		!d.Placement.HasEdge(g.Source, node, "push") || access.permitsSource == nil || !access.permitsSource(g.Source) ||
		access.fromSource && p.Actor != g.Source {
		return b, ErrDenied
	}
	if s.Domains[domain] != (domainFence{Tenant: tenant, Repository: d.Trust.Repository, Epoch: d.Trust.Epoch}) {
		return b, ErrDenied
	}
	for _, actor := range []string{g.Source, node} {
		pending, err := r.pendingEnrollment(ctx, s, actor)
		if err != nil {
			return b, err
		}
		e, err := VerifyEnrollment(s.Enrollments[actor], r.owner)
		admission, admitted := e.Domain(domain)
		n, known := cfg.NodeByID(actor)
		if pending || err != nil || !e.Active(now) || e.Tenant != tenant || e.Class != "trusted" || !known || n.Class != e.Class ||
			!admitted || admission.Repository != d.Trust.Repository || admission.Epoch != d.Trust.Epoch {
			return b, ErrDenied
		}
		if actor == node {
			b.receiver = e
		} else {
			b.source = e
		}
	}
	b.status = SourceScheduleStatus{Format: "outpost-source-schedule-status-1", Tenant: tenant, Node: node, Domain: domain,
		Source: g.Source, Profile: g.Profile, Service: identity(s.Signer), ConfigurationDigest: storage.Hash(raw), Phase: "NONE",
		ExpiresUnix: min(cfg.DomainDeadlineUnix(domain), cfg.ExpiresUnix, g.ExpiresUnix, b.source.ExpiresUnix, b.receiver.ExpiresUnix)}
	return b, nil
}

// A policy or either enrollment can change without changing the source
// profile. Keep the revision fence, but invalidate the old grant and receipt.
func (b *sourceScheduleBinding) current(s registryState) sourceAssignment {
	v := &b.status
	key := sourceScheduleKey{v.Tenant, v.Node, v.Domain, v.Source, v.Profile}
	var latest sourceAssignment
	for _, a := range s.SourceAssignments {
		if a.key() == key && a.Order.Revision > v.Revision {
			latest = a
			v.Revision = a.Order.Revision
		}
	}
	if latest.Order.ConfigurationDigest != v.ConfigurationDigest || latest.Order.ExpiresUnix != v.ExpiresUnix ||
		latest.SourceEnrollment != b.source.Revision || latest.ReceiverEnrollment != b.receiver.Revision {
		return sourceAssignment{}
	}
	return latest
}

func (r *Registry) assignSource(s *registryState, b sourceScheduleBinding, current sourceAssignment, actor string, c SourceScheduleControl, now int64) (sourceAssignment, error) {
	v := b.status
	if !c.valid() {
		return sourceAssignment{}, ErrInvalid
	}
	if _, used := s.SourceAssignments[c.OperationID]; used {
		if current.Order.OperationID != c.OperationID || current.Order.Actor != actor || current.control() != c {
			return sourceAssignment{}, ErrConflict
		}
		return current, nil
	}
	if c.StartNow && !current.allowsFirstRun() {
		return sourceAssignment{}, ErrConflict
	}
	if c.ExpectedRevision != v.Revision || c.Source != v.Source || c.Profile != v.Profile || c.ConfigurationDigest != v.ConfigurationDigest {
		return sourceAssignment{}, ErrConflict
	}
	if len(s.SourceAssignments) >= maxSourceAssignments {
		return sourceAssignment{}, ErrCapacity
	}
	raw, err := sourceorder.SignOrder(sourceorder.Order{Tenant: v.Tenant, Node: v.Node, Domain: v.Domain, Source: v.Source, Profile: v.Profile,
		ConfigurationDigest: v.ConfigurationDigest, OperationID: c.OperationID, Actor: actor, Revision: v.Revision + 1,
		Enabled: c.Enabled, IntervalMinutes: c.IntervalMinutes, StartNow: c.StartNow, IssuedUnix: now, ExpiresUnix: v.ExpiresUnix}, r.signer)
	if err != nil {
		return sourceAssignment{}, ErrInvalid
	}
	order, err := sourceorder.VerifyOrder(raw, v.Service)
	if err != nil {
		return sourceAssignment{}, ErrInvalid
	}
	a := sourceAssignment{Sequence: s.Revision + 1, ReceiverEnrollment: b.receiver.Revision, SourceEnrollment: b.source.Revision, Order: order}
	if s.SourceAssignments == nil {
		s.SourceAssignments = make(map[string]sourceAssignment)
	}
	s.SourceAssignments[c.OperationID] = a
	return a, r.save(*s)
}

func (r *Registry) acknowledgeSource(s *registryState, b sourceScheduleBinding, a sourceAssignment, raw []byte, now int64) (sourceAssignment, error) {
	if a.Sequence == 0 || a.Refusal != nil {
		return sourceAssignment{}, ErrConflict
	}
	if a.Receipt != nil {
		existing, err := json.Marshal(a.Receipt)
		if err != nil || !bytes.Equal(existing, raw) {
			return sourceAssignment{}, ErrConflict
		}
		return a, nil
	}
	var claimed sourceorder.Receipt
	if canonical(raw, &claimed, sourceorder.MaxDocument) != nil {
		return sourceAssignment{}, ErrInvalid
	}
	if claimed.Revision != a.Order.Revision || claimed.OperationID != a.Order.OperationID {
		return sourceAssignment{}, ErrConflict
	}
	receipt, err := sourceorder.VerifyReceipt(raw, b.source.PublicKey, a.Order)
	if err != nil || receipt.AppliedUnix > now {
		return sourceAssignment{}, ErrDenied
	}
	a.Receipt = &receipt
	a.ReceivedUnix = now
	a.ReceiptSequence = s.Revision + 1
	s.SourceAssignments[a.Order.OperationID] = a
	return a, r.save(*s)
}

func (r *Registry) refuseSource(s *registryState, b sourceScheduleBinding, a sourceAssignment, raw []byte, now int64) (sourceAssignment, error) {
	if a.Sequence == 0 || a.Receipt != nil {
		return sourceAssignment{}, ErrConflict
	}
	if a.Refusal != nil {
		existing, err := json.Marshal(a.Refusal)
		if err != nil || !bytes.Equal(existing, raw) {
			return sourceAssignment{}, ErrConflict
		}
		return a, nil
	}
	var claim sourceorder.Refusal
	if canonical(raw, &claim, sourceorder.MaxDocument) != nil || claim.Format != sourceorder.RefusalFormat {
		return sourceAssignment{}, ErrInvalid
	}
	if claim.Revision != a.Order.Revision || claim.OperationID != a.Order.OperationID {
		return sourceAssignment{}, ErrConflict
	}
	refusal, err := sourceorder.VerifyRefusal(raw, b.source.PublicKey, a.Order)
	if err != nil {
		return sourceAssignment{}, ErrDenied
	}
	a.Refusal = &refusal
	a.ReceivedUnix = now
	a.RefusalSequence = s.Revision + 1
	s.SourceAssignments[a.Order.OperationID] = a
	return a, r.save(*s)
}

// A nil input is a read. Resolve the active policy, actor, relay and both
// enrollments under the same lock as the optional append or source response.
func (r *Registry) sourceSchedule(ctx context.Context, access sourceScheduleAccess, control *SourceScheduleControl, response []byte) (SourceScheduleStatus, []byte, error) {
	var status SourceScheduleStatus
	var document []byte
	if control != nil && access.fromSource || response != nil && !access.fromSource || access.refusal && response == nil {
		return status, nil, ErrDenied
	}
	err := r.store.WithLock(ctx, func() error {
		if err := r.check(ctx); err != nil {
			return err
		}
		s, err := r.load()
		if err != nil {
			return err
		}
		b, err := r.sourceBinding(ctx, s, access)
		if err != nil {
			return err
		}
		a := b.current(s)
		if err = r.check(ctx); err != nil {
			return err
		}
		now := time.Now().Unix()
		if now < s.ObservedUnix || now >= b.status.ExpiresUnix {
			return ErrDenied
		}
		switch {
		case control != nil:
			a, err = r.assignSource(&s, b, a, access.principal.Actor, *control, now)
		case access.refusal:
			a, err = r.refuseSource(&s, b, a, response, now)
		case response != nil:
			a, err = r.acknowledgeSource(&s, b, a, response, now)
		case access.fromSource && a.Refusal != nil:
			return ErrConflict
		}
		if err != nil {
			return err
		}
		status = b.status
		if a.Sequence == 0 {
			return nil
		}
		o := a.Order
		document, err = json.Marshal(o)
		if err != nil {
			return err
		}
		status.Phase = "PENDING"
		status.Revision = o.Revision
		status.Enabled = o.Enabled
		status.IntervalMinutes = o.IntervalMinutes
		if o.StartNow {
			status.Format = sourceScheduleImmediateStatus
			status.StartNow = true
		}
		status.OperationID = o.OperationID
		status.OrderDigest = storage.Hash(document)
		status.IssuedUnix = o.IssuedUnix
		if a.Receipt != nil {
			status.Phase = "APPLIED"
			status.AppliedUnix = a.Receipt.AppliedUnix
			status.LocalRevision = a.Receipt.LocalRevision
		} else if a.Refusal != nil {
			status.Phase = "REFUSED"
			status.RefusalReason = a.Refusal.Reason
			status.MinimumMinutes = a.Refusal.MinimumMinutes
			document = nil
		}
		return nil
	})
	if err != nil {
		return SourceScheduleStatus{}, nil, err
	}
	return status, document, nil
}
