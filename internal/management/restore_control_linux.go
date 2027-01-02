package management

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/nd4y/outpost/internal/command"
)

// Called with the registry locked after the requesting principal, grant,
// enrollment and policy have been checked. The report alone must never
// authorize an unknown command or one already acknowledged by this service.
func (r *Registry) restoreControlDeadline(ctx context.Context, s registryState, enrollment Enrollment, configuration string, input command.Request, maxAge time.Duration, replay bool) (int64, error) {
	if enrollment.Class != "trusted" {
		return 0, ErrDenied
	}
	target, ok := s.CommandOperations[input.RestoreOperation]
	if !ok || target.Audit.Action != "COMMAND_RESTORE" || target.Audit.Tenant != input.Tenant ||
		target.Audit.Domain != input.Domain || target.Node != enrollment.Node || !bytes.Equal(target.NodeKey, enrollment.PublicKey) ||
		target.Receipt.State != "ADMITTED" || len(target.Acknowledgement) != 0 || resolved(s, input.RestoreOperation) ||
		target.Envelope != input.RestoreEnvelopeDigest || target.Configuration != configuration {
		return 0, ErrConflict
	}
	_, original, err := r.readCommand(target)
	if err != nil {
		return 0, err
	}
	if original.Service != identity(r.signer.Public().(ed25519.PublicKey)) || original.Request.ExpectedRevision != input.ExpectedRevision ||
		original.Active(time.Now()) != nil {
		return 0, ErrDenied
	}
	// The original intent already passed the observation gate. Losing a
	// response must not require a second admission or a matching old report.
	if replay {
		return original.Request.ExpiresUnix, nil
	}
	if maxAge < time.Second || maxAge > 24*time.Hour {
		return 0, ErrDenied
	}
	report, _, err := r.readReport(s, enrollment.Node, input.Domain)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	if !oneOf(report.Format, RestoreControlReportFormat, PeerCapacityReportFormat, ExternalHistoryReportFormat) || report.Tenant != input.Tenant ||
		report.EnrollmentRevision != enrollment.Revision || report.ConfigurationRevision != input.ExpectedRevision ||
		!enrollment.Active(now) || now.Unix()-report.ObservedUnix > int64(maxAge/time.Second) {
		return 0, ErrConflict
	}
	if report.Format == ExternalHistoryReportFormat && !r.externalHistoryCurrent(ctx, s, report, now) {
		return 0, ErrConflict
	}
	for _, observed := range report.Commands {
		if observed.Operation != input.RestoreOperation {
			continue
		}
		if observed.Kind == "restore" && observed.EnvelopeDigest == target.Envelope &&
			observed.Generation == original.Request.Generation && observed.StartedUnix >= original.AdmittedUnix && oneOf(observed.Phase, "QUEUED", "RUNNING", "RETRY_WAIT") &&
			(input.Kind == "pause" && observed.RestoreControl == "AVAILABLE" ||
				input.Kind == "resume" && observed.RestoreControl == "PAUSED") {
			return original.Request.ExpiresUnix, nil
		}
		break
	}
	return 0, ErrConflict
}
