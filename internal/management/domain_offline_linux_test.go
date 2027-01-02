package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
)

func applyDomainDeadline(t *testing.T, f *fixture, cfg *control.Config, until int64, operation string) {
	t.Helper()
	cfg.Revision++
	cfg.Domains[0].OfflineUntilUnix = until
	input := configurationMutation(t, f, *cfg, operation, cfg.Revision-1)
	preview, err := f.r.PreviewConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	if len(preview.ChangedDomains) != 1 || preview.ChangedDomains[0] != cfg.Domains[0].Trust.Domain {
		t.Fatal("deadline change must be visible only in its domain")
	}
	input.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
}

func TestManagementDomainPolicyShowsIndependentOfflineWindow(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	cfg := domainPolicyFixture(t, h)
	read := func(index int, until int64, state string) DomainPolicy {
		t.Helper()
		domain := cfg.Domains[index].Trust.Domain
		status, raw := h.request(t, h.owner, "GET", h.base()+"/domains/"+domain+"/policy", nil)
		if status != 200 {
			t.Fatal("domain policy unavailable", status)
		}
		var view DomainPolicy
		must(t, json.Unmarshal(raw, &view))
		if view.Domain != domain || view.ConfigurationState != "ACTIVE" || view.ExpiresUnix != cfg.ExpiresUnix ||
			view.OfflineUntilUnix != until || view.TransferState != state ||
			len(view.Sources) != 1 || view.Sources[0].State != state || view.Sources[0].ExpiresUnix != until {
			t.Fatal("domain window or effective ingress state differs from policy")
		}
		return view
	}
	read(0, cfg.ExpiresUnix, "ACTIVE")
	until := cfg.ExpiresUnix - 600
	applyDomainDeadline(t, f, &cfg, until, "shorten-domain")
	view := read(0, until, "ACTIVE")
	if len(view.Capabilities) != 1 || view.Capabilities[0].ExpiresUnix != until ||
		!bytes.Equal(view.Capabilities[0].Authority, cfg.Commands[0]) {
		t.Fatal("operator view must bound the offer without rewriting the signed grant")
	}
	expired := cfg.NotBefore + 1
	applyDomainDeadline(t, f, &cfg, expired, "expire-domain")
	if len(read(0, expired, "INACTIVE").Capabilities) != 0 {
		t.Fatal("expired domain still offers commands")
	}
	read(1, cfg.ExpiresUnix, "ACTIVE")
	applyDomainDeadline(t, f, &cfg, 0, "renew-domain")
	if len(read(0, cfg.ExpiresUnix, "ACTIVE").Capabilities) != 1 {
		t.Fatal("inherited deadline did not restore command availability")
	}
}

func TestManagementDomainDeadlineBoundsCommandsAndPreservesAcks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		f := newFixture(t)
		cfg, req, node := commandFixture(t, f)
		until := time.Now().Unix() + 60
		applyDomainDeadline(t, f, &cfg, until, "command-window")
		req.ExpectedRevision = cfg.Revision
		req.ExpiresUnix = until + 1
		if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req); !errors.Is(err, ErrDenied) {
			t.Fatal("command may outlive domain", err)
		}
		req.ExpiresUnix = until
		admitted, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
		must(t, err)
		queue, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 8)
		must(t, err)
		if len(queue) != 1 {
			t.Fatal("command ending at the domain deadline was not published")
		}
		ack := commandAck(t, f, queue[0].Document)
		time.Sleep(time.Minute) // Advance the virtual clock to the exclusive boundary.
		f.reopen(t)
		newRequest := req
		newRequest.Operation, newRequest.ExpiresUnix = id("fresh-after-expiry"), until+60
		if _, err = f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, newRequest); !errors.Is(err, ErrDenied) {
			t.Fatal("new command admitted at expiry", err)
		}
		same, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
		must(t, err)
		if same != admitted {
			t.Fatal("published command replay did not return the existing receipt")
		}
		queued, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 8)
		must(t, err)
		if len(queued) != 1 || !bytes.Equal(queued[0].Document, queue[0].Document) {
			t.Fatal("expiry changed the published command awaiting acknowledgement")
		}
		done, err := f.r.AcknowledgeCommand(ctx, node, f.e.Tenant, f.e.Node, req.Operation, ack)
		must(t, err)
		receipt, err := f.r.Operation(ctx, f.p, f.e.Tenant, req.Operation)
		must(t, err)
		history, _, err := f.r.Audit(ctx, f.p, f.e.Tenant, 0, 256)
		must(t, err)
		if receipt != done || done.State != "COMPLETE" || len(history) == 0 ||
			history[len(history)-1].Operation != req.Operation || history[len(history)-1].State != "COMPLETE" {
			t.Fatal("completed pre-expiry work lost its receipt or audit result")
		}
	})
}

func TestManagementDomainDeadlineDuringCommandPublication(t *testing.T) {
	for _, point := range []string{"management-command-intent-durable", "management-command-envelope-durable"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				cfg, req, node := commandFixture(t, f)
				req.ExpiresUnix = time.Now().Unix() + 60
				applyDomainDeadline(t, f, &cfg, req.ExpiresUnix, "publication-window")
				req.ExpectedRevision = cfg.Revision
				reached := false
				f.r.Fault = func(p string) error {
					if p == point {
						reached = true
						time.Sleep(time.Minute) // Virtual time only.
					}
					return nil
				}
				_, err := f.r.AdmitCommand(t.Context(), f.p, f.e.Tenant, f.e.Node, req)
				if !reached || !errors.Is(err, ErrDenied) {
					t.Fatal("command publication ignored expiry during persistence", err)
				}
				f.reopen(t)
				queue, _, err := f.r.Commands(t.Context(), node, f.e.Tenant, f.e.Node, 0, 8)
				must(t, err)
				if len(queue) != 0 {
					t.Fatal("expired intent became a visible envelope")
				}
			})
		})
	}
}

func TestManagementRetentionPlanObeysTargetDomainDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		cfg, _, _ := commandFixture(t, f)
		cfg.Domains[0].RetirementMinimumCopies = 1
		addRetentionHolder(t, f, &cfg, "trusted")
		trust := cfg.Domains[0].Trust
		until := time.Now().Unix() + 60
		applyDomainDeadline(t, f, &cfg, until, "retirement-window")
		request := RetentionDraftRequest{Format: RetentionPlanRequestFormat, Preview: generation.Permit{
			Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: 1, Operation: id("retirement"), Retire: []string{id("generation")},
			Window: &generation.PermitWindow{Node: f.e.Node, StartUnix: until, ExpiresUnix: until + 300},
		}, HoldCommands: []string{id("hold")}}
		register := func() error {
			_, err := f.r.RegisterRetentionPlan(t.Context(), f.p, f.e.Tenant, trust.Domain, request)
			return err
		}
		if err := register(); !errors.Is(err, ErrDenied) {
			t.Fatal("plan starts outside the target domain window", err)
		}
		request.Preview.Window.StartUnix = time.Now().Unix()
		must(t, register())
		check := func(want string) {
			t.Helper()
			status, err := f.r.RetentionPlanStatus(t.Context(), f.p, f.e.Tenant, trust.Domain, request.Preview.Operation, time.Minute)
			must(t, err)
			if status.State != want || status.Authorization != "NONE" || want == "POLICY_BLOCKED" && status.Draft != nil {
				t.Fatal("unexpected retirement readiness", status.State)
			}
		}
		check("WAITING_FOR_HOLDS")
		time.Sleep(time.Minute)
		check("POLICY_BLOCKED")
		applyDomainDeadline(t, f, &cfg, 0, "retirement-renewal")
		check("WAITING_FOR_HOLDS")
	})
}
