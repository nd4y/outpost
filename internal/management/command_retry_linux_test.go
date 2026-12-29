package management

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func TestOperatorRetryKeepsSinglePauseReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		_, req, node := commandFixture(t, f)
		ctx := context.Background()
		tenant, target := f.e.Tenant, f.e.Node
		operator := Principal{Actor: id("operator"), Roles: []string{"operator"}, Scopes: []Scope{{tenant, req.Domain}}}
		_, before, err := f.r.Audit(ctx, operator, tenant, 0, 256)
		must(t, err)
		body, err := json.Marshal(req)
		must(t, err)
		var tabs [2]command.Request
		for i := range tabs {
			must(t, json.Unmarshal(body, &tabs[i]))
		}

		// Hold the first admission inside the registry lock until the other
		// tab is blocked too. Neither tab can already have a receipt.
		publish := make(chan struct{})
		var intents, envelopes, publications int
		f.r.Fault = func(point string) error {
			switch point {
			case "management-command-intent-durable":
				intents++
				<-publish
			case "management-command-envelope-durable":
				envelopes++
			case "management-command-published-durable":
				publications++
			}
			return nil
		}
		type result struct {
			receipt Receipt
			err     error
		}
		results := make(chan result, len(tabs))
		for _, input := range tabs {
			go func() {
				receipt, err := f.r.AdmitCommand(ctx, operator, tenant, target, input)
				results <- result{receipt, err}
			}()
		}
		synctest.Wait()
		overlap := len(results) == 0 && intents == 1 && envelopes == 0 && publications == 0
		close(publish)
		first, second := <-results, <-results
		must(t, first.err)
		must(t, second.err)
		admitted := first.receipt
		if !overlap || intents != 1 || envelopes != 1 || publications != 1 {
			t.Fatal("two overlapping operator requests must publish exactly one command")
		}
		if admitted != second.receipt || admitted.Operation != req.Operation || admitted.State != "ADMITTED" ||
			admitted.RequestDigest != commandRequestDigest(operator, target, req) || admitted.ResultDigest != "" {
			t.Fatal("tabs did not receive the same pending pause receipt")
		}

		check := func(want Receipt) ([]byte, uint64) {
			t.Helper()
			got, err := f.r.Operation(ctx, operator, tenant, req.Operation)
			must(t, err)
			if got != want {
				t.Fatal("operation lookup changed the receipt")
			}
			audit, revision, err := f.r.Audit(ctx, operator, tenant, before, 2)
			must(t, err)
			expected := Audit{
				Sequence: before + 1, Actor: operator.Actor, Tenant: tenant, Domain: req.Domain,
				Operation: req.Operation, Action: "COMMAND_PAUSE", Reason: req.Reason, State: want.State,
				ObservedUnix: admitted.ObservedUnix, RequestDigest: admitted.RequestDigest, ResultDigest: want.ResultDigest,
			}
			if len(audit) != 1 || audit[0] != expected {
				t.Fatal("expected a single audit entry for the original operator pause")
			}
			queue, _, err := f.r.Commands(ctx, node, tenant, target, 0, 2)
			must(t, err)
			if want.State == "COMPLETE" {
				if len(queue) != 0 {
					t.Fatal("completed pause was queued again")
				}
				return nil, revision
			}
			if len(queue) != 1 || queue[0].Sequence != expected.Sequence {
				t.Fatal("expected one queued pause linked to the audit entry")
			}
			return queue[0].Document, revision
		}

		raw, revision := check(admitted)
		envelope, _, err := command.VerifyEnvelope(raw, f.options.Owner)
		must(t, err)
		if envelope.Actor != operator.Actor || envelope.Node != target || envelope.Sequence != before+1 ||
			envelope.Request.Digest() != storage.Hash(body) {
			t.Fatal("signed envelope differs from the submitted operator pause")
		}
		retry := func(want Receipt, original []byte, revision uint64) {
			t.Helper()
			f.reopen(t)
			replay, err := f.r.AdmitCommand(ctx, operator, tenant, target, req)
			must(t, err)
			document, after := check(want)
			if replay != want || after != revision || !bytes.Equal(document, original) {
				t.Fatal("retry after reopening changed the receipt, revision or signed command")
			}
		}
		retry(admitted, raw, revision)
		ack := commandAck(t, f, raw)
		done, err := f.r.AcknowledgeCommand(ctx, node, tenant, target, req.Operation, ack)
		must(t, err)
		if done.State != "COMPLETE" || done.Operation != req.Operation || done.RequestDigest != admitted.RequestDigest || done.ResultDigest != storage.Hash(ack) {
			t.Fatal("worker acknowledgement did not complete the original pause")
		}
		_, revision = check(done)
		retry(done, nil, revision)
	})
}
