package ingress

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestIngressPublicationBindsAuthenticatedSource(t *testing.T) {
	f := network(t, nil)
	ctx := t.Context()
	replica := ingressAuditReplica(t, f.fixture, f.serverCert)
	must(t, os.WriteFile(f.input, []byte("authenticated publication test"), 0600))
	v, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"private/data"}})
	must(t, err)
	raw, roots := f.catalog(t, []string{v.Version})
	for id, data := range roots {
		_, err := f.client.Write(ctx, filekit.Object{ID: id, Bytes: len(data)}, data)
		must(t, err)
	}

	// Present the exact authorized catalog and route from a different
	// certificate rooted in the same CA.
	rogue := f.ca.node(t)
	client, _, err := peer.AuthenticatedHTTP(f.server.URL, rogue, f.ca.roots, certID(t, rogue), f.intent.Ingress, httpLimits)
	must(t, err)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, f.server.URL+route(f.intent)+"/catalog", bytes.NewReader(raw))
	must(t, err)
	req.Header.Set("Outpost-Authority", f.intent.Authority)
	req.Header.Set("Content-Type", "application/json")
	before, err := replica.Status(ctx)
	must(t, err)
	res, err := client.Do(req)
	must(t, err)
	must(t, res.Body.Close())
	after, err := replica.Status(ctx)
	must(t, err)
	if res.StatusCode != http.StatusForbidden || after.Revision != before.Revision || after.LatestComplete != "" || len(after.Complete) != 0 {
		t.Fatalf("wrong source changed publication state: HTTP %d, revision %d to %d", res.StatusCode, before.Revision, after.Revision)
	}

	id := storage.Hash(raw)
	batch, receipt, err := f.client.FinishStep(ctx, raw)
	must(t, err)
	if !batch.Complete || receipt == nil || receipt.Generation != id || receipt.Operation != f.intent.Operation {
		t.Fatal("authorized source did not receive a receipt for its catalog and operation")
	}
	want := generation.PublicationIntent{Actor: f.intent.Source, Peer: f.intent.Source, Target: f.intent.Ingress,
		Operation: f.intent.Operation, Reason: "SOURCE_INGRESS"}
	saved := onlyIngressPublication(t, replica, id, f.intent.Sequence, want)
	batch, replay, err := f.client.FinishStep(ctx, raw)
	must(t, err)
	if !batch.Complete || replay == nil || *replay != *receipt {
		t.Fatal("source retry changed its receipt")
	}
	if again := onlyIngressPublication(t, replica, id, f.intent.Sequence, want); !reflect.DeepEqual(again, saved) {
		t.Fatal("source retry changed publication attribution")
	}
}

func TestIngressPublicationBindsLocalResume(t *testing.T) {
	ctx := t.Context()
	ca := newCA(t)
	source, holder := ca.node(t), ca.node(t)
	f := setupIDs(t, certID(t, source), certID(t, holder))
	replica := ingressAuditReplica(t, f, holder)
	must(t, os.WriteFile(f.input, []byte("frozen local publication test"), 0600))
	v, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"private/data"}})
	must(t, err)
	raw, roots := f.catalog(t, []string{v.Version})
	f.roots(t, roots)
	_, err = f.session.prepare(ctx, raw)
	must(t, err)

	// Reopen a frozen capture with a historical intake intent. The current
	// owner grant authorizes only this catalog, with no source request.
	intent := f.intent
	intent.NotBefore, intent.ExpiresUnix = f.authority.NotBefore, f.authority.NotBefore+2
	oldIntent, err := SignIntent(intent, f.options.Authority, f.options.Owner, f.writer, time.Unix(intent.NotBefore, 0))
	must(t, err)
	f.session.state.Intent = oldIntent
	must(t, f.session.save())
	must(t, f.source.Close())
	f.source = nil
	must(t, f.session.Close())
	f.session = nil

	opts := f.options
	opts.Intent, opts.Initialize = oldIntent, false
	now := time.Now()
	if _, _, err := VerifyIntent(oldIntent, opts.Authority, opts.Owner, now); err == nil {
		t.Fatal("test requires an expired intake intent")
	}
	id := storage.Hash(raw)
	grant := Settlement{Format: SettlementFormat, Purpose: SettlementPublish, ID: storage.Hash([]byte("resume sealed publication")),
		Authority: intent.Authority, Intent: storage.Hash(oldIntent), Operation: intent.Operation, Source: intent.Source,
		Ingress: intent.Ingress, Tenant: intent.Tenant, Domain: intent.Domain, Repository: intent.Repository, Epoch: intent.Epoch,
		Generation: id, NotBefore: now.Unix(), ExpiresUnix: now.Add(5 * time.Minute).Unix()}
	opts.publishGrant, err = SignSettlement(grant, opts.Authority, opts.Intent, f.control, now)
	must(t, err)
	ordinary := opts
	ordinary.publishGrant = nil
	if s, err := OpenSession(ctx, ordinary); err == nil {
		must(t, s.Close())
		t.Fatal("expired intake intent opened for ordinary publication")
	}
	s, err := openSessionFor(ctx, opts, sessionPublish)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	if _, _, err := s.FinishBatch(ctx, []byte("unrelated catalog"), 256, 256<<20); !errors.Is(err, ErrConflict) {
		t.Fatalf("local grant accepted a substituted catalog: %v", err)
	}

	batch, receipt, err := s.FinishBatch(ctx, raw, 256, 256<<20)
	must(t, err)
	if !batch.Complete || receipt.Generation != id || receipt.Operation != intent.Operation || receipt.PublishedWith != string(opts.publishGrant) {
		t.Fatal("local resume lost its catalog, operation, or current grant")
	}
	want := generation.PublicationIntent{Actor: intent.Ingress, Peer: intent.Source, Target: intent.Ingress,
		Operation: intent.Operation, Reason: "HOLDER_INGRESS"}
	saved := onlyIngressPublication(t, replica, id, intent.Sequence, want)
	batch, replay, err := s.FinishBatch(ctx, raw, 256, 256<<20)
	must(t, err)
	if !batch.Complete || replay != receipt {
		t.Fatal("local retry changed its receipt")
	}
	if again := onlyIngressPublication(t, replica, id, intent.Sequence, want); !reflect.DeepEqual(again, saved) {
		t.Fatal("local retry changed publication attribution")
	}
}

func ingressAuditReplica(t *testing.T, f *fixture, holder tls.Certificate) *generation.Replica {
	t.Helper()
	dir := filepath.Join(f.base, "audit-replica")
	must(t, os.Mkdir(dir, 0700))
	r, err := generation.OpenWorkerAt(nil, dir, f.authority.Trust, true, holder.PrivateKey.(ed25519.PrivateKey))
	must(t, err)
	t.Cleanup(func() { must(t, r.Close()) })
	must(t, r.EnableIndexCopy(t.Context()))
	f.options.Replica = r
	f.session.replica = r
	return r
}

func onlyIngressPublication(t *testing.T, replica *generation.Replica, id string, sequence uint64, intent generation.PublicationIntent) generation.PublicationRecord {
	t.Helper()
	ctx := t.Context()
	status, err := replica.Status(ctx)
	must(t, err)
	if status.LatestComplete != id || len(status.Complete) != 1 {
		t.Fatal("expected exactly one published replica generation")
	}
	var saved generation.PublicationRecord
	var count int
	for rev := uint64(1); rev <= status.Revision; rev++ {
		record, err := replica.Publication(ctx, rev)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		must(t, err)
		if record.Revision != rev || record.Result != "PUBLISHED" || record.Generation != id || record.Sequence != sequence ||
			record.PublicationIntent != intent || record.AdmittedUnix <= 0 || record.ConfirmedUnix < record.AdmittedUnix ||
			len(record.Signature) != ed25519.SignatureSize {
			t.Fatalf("wrong publication attribution for revision %d", rev)
		}
		saved = record
		count++
	}
	if count != 1 {
		t.Fatalf("expected one durable publication receipt, got %d", count)
	}
	return saved
}
