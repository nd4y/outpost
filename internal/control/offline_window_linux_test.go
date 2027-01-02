package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestSignedDomainOfflineWindow(t *testing.T) {
	c, key := configFixture(t)
	owner := key.Public().(ed25519.PublicKey)
	id := c.Domains[0].Trust.Domain
	until := c.NotBefore + 1
	c.Domains[0].OfflineUntilUnix = until
	raw, err := Sign(c, key)
	must(t, err)
	got, err := Verify(raw, owner, c.Node)
	must(t, err)
	if got.DomainDeadlineUnix(id) != until || got.DomainActive(id, time.Unix(c.NotBefore, -1)) ||
		!got.DomainActive(id, time.Unix(c.NotBefore, 0)) || !got.DomainActive(id, time.Unix(until, -1)) ||
		got.DomainActive(id, time.Unix(until, 0)) || got.Active(time.Unix(until, 0)) != nil {
		t.Fatal("domain must have its own half-open window")
	}
	for _, unknown := range []string{"", storage.Hash([]byte("unknown"))} {
		if got.DomainDeadlineUnix(unknown) != 0 || got.DomainActive(unknown, time.Unix(c.NotBefore, 0)) {
			t.Fatal("unknown domain inherited node authority")
		}
	}
	got.Domains[0].OfflineUntilUnix = c.ExpiresUnix
	tampered, err := json.Marshal(got)
	must(t, err)
	if _, err = Verify(tampered, owner, c.Node); !errors.Is(err, ErrDenied) {
		t.Fatal("extended a signed deadline without the owner")
	}
	for _, invalid := range []int64{-1, c.NotBefore - 1, c.NotBefore, c.ExpiresUnix + 1} {
		c.Domains[0].OfflineUntilUnix = invalid
		if c.DomainDeadlineUnix(id) != 0 || c.DomainActive(id, time.Unix(c.NotBefore, 0)) {
			t.Fatal("invalid deadline fell back to the node window")
		}
		if _, err = Sign(c, key); !errors.Is(err, ErrDenied) {
			t.Fatal("signed invalid domain window")
		}
	}
	c.Domains[0].OfflineUntilUnix = c.ExpiresUnix
	_, err = Sign(c, key)
	must(t, err)
	if c.DomainDeadlineUnix(id) != c.ExpiresUnix || c.DomainActive(id, time.Unix(c.ExpiresUnix, 0)) {
		t.Fatal("explicit node expiry did not match the domain boundary")
	}
}

func TestDomainOfflineWindowCacheAndRenewal(t *testing.T) {
	ctx := context.Background()
	c, key := configFixture(t)
	owner := key.Public().(ed25519.PublicKey)
	first := c.Domains[0].Trust.Domain
	other := c.Domains[0]
	second := storage.Hash([]byte("second-domain"))
	other.Trust.Domain, other.Placement.Domain = second, second
	other.Trust.Repository = storage.Hash([]byte("second-repository"))
	c.Domains = append(c.Domains, other)
	at := time.Unix(c.NotBefore+30, 0)
	c.Domains[0].OfflineUntilUnix = at.Unix()
	raw, err := Sign(c, key)
	must(t, err)
	dir := filepath.Join(teststore.Root(t), "domain-cache")
	cache, err := OpenCache(dir, c.Node, owner, true)
	must(t, err)
	before := at.Add(-time.Second)
	must(t, cache.Accept(ctx, raw, before))
	got, err := cache.Current(ctx, before)
	must(t, err)
	if !got.DomainActive(first, before) || !got.DomainActive(second, before) {
		t.Fatal("both domains should be active before the first deadline")
	}
	must(t, cache.Close())
	cache, err = OpenCache(dir, c.Node, owner, false)
	must(t, err)
	defer cache.Close()
	got, err = cache.Current(ctx, at)
	must(t, err)
	if got.DomainActive(first, at) || !got.DomainActive(second, at) || got.DomainDeadlineUnix(second) != c.ExpiresUnix {
		t.Fatal("restart lost independent expiry or blocked the other domain")
	}
	if _, err = cache.Current(ctx, before); !errors.Is(err, ErrRollback) {
		t.Fatal("clock rollback could reactivate the expired domain")
	}
	c.Domains[0].OfflineUntilUnix++
	conflict, err := Sign(c, key)
	must(t, err)
	if !errors.Is(cache.Accept(ctx, conflict, at), ErrRollback) {
		t.Fatal("accepted a deadline change at the same revision")
	}
	c.Revision++
	renewed, err := Sign(c, key)
	must(t, err)
	must(t, cache.Accept(ctx, renewed, at))
	got, err = cache.Current(ctx, at)
	must(t, err)
	if !got.DomainActive(first, at) || !got.DomainActive(second, at) || got.DomainDeadlineUnix(second) != c.ExpiresUnix {
		t.Fatal("signed renewal changed the other domain or failed to reopen the first")
	}
}

func TestDomainOfflineWindowPreservesLegacyEncoding(t *testing.T) {
	// Only the mandatory domain fields were present in this legacy fixture.
	type legacyDomain struct {
		Trust     generation.Trust  `json:"trust"`
		Planner   ed25519.PublicKey `json:"planner"`
		Placement policy.Placement  `json:"placement"`
	}
	for _, format := range []string{Format, SettlementConfigFormat} {
		c, key := configFixture(t)
		c.Format = format
		d := c.Domains[0]
		legacy, err := json.Marshal(legacyDomain{d.Trust, d.Planner, d.Placement})
		must(t, err)
		raw, err := Sign(c, key)
		must(t, err)
		if !bytes.Contains(raw, legacy) || bytes.Contains(raw, []byte("offlineUntilUnix")) {
			t.Fatal("omitted deadline changed legacy domain encoding")
		}
		old, err := Verify(raw, key.Public().(ed25519.PublicKey), c.Node)
		must(t, err)
		if old.DomainDeadlineUnix(d.Trust.Domain) != old.ExpiresUnix {
			t.Fatal("legacy domain did not inherit node expiry")
		}
		var previous legacyDomain
		must(t, storage.Decode(legacy, &previous, MaxConfig))
		c.Domains[0].OfflineUntilUnix = c.ExpiresUnix - 1
		raw, err = Sign(c, key)
		must(t, err)
		var wire struct {
			Domains []json.RawMessage `json:"domains"`
		}
		must(t, json.Unmarshal(raw, &wire))
		if len(wire.Domains) != 1 || storage.Decode(wire.Domains[0], &previous, MaxConfig) == nil {
			t.Fatal("strict legacy reader silently ignored the domain window")
		}
	}
}

func TestDomainOfflineWindowRestrictsCommands(t *testing.T) {
	service, _ := key(t)
	c, key := configFixture(t)
	owner := key.Public().(ed25519.PublicKey)
	d := c.Domains[0].Trust
	at := time.Unix(c.ExpiresUnix-60, 0)
	c.Domains[0].OfflineUntilUnix = at.Unix()
	a := command.Authority{Format: command.AuthorityFormat, Service: service, Node: c.Node, Tenant: storage.Hash([]byte("tenant")), Domain: d.Domain, Repository: d.Repository, WriterEpoch: d.Epoch, AuthorityEpoch: 1, Kinds: []string{"pause"}, NotBefore: c.NotBefore, ExpiresUnix: c.ExpiresUnix}
	grant, err := command.SignAuthority(a, key)
	must(t, err)
	c.Commands = []json.RawMessage{grant}
	raw, err := Sign(c, key)
	must(t, err)
	got, err := Verify(raw, owner, c.Node)
	must(t, err)
	_, err = got.CommandAuthority(grant, owner, at.Add(-time.Nanosecond))
	must(t, err)
	if _, err = got.CommandAuthority(grant, owner, at); !errors.Is(err, ErrInactive) {
		t.Fatal("a still-valid command grant bypassed domain expiry")
	}
	a.NotBefore = at.Unix()
	c.Commands[0], err = command.SignAuthority(a, key)
	must(t, err)
	if _, err = Sign(c, key); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted a command grant wholly outside the domain window")
	}
}

func TestDomainOfflineWindowStillRequiresFullIngressGrant(t *testing.T) {
	c, key := configFixture(t)
	d := &c.Domains[0]
	d.OfflineUntilUnix = c.ExpiresUnix - 60
	d.Placement.Holders = append(d.Placement.Holders, c.Nodes[1].ID)
	a := ingress.Authority{Format: ingress.AuthorityFormat, Tenant: storage.Hash([]byte("tenant")), Profile: storage.Hash([]byte("profile")), Source: c.Node, Ingress: c.Nodes[1].ID, Revision: 1, NotBefore: c.NotBefore, ExpiresUnix: c.ExpiresUnix, Trust: d.Trust, MaxBytes: 32 << 20, MaxObjects: 64}
	grant, err := ingress.SignAuthority(a, key)
	must(t, err)
	c.Ingress = []json.RawMessage{grant}
	_, err = Sign(c, key)
	must(t, err)
	a.ExpiresUnix = d.OfflineUntilUnix
	c.Ingress[0], err = ingress.SignAuthority(a, key)
	must(t, err)
	if _, err = Sign(c, key); !errors.Is(err, ErrDenied) {
		t.Fatal("domain window relaxed full ingress grant coverage")
	}
}
