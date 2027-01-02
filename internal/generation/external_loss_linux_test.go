package generation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestExternalLossEvidenceRequiresStableCheckpoint(t *testing.T) {
	trusted, writer, _ := trust(t)
	one, objects := synthetic(t, trusted, writer, 1, "external-loss-first")
	two, secondObjects := synthetic(t, trusted, writer, 1, "external-loss-second")
	firstCatalog, err := VerifyCatalog(one, trusted)
	ok(t, err)
	secondCatalog, err := VerifyCatalog(two, trusted)
	ok(t, err)
	firstKit, secondKit := firstCatalog.Kits[0], secondCatalog.Kits[0]
	secondKit.File = Hash([]byte("second external loss file"))
	anchor := firstCatalog
	anchor.Kits = []Kit{firstKit, secondKit}
	slices.SortFunc(anchor.Kits, func(a, b Kit) int { return strings.Compare(a.File, b.File) })
	catalog, err := SignCatalog(anchor, writer)
	ok(t, err)
	checkpoint := Hash(catalog)
	for id, data := range secondObjects {
		objects[id] = data
	}
	first, second := firstKit.Objects[0], secondKit.Objects[0]
	firstVersion := RecordedDamageVersion{File: firstKit.File, Version: firstKit.Version}
	var bothVersions []RecordedDamageVersion
	for _, kit := range anchor.Kits {
		bothVersions = append(bothVersions, RecordedDamageVersion{File: kit.File, Version: kit.Version})
	}

	var gaps, full []string
	gaps = append(gaps, first.ID, second.ID)
	slices.Sort(gaps)
	for id := range objects {
		full = append(full, id)
	}
	slices.Sort(full)
	localView := func(t *testing.T) LossView {
		t.Helper()
		view := LossView{Holder: Hash([]byte("materialized loss holder")), Directory: temp(t)}
		ok(t, os.Mkdir(filepath.Join(view.Directory, "catalogs"), 0700))
		ok(t, os.Mkdir(filepath.Join(view.Directory, "objects"), 0700))
		ok(t, os.WriteFile(filepath.Join(view.Directory, "catalogs", checkpoint), catalog, 0600))
		for id, data := range objects {
			if id != first.ID && id != second.ID {
				ok(t, os.WriteFile(filepath.Join(view.Directory, "objects", id), data, 0600))
			}
		}
		return view
	}

	type call struct {
		target string
		object string // Empty for the opening or closing catalog request.
	}
	read := func(t *testing.T, calls *[]call, label string,
		catalogAt func(int) ([]byte, error), blob func(Object) ([]byte, error)) ExternalLossReader {
		t.Helper()
		target := Hash([]byte(label))
		var catalogs int
		return ExternalLossReader{
			Target: target,
			Catalog: func(_ context.Context, expected string, requested Trust) ([]byte, error) {
				if expected != checkpoint || !reflect.DeepEqual(requested, trusted) {
					t.Fatal("reader was queried outside the exact checkpoint and trust tuple")
				}
				*calls = append(*calls, call{target: target})
				catalogs++
				return catalogAt(catalogs)
			},
			ReadBlob: func(_ context.Context, ref Object) ([]byte, error) {
				if data, ok := objects[ref.ID]; !ok || len(data) != ref.Bytes {
					t.Fatal("reader was queried for a dependency outside the anchor")
				}
				*calls = append(*calls, call{target, ref.ID})
				return blob(ref)
			},
		}
	}
	stable := func(int) ([]byte, error) { return bytes.Clone(catalog), nil }
	sequence := func(target string, ids []string) []call {
		result := []call{{target: target}}
		for _, id := range ids {
			result = append(result, call{target, id})
		}
		return append(result, call{target: target})
	}
	viewResult := func(target, state string, count int) LossViewAssessment {
		return LossViewAssessment{Holder: target, External: true, State: state, ObjectsRead: count}
	}
	assess := func(t *testing.T, local []LossView, readers []ExternalLossReader, unknown []RecordedDamageVersion) LossAssessment {
		t.Helper()
		got, err := AssessExternalLoss(t.Context(), checkpoint, catalog, trusted, local, readers)
		ok(t, err)
		state := "ALL_REQUIRED_OBJECTS_FOUND"
		if len(unknown) != 0 {
			state = "UNKNOWN"
		}
		if got.Format != ExternalLossAssessmentFormat || got.Scope != "DECLARED_VIEWS_AND_EXTERNAL_READBACK" ||
			got.Generation != checkpoint || got.Domain != trusted.Domain || got.Repository != trusted.Repository ||
			got.Epoch != trusted.Epoch || got.State != state || len(got.Affected) != 0 ||
			!slices.Equal(got.UnknownVersions, unknown) || len(got.Views) != len(local)+len(readers) {
			t.Fatalf("unexpected external loss assessment: %+v", got)
		}
		return got
	}

	t.Run("complementary-remote-gaps", func(t *testing.T) {
		local := localView(t)
		var calls []call
		left := read(t, &calls, "first external holder", stable, func(ref Object) ([]byte, error) {
			if ref == first {
				return objects[ref.ID], nil
			}
			return nil, os.ErrNotExist
		})
		right := read(t, &calls, "second external holder", stable, fetch(objects))
		spare := read(t, &calls, "unnecessary external holder", stable, fetch(objects))
		got := assess(t, []LossView{local}, []ExternalLossReader{left, right, spare}, nil)
		wantCalls := append(sequence(left.Target, gaps), sequence(right.Target, []string{second.ID})...)
		wantViews := []LossViewAssessment{
			{Holder: local.Holder, State: "CHECKPOINT_ADMITTED"},
			viewResult(left.Target, "CHECKPOINT_ADMITTED", 1),
			viewResult(right.Target, "CHECKPOINT_ADMITTED", 1),
			viewResult(spare.Target, "NOT_NEEDED", 0),
		}
		if !slices.Equal(calls, wantCalls) || !slices.Equal(got.Views, wantViews) {
			t.Fatalf("unexpected remote reads or credited views: %v, %v", calls, got.Views)
		}
	})

	t.Run("remote-only", func(t *testing.T) {
		var calls []call
		reader := read(t, &calls, "only external holder", stable, fetch(objects))
		got := assess(t, nil, []ExternalLossReader{reader}, nil)
		if !slices.Equal(calls, sequence(reader.Target, full)) ||
			got.Views[0] != viewResult(reader.Target, "CHECKPOINT_ADMITTED", len(full)) {
			t.Fatalf("standalone external reader did not verify the entire closure: %v, %v", calls, got.Views)
		}
	})

	unavailable := errors.New("synthetic target unavailable")
	notFound := func(int) ([]byte, error) { return nil, os.ErrNotExist }
	foreign := func(int) ([]byte, error) { return two, nil }
	loseClosingAnchor := func(closing func(int) ([]byte, error)) func(int) ([]byte, error) {
		return func(n int) ([]byte, error) {
			if n == 1 {
				return stable(n)
			}
			return closing(n)
		}
	}
	for _, tc := range []struct {
		name      string
		catalogAt func(int) ([]byte, error)
		reads     bool
	}{
		{name: "missing-opening-catalog", catalogAt: notFound},
		{name: "different-opening-catalog", catalogAt: foreign},
		{name: "missing-closing-catalog", catalogAt: loseClosingAnchor(notFound), reads: true},
		{name: "different-closing-catalog", catalogAt: loseClosingAnchor(foreign), reads: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []call
			reader := read(t, &calls, tc.name, tc.catalogAt, fetch(objects))
			got := assess(t, []LossView{localView(t)}, []ExternalLossReader{reader}, bothVersions)
			wantCalls := []call{{target: reader.Target}}
			if tc.reads {
				wantCalls = sequence(reader.Target, gaps)
			}
			if !slices.Equal(calls, wantCalls) || got.Views[1] != viewResult(reader.Target, "UNAVAILABLE", 0) {
				t.Fatalf("unstable catalog credited a remote read: %v, %v", calls, got.Views)
			}
		})
	}

	corrupt := bytes.Clone(objects[first.ID])
	corrupt[0] ^= 1
	for _, tc := range []struct {
		name string
		data []byte
		err  error
	}{
		{name: "object-not-found", err: os.ErrNotExist},
		{name: "object-unavailable", err: unavailable},
		{name: "object-byte-substitution", data: corrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []call
			reader := read(t, &calls, tc.name, stable, func(ref Object) ([]byte, error) {
				if ref == first {
					return tc.data, tc.err
				}
				return objects[ref.ID], nil
			})
			got := assess(t, []LossView{localView(t)}, []ExternalLossReader{reader}, []RecordedDamageVersion{firstVersion})
			if !slices.Equal(calls, sequence(reader.Target, gaps)) ||
				got.Views[1] != viewResult(reader.Target, "CHECKPOINT_ADMITTED", 1) {
				t.Fatalf("bad object hid the other verified dependency or was counted as verified: %v, %v", calls, got.Views)
			}
		})
	}

	t.Run("cancellation", func(t *testing.T) {
		var calls []call
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reader := read(t, &calls, "cancelled external holder", stable, func(ref Object) ([]byte, error) {
			cancel()
			return objects[ref.ID], nil
		})
		spare := read(t, &calls, "external holder after cancellation", stable, fetch(objects))
		got, err := AssessExternalLoss(ctx, checkpoint, catalog, trusted, []LossView{localView(t)}, []ExternalLossReader{reader, spare})
		wantCalls := []call{{target: reader.Target}, {reader.Target, gaps[0]}}
		if !errors.Is(err, context.Canceled) || got.Format != "" || !slices.Equal(calls, wantCalls) {
			t.Fatalf("cancelled assessment exposed evidence or performed another read: %v, %v", got, calls)
		}
	})

	t.Run("reject-invalid-input-before-contact", func(t *testing.T) {
		var calls []call
		local := localView(t)
		reader := read(t, &calls, "external holder with identity", stable, fetch(objects))
		collision := reader
		collision.Target = local.Holder
		_, wrongSigner, _ := trust(t)
		untrusted, err := SignCatalog(anchor, wrongSigner)
		ok(t, err)
		for _, tc := range []struct {
			name, expected string
			raw            []byte
			readers        []ExternalLossReader
		}{
			{"duplicate-target", checkpoint, catalog, []ExternalLossReader{reader, reader}},
			{"collision-with-local-holder", checkpoint, catalog, []ExternalLossReader{collision}},
			{"wrong-anchor-digest", Hash(two), catalog, []ExternalLossReader{reader}},
			{"wrong-anchor-signer", Hash(untrusted), untrusted, []ExternalLossReader{reader}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := AssessExternalLoss(t.Context(), tc.expected, tc.raw, trusted, []LossView{local}, tc.readers)
				if !errors.Is(err, ErrInvalid) || got.Format != "" || len(calls) != 0 {
					t.Fatalf("invalid assessment contacted a reader or returned evidence: %v, %v", got, calls)
				}
			})
		}
	})
}
