package generation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/nd4y/outpost/internal/localfs"
)

const LossAssessmentFormat = "outpost-materialized-loss-assessment-1"
const MaxLossViews = 16

type LossView struct {
	Holder    string `json:"holder"`
	Directory string `json:"directory"`
}

type LossViewAssessment struct {
	Holder      string `json:"holder"`
	State       string `json:"state"`
	External    bool   `json:"external,omitempty"`
	ObjectsRead int    `json:"objectsRead,omitempty"`
}

type LossAssessment struct {
	Format          string                  `json:"format"`
	Scope           string                  `json:"scope"`
	Generation      string                  `json:"generation"`
	Domain          string                  `json:"domain"`
	Repository      string                  `json:"repository"`
	Epoch           uint64                  `json:"epoch"`
	State           string                  `json:"state"`
	Views           []LossViewAssessment    `json:"views"`
	Affected        []RecordedDamageVersion `json:"affected"`
	UnknownVersions []RecordedDamageVersion `json:"unknownVersions"`
}

type lossProbe byte

const (
	lossUnknown lossProbe = iota
	lossPresent
	lossMissing
	lossDamaged
)

type lossDirectoryStamp struct {
	device, inode, mount uint64
	modified, changed    syscall.Timespec
}

type heldLossView struct {
	root, objects          *os.Root
	rootStamp, objectStamp lossDirectoryStamp
	probes                 []lossProbe
	damaged                map[int]catalogStamp
}

// AssessMaterializedLoss examines only the caller's declared frozen views. An
// empty Directory declares an unavailable holder. A missing or damaged object
// is conclusive only when every declared view provides stable negative evidence
// for the same dependency. Surviving objects may come from different views.
// Keep the actual view contents frozen for the whole assessment. The final
// pass rejects observable changes but does not freeze filesystems.
func AssessMaterializedLoss(ctx context.Context, expected string, catalog []byte, trust Trust, views []LossView) (LossAssessment, error) {
	return assessLoss(ctx, expected, catalog, trust, views, nil)
}

func assessLoss(ctx context.Context, expected string, catalog []byte, trust Trust, views []LossView, readers []ExternalLossReader) (LossAssessment, error) {
	if err := ctx.Err(); err != nil {
		return LossAssessment{}, err
	}
	if !validID(expected) || len(catalog) == 0 || len(catalog) > MaxCatalog || Hash(catalog) != expected || !validLossViews(views) {
		return LossAssessment{}, ErrInvalid
	}
	checkpoint, err := VerifyCatalog(catalog, trust)
	if err != nil {
		return LossAssessment{}, err
	}
	refs, err := closure(checkpoint)
	if err != nil {
		return LossAssessment{}, err
	}
	ids := make([]string, 0, len(refs))
	for id := range refs {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	opened := make([]*heldLossView, len(views))
	defer func() {
		for _, held := range opened {
			if held != nil {
				held.close()
			}
		}
	}()
	identities := map[[2]uint64]bool{}
	for i, view := range views {
		if err := ctx.Err(); err != nil {
			return LossAssessment{}, err
		}
		if view.Directory == "" {
			continue
		}
		held, err := openLossView(view.Directory, expected, catalog)
		if err != nil {
			continue
		}
		opened[i] = held
		for _, stamp := range []lossDirectoryStamp{held.rootStamp, held.objectStamp} {
			key := [2]uint64{stamp.device, stamp.inode}
			if identities[key] {
				return LossAssessment{}, ErrInvalid
			}
			identities[key] = true
		}
	}

	buffer := make([]byte, objectHashBufferSize)
	for _, held := range opened {
		if held == nil {
			continue
		}
		held.probes = make([]lossProbe, len(ids))
		for i, id := range ids {
			if err := ctx.Err(); err != nil {
				return LossAssessment{}, err
			}
			probe, stamp := probeLossObject(ctx, held.objects, refs[id], buffer)
			held.probes[i] = probe
			if probe == lossDamaged {
				if held.damaged == nil {
					held.damaged = map[int]catalogStamp{}
				}
				held.damaged[i] = stamp
			}
		}
	}

	out := LossAssessment{
		Format: LossAssessmentFormat, Scope: "DECLARED_MATERIALIZED_VIEWS", Generation: expected,
		Domain: checkpoint.Domain, Repository: checkpoint.Repository, Epoch: checkpoint.Epoch,
		State: "ALL_REQUIRED_OBJECTS_FOUND", Views: make([]LossViewAssessment, len(views)),
		Affected: []RecordedDamageVersion{}, UnknownVersions: []RecordedDamageVersion{},
	}
	present := map[string]bool{}
	local := len(views) - len(readers)
	if len(readers) > 0 {
		out.Format, out.Scope = ExternalLossAssessmentFormat, "DECLARED_VIEWS_AND_EXTERNAL_READBACK"
		if err := probeExternalGaps(ctx, readers, expected, catalog, trust, ids, refs, opened[:local], views[:local], out.Views[local:], present); err != nil {
			return LossAssessment{}, err
		}
	}
	negative := map[string]int{}
	for i, view := range views[:local] {
		if err := ctx.Err(); err != nil {
			return LossAssessment{}, err
		}
		out.Views[i] = LossViewAssessment{Holder: view.Holder, State: "UNAVAILABLE"}
		held := opened[i]
		if held == nil || !held.current(view.Directory, expected, catalog) {
			continue
		}
		out.Views[i].State = "CHECKPOINT_ADMITTED"
		for j, probe := range held.probes {
			switch probe {
			case lossPresent:
				present[ids[j]] = true
			case lossMissing, lossDamaged:
				negative[ids[j]]++
			}
		}
	}
	// Only unanimous candidates can support a loss result. Check them again
	// after all payload observations, without reading the payload twice.
	lost := map[string]bool{}
	for i, id := range ids {
		// A GET failure is never conclusive negative evidence. Even a
		// repeated 404 might be access filtering or a stale storage view.
		if len(readers) > 0 || present[id] || negative[id] != len(views) {
			continue
		}
		lost[id] = true
		for _, held := range opened {
			if err := ctx.Err(); err != nil {
				return LossAssessment{}, err
			}
			if !held.confirmsNegative(i, id) {
				delete(lost, id)
				break
			}
		}
	}
	if len(lost) != 0 {
		changed := false
		for i, held := range opened {
			if err := ctx.Err(); err != nil {
				return LossAssessment{}, err
			}
			if !held.currentDirectories(views[i].Directory) {
				out.Views[i].State = "UNAVAILABLE"
				changed = true
			}
		}
		if changed {
			clear(lost)
			clear(present)
			for i, held := range opened {
				if out.Views[i].State == "CHECKPOINT_ADMITTED" {
					for j, probe := range held.probes {
						if probe == lossPresent {
							present[ids[j]] = true
						}
					}
				}
			}
		}
	}
	for _, kit := range checkpoint.Kits {
		if err := ctx.Err(); err != nil {
			return LossAssessment{}, err
		}
		affected := lost[kit.Root.ID]
		unknown := !present[kit.Root.ID]
		for _, object := range kit.Objects {
			if lost[object.ID] {
				affected = true
				break
			}
			unknown = unknown || !present[object.ID]
		}
		version := RecordedDamageVersion{File: kit.File, Version: kit.Version}
		if affected {
			out.Affected = append(out.Affected, version)
		} else if unknown {
			out.UnknownVersions = append(out.UnknownVersions, version)
		}
	}
	if len(out.Affected) != 0 {
		out.State = "LOSS_CONFIRMED_IN_DECLARED_SCOPE"
	} else if len(out.UnknownVersions) != 0 {
		out.State = "UNKNOWN"
	}
	if err := ctx.Err(); err != nil {
		return LossAssessment{}, err
	}
	return out, nil
}

func validLossViews(views []LossView) bool {
	if len(views) == 0 || len(views) > MaxLossViews {
		return false
	}
	holders := map[string]bool{}
	paths := []string{}
	for _, view := range views {
		if !validID(view.Holder) || holders[view.Holder] {
			return false
		}
		holders[view.Holder] = true
		dir := view.Directory
		if dir == "" {
			continue
		}
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || len(dir) > 4095 || strings.ContainsRune(dir, 0) {
			return false
		}
		for _, other := range paths {
			if dir == other || strings.HasPrefix(dir, other+"/") || strings.HasPrefix(other, dir+"/") {
				return false
			}
		}
		paths = append(paths, dir)
	}
	return true
}

func openLossDirectories(dir string) (_ *heldLossView, err error) {
	root, err := localfs.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	objects, err := localfs.OpenAt(root, "objects", false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			objects.Close()
		}
	}()
	held := &heldLossView{root: root, objects: objects}
	held.rootStamp, err = stampLossDirectory(root)
	if err != nil {
		return nil, err
	}
	held.objectStamp, err = stampLossDirectory(objects)
	if err != nil {
		return nil, err
	}
	if held.rootStamp.mount != held.objectStamp.mount {
		return nil, localfs.ErrBoundary
	}
	return held, nil
}

func openLossView(dir, expected string, catalog []byte) (*heldLossView, error) {
	held, err := openLossDirectories(dir)
	if err != nil {
		return nil, err
	}
	raw, err := read(held.root, "catalogs/"+expected, len(catalog))
	if err != nil {
		held.close()
		return nil, err
	}
	if !bytes.Equal(raw, catalog) {
		held.close()
		return nil, ErrInvalid
	}
	return held, nil
}

func (v *heldLossView) current(dir, expected string, catalog []byte) bool {
	fresh, err := openLossView(dir, expected, catalog)
	if err != nil {
		return false
	}
	defer fresh.close()
	return fresh.rootStamp == v.rootStamp && fresh.objectStamp == v.objectStamp
}

func (v *heldLossView) currentDirectories(dir string) bool {
	fresh, err := openLossDirectories(dir)
	if err != nil {
		return false
	}
	defer fresh.close()
	return fresh.rootStamp == v.rootStamp && fresh.objectStamp == v.objectStamp
}

func (v *heldLossView) confirmsNegative(index int, id string) bool {
	f, err := localfs.OpenFile(v.objects, id, os.O_RDONLY, 0)
	if err != nil {
		return v.probes[index] == lossMissing && errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	if v.probes[index] != lossDamaged {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	stamp, err := stampOf(info)
	observed, known := v.damaged[index]
	return err == nil && known && stamp == observed
}

func (v *heldLossView) close() {
	v.objects.Close()
	v.root.Close()
}

func stampLossDirectory(root *os.Root) (lossDirectoryStamp, error) {
	dir, err := root.Open(".")
	if err != nil {
		return lossDirectoryStamp{}, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return lossDirectoryStamp{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return lossDirectoryStamp{}, ErrInvalid
	}
	mount, err := localfs.MountID(dir)
	if err != nil {
		return lossDirectoryStamp{}, err
	}
	return lossDirectoryStamp{device: stat.Dev, inode: stat.Ino, mount: mount, modified: stat.Mtim, changed: stat.Ctim}, nil
}

func probeLossObject(ctx context.Context, objects *os.Root, ref Object, buffer []byte) (lossProbe, catalogStamp) {
	f, err := localfs.OpenFile(objects, ref.ID, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return lossMissing, catalogStamp{}
	}
	if err != nil {
		return lossUnknown, catalogStamp{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return lossUnknown, catalogStamp{}
	}
	before, err := stampOf(info)
	if err != nil || before.Size < 0 || before.Size > MaxObject {
		return lossUnknown, catalogStamp{}
	}

	result := lossDamaged
	if before.Size == int64(ref.Bytes) {
		hash := sha256.New()
		n, err := io.CopyBuffer(hash, io.LimitReader(objectContextReader{ctx: ctx, reader: f}, before.Size+1), buffer)
		if err != nil || n != before.Size {
			return lossUnknown, catalogStamp{}
		}
		if hex.EncodeToString(hash.Sum(nil)) == ref.ID {
			result = lossPresent
		}
	}

	after, err := objects.Lstat(ref.ID)
	if err != nil {
		return lossUnknown, catalogStamp{}
	}
	stamp, err := stampOf(after)
	if err != nil || stamp != before || ctx.Err() != nil {
		return lossUnknown, catalogStamp{}
	}
	return result, before
}

type objectContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r objectContextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
