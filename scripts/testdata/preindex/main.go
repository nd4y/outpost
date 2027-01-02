// This test-only program is built in an archived pre-index source tree.
// Its only private inputs come from stdin. Never print errors or source data.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
)

var invalid = errors.New("preindex fixture failed")
var pin = generation.Hash([]byte("retained restore"))

type history struct {
	IDs      []string `json:"ids"`
	Versions []string `json:"versions"`
}

type request struct {
	Owner  filekit.Owner      `json:"owner"`
	Trust  generation.Trust   `json:"trust"`
	Writer ed25519.PrivateKey `json:"writer"`
	history
}

func (h history) valid() bool {
	return len(h.IDs) == 2 && len(h.Versions) == 2 &&
		h.IDs[0] != h.IDs[1] && h.Versions[0] != h.Versions[1]
}

func (q *request) decode(write bool) bool {
	const limit = 16 << 10
	b, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	if err != nil || len(b) > limit {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(q) != nil || d.Decode(new(json.RawMessage)) != io.EOF || q.Owner.Domain != q.Trust.Domain {
		return false
	}
	if !write {
		return q.Writer == nil && q.Owner.SigningKey == nil && q.valid()
	}
	return q.IDs == nil && q.Versions == nil && len(q.Owner.SigningKey) == ed25519.PrivateKeySize &&
		len(q.Writer) == ed25519.PrivateKeySize && bytes.Equal(q.Writer, ed25519.NewKeyFromSeed(q.Writer.Seed())) &&
		bytes.Equal(q.Trust.Writer, q.Writer.Public().(ed25519.PublicKey))
}

func privateDir(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

func payload(i int) []byte {
	b := bytes.Repeat([]byte("retained"), 2048)
	if i == 1 {
		copy(b[8192:], []byte("modified"))
	}
	return b
}

func (q *request) write(ctx context.Context, r *generation.Replica, work string) (err error) {
	source, err := filekit.OpenStore(filepath.Join(work, "source-store"), q.Owner, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, source.Close()) }()
	opt := filekit.BackupOptions{Names: []string{"input.bin", "alias.bin"}}
	path := filepath.Join(work, opt.Names[0])
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if f.Chmod(0640) != nil || os.Link(path, filepath.Join(work, opt.Names[1])) != nil {
		return invalid
	}

	// Pre-index Seal requires the caller to choose KitFormat explicitly.
	c := generation.Catalog{Format: generation.Format, KitFormat: generation.KitFormat,
		Domain: q.Trust.Domain, Repository: q.Trust.Repository, Epoch: q.Trust.Epoch, Policy: 1}
	for i := 0; i < 2; i++ {
		data := payload(i)
		if _, err := f.WriteAt(data, 0); err != nil {
			return err
		}
		stats, err := source.Backup(ctx, path, opt)
		if err != nil || stats.SourceBytes != int64(len(data)) {
			return invalid
		}
		c.Sequence, c.SnapshotUnix = uint64(i+1), int64(i+1)
		id, err := generation.Seal(ctx, source, []string{stats.Version}, r, c, q.Writer)
		if err != nil {
			return err
		}
		if i == 0 {
			if err := r.Pin(ctx, pin, id, "restore"); err != nil {
				return err
			}
		}
		q.IDs = append(q.IDs, id)
		q.Versions = append(q.Versions, stats.Version)
		opt.File, opt.Previous, c.Parent = stats.File, stats.Version, id
	}
	return nil
}

func (q *request) restore(ctx context.Context, r *generation.Replica, work string, i int) error {
	dir, err := os.MkdirTemp(work, "read-")
	if err != nil {
		return err
	}
	kit, dest := filepath.Join(dir, "kit"), filepath.Join(dir, "restored")
	if err := r.ExportKit(ctx, q.IDs[i], q.Versions[i], kit); err != nil {
		return err
	}
	k, err := filekit.OpenStore(kit, q.Owner, false)
	if err != nil {
		return err
	}
	d, err := k.Restore(ctx, q.Versions[i], dest)
	if k.Close() != nil || err != nil || !slices.Equal(d.Names, []string{"input.bin", "alias.bin"}) {
		return invalid
	}
	path := filepath.Join(dest, "input.bin")
	want := payload(i)
	a, err := os.Lstat(path)
	if err != nil || a.Mode() != 0640 || a.Size() != int64(len(want)) {
		return invalid
	}
	b, err := os.Lstat(filepath.Join(dest, "alias.bin"))
	if err != nil || !os.SameFile(a, b) {
		return invalid
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		return invalid
	}
	return nil
}

func (q *request) exercise(ctx context.Context, base string, write bool) (err error) {
	dir := filepath.Join(base, "replica")
	if write {
		f, err := os.Open(base)
		if err != nil {
			return err
		}
		_, err = f.Readdirnames(1)
		if f.Close() != nil || err != io.EOF || os.Mkdir(dir, 0700) != nil {
			return invalid
		}
	}
	if !privateDir(dir) {
		return invalid
	}
	r, err := generation.Open(dir, q.Trust, write)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	work, err := os.MkdirTemp(base, ".preindex-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	if write {
		if err := q.write(ctx, r, work); err != nil {
			return err
		}
	}

	status, err := r.Status(ctx)
	if err != nil || !q.valid() || status.HighestSequence != 2 || status.LatestComplete != q.IDs[1] ||
		len(status.Complete) != 2 || len(status.Receiving) != 0 || len(status.Pins) != 1 ||
		status.Pins[pin] != (generation.Pin{Generation: q.IDs[0], Kind: "restore"}) {
		return invalid
	}
	parent, file := "", ""
	for i, id := range q.IDs {
		raw, err := r.Catalog(ctx, id)
		if err != nil || generation.Hash(raw) != id || !slices.Contains(status.Complete, id) {
			return invalid
		}
		c, err := generation.VerifyCatalog(raw, q.Trust)
		if err != nil || c.Sequence != uint64(i+1) || c.Parent != parent || len(c.Kits) != 1 ||
			c.Kits[0].Version != q.Versions[i] || (i > 0 && c.Kits[0].File != file) {
			return invalid
		}
		parent, file = id, c.Kits[0].File
		if !write {
			if err := q.restore(ctx, r, work, i); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func run() (err error) {
	defer func() {
		if recover() != nil {
			err = invalid
		}
	}()
	if os.Getenv("OUTPOST_PREINDEX_TEST") != "1" || len(os.Args) != 2 || (os.Args[1] != "write" && os.Args[1] != "read") {
		return invalid
	}
	base, err := os.Getwd()
	if err != nil || !filepath.IsAbs(base) || base == "/" || !privateDir(base) {
		return invalid
	}
	real, err := filepath.EvalSymlinks(base)
	if err != nil || real != base {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stop()
	write := os.Args[1] == "write"
	var q request
	if !q.decode(write) || ctx.Err() != nil {
		return invalid
	}
	if q.exercise(ctx, base, write) != nil || ctx.Err() != nil {
		return invalid
	}
	if write {
		return json.NewEncoder(os.Stdout).Encode(q.history)
	}
	_, err = io.WriteString(os.Stdout, "PREINDEX_RESTORED 2\n")
	return err
}

func main() {
	if run() != nil {
		_, _ = io.WriteString(os.Stderr, invalid.Error()+"\n")
		os.Exit(1)
	}
}
