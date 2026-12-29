package sourceagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/localfs"
)

const operationalPayloadName = "content.bin"
const operationalPatchBytes int64 = 8 << 20

func validOperationalPayloadSize(size int64) bool {
	return size == 16<<20 || size == 128<<20 || size == 100<<30
}

// Hash exactly the bytes sent to the destination, independently of the signed
// manifest. Intersect each buffer with the patch, including both partial ends.
func streamOperationalPayload(ctx context.Context, dst io.Writer, src io.Reader, size int64, patch bool, buf []byte) (string, error) {
	if len(buf) == 0 || !validOperationalPayloadSize(size) {
		return "", os.ErrInvalid
	}
	start := (size - operationalPatchBytes) / 2
	end := start + operationalPatchBytes
	h := sha256.New()
	w := io.MultiWriter(dst, h)
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := min(int64(len(buf)), size-offset)
		p := buf[:n]
		if _, err := io.ReadFull(src, p); err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if patch && offset < end && offset+n > start {
			part := p[max(start-offset, 0):min(end-offset, n)]
			for i := range part {
				part[i] = ^part[i]
			}
		}
		if _, err := w.Write(p); err != nil {
			return "", err
		}
		offset += n
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func checkOperationalAllocation(t *testing.T, info os.FileInfo, size int64) {
	t.Helper()
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Size() != size || stat.Nlink != 1 || stat.Blocks < size/512 {
		t.Fatal("expected a fully allocated regular file with exactly one link")
	}
}

func prepareOperationalPayload(t *testing.T, ctx context.Context, tree string, version int, size int64) (path, sha string) {
	t.Helper()
	must(t, ctx.Err())
	if (version != 1 && version != 2) || !validOperationalPayloadSize(size) {
		t.Fatal("unexpected operational payload version or size")
	}
	root, err := localfs.OpenRoot(tree)
	must(t, err)
	defer func() { must(t, root.Close()) }()
	var src io.Reader = rand.Reader
	if version == 2 {
		original := filepath.Join("operational-export-1", operationalPayloadName)
		file, err := localfs.OpenFile(root, original, os.O_RDONLY, 0)
		must(t, err)
		defer func() { must(t, file.Close()) }()
		before, err := file.Stat()
		must(t, err)
		checkOperationalAllocation(t, before, size)
		defer func() {
			after, err := localfs.Stat(root, original)
			must(t, err)
			checkOperationalAllocation(t, after, size)
			if !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
				t.Fatal("operational base changed while preparing the increment")
			}
		}()
		src = file
	}
	name := "operational-producer-content-" + strconv.Itoa(version)
	out, err := localfs.OpenFile(root, name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, err)
	sha, err = streamOperationalPayload(ctx, out, src, size, version == 2, make([]byte, 1<<20))
	if err == nil {
		err = out.Sync()
	}
	written, statErr := out.Stat()
	closeErr := out.Close()
	must(t, errors.Join(err, statErr, closeErr))
	after, err := localfs.Stat(root, name)
	must(t, err)
	checkOperationalAllocation(t, after, size)
	if !os.SameFile(written, after) {
		t.Fatal("operational output was replaced")
	}
	must(t, ctx.Err())
	return filepath.Join(tree, name), sha
}

func verifyOperationalPayload(t *testing.T, ctx context.Context, path string, size int64, sha string) {
	t.Helper()
	must(t, ctx.Err())
	root, err := localfs.OpenRoot(filepath.Dir(path))
	must(t, err)
	defer func() { must(t, root.Close()) }()
	file, err := localfs.OpenFile(root, filepath.Base(path), os.O_RDONLY, 0)
	must(t, err)
	defer func() { must(t, file.Close()) }()
	before, err := file.Stat()
	must(t, err)
	if !before.Mode().IsRegular() || before.Size() != size {
		t.Fatal("restored operational payload has unexpected type or size")
	}
	got, err := streamOperationalPayload(ctx, io.Discard, file, size, false, make([]byte, 1<<20))
	must(t, err)
	after, err := file.Stat()
	must(t, err)
	if got != sha || after.Size() != size || before.ModTime() != after.ModTime() {
		t.Fatal("restored operational payload does not match the producer")
	}
}

type operationalPayloadTestReader struct {
	calls  int
	cancel context.CancelFunc
}

func (r *operationalPayloadTestReader) Read(p []byte) (int, error) {
	r.calls++
	if r.cancel != nil && r.calls == 2 {
		r.cancel()
	}
	for i := range p {
		p[i] = 0x36
	}
	return len(p), nil
}

func TestOperationalPayloadPatchAndCancellation(t *testing.T) {
	// Neither 4 MiB nor 12 MiB is a multiple of the streaming buffer.
	buf := make([]byte, 640<<10)
	written := sha256.New()
	got, err := streamOperationalPayload(t.Context(), written, &operationalPayloadTestReader{}, 16<<20, true, buf)
	must(t, err)
	want := sha256.New()
	plain, inverted := bytes.Repeat([]byte{0x36}, 1<<20), bytes.Repeat([]byte{0xc9}, 1<<20)
	for i := range 16 {
		if i >= 4 && i < 12 {
			want.Write(inverted)
		} else {
			want.Write(plain)
		}
	}
	if !bytes.Equal(written.Sum(nil), want.Sum(nil)) || got != hex.EncodeToString(want.Sum(nil)) {
		t.Fatal("wrong payload bytes or digest at the patch boundary")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := &operationalPayloadTestReader{cancel: cancel}
	written.Reset()
	got, err = streamOperationalPayload(ctx, written, src, 16<<20, true, buf)
	first := sha256.Sum256(plain[:len(buf)])
	if !errors.Is(err, context.Canceled) || got != "" || src.calls != 2 || !bytes.Equal(written.Sum(nil), first[:]) {
		t.Fatal("canceled payload continued writing or produced a digest")
	}
}
