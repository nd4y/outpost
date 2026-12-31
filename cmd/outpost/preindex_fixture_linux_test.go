package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/storage"
)

type priorHistory struct {
	IDs      []string `json:"ids"`
	Versions []string `json:"versions"`
}

func (h priorHistory) valid() bool {
	for _, pair := range [][]string{h.IDs, h.Versions} {
		if len(pair) != 2 || !storage.ID(pair[0]) || !storage.ID(pair[1]) || pair[0] == pair[1] {
			return false
		}
	}
	return true
}

func priorIndexTool(t *testing.T, slot string) string {
	t.Helper()
	root := os.Getenv("OUTPOST_PREINDEX_ROOT")
	if root == "" && os.Getenv("OUTPOST_PREINDEX_FIRST_SHA256") == "" && os.Getenv("OUTPOST_PREINDEX_LAST_SHA256") == "" {
		t.Skip("requires historical writers from the native distribution job")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || (slot != "first" && slot != "last") {
		t.Fatal("invalid historical adapter selection")
	}
	tool := filepath.Join(root, slot)
	want := os.Getenv("OUTPOST_PREINDEX_" + strings.ToUpper(slot) + "_SHA256")
	const limit = 64 << 20
	info, err := os.Lstat(tool)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() <= 0 || info.Size() > limit || !storage.ID(want) {
		t.Fatal("invalid historical adapter")
	}
	f, err := os.Open(tool)
	if err != nil {
		t.Fatal("cannot read historical adapter")
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, limit+1))
	if f.Close() != nil || err != nil || n != info.Size() || hex.EncodeToString(digest.Sum(nil)) != want {
		t.Fatal("historical adapter digest mismatch")
	}
	return tool
}

type priorIndexOutput []byte

func (out *priorIndexOutput) Write(p []byte) (int, error) {
	if len(*out)+len(p) > 1024 {
		return 0, io.ErrShortWrite
	}
	*out = append(*out, p...)
	return len(p), nil
}

// Only synthetic material travels over stdin. The historical reader gets
// neither signing key, even if the caller still holds both after writing.
func historicalIndex(t *testing.T, dir, slot string, meta containerFixture, owner filekit.Owner, writer ed25519.PrivateKey, history *priorHistory) {
	t.Helper()
	tool := priorIndexTool(t, slot)
	if history == nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || owner.Domain != meta.Trust.Domain {
		t.Fatal("invalid historical fixture")
	}
	action := "write"
	request := map[string]any{"trust": meta.Trust}
	if len(history.IDs) == 0 {
		if len(history.Versions) != 0 || len(writer) != ed25519.PrivateKeySize || len(owner.SigningKey) != ed25519.PrivateKeySize {
			t.Fatal("incomplete historical writer inputs")
		}
		request["writer"] = writer
	} else {
		if !history.valid() {
			t.Fatal("incomplete historical reader inputs")
		}
		action = "read"
		owner.SigningKey = nil
		request["ids"], request["versions"] = history.IDs, history.Versions
	}
	request["owner"] = owner
	in, err := json.Marshal(request)
	defer clear(in)
	if err != nil || len(in) > 16<<10 {
		t.Fatal("invalid historical request")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, action)
	cmd.Dir = dir
	cmd.Env = []string{"OUTPOST_PREINDEX_TEST=1"}
	cmd.Stdin = bytes.NewReader(in)
	var out priorIndexOutput
	cmd.Stdout = &out
	if cmd.Run() != nil || len(out) == 0 {
		t.Fatal("historical adapter failed")
	}
	if action == "read" {
		if string(out) != "PREINDEX_RESTORED 2\n" {
			t.Fatal("historical reader did not restore both versions")
		}
		return
	}
	var written priorHistory
	if out[len(out)-1] != '\n' || storage.Decode(out[:len(out)-1], &written, 1024) != nil || !written.valid() {
		t.Fatal("invalid historical generation or version IDs")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() || entries[0].Name() != "replica" {
		t.Fatal("historical writer retained source files")
	}
	*history = written
}
