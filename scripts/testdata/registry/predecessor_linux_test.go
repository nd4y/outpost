package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The compatibility job builds this test inside the pinned predecessor tree.
func TestPredecessorRefusesRegistry3(t *testing.T) {
	file := os.Getenv("OUTPOST_PREDECESSOR_INPUT")
	if !filepath.IsAbs(file) {
		t.Fatal("absolute predecessor input required")
	}
	var input struct {
		Directory string
		Owner     ed25519.PublicKey
		Signer    ed25519.PrivateKey
	}
	raw, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(raw, &input) != nil || !filepath.IsAbs(input.Directory) ||
		len(input.Owner) != ed25519.PublicKeySize || len(input.Signer) != ed25519.PrivateKeySize {
		t.Fatal("invalid predecessor input")
	}

	path := filepath.Join(input.Directory, "registry.json")
	before, err := os.ReadFile(path)
	var header struct {
		Format      string            `json:"format"`
		Owner       ed25519.PublicKey `json:"owner"`
		Signer      ed25519.PublicKey `json:"signer"`
		JournalCopy bool              `json:"journalCopy"`
	}
	// Invalid options can also produce ErrInvalid before the registry is read.
	if err != nil || json.Unmarshal(before, &header) != nil || !header.JournalCopy ||
		!bytes.Equal(header.Owner, input.Owner) || !bytes.Equal(header.Signer, input.Signer.Public().(ed25519.PublicKey)) ||
		bytes.Equal(header.Owner, header.Signer) {
		t.Fatal("invalid predecessor registry fixture")
	}
	const (
		compatible  = "outpost-management-registry-2"
		unsupported = "outpost-management-registry-3"
	)
	if header.Format != compatible && header.Format != unsupported {
		t.Fatal("unexpected predecessor registry format")
	}

	r, openErr := Open(Options{Directory: input.Directory, Owner: input.Owner, Signer: input.Signer, JournalCopy: true})
	if r != nil && r.Close() != nil {
		t.Fatal("predecessor close failed")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("predecessor changed registry bytes")
	}
	if header.Format == compatible {
		if openErr != nil || r == nil {
			t.Fatal("predecessor failed to open registry 2")
		}
	} else if openErr != ErrInvalid || r != nil {
		t.Fatal("predecessor did not refuse registry 3 with ErrInvalid")
	}
	fmt.Println("OUTPOST_PREDECESSOR_OK", header.Format, fmt.Sprintf("%x", sha256.Sum256(before)))
}
