package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// A partial write must not claim the deterministic name. Promote only a
// complete synced file. Leave uncertain private files for the local owner.
func stageIssue(ctx context.Context, parent *os.Root, dir *os.File, operation, stage string, document []byte, point func(string) error) error {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temp := ".outpost-write-" + operation + "-" + hex.EncodeToString(suffix[:])
	f, err := localfs.OpenFile(parent, temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if point != nil {
		err = point("staging-open")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		_, err = f.Write(document)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if point != nil {
		if err = point("staging-durable"); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = issuedFile(parent, temp, document); err != nil {
		return err
	}
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, temp, fd, stage, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}

// Reconcile only the existing file at its admitted path. In particular this
// operation never signs a new grant, revalidates its lifetime or promotes a
// staged file after authority expired.
func reconcileIssue(ctx context.Context, args []string) (any, error) {
	paths, err := issuePaths(ctx, "issuance-reconcile", args)
	if err != nil {
		return nil, err
	}
	output := paths["input"]
	operation := strings.TrimSuffix(filepath.Base(paths["receipt"]), ".json")
	if !storage.ID(operation) || paths["receipt"] != filepath.Join(filepath.Dir(output), issueDirectory, operation+".json") {
		return nil, errUsage
	}
	raw, err := worker.ReadPrivate(paths["key"], 65536)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var signer struct {
		PrivateKey ed25519.PrivateKey `json:"privateKey"`
	}
	err = worker.DecodeInput(raw, &signer, 65536)
	key := signer.PrivateKey
	defer clear(key)
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil, errUsage
	}
	canonical, err := json.Marshal(signer)
	defer clear(canonical)
	var compact bytes.Buffer
	defer func() { clear(compact.Bytes()) }()
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return nil, errUsage
	}
	pub := key.Public().(ed25519.PublicKey)
	var confirmed issueRecord
	err = withIssueJournal(ctx, output, false, func(parent *os.Root, directory *os.File, j *statefile.Store) error {
		prior, err := j.Read(operation + ".json")
		if err != nil {
			return err
		}
		rec, err := decodeIssue(prior, pub)
		if err != nil {
			return err
		}
		if rec.Operation != operation || issueOperation(rec.Command, rec.Actor, rec.Digest, output) != operation {
			return storage.ErrConflict
		}
		if err = absentIssueFile(parent, ".outpost-pending-"+operation); err != nil {
			return storage.ErrConflict
		}
		name := filepath.Base(output)
		doc, err := worker.ReadPrivateAt(parent, name, control.MaxConfig)
		if err != nil {
			return err
		}
		defer clear(doc)
		if storage.Hash(doc) != rec.Digest {
			return storage.ErrIntegrity
		}
		if err = issuedFile(parent, name, doc); err != nil {
			return err
		}
		if err = directory.Sync(); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if rec.Result != "ADMITTED" {
			confirmed = rec
			return nil
		}
		rec.Result = "RECONCILED"
		rec.ConfirmedUnix = time.Now().Unix()
		if err = rec.persist(j, key); err != nil {
			return errors.Join(errAuditUnconfirmed, err)
		}
		data, err := j.Read(operation + ".json")
		if err != nil {
			return errors.Join(errAuditUnconfirmed, err)
		}
		confirmed, err = decodeIssue(data, pub)
		if err != nil || confirmed.Operation != operation || confirmed.Result != "RECONCILED" {
			return errAuditUnconfirmed
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return confirmed, nil
}
