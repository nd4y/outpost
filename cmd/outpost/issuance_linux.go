package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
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

const (
	issueFormat    = "outpost-issuance-1"
	issueDirectory = ".outpost-issuance"
	issueLimit     = 4096
)

// Only metadata is signed here. In particular neither the request nor the
// resulting capability belongs in the issuer's audit trail.
type issueRecord struct {
	Format        string `json:"format"`
	Operation     string `json:"operation"`
	Actor         string `json:"actor"`
	Command       string `json:"command"`
	Reason        string `json:"reason"`
	Digest        string `json:"digest"`
	AdmittedUnix  int64  `json:"admittedUnix"`
	ConfirmedUnix int64  `json:"confirmedUnix,omitempty"`
	Result        string `json:"result"`
	Signature     []byte `json:"signature,omitempty"`
}

// Use the scope reviewed by the operator, never free-form private text.
func issueReason(command string) string {
	switch command {
	case "config-sign":
		return "APPROVE_CONFIGURATION"
	case "command-authority-sign":
		return "AUTHORIZE_COMMANDS"
	case "management-enrollment-sign":
		return "SET_REPORTING_AUTHORITY"
	case "source-authority-sign":
		return "AUTHORIZE_INGRESS"
	case "observation-grant-sign":
		return "AUTHORIZE_OBSERVATION"
	case "upload-delegation-sign":
		return "DELEGATE_UPLOAD"
	case "maintenance-permit-sign":
		return "AUTHORIZE_MAINTENANCE"
	case "retention-protection-sign":
		return "PROTECT_RETENTION"
	case "upload-abandon-sign":
		return "RESOLVE_UPLOAD"
	case "source-writer-fence-sign":
		return "FENCE_SOURCE_WRITER"
	case "source-settlement-sign":
		return "SETTLE_SOURCE"
	case "source-unstarted-sign":
		return "RETIRE_UNSTARTED_SOURCE"
	case "source-receipt-recovery-sign":
		return "RECOVER_SOURCE_RECEIPT"
	}
	return ""
}

func (r issueRecord) message() []byte {
	r.Signature = nil
	b, _ := json.Marshal(r)
	return append([]byte(issueFormat+"\x00"), b...)
}

func (r issueRecord) valid(pub ed25519.PublicKey, now int64) bool {
	if len(pub) != ed25519.PublicKeySize || r.Format != issueFormat || !storage.ID(r.Operation) ||
		r.Actor != storage.Hash(pub) || !storage.ID(r.Digest) || r.Reason == "" || r.Reason != issueReason(r.Command) ||
		r.AdmittedUnix < 1 || r.AdmittedUnix > now || !ed25519.Verify(pub, r.message(), r.Signature) {
		return false
	}
	switch r.Result {
	case "ADMITTED":
		return r.ConfirmedUnix == 0
	case "ISSUED", "RECONCILED":
		return r.AdmittedUnix <= r.ConfirmedUnix && r.ConfirmedUnix <= now
	}
	return false
}

func decodeIssue(raw []byte, pub ed25519.PublicKey) (issueRecord, error) {
	var r issueRecord
	if worker.DecodeInput(raw, &r, issueLimit) != nil || !r.valid(pub, time.Now().Unix()) {
		return issueRecord{}, storage.ErrIntegrity
	}
	// The receipt has a single encoding. Reject duplicate fields and aliases.
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return issueRecord{}, storage.ErrIntegrity
	}
	return r, nil
}

func (r issueRecord) persist(j *statefile.Store, key ed25519.PrivateKey) error {
	r.Signature = ed25519.Sign(key, r.message())
	if !r.valid(key.Public().(ed25519.PublicKey), time.Now().Unix()) {
		return storage.ErrIntegrity
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	name := r.Operation + ".json"
	if err = j.Write(name, raw); err != nil {
		return err
	}
	stored, err := j.Read(name)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, raw) {
		return storage.ErrIntegrity
	}
	return nil
}

// A matching file is evidence only if the issuer can reopen the exact private
// regular file. Do not follow a link, block on a FIFO or adopt an external alias.
func issuedFile(parent *os.Root, name string, document []byte) error {
	f, err := localfs.OpenFile(parent, name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size != int64(len(document)) {
		return storage.ErrConflict
	}
	actual, err := io.ReadAll(io.LimitReader(f, int64(len(document))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, document) {
		return storage.ErrConflict
	}
	return f.Sync()
}

func absentIssueFile(parent *os.Root, name string) error {
	_, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		return os.ErrExist
	}
	return err
}

func withIssueJournal(ctx context.Context, output string, initialize bool, fn func(*os.Root, *os.File, *statefile.Store) error) error {
	dir, name := filepath.Dir(output), filepath.Base(output)
	if !filepath.IsAbs(output) || filepath.Clean(output) != output || name == "/" || name == issueDirectory ||
		strings.HasPrefix(name, ".outpost-pending-") || strings.HasPrefix(name, ".outpost-write-") ||
		strings.Contains(dir+"/", "/"+issueDirectory+"/") {
		return errUsage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, err := localfs.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	var info unix.Stat_t
	if err = unix.Fstat(int(directory.Fd()), &info); err != nil {
		return err
	}
	if info.Mode&0022 != 0 || info.Uid != uint32(os.Geteuid()) {
		return os.ErrPermission
	}
	j, err := statefile.OpenAt(parent, issueDirectory, issueLimit, initialize)
	if err != nil {
		return err
	}
	defer j.Close()
	var journal unix.Stat_t
	if err = unix.Fstatat(int(directory.Fd()), issueDirectory, &journal, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if journal.Mode != unix.S_IFDIR|0700 || journal.Uid != info.Uid {
		return os.ErrPermission
	}

	return j.WithLock(ctx, func() error { return fn(parent, directory, j) })
}

func issueOperation(command, actor, digest, output string) string {
	return storage.Hash([]byte(issueFormat + "\x00" + command + "\x00" + actor + "\x00" + digest + "\x00" + output))
}

func issueSigned(ctx context.Context, command, output string, document []byte, key ed25519.PrivateKey, point func(string) error) error {
	name := filepath.Base(output)
	reason := issueReason(command)
	if reason == "" || len(key) != ed25519.PrivateKeySize || len(document) == 0 || len(document) > control.MaxConfig {
		return errUsage
	}
	pub := key.Public().(ed25519.PublicKey)
	actor, digest := storage.Hash(pub), storage.Hash(document)
	operation := issueOperation(command, actor, digest, output)
	stage := ".outpost-pending-" + operation
	return withIssueJournal(ctx, output, true, func(parent *os.Root, directory *os.File, j *statefile.Store) error {
		rec := issueRecord{Format: issueFormat, Command: command, Reason: reason, Actor: actor, Operation: operation, Digest: digest,
			Result: "ADMITTED", AdmittedUnix: time.Now().Unix()}
		prior, readErr := j.Read(operation + ".json")
		switch {
		case errors.Is(readErr, os.ErrNotExist):
			if err := absentIssueFile(parent, name); err != nil {
				return err
			}
			if err := absentIssueFile(parent, stage); err != nil {
				return err
			}
			if err := rec.persist(j, key); err != nil {
				return err
			}
		case readErr != nil:
			return readErr
		default:
			old, err := decodeIssue(prior, pub)
			if err != nil {
				return err
			}
			if old.Operation != operation || old.Command != command || old.Digest != digest {
				return storage.ErrConflict
			}
			if old.Result != "ADMITTED" {
				return os.ErrExist
			}
			rec = old
		}
		if point != nil {
			if err := point("admitted"); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Commit a complete document once. A crash can leave a staged document
		// or a published document, but only the exact pending request may resume.
		result := "ISSUED"
		if err := absentIssueFile(parent, name); err == nil {
			if err := absentIssueFile(parent, stage); err == nil {
				if err := stageIssue(ctx, parent, directory, operation, stage, document, point); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrExist) || readErr != nil {
				return err
			}
			if err := issuedFile(parent, stage, document); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			fd := int(directory.Fd())
			if err := unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE); err != nil {
				return err
			}
		} else {
			if !errors.Is(err, os.ErrExist) || readErr != nil {
				return err
			}
			if err := absentIssueFile(parent, stage); err != nil {
				return storage.ErrConflict
			}
			result = "RECONCILED"
		}
		if err := issuedFile(parent, name, document); err != nil {
			return errors.Join(errAuditUnconfirmed, err)
		}
		if err := directory.Sync(); err != nil {
			return errors.Join(errAuditUnconfirmed, err)
		}
		if point != nil {
			if err := point("output-durable"); err != nil {
				return errors.Join(errAuditUnconfirmed, err)
			}
		}
		rec.Result = result
		rec.ConfirmedUnix = time.Now().Unix()
		if err := rec.persist(j, key); err != nil {
			return errors.Join(errAuditUnconfirmed, err)
		}
		return nil
	})
}

func issuePaths(ctx context.Context, command string, args []string) (map[string]string, error) {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	paths := map[string]string{}
	for _, k := range []string{"key", "input", "receipt"} {
		f.Func(k, "existing absolute private file", func(s string) error {
			if paths[k] != "" || !filepath.IsAbs(s) || filepath.Clean(s) != s {
				return errUsage
			}
			paths[k] = s
			return nil
		})
	}
	if f.Parse(args) != nil || len(paths) != 3 || f.NArg() != 0 {
		return nil, errUsage
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return paths, nil
}

func verifyIssue(ctx context.Context, args []string) (any, error) {
	paths, err := issuePaths(ctx, "issuance-verify", args)
	if err != nil {
		return nil, err
	}
	raw, err := worker.ReadPrivate(paths["key"], issueLimit)
	if err != nil {
		return nil, err
	}
	var trusted struct {
		PublicKey ed25519.PublicKey `json:"publicKey"`
	}
	if worker.DecodeInput(raw, &trusted, issueLimit) != nil || len(trusted.PublicKey) != ed25519.PublicKeySize {
		return nil, errUsage
	}
	// Require exactly one publicKey in its exported form. The generic
	// decoder alone accepts aliases and repeated fields with last-value wins.
	canonical, err := json.Marshal(trusted)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return nil, errUsage
	}
	raw, err = worker.ReadPrivate(paths["receipt"], issueLimit)
	if err != nil {
		return nil, err
	}
	rec, err := decodeIssue(raw, trusted.PublicKey)
	if err != nil {
		return nil, err
	}
	if rec.Result == "ADMITTED" {
		return nil, errAuditUnconfirmed
	}
	document, err := worker.ReadPrivate(paths["input"], control.MaxConfig)
	if err != nil {
		return nil, err
	}
	if storage.Hash(document) != rec.Digest {
		return nil, storage.ErrIntegrity
	}
	return rec, nil
}
