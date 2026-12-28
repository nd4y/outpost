package telemetry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"golang.org/x/sys/unix"
)

// Pin the verified mount before creating any files. All queue and reservation
// operations below are relative to that handle, even across a reopen.
func telemetrySpaceFixture(t *testing.T) (*os.Root, func() func()) {
	t.Helper()
	const mount = "/outpost-telemetry-fixture"
	const size = 1 << 20
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		t.Fatal("a non-root telemetry test user is required")
	}
	root, err := localfs.OpenRoot(mount)
	if err != nil {
		t.Fatal("dedicated telemetry mount unavailable")
	}
	t.Cleanup(func() { root.Close() })
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var stat unix.Stat_t
	var initial unix.Statfs_t
	fd := int(dir.Fd())
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&07777 != 0700 ||
		unix.Fstatfs(fd, &initial) != nil || initial.Type != unix.TMPFS_MAGIC ||
		initial.Bsize <= 0 || size%initial.Bsize != 0 || initial.Blocks == 0 ||
		initial.Blocks != size/uint64(initial.Bsize) || initial.Bavail != initial.Blocks || initial.Bfree != initial.Blocks {
		t.Fatal("expected an empty private 1 MiB tmpfs owned by the test user")
	}
	id, err := localfs.MountID(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[4] != mount {
			continue
		}
		if fields[0] != strconv.FormatUint(id, 10) || fields[3] != "/" || !strings.Contains(line, " - tmpfs ") {
			t.Fatal("telemetry fixture is not a dedicated tmpfs root")
		}
		for _, flag := range []string{"rw", "nodev", "nosuid", "noexec"} {
			if !strings.Contains(","+fields[5]+",", ","+flag+",") {
				t.Fatal("missing telemetry mount restriction", flag)
			}
		}
		found++
	}
	entries, err := dir.Readdirnames(1)
	if found != 1 || !errors.Is(err, io.EOF) || len(entries) != 0 {
		t.Fatal("refusing a nonempty or ambiguous telemetry mount")
	}
	hold, err := localfs.OpenFile(root, "reservation", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hold.Close() })
	if err := root.Remove("reservation"); err != nil {
		t.Fatal(err)
	}
	available := func() int {
		t.Helper()
		var current unix.Statfs_t
		if unix.Fstatfs(int(hold.Fd()), &current) != nil || current.Fsid != initial.Fsid ||
			current.Blocks != initial.Blocks || current.Bsize != initial.Bsize || current.Bavail > initial.Blocks {
			t.Fatal("telemetry reservation left the admitted filesystem")
		}
		return int(current.Bavail) * int(current.Bsize)
	}
	return root, func() func() {
		t.Helper()
		n := available()
		if n == 0 {
			t.Fatal("no room for telemetry reservation")
		}
		if written, err := hold.WriteAt(bytes.Repeat([]byte{1}, n), 0); err != nil || written != n || available() != 0 {
			t.Fatal("could not fill the isolated telemetry filesystem")
		}
		return func() {
			t.Helper()
			if hold.Truncate(0) != nil || available() != n {
				t.Fatal("telemetry reservation was not fully released")
			}
		}
	}
}

// Preserve a real encrypted backup on a different filesystem. Each recovery
// opens the exported kit without the source file or the owner's signing key.
func separateVolumeRestore(t *testing.T, ctx context.Context, queue *os.Root, name string) func(string) {
	t.Helper()
	data := teststore.Root(t)
	var journal, backup unix.Stat_t
	fd, err := queue.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if unix.Fstat(int(fd.Fd()), &journal) != nil || unix.Stat(data, &backup) != nil || journal.Dev == backup.Dev {
		t.Fatal("data and telemetry must use independent filesystems")
	}
	source := filepath.Join(data, "input")
	want := bytes.Repeat([]byte{0x31, 0x7d}, 32<<10)
	if err := os.WriteFile(source, want, 0600); err != nil {
		t.Fatal(err)
	}
	owner, err := filekit.NewOwner()
	if err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(data, "backup")
	store, err := filekit.OpenStore(storeDir, owner, true)
	if err != nil {
		t.Fatal(err)
	}
	version, err := store.Backup(ctx, source, filekit.BackupOptions{Names: []string{name}})
	kitDir := filepath.Join(data, "kit")
	if err == nil {
		err = store.Export(ctx, version.Version, kitDir)
	}
	if closeErr := store.Close(); err != nil || closeErr != nil {
		t.Fatal("backup or independent export failed", err, closeErr)
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	owner.SigningKey = nil
	return func(phase string) {
		t.Helper()
		reader, err := filekit.OpenStore(kitDir, owner, false)
		if err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(data, phase)
		_, err = reader.Restore(ctx, version.Version, output)
		if closeErr := reader.Close(); err != nil || closeErr != nil {
			t.Fatal("backup was no longer recoverable", phase, err, closeErr)
		}
		got, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("restored bytes changed", phase)
		}
	}
}

func TestTelemetryFullTmpfsReopensWithoutFalseAck(t *testing.T) {
	if os.Getenv("OUTPOST_TELEMETRY_TMPFS") != "1" {
		t.Skip("requires a dedicated empty 1 MiB telemetry tmpfs")
	}
	root, fill := telemetrySpaceFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	const sensitive = "private-source-name.bin"
	restore := separateVolumeRestore(t, ctx, root, sensitive)
	const endpoint = "https://credential.invalid/private-token"
	o := fixtureOptions("private-telemetry-queue")
	o.Root, o.Binding = root, storage.Hash([]byte(endpoint))
	q, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if q != nil {
			q.Close()
		}
	}()
	reopen := func() {
		t.Helper()
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		o.Initialize = false
		q, err = Open(o)
		if err != nil {
			t.Fatal(err)
		}
	}
	assertPrivate := func(raw []byte) {
		t.Helper()
		for _, marker := range []string{sensitive, "credential.invalid", "private-token", o.Directory,
			string(o.Signer.Seed()), base64.StdEncoding.EncodeToString(o.Signer)} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatal("private telemetry input appeared in a record, status or message")
			}
		}
	}
	snapshot := func() (Status, []byte) {
		t.Helper()
		s, err := q.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		status, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		assertPrivate(status)
		raw, err := q.store.Read("queue.json")
		if err != nil || len(raw) != s.Bytes || len(raw) > o.MaxBytes {
			t.Fatal("invalid telemetry journal after a write")
		}
		assertPrivate(raw)
		var saved journal
		if json.Unmarshal(raw, &saved) != nil {
			t.Fatal("telemetry journal cannot be decoded")
		}
		for _, frame := range saved.Frames {
			for _, message := range frame.Messages {
				assertPrivate(message.Body)
			}
		}
		// Apart from the signed journal only empty lock files may remain.
		if err := fs.WalkDir(root.FS(), o.Directory, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch path {
			case o.Directory, o.Directory + "/delivery", o.Directory + "/queue.json":
				return nil
			case o.Directory + "/.lock", o.Directory + "/delivery/.lock":
				if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
					return nil
				}
			}
			return ErrInvalid
		}); err != nil {
			t.Fatal("unexpected telemetry side file or unfinished replacement")
		}
		return s, raw
	}
	unchanged := func(want Status, raw []byte) {
		t.Helper()
		got, disk := snapshot()
		if got != want || !bytes.Equal(raw, disk) {
			t.Fatal("failed write changed the previous signed queue or its cursor")
		}
	}
	noSpace := func(err error) {
		t.Helper()
		var write *os.PathError
		if !errors.As(err, &write) || write.Op != "write" || !strings.HasPrefix(write.Path, ".tmp-") || !errors.Is(write.Err, unix.ENOSPC) {
			t.Fatal("expected kernel ENOSPC on the atomic queue replacement")
		}
	}

	first, second := fixtureRecord(), fixtureRecord()
	second.Events[0].Kind = "RECOVERED"
	second.ObservedUnix = first.ObservedUnix + 1
	expected, err := Encode(q.node, o.Domain, second)
	if err != nil || len(expected) != 1 {
		t.Fatal("expected one second telemetry request")
	}
	if err := q.Enqueue(ctx, 1, first); err != nil {
		t.Fatal(err)
	}
	before, durable := snapshot()
	if before.Cursor != 1 || before.Pending != 1 || before.Position != 1 || before.Accepted != 0 || before.Attempts != 0 {
		t.Fatal("missing initial telemetry item")
	}
	invalid := fixtureRecord()
	invalid.Events[0].Operation = sensitive
	if !errors.Is(q.Enqueue(ctx, 2, invalid), ErrInvalid) {
		t.Fatal("private source name accepted into the queue")
	}
	invalid = fixtureRecord()
	invalid.Events[0].Code = endpoint
	if !errors.Is(q.Enqueue(ctx, 2, invalid), ErrInvalid) {
		t.Fatal("private endpoint accepted into the queue")
	}
	unchanged(before, durable)

	release := fill()
	noSpace(q.Enqueue(ctx, 2, second))
	unchanged(before, durable)
	status, err := q.Deliver(ctx, sendFunc(func(context.Context, Message) Outcome {
		t.Fatal("sent without a durable attempt")
		return Outcome{}
	}))
	noSpace(err)
	if status != before {
		t.Fatal("reported progress without a durable attempt")
	}
	reopen()
	unchanged(before, durable)
	restore("full-queue")
	release()
	if err := q.Enqueue(ctx, 2, second); err != nil {
		t.Fatal(err)
	}

	// Fill the filesystem again only after persisting the attempt. The sink
	// accepts the bytes, but a failed settlement must leave an uncertain send.
	var inFlight Status
	var attempt []byte
	var sent Message
	status, err = q.Deliver(ctx, sendFunc(func(_ context.Context, m Message) Outcome {
		inFlight, attempt = snapshot()
		if inFlight.Position != 1 || inFlight.Digest != before.Digest || m.Digest != before.Digest ||
			inFlight.Attempts != 1 || inFlight.NotBefore == 0 || inFlight.Cursor != 2 || inFlight.Pending != 2 || inFlight.Accepted != 0 {
			t.Fatal("first request not durably pending before send")
		}
		assertPrivate(m.Body)
		sent = m
		sent.Body = bytes.Clone(m.Body)
		release = fill()
		return Outcome{State: "ACCEPTED"}
	}))
	noSpace(err)
	if status != inFlight {
		t.Fatal("reported an acknowledgement without a durable outcome")
	}
	reopen()
	unchanged(inFlight, attempt)
	restore("unsettled")
	release()

	// Respect the original retry guard. Do not edit the journal to make it due.
	select {
	case <-ctx.Done():
		t.Fatal("retry deadline exceeded the bounded fixture")
	case <-time.After(time.Until(time.Unix(inFlight.NotBefore, 0))):
	}
	delivered := 0
	send := sendFunc(func(_ context.Context, m Message) Outcome {
		assertPrivate(m.Body)
		delivered++
		if delivered == 1 && (m.Signal != sent.Signal || m.Digest != sent.Digest || !bytes.Equal(m.Body, sent.Body)) {
			t.Fatal("uncertain request changed after reopening")
		}
		if delivered == 2 && (m.Digest != expected[0].Digest || !bytes.Equal(m.Body, expected[0].Body) || m.Digest == sent.Digest) {
			t.Fatal("second request was skipped or reordered")
		}
		return Outcome{State: "ACCEPTED"}
	})
	status, err = q.Deliver(ctx, send)
	if err != nil || delivered != 1 || status.Position != 2 || status.Pending != 1 || status.Accepted != 1 {
		t.Fatal("uncertain request was not settled exactly once locally")
	}
	status, err = q.Deliver(ctx, send)
	if err != nil || delivered != 2 || status.Cursor != 2 || status.Pending != 0 || status.Accepted != 2 || status.Discarded != 0 {
		t.Fatal("the retained queue did not drain in order")
	}
	final, raw := snapshot()
	if final != status {
		t.Fatal("reported delivery does not match the durable queue")
	}
	reopen()
	unchanged(final, raw)
	restore("drained")
	t.Log("TELEMETRY_TMPFS_ENOSPC_PASS writeFailures=3 reopens=3 cursor=2 pending=0 accepted=2 unchangedRetry=true independentRestores=3")
}
