package sourceagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// The native producer is an isolated test application, not an executable
// received from shared configuration. It keeps an uncommitted WAL transaction
// open while another connection uses SQLite's actual online backup API.
const preparedSQLiteProducer = `import json,os,pathlib,sqlite3,sys,time
source,out,marker=sys.argv[1],pathlib.Path(sys.argv[2]),int(sys.argv[3])
out.mkdir(mode=0o700)
live=sqlite3.connect(source)
if live.execute('pragma journal_mode=wal').fetchone()!=('wal',):
 raise SystemExit('PRODUCER_WAL_UNAVAILABLE')
with live:
 live.execute('create table if not exists accounts(id integer primary key,balance integer not null)')
 live.execute('create table if not exists metadata(marker integer not null)')
 live.execute('create table if not exists payload(id integer primary key,value blob not null)')
 live.execute('delete from accounts')
 live.executemany('insert into accounts values(?,?)',[(1,100+marker),(2,900-marker)])
 live.execute('delete from metadata')
 live.execute('insert into metadata values(?)',(marker,))
 live.executemany('insert or replace into payload values(?,?)',[(n,bytes([n%251])*1024) for n in range(512)])
live.execute('begin immediate')
live.execute('update accounts set balance=-999 where id=1')
live.execute('update metadata set marker=?',(marker+1000,))
reader=sqlite3.connect(source)
target=out/'application.sqlite'
snapshot=int(time.time())
copy=sqlite3.connect(target)
reader.backup(copy,pages=8,sleep=0.01)
if copy.execute('pragma integrity_check').fetchall()!=[('ok',)]:
 raise SystemExit('EXPORT_INTEGRITY_FAILED')
if copy.execute('select marker from metadata').fetchall()!=[(marker,)]:
 raise SystemExit('EXPORT_MARKER_MISMATCH')
if copy.execute('select sum(balance) from accounts').fetchone()!=(1000,):
 raise SystemExit('EXPORT_BALANCE_MISMATCH')
copy.execute('pragma journal_mode=delete')
copy.close();reader.close();live.rollback();live.close()
os.chmod(target,0o600)
fd=os.open(target,os.O_RDONLY);os.fsync(fd);os.close(fd)
fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
print(json.dumps({'snapshotUnix':snapshot,'completedUnix':int(time.time()),'libraryVersion':sqlite3.sqlite_version}))
`
const preparedSQLiteRestore = `import json,pathlib,sqlite3,sys
p=pathlib.Path(sys.argv[1]);c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)
if c.execute('pragma integrity_check').fetchall()!=[('ok',)]:
 raise SystemExit('RESTORE_INTEGRITY_FAILED')
markers=c.execute('select marker from metadata').fetchall()
if markers!=[(int(sys.argv[2]),)]:
 raise SystemExit('RESTORE_MARKER_MISMATCH')
marker=markers[0][0]
if c.execute('select id,balance from accounts order by id').fetchall()!=[(1,100+marker),(2,900-marker)]:
 raise SystemExit('RESTORE_BALANCE_MISMATCH')
rows=c.execute('select id,value from payload order by id').fetchall()
if len(rows)!=512:
 raise SystemExit('RESTORE_ROW_COUNT_MISMATCH')
if any(n!=i or value!=bytes([i%251])*1024 for i,(n,value) in enumerate(rows)):
 raise SystemExit('RESTORE_PAYLOAD_MISMATCH')
c.close();print(json.dumps({'marker':marker,'integrity':'ok','rows':len(rows)}))
`

func runNativePrepared(script string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	argv := append([]string{"-I", "-c", script}, args...)
	return exec.CommandContext(ctx, "python3", argv...).CombinedOutput()
}

func nativePreparedCommand(t *testing.T, script string, args ...string) []byte {
	t.Helper()
	raw, e := runNativePrepared(script, args...)
	if e != nil {
		t.Fatalf("isolated native application failed (%T)", e)
	}
	return raw
}

func TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites(t *testing.T) {
	runPreparedSQLiteRecovery(t, nil, nil)
}

func runPreparedSQLiteRecovery(t *testing.T, requiredXattrs []string, stamp func(*testing.T, string, int) func(string)) {
	t.Helper()
	// Ambient Python optimization must never turn a wrong version into a pass.
	t.Setenv("PYTHONOPTIMIZE", "1")
	f := newFixture(t)
	ctx := context.Background()
	must(t, f.a.Close())
	f.a = nil
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	f.b.Format = PreparedAgentFormat
	f.b.Profile.Consistency = "application"
	f.b.Local.Directory += "-native-prepared"
	f.b.Prepared = &PreparedSource{Trust: capture.PreparedTrust{Profile: f.b.Profile.ID, Origin: f.b.Profile.Origin, Method: "sqlite-online-backup-v1", Producer: pub, MaxBytes: f.b.Profile.MaxSourceBytes, MaxFiles: 16, RequiredFileXattrs: requiredXattrs}, ManifestFile: filepath.Join(f.base, "native-current.json")}
	wantFormat := capture.PreparedExportFormat
	if len(requiredXattrs) != 0 {
		wantFormat = capture.PreparedMetadataExportFormat
	}
	live := filepath.Join(f.base, "live.sqlite")
	type version struct {
		generation, checksum string
		size                 int64
		exportTime           time.Duration
		verifyAttributes     func(string)
	}
	var versions []version
	for index, rootName := range []string{"native-export-1", "native-export-2"} {
		marker := []string{"1", "2"}[index]
		root := filepath.Join(f.tree, rootName)
		// Measure the entire isolated producer invocation through its final fsync.
		// Manifest creation, capture and transfer are separate from this interval.
		started := time.Now()
		raw := nativePreparedCommand(t, preparedSQLiteProducer, live, root, marker)
		exportTime := time.Since(started)
		if exportTime <= 0 {
			t.Fatal("invalid native export duration")
		}
		var proof struct {
			SnapshotUnix   int64  `json:"snapshotUnix"`
			CompletedUnix  int64  `json:"completedUnix"`
			LibraryVersion string `json:"libraryVersion"`
		}
		must(t, json.Unmarshal(raw, &proof))
		if proof.LibraryVersion == "" {
			t.Fatal("native library not observed")
		}
		var verifyAttributes func(string)
		if stamp != nil {
			verifyAttributes = stamp(t, filepath.Join(root, "application.sqlite"), index+1)
			proof.CompletedUnix = time.Now().Unix()
		}
		claim := capture.PreparedClaim{Sequence: uint64(index + 1), SnapshotUnix: proof.SnapshotUnix, CompletedUnix: proof.CompletedUnix, Root: rootName}
		manifest, e := CreatePreparedManifest(ctx, f.b, claim, key)
		must(t, e)
		must(t, os.WriteFile(f.b.Prepared.ManifestFile, manifest, 0600))
		m, e := capture.VerifyPreparedExport(manifest, f.b.Prepared.Trust, time.Now())
		must(t, e)
		if m.Format != wantFormat || m.Sequence != claim.Sequence || len(m.Files) != 1 ||
			m.Files[0].Name != "application.sqlite" || m.Files[0].Bytes <= 0 {
			t.Fatal("unexpected native export closure")
		}
		if index == 0 {
			f.a, e = Open(ctx, f.b, true)
			must(t, e)
		}
		must(t, f.a.Next(ctx))
		must(t, f.a.Run(ctx))
		status, e := f.a.Status(ctx)
		must(t, e)
		if status.Phase != "COMPLETE" || status.Sequence != m.Sequence || status.Prepared == nil ||
			status.Prepared.ProducerSequence != m.Sequence || status.Prepared.SnapshotUnix != proof.SnapshotUnix ||
			status.Prepared.CompletedUnix != proof.CompletedUnix || status.Prepared.Attestation != "producer-signed" {
			t.Fatal("native export completion not identified")
		}
		versions = append(versions, version{status.Generation, m.Files[0].SHA256, m.Files[0].Bytes, exportTime, verifyAttributes})
		t.Log("native producer SQLite", proof.LibraryVersion, "committed version", index+1, "bytes", m.Files[0].Bytes)
	}
	// Move only synthetic producer files away from their enrolled paths. Neither
	// the application nor its exports can be consulted by independent recovery.
	must(t, f.a.Close())
	f.a = nil
	f.server.Close()
	must(t, os.Rename(live, filepath.Join(f.base, "unavailable-application.sqlite")))
	must(t, os.Rename(f.tree, f.tree+"-offline"))
	for index, v := range versions {
		out := filepath.Join(f.base, []string{"native-restore-first", "native-restore-second"}[index])
		started := time.Now()
		recovered, e := generation.RecoverMaterialized(ctx, f.replicaPath, v.generation, f.grant.Trust, f.owner, generation.RecoverySelection{}, out)
		must(t, e)
		if !recovered.CheckpointMatch || recovered.Generation != v.generation || recovered.Sequence != uint64(index+1) ||
			recovered.Restored.Files != 1 || recovered.Restored.Bytes != v.size {
			t.Fatal("native recovery receipt differs from signed export")
		}
		file := filepath.Join(out, "application.sqlite")
		if v.verifyAttributes != nil {
			v.verifyAttributes(file)
		}
		raw, e := os.ReadFile(file)
		must(t, e)
		if int64(len(raw)) != v.size || storage.Hash(raw) != v.checksum {
			t.Fatal("restored native archive differs")
		}
		var verified struct {
			Marker    int    `json:"marker"`
			Integrity string `json:"integrity"`
			Rows      int    `json:"rows"`
		}
		response := nativePreparedCommand(t, preparedSQLiteRestore, file, []string{"1", "2"}[index])
		must(t, json.Unmarshal(response, &verified))
		if verified.Marker != index+1 || verified.Integrity != "ok" || verified.Rows != 512 {
			t.Fatal("native consumer did not verify the committed SQLite version")
		}
		// The separate wrong-version control is outside the recovery interval.
		recoveryTime := time.Since(started)
		if recoveryTime <= 0 {
			t.Fatal("invalid native recovery duration")
		}
		if index == 0 {
			rejected, err := runNativePrepared(preparedSQLiteRestore, file, "2")
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 || string(rejected) != "RESTORE_MARKER_MISMATCH\n" {
				t.Fatal("expected rejection of wrong SQLite version")
			}
			t.Log("SQLite consumer rejected the wrong version with RESTORE_MARKER_MISMATCH under ambient PYTHONOPTIMIZE=1")
		}
		if v.verifyAttributes != nil {
			t.Logf("OUTPOST_SQLITE_ATTRIBUTES version=%d rows=%d modeAndXattrsMatched=true", verified.Marker, verified.Rows)
		} else {
			t.Logf("OUTPOST_SQLITE_RECOVERY version=%d rows=%d bytes=%d exportNS=%d recoveryNS=%d sha256Matched=true",
				verified.Marker, verified.Rows, len(raw), v.exportTime.Nanoseconds(), recoveryTime.Nanoseconds())
		}
	}
	t.Log("two native SQLite online backups independently restored; integrity_check, committed balances, marker and 512 payload rows verified without original application or export paths")
}
