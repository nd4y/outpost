// outpost-kit is a local G1 experiment, not the production worker.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
)

var revision = "development"

type report struct {
	Operation       string  `json:"operation"`
	Format          string  `json:"format"`
	Revision        string  `json:"revision"`
	ElapsedSeconds  float64 `json:"elapsedSeconds"`
	MaxRSSKiB       int64   `json:"maxRSSKiB"`
	HeapSystemBytes uint64  `json:"heapSystemBytes"`
	Result          any     `json:"result"`
}

type introduction struct {
	Purpose    string   `json:"purpose"`
	NextStep   string   `json:"nextStep"`
	Steps      []string `json:"steps"`
	KeyStorage string   `json:"keyStorage"`
	Guide      string   `json:"guide"`
}

type kitHelp struct {
	Format   string                  `json:"format"`
	Revision string                  `json:"revision"`
	About    map[string]introduction `json:"about"`
	Commands []string                `json:"commands"`
}

var kitCommands = []string{"keygen", "recovery-key", "backup", "export", "restore", "restore-store", "repack", "retire", "gc", "inspect"}
var errKitUsage = fmt.Errorf("invalid arguments: %w", filekit.ErrInvalid)

type kitOperationHelp string

type kitSingleValue struct {
	flag.Value
	used bool
}

func (v *kitSingleValue) Set(raw string) error {
	if v.used {
		return errKitUsage
	}
	v.used = true
	return v.Value.Set(raw)
}

func run(ctx context.Context, args []string) (any, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		if len(args) > 1 {
			return nil, errKitUsage
		}
		return kitHelp{
			Format: "outpost-kit-cli-1", Revision: revision,
			About: map[string]introduction{
				"en": {
					Purpose:  "Create an encrypted file backup and restore a selected version offline.",
					NextStep: `For a new store, run outpost-kit keygen --owner "$PWD/owner.json" in a private directory.`,
					Steps: []string{
						"Use backup with --owner, --store, --source and --name. Save the file and version IDs.",
						"To reuse a version with --previous, pass its file ID with --file.",
						"Use export with --version. For restore, use the kit, saved key and trusted version ID. To log restore or restore-store, pass --audit-dir, --operation and --reason together.",
					},
					KeyStorage: "Keep owner and recovery keys separate from the kit. A new key cannot restore an existing backup.",
					Guide:      "Follow notes/en/worker-install.md in the downloaded candidate to save and restore two versions.",
				},
				"ru": {
					Purpose:  "Создайте зашифрованную резервную копию файла и восстановите выбранную версию без сети.",
					NextStep: `Для нового хранилища выполните outpost-kit keygen --owner "$PWD/owner.json" в закрытом каталоге.`,
					Steps: []string{
						"Выполните backup с --owner, --store, --source и --name. Сохраните ID файла и версии.",
						"При указании версии через --previous передайте её ID файла через --file.",
						"Выгрузите версию через export с --version. Для restore нужны комплект, сохранённый ключ и проверенный ID версии. Чтобы записать restore или restore-store в журнал, укажите вместе --audit-dir, --operation и --reason.",
					},
					KeyStorage: "Храните ключи владельца и восстановления отдельно от комплекта. Новый ключ не откроет прежнюю копию.",
					Guide:      "Сохраните и восстановите две версии по инструкции notes/ru/worker-install.md из скачанного архива.",
				},
			},
			Commands: slices.Clone(kitCommands),
		}, nil
	}
	if !slices.Contains(kitCommands, args[0]) {
		return nil, errKitUsage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	// The flag package includes raw values and option names in errors.
	// No command or malformed input can write directly to stderr.
	fs.SetOutput(io.Discard)
	var key, store, source, dest, version, file, previous, name, aliases string
	var audit kitAuditFlags
	var minFree uint64
	restoring := args[0] == "restore" || args[0] == "restore-store"
	option := func(dst *string, flagName, usage string) { fs.StringVar(dst, flagName, "", usage) }
	option(&key, "owner", "private owner JSON file (0600)")
	if args[0] != "keygen" && args[0] != "recovery-key" {
		option(&store, "store", "absolute store or kit directory")
	}
	switch args[0] {
	case "backup":
		option(&source, "source", "stable regular source file")
		option(&file, "file", "opaque file identity, empty generates a new identity")
		option(&previous, "previous", "authenticated previous version used for chunk reuse")
		option(&name, "name", "relative restored filename")
		option(&aliases, "aliases", "additional relative names separated by commas")
	case "restore", "restore-store":
		audit.bind(fs)
	}
	if restoring || args[0] == "recovery-key" || args[0] == "export" {
		option(&dest, "dest", "new destination path")
	}
	if restoring || args[0] == "export" || args[0] == "retire" || args[0] == "inspect" {
		option(&version, "version", "expected opaque version from a trusted receipt")
	}
	if args[0] == "export" || args[0] == "repack" {
		fs.Uint64Var(&minFree, "min-free-bytes", 0, "free space to preserve during admission")
	}
	if len(args) == 2 && (args[1] == "--help" || args[1] == "-help" || args[1] == "-h") {
		var help strings.Builder
		fs.SetOutput(&help)
		fs.Usage()
		return kitOperationHelp(help.String()), nil
	}
	// All supported flags take one value. Let flag parse both assignment
	// styles, but refuse a second selection before opening even the owner.
	fs.VisitAll(func(f *flag.Flag) { f.Value = &kitSingleValue{Value: f.Value} })
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return nil, errKitUsage
	}
	if key == "" || fs.Lookup("store") != nil && !filepath.IsAbs(store) || fs.Lookup("dest") != nil && dest == "" || args[0] == "backup" && (source == "" || name == "") {
		return nil, errKitUsage
	}
	if fs.Lookup("version") != nil {
		ids := []string{version}
		if args[0] == "retire" {
			ids = strings.Split(version, ",")
		}
		for _, id := range ids {
			if len(id) != 64 {
				return nil, errKitUsage
			}
			decoded, err := hex.DecodeString(id)
			if err != nil || hex.EncodeToString(decoded) != id {
				return nil, errKitUsage
			}
		}
	}
	if restoring {
		return audit.restore(ctx, args[0], key, store, version, dest)
	}
	if args[0] == "keygen" {
		o, e := filekit.NewOwner()
		if e != nil {
			return nil, e
		}
		if e = filekit.WriteOwner(key, o); e != nil {
			return nil, e
		}
		return map[string]string{"domain": o.Domain}, nil
	}
	o, err := filekit.ReadOwner(key)
	if err != nil {
		return nil, err
	}
	if args[0] == "recovery-key" {
		o.SigningKey = nil
		return nil, filekit.WriteOwner(dest, o)
	}
	if !filepath.IsAbs(store) {
		return nil, filekit.ErrInvalid
	}
	s, err := filekit.OpenStore(store, o, args[0] == "backup")
	if err != nil {
		return nil, err
	}
	defer s.Close()
	switch args[0] {
	case "backup":
		names := []string{name}
		if aliases != "" {
			names = append(names, strings.Split(aliases, ",")...)
		}
		return s.Backup(ctx, source, filekit.BackupOptions{File: file, Previous: previous, Names: names})
	case "export":
		err = s.ExportWithOptions(ctx, version, dest, filekit.ExportOptions{MinFreeBytes: minFree})
		return s.Stats, err
	case "repack":
		return s.RepackWithOptions(ctx, filekit.RepackOptions{MinFreeBytes: minFree})
	case "retire":
		return s.Retire(ctx, strings.Split(version, ","))
	case "gc":
		if err = s.RemoveAbandoned(ctx); err != nil {
			return nil, err
		}
		n, e := s.GC(ctx)
		return map[string]int{"garbageObjectsRemoved": n}, e
	case "inspect":
		e, d, err := s.LoadVersion(version)
		if err != nil {
			return nil, err
		}
		objects := map[string]bool{}
		var stored int64
		for _, b := range d.Blocks {
			if !objects[b.Object.ID] {
				objects[b.Object.ID] = true
				stored += int64(b.Object.Bytes)
			}
		}
		for _, p := range e.Parts {
			objects[p.ID] = true
			stored += int64(p.Bytes)
		}
		return map[string]any{"version": e.Version, "file": e.File, "size": d.Size, "blocks": len(d.Blocks), "objects": len(objects), "storedBytes": stored, "descriptorParts": len(e.Parts)}, nil
	default:
		return nil, errKitUsage
	}
}

func execute(ctx context.Context, args []string, out io.Writer) error {
	start := time.Now()
	r, err := run(ctx, args)
	if err != nil {
		return err
	}
	if help, ok := r.(kitOperationHelp); ok {
		_, err := io.WriteString(out, string(help))
		return err
	}
	enc := json.NewEncoder(out)
	if _, help := r.(kitHelp); help {
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	var usage syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &usage)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return enc.Encode(report{args[0], filekit.Format, revision, time.Since(start).Seconds(), usage.Maxrss, mem.HeapSys, r})
}

func kitCommand(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if err := execute(ctx, args, out); err != nil {
		fmt.Fprintln(diagnostic, kitFailureCode(err))
		return kitExitCode(err)
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := kitCommand(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if code != 0 {
		os.Exit(code)
	}
}
