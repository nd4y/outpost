// outpost-kit is a local G1 experiment, not the production worker.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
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

func run(ctx context.Context, args []string) (any, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		if len(args) > 1 {
			return nil, filekit.ErrInvalid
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
			Commands: []string{"keygen", "recovery-key", "backup", "export", "restore", "restore-store", "repack", "retire", "gc", "inspect"},
		}, nil
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	key := fs.String("owner", "", "private owner JSON file (0600)")
	store := fs.String("store", "", "absolute store or kit directory")
	source := fs.String("source", "", "stable regular source file")
	dest := fs.String("dest", "", "new destination path")
	var version string
	var invalidVersion bool
	fs.Func("version", "expected opaque version from a trusted receipt", func(value string) error {
		// Reject after parsing so flag does not echo the supplied ID on error.
		if value == "" || version != "" {
			invalidVersion = true
		} else {
			version = value
		}
		return nil
	})
	file := fs.String("file", "", "opaque file identity; empty generates a new identity")
	previous := fs.String("previous", "", "authenticated previous version used for chunk reuse")
	name := fs.String("name", "", "relative restored filename")
	aliases := fs.String("aliases", "", "additional relative names separated by commas")
	var minFree uint64
	if args[0] == "repack" || args[0] == "export" {
		fs.Uint64Var(&minFree, "min-free-bytes", 0, "free space to preserve during admission")
	}
	restoring := args[0] == "restore" || args[0] == "restore-store"
	var audit kitAuditFlags
	if restoring {
		audit.bind(fs)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if restoring {
			if err != flag.ErrHelp {
				return nil, filekit.ErrInvalid
			}
			fs.SetOutput(os.Stderr)
			fs.Usage()
		}
		return nil, err
	}
	if fs.NArg() != 0 || invalidVersion {
		return nil, filekit.ErrInvalid
	}
	if restoring {
		return audit.restore(ctx, args[0], *key, *store, version, *dest)
	}
	if args[0] == "keygen" {
		o, e := filekit.NewOwner()
		if e != nil {
			return nil, e
		}
		if e = filekit.WriteOwner(*key, o); e != nil {
			return nil, e
		}
		return map[string]string{"domain": o.Domain}, nil
	}
	o, err := filekit.ReadOwner(*key)
	if err != nil {
		return nil, err
	}
	if args[0] == "recovery-key" {
		o.SigningKey = nil
		return nil, filekit.WriteOwner(*dest, o)
	}
	if !filepath.IsAbs(*store) {
		return nil, filekit.ErrInvalid
	}
	s, err := filekit.OpenStore(*store, o, args[0] == "backup")
	if err != nil {
		return nil, err
	}
	defer s.Close()
	switch args[0] {
	case "backup":
		names := []string{*name}
		if *aliases != "" {
			names = append(names, strings.Split(*aliases, ",")...)
		}
		return s.Backup(ctx, *source, filekit.BackupOptions{File: *file, Previous: *previous, Names: names})
	case "export":
		err = s.ExportWithOptions(ctx, version, *dest, filekit.ExportOptions{MinFreeBytes: minFree})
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
		return nil, fmt.Errorf("unknown operation %q", args[0])
	}
}

func execute(ctx context.Context, args []string, out io.Writer) error {
	start := time.Now()
	r, err := run(ctx, args)
	if err != nil {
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

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := execute(ctx, os.Args[1:], os.Stdout); err != nil {
		code := kitExitCode(err)
		if code == 7 {
			fmt.Fprintln(os.Stderr, kitFailureCode(err))
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(code)
	}
}
