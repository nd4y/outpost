package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
)

// Keep the one-field documents expected by existing signing and verification tools.
func generateSigningKey(ctx context.Context, args []string) (any, error) {
	var role, output string
	for len(args) > 0 {
		flag, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		if !inline {
			if len(args) == 0 {
				return nil, errUsage
			}
			value, args = args[0], args[1:]
		}
		switch {
		case flag == "--role" && role == "" && (value == "owner" || value == "planner"):
			role = value
		case flag == "--output" && output == "" && value != "":
			output = value
		default:
			return nil, errUsage
		}
	}
	if role == "" || output == "" {
		return nil, errUsage
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	dir, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	checkParent := func() error {
		current, err := localfs.OpenDirectory(filepath.Dir(output))
		if err != nil {
			return err
		}
		defer current.Close()
		var held, visible unix.Stat_t
		if err := unix.Fstat(int(dir.Fd()), &held); err != nil {
			return err
		}
		if err := unix.Fstat(int(current.Fd()), &visible); err != nil {
			return err
		}
		if held.Uid != uint32(os.Geteuid()) || held.Mode&07777 != 0700 {
			return os.ErrPermission
		}
		if held.Dev != visible.Dev || held.Ino != visible.Ino {
			return localfs.ErrBoundary
		}
		return nil
	}
	if err = checkParent(); err != nil {
		return nil, err
	}

	stage := ".outpost-signing-" + rand.Text()
	if stage == name {
		return nil, os.ErrExist
	}
	if err = parent.Mkdir(stage, 0700); err != nil {
		return nil, err
	}
	destination, err := localfs.OpenAt(parent, stage, false)
	if err != nil {
		_ = parent.Remove(stage)
		return nil, err
	}
	defer destination.Close()
	defer func() {
		if stage != "" {
			_ = destination.Remove("private.json")
			_ = destination.Remove("public.json")
			_ = parent.Remove(stage)
		}
	}()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(private)
	for _, item := range []struct {
		name string
		key  []byte
	}{{"private", private}, {"public", public}} {
		raw, err := json.Marshal(map[string][]byte{item.name + "Key": item.key})
		if err != nil {
			return nil, err
		}
		filename := item.name + ".json"
		err = writeNewAt(destination, filename, raw)
		clear(raw)
		if err != nil {
			return nil, err
		}
		info, err := destination.Lstat(filename)
		if err != nil || info.Mode() != 0600 {
			return nil, os.ErrPermission
		}
	}

	// writeNewAt synced both files and their directory. Commit the pair once.
	if err = checkParent(); err != nil {
		return nil, err
	}
	staged, err := parent.Lstat(stage)
	if err != nil {
		return nil, err
	}
	held, err := destination.Stat(".")
	if err != nil || !os.SameFile(staged, held) || staged.Mode() != os.ModeDir|0700 {
		return nil, localfs.ErrBoundary
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return nil, err
	}
	stage = ""
	if err = dir.Sync(); err != nil {
		return nil, err
	}
	return map[string]string{"role": role, "publicKeySHA256": storage.Hash(public)}, nil
}
