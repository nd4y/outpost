package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestKitHelpExplainsFirstStep(t *testing.T) {
	t.Chdir(t.TempDir())
	invoke := func(args ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		if err := execute(t.Context(), args, &out); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	raw := invoke()
	for _, alias := range []string{"help", "--help"} {
		if !bytes.Equal(raw, invoke(alias)) {
			t.Fatalf("%s changed the help output", alias)
		}
		for _, extra := range [][]string{{alias, "backup"}, {alias, "--owner", "owner.json"}} {
			var out bytes.Buffer
			if err := execute(t.Context(), extra, &out); err == nil || out.Len() != 0 {
				t.Fatal("help with extra arguments must fail without a result")
			}
		}
	}
	if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
		t.Fatal("help must leave the empty directory unchanged", err)
	}
	var help kitHelp
	if err := json.Unmarshal(raw, &help); err != nil || help.Format != "outpost-kit-cli-1" || help.Revision != revision || len(help.About) != 2 {
		t.Fatal("missing versioned bilingual kit help", err)
	}
	for _, name := range []string{"keygen", "backup", "recovery-key", "export", "restore"} {
		if !slices.Contains(help.Commands, name) {
			t.Fatalf("missing command %s", name)
		}
	}
	for locale, separate := range map[string]string{"en": "separate", "ru": "отдельно"} {
		intro := help.About[locale]
		if intro.Purpose == "" || !strings.Contains(intro.NextStep, `outpost-kit keygen --owner "$PWD/owner.json"`) ||
			!strings.Contains(intro.KeyStorage, separate) || !strings.Contains(intro.Guide, "notes/"+locale+"/worker-install.md") {
			t.Fatalf("missing first step, key guidance or installation guide in %s", locale)
		}
		steps := strings.Join(intro.Steps, " ")
		for _, term := range []string{"backup", "--source", "--name", "--previous", "--file", "export", "restore"} {
			if !strings.Contains(steps, term) {
				t.Fatalf("missing %s in %s steps", term, locale)
			}
		}
	}
	owner := filepath.Join(os.Getenv("PWD"), "owner.json")
	var result report
	if err := json.Unmarshal(invoke("keygen", "--owner", owner), &result); err != nil ||
		result.Operation != "keygen" || result.Format != filekit.Format || result.Revision != revision {
		t.Fatal("first step did not produce the usual keygen report", err)
	}
	if _, err := filekit.ReadOwner(owner); err != nil {
		t.Fatal("first step did not create a readable owner key", err)
	}
}
