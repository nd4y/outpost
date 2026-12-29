package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestHelpExplainsFirstStep(t *testing.T) {
	invoke := func(args []string) []byte {
		t.Helper()
		result, err := run(t.Context(), args)
		containerMust(t, err)
		raw, err := json.Marshal(result)
		containerMust(t, err)
		return raw
	}
	raw := invoke(nil)
	for _, alias := range []string{"help", "--help"} {
		if !bytes.Equal(raw, invoke([]string{alias})) {
			t.Fatalf("%s differs from help without arguments", alias)
		}
	}
	var help struct {
		Format   string                       `json:"format"`
		Commands []string                     `json:"commands"`
		About    map[string]map[string]string `json:"about"`
	}
	containerMust(t, json.Unmarshal(raw, &help))
	if help.Format != "outpost-cli-1" || len(help.Commands) < 2 || !slices.Contains(help.Commands, "version") {
		t.Fatal("expected the versioned command list with a standalone version command")
	}
	if len(help.About) != 2 {
		t.Fatal("expected English and Russian introductions")
	}
	for locale, words := range map[string][2]string{"en": {"backup", "restore"}, "ru": {"резервн", "восстан"}} {
		intro := help.About[locale]
		purpose := strings.ToLower(intro["purpose"])
		if !strings.Contains(purpose, words[0]) || !strings.Contains(purpose, words[1]) {
			t.Fatalf("%s help must explain backup and restore", locale)
		}
		step := intro["nextStep"]
		if !strings.Contains(step, "outpost version") || !strings.Contains(step, "revision") {
			t.Fatalf("%s help must explain how to check the build revision", locale)
		}
	}
	var build struct {
		Revision string `json:"revision"`
	}
	containerMust(t, json.Unmarshal(invoke([]string{"version"}), &build))
	if build.Revision == "" || build.Revision != revision {
		t.Fatal("the suggested command did not report this build's revision")
	}
}
