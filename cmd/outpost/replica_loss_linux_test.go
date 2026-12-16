package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

func TestReplicaLossInputRequiresPinnedExhaustiveScope(t *testing.T) {
	first := strings.Repeat("a", 64)
	second := strings.Repeat("b", 64)
	document := fmt.Sprintf(`{
  "format": "outpost-replica-loss-input-1", "exhaustive": true,
  "catalog": "/owner/signed-catalog.json",
  "holders": [{"holder": "%s", "directory": "/owner/view"}, {"holder": "%s"}]
}`, first, second)
	digest := generation.Hash([]byte(document))
	scope, err := decodeReplicaLossInput([]byte(document), digest)
	if err != nil || len(scope.Holders) != 2 || scope.Holders[0].Directory != "/owner/view" || scope.Holders[1].Directory != "" {
		t.Fatalf("pinned scope lost a declared view: %v", err)
	}
	if _, err = decodeReplicaLossInput([]byte(document+"\n"), digest); err != errReplicaLossInput {
		t.Fatal("changed input bytes accepted with prior digest")
	}

	cases := []struct{ name, before, after string }{
		{"duplicate completeness", `"exhaustive": true`, `"exhaustive": false, "exhaustive": true`},
		{"unconfirmed scope", `"exhaustive": true`, `"exhaustive": false`},
		{"omitted completeness", `, "exhaustive": true`, ""},
		{"relative catalog", "/owner/signed-catalog.json", "signed-catalog.json"},
		{"unclean holder view", "/owner/view", "/owner/../view"},
		{"unknown field", `"directory":`, `"alternatePath":`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			altered := []byte(strings.Replace(document, c.before, c.after, 1))
			if _, err := decodeReplicaLossInput(altered, generation.Hash(altered)); err != errReplicaLossInput {
				t.Fatal("invalid scope accepted with newly pinned digest")
			}
		})
	}
}
