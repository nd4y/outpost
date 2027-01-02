package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

func TestCLIOwnerIssuanceAndVerification(t *testing.T) {
	owner, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	node := command.Identity(subject)
	tenant := storage.Hash([]byte("tenant"))
	domain := storage.Hash([]byte("domain"))
	repository := storage.Hash([]byte("repository"))
	now := time.Now()

	for _, tc := range []struct {
		command string
		input   any
		format  string
		verify  func([]byte, ed25519.PublicKey) error
	}{
		{
			command: "command-authority-sign",
			input: command.Authority{
				Format: command.AuthorityFormat, Service: subject, Node: storage.Hash([]byte("target")),
				Tenant: tenant, Domain: domain, Repository: repository, WriterEpoch: 1, AuthorityEpoch: 1,
				Kinds: []string{"pause"}, NotBefore: now.Add(-time.Minute).Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
			},
			format: command.AuthorityFormat,
			verify: func(raw []byte, key ed25519.PublicKey) error {
				_, err := command.VerifyAuthority(raw, key)
				return err
			},
		},
		{
			command: "management-enrollment-sign",
			input: management.Enrollment{
				Format: management.EnrollmentFormat, PublicKey: subject, Tenant: tenant, Node: node,
				Class: "trusted", Revision: 1, NotBefore: now.Add(-time.Minute).Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
				Domains: []management.DomainAdmission{{Domain: domain, Repository: repository, Epoch: 1}},
			},
			format: management.EnrollmentFormat,
			verify: func(raw []byte, key ed25519.PublicKey) error {
				_, err := management.VerifyEnrollment(raw, key)
				return err
			},
		},
	} {
		t.Run(tc.command, func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			put := func(name string, value any) string {
				t.Helper()
				path := filepath.Join(base, name)
				raw, err := json.Marshal(value)
				must(err)
				must(os.WriteFile(path, raw, 0600))
				return path
			}
			privateFile := put("private.json", map[string]any{"privateKey": private})
			publicFile := put("public.json", map[string]any{"publicKey": owner})
			wrongKey := put("wrong key.json", map[string]any{"publicKey": subject})
			input := put("private input.json", tc.input)
			output := filepath.Join(base, "signed document.json")
			args := []string{tc.command, "--key", privateFile, "--input", input, "--output", output}
			result, err := run(ctx, args)
			must(err)
			signed, err := os.ReadFile(output)
			must(err)
			must(tc.verify(signed, owner))

			digest := storage.Hash(signed)
			want := map[string]any{"format": tc.format, "node": node, "digest": digest}
			switch input := tc.input.(type) {
			case command.Authority:
				want["node"] = input.Node
			case management.Enrollment:
				want["revision"] = input.Revision
			}
			if !reflect.DeepEqual(result, want) {
				t.Fatal("signing command changed its response")
			}
			journal := filepath.Join(base, ".outpost-issuance")
			entries, err := filepath.Glob(filepath.Join(journal, "*.json"))
			must(err)
			if len(entries) != 1 {
				t.Fatal("expected one issuance receipt")
			}
			receiptFile := entries[0]
			for _, path := range []string{journal, receiptFile} {
				info, err := os.Stat(path)
				must(err)
				if info.Mode().Perm()&0077 != 0 {
					t.Fatalf("issuance journal permission %o exposes data", info.Mode().Perm())
				}
			}
			receipt, err := os.ReadFile(receiptFile)
			must(err)
			if _, err := run(ctx, args); !errors.Is(err, os.ErrExist) {
				t.Fatalf("repeated issuance returned %v, want os.ErrExist", err)
			}
			var record issueRecord
			must(json.Unmarshal(receipt, &record))
			if record.Format == "" || record.Command != tc.command || record.Result != "ISSUED" ||
				record.Actor != storage.Hash(owner) || record.Digest != digest ||
				!storage.ID(record.Operation) || filepath.Base(receiptFile) != record.Operation+".json" ||
				record.AdmittedUnix <= 0 || record.ConfirmedUnix < record.AdmittedUnix ||
				len(record.Signature) != ed25519.SignatureSize {
				t.Fatal("receipt did not record confirmed issuance")
			}
			verifyArgs := []string{"issuance-verify", "--key", publicFile, "--input", output, "--receipt", receiptFile}
			keyJSON, err := json.Marshal(owner)
			must(err)
			for _, invalid := range []string{
				`{"publicKey":null,"publicKey":` + string(keyJSON) + `}`,
				`{"PublicKey":` + string(keyJSON) + `}`,
				`{"publicKey":` + string(keyJSON) + `,"publicKey":` + string(keyJSON) + `}`,
			} {
				must(os.WriteFile(publicFile, []byte(invalid), 0600))
				if _, err := run(ctx, verifyArgs); !errors.Is(err, errUsage) {
					t.Fatal("ambiguous public key accepted")
				}
			}
			must(os.WriteFile(publicFile, []byte("{\n  \"publicKey\": "+string(keyJSON)+"\n}\n"), 0600))
			verified, err := run(ctx, verifyArgs)
			must(err)
			if !reflect.DeepEqual(verified, record) {
				t.Fatal("verification did not return the checked receipt")
			}
			response, err := json.Marshal(verified)
			must(err)
			privateJSON, err := json.Marshal(private)
			must(err)
			subjectJSON, err := json.Marshal(subject)
			must(err)
			secrets := [][]byte{
				privateJSON, subjectJSON, signed, []byte(node), []byte(tenant), []byte(domain), []byte(repository),
				[]byte(filepath.Base(input)), []byte(filepath.Base(output)), []byte(filepath.Base(privateFile)),
			}
			for _, secret := range secrets {
				if bytes.Contains(receipt, secret) || bytes.Contains(response, secret) {
					t.Fatal("issuance receipt disclosed key, document or path details")
				}
			}

			alteredDocument := filepath.Join(base, "altered document.json")
			must(os.WriteFile(alteredDocument, append(bytes.Clone(signed), '\n'), 0600))
			alteredDigest := record
			alteredDigest.Digest = storage.Hash([]byte("unexpected document"))
			alteredSignature := record
			alteredSignature.Signature = bytes.Clone(record.Signature)
			alteredSignature.Signature[0] ^= 1
			for name, altered := range map[string]issueRecord{
				"altered receipt digest":    alteredDigest,
				"altered receipt signature": alteredSignature,
			} {
				t.Run(name, func(t *testing.T) {
					raw, err := json.Marshal(altered)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := os.WriteFile(receiptFile, receipt, 0600); err != nil {
							t.Fatal(err)
						}
					})
					if err := os.WriteFile(receiptFile, raw, 0600); err != nil {
						t.Fatal(err)
					}
					if got, err := run(ctx, verifyArgs); err == nil || got != nil {
						t.Fatal("invalid receipt returned success or a result")
					}
				})
			}
			disclosure := filepath.Join(base, "disclosed.json")
			for _, check := range []struct {
				name string
				args []string
			}{
				{"wrong key", []string{"--key", wrongKey, "--input", output, "--receipt", receiptFile}},
				{"altered document", []string{"--key", publicFile, "--input", alteredDocument, "--receipt", receiptFile}},

				{"missing receipt", []string{"--key", publicFile, "--input", output}},
				{"duplicate key", []string{"--key", publicFile, "--input", output, "--receipt", receiptFile, "--key", publicFile}},
				{"extra output", []string{"--key", publicFile, "--input", output, "--receipt", receiptFile, "--output", disclosure}},
				{"extra operand", []string{"--key", publicFile, "--input", output, "--receipt", receiptFile, output}},
			} {
				t.Run(check.name, func(t *testing.T) {
					if got, err := run(ctx, append([]string{"issuance-verify"}, check.args...)); err == nil || got != nil {
						t.Fatal("invalid verification returned success or a result")
					}
				})
			}
			if _, err := os.Stat(disclosure); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("verification created an output file")
			}
			for path, before := range map[string][]byte{output: signed, receiptFile: receipt} {
				after, err := os.ReadFile(path)
				must(err)
				if !bytes.Equal(after, before) {
					t.Fatal("verification rewrote its inputs")
				}
			}
		})
	}
}
