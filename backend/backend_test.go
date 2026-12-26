// Copyright © 2026 deltaDAO
// Modifications copyright © 2026 Explore-Beyond-Innovations: tests for named, versioned keys.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package backend

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func setup(t *testing.T) (*backend, logical.Storage) {
	t.Helper()
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	return b.(*backend), config.StorageView
}

// call sends a request. Every response of every test goes through noPrivateKey.
func call(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, Data: data})
	noPrivateKey(t, s, op, path, resp, err)
	return resp, err
}

// storedPrivateKeys reads every version's private key hex straight from storage.
func storedPrivateKeys(t *testing.T, s logical.Storage) []string {
	t.Helper()
	names, err := s.List(context.Background(), keysPrefix)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, name := range names {
		record, err := load(context.Background(), s, name)
		if err != nil || record == nil {
			t.Fatalf("stored record %s: %v", name, err)
		}
		for _, version := range record.Versions {
			if len(version.PrivateKey) != 64 {
				t.Fatalf("stored private key of %s is not 32 bytes of hex", name)
			}
			keys = append(keys, version.PrivateKey)
		}
	}
	return keys
}

// noPrivateKey fails if a response or error holds any stored private key, under any field
// name, as hex in either case or as base64.
func noPrivateKey(t *testing.T, s logical.Storage, op logical.Operation, path string, resp *logical.Response, err error) {
	t.Helper()
	encoded, jsonErr := json.Marshal(resp)
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	raw := string(encoded) + fmt.Sprintf(" %+v %v", resp, err)
	text := strings.ToLower(raw)
	// An export may hold the one version it was asked for, and no other.
	asked := ""
	if parts := strings.Split(path, "/"); op == logical.ReadOperation && len(parts) == 3 && parts[0] == "export" {
		if record, _ := load(context.Background(), s, parts[1]); record != nil {
			if number, valid := wholeNumber(parts[2]); valid && record.Versions[number] != nil {
				asked = record.Versions[number].PrivateKey
			}
		}
	}
	for _, key := range storedPrivateKeys(t, s) {
		if key == asked {
			continue
		}
		keyBytes, _ := hex.DecodeString(key)
		if strings.Contains(text, key) || strings.Contains(raw, base64.StdEncoding.EncodeToString(keyBytes)) {
			t.Fatalf("%s %s: the response holds a private key", op, path)
		}
	}
}

// exactFields asserts a response has exactly these fields: an extra one could be a leak.
func exactFields(t *testing.T, what string, data map[string]interface{}, fields ...string) {
	t.Helper()
	got := make([]string, 0, len(data))
	for field := range data {
		got = append(got, field)
	}
	sort.Strings(got)
	sort.Strings(fields)
	if strings.Join(got, ",") != strings.Join(fields, ",") {
		t.Fatalf("%s must return exactly %v, got %v", what, fields, got)
	}
}

// refused asserts a refusal (an error response, which OpenBao serves as a 400) and returns
// its message. The framework refuses a wrongly typed field itself, with a nil error.
func refused(t *testing.T, what string, resp *logical.Response, err error) string {
	t.Helper()
	if (err != nil && !errors.Is(err, logical.ErrInvalidRequest)) || resp == nil || !resp.IsError() {
		t.Fatalf("%s must be refused, got %v %v", what, err, resp)
	}
	return resp.Error().Error()
}

func succeeded(t *testing.T, what string, resp *logical.Response, err error) map[string]interface{} {
	t.Helper()
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("%s: %v %v", what, err, resp)
	}
	return resp.Data
}

// create makes version 1 of a key and returns its address.
func create(t *testing.T, b *backend, s logical.Storage, name string) string {
	t.Helper()
	resp, err := call(t, b, s, logical.CreateOperation, "keys/"+name, nil)
	data := succeeded(t, "create", resp, err)
	exactFields(t, "create", data, "name", "version", "address")
	if data["name"] != name {
		t.Fatalf("create returned the name %v", data["name"])
	}
	if data["version"] != 1 {
		t.Fatalf("a new key must start at version 1, got %v", data["version"])
	}
	return data["address"].(string)
}

// rotate adds a version and returns its number and address.
func rotate(t *testing.T, b *backend, s logical.Storage, name string) (int, string) {
	t.Helper()
	resp, err := call(t, b, s, logical.UpdateOperation, "keys/"+name+"/rotate", nil)
	data := succeeded(t, "rotate", resp, err)
	exactFields(t, "rotate", data, "name", "version", "address")
	return data["version"].(int), data["address"].(string)
}

// configAnswer is every field of a config answer.
var configAnswer = append([]string{"name"}, configFields...)

func config(t *testing.T, b *backend, s logical.Storage, name string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return call(t, b, s, logical.UpdateOperation, "keys/"+name+"/config", data)
}

func read(t *testing.T, b *backend, s logical.Storage, name string) map[string]interface{} {
	t.Helper()
	resp, err := call(t, b, s, logical.ReadOperation, "keys/"+name, nil)
	data := succeeded(t, "read", resp, err)
	exactFields(t, "read", data, "name", "latest_version", "min_version", "deletion_allowed", "imported", "exportable", "versions")
	for number, version := range data["versions"].(map[string]interface{}) {
		exactFields(t, "read, version "+number, version.(map[string]interface{}), "address", "public_key", "created_at", "imported")
	}
	return data
}

// list returns the key names.
func list(t *testing.T, b *backend, s logical.Storage) []string {
	t.Helper()
	resp, err := call(t, b, s, logical.ListOperation, "keys", nil)
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("list: %v %v", err, resp)
	}
	if len(resp.Data) == 0 {
		return nil
	}
	exactFields(t, "list", resp.Data, "keys")
	return resp.Data["keys"].([]string)
}

// recoverAddress recovers the signer's address from an r || s || v signature.
func recoverAddress(t *testing.T, digest, signature []byte) string {
	t.Helper()
	compact := append([]byte{27 + signature[64]}, signature[:64]...)
	pub, _, err := ecdsa.RecoverCompact(compact, digest)
	if err != nil {
		t.Fatal(err)
	}
	return ethereumAddress(pub)
}

// allowRawDigest turns digest signing on in storage, for the tests that are about signing.
func allowRawDigest(t *testing.T, s logical.Storage, name string) {
	t.Helper()
	record, err := load(context.Background(), s, name)
	if err != nil || record == nil || record.AllowRawDigest {
		return
	}
	record.AllowRawDigest = true
	if err := store(context.Background(), s, name, record); err != nil {
		t.Fatal(err)
	}
}

func testDigest() []byte {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	return digest
}

func signRequest(t *testing.T, b *backend, s logical.Storage, name string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	allowRawDigest(t, s, name)
	return call(t, b, s, logical.UpdateOperation, "keys/"+name+"/sign", data)
}

// signDigest signs with a version and returns the signature and the address the plugin reports.
func signDigest(t *testing.T, b *backend, s logical.Storage, name string, version int, digest []byte) ([]byte, string) {
	t.Helper()
	resp, err := signRequest(t, b, s, name, map[string]interface{}{"digest": "0x" + hex.EncodeToString(digest), "version": version})
	data := succeeded(t, "sign", resp, err)
	exactFields(t, "sign", data, "signature", "version", "address")
	signature, err := hex.DecodeString(strings.TrimPrefix(data["signature"].(string), "0x"))
	if err != nil || len(signature) != 65 {
		t.Fatalf("signature: %v, %d bytes", err, len(signature))
	}
	if data["version"] != version {
		t.Fatalf("signed with version %v, asked for %d", data["version"], version)
	}
	return signature, data["address"].(string)
}

func TestCreateListReadSign(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s, "evm-submitter")

	if names := list(t, b, s); len(names) != 1 || names[0] != "evm-submitter" {
		t.Fatalf("list: %v", names)
	}

	data := read(t, b, s, "evm-submitter")
	if data["latest_version"] != 1 || data["min_version"] != 1 || data["deletion_allowed"] != false {
		t.Fatalf("read: %v", data)
	}
	v1 := data["versions"].(map[string]interface{})["1"].(map[string]interface{})
	pubBytes, _ := hex.DecodeString("04" + v1["public_key"].(string))
	pub, err := secp256k1.ParsePubKey(pubBytes)
	if err != nil || ethereumAddress(pub) != address || v1["address"] != address {
		t.Fatalf("public key does not match the address: %v", err)
	}

	digest := testDigest()
	signature, reported := signDigest(t, b, s, "evm-submitter", 1, digest)
	if signature[64] > 1 {
		t.Fatalf("v must be the recovery id 0/1, got %d", signature[64])
	}
	if got := recoverAddress(t, digest, signature); got != address || reported != address {
		t.Fatalf("recovered %s, reported %s, want %s", got, reported, address)
	}
	// EIP-2: s in the lower half of the curve order.
	halfOrder := new(big.Int).Rsh(secp256k1.Params().N, 1)
	if new(big.Int).SetBytes(signature[32:64]).Cmp(halfOrder) > 0 {
		t.Fatal("s is not normalised to the lower half")
	}
	// RFC 6979: the same digest gives the same signature.
	if again, _ := signDigest(t, b, s, "evm-submitter", 1, digest); hex.EncodeToString(again) != hex.EncodeToString(signature) {
		t.Fatal("signatures are not deterministic")
	}
}

func TestRotateGivesEachVersionItsOwnAddress(t *testing.T) {
	b, s := setup(t)
	first := create(t, b, s, "k")
	number, second := rotate(t, b, s, "k")
	if number != 2 || second == first {
		t.Fatalf("rotate must add version 2 with a new address: %d %s %s", number, first, second)
	}
	digest := testDigest()
	for version, want := range map[int]string{1: first, 2: second} {
		signature, reported := signDigest(t, b, s, "k", version, digest)
		if got := recoverAddress(t, digest, signature); got != want || reported != want {
			t.Fatalf("version %d: recovered %s, reported %s, want %s", version, got, reported, want)
		}
	}
	data := read(t, b, s, "k")
	versions := data["versions"].(map[string]interface{})
	if data["latest_version"] != 2 || len(versions) != 2 ||
		versions["1"].(map[string]interface{})["address"] != first || versions["2"].(map[string]interface{})["address"] != second {
		t.Fatalf("read after rotate: %v", data)
	}
	if resp, err := call(t, b, s, logical.UpdateOperation, "keys/missing/rotate", nil); true {
		refused(t, "rotating a key that does not exist", resp, err)
	}
}

func TestSignRequiresAVersion(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	rotate(t, b, s, "k")
	digest := "0x" + strings.Repeat("ab", 32)

	resp, err := signRequest(t, b, s, "k", map[string]interface{}{"digest": digest})
	if msg := refused(t, "signing with no version", resp, err); !strings.Contains(msg, "version is required") {
		t.Fatalf("message: %s", msg)
	}
	for _, version := range []interface{}{0, -1, 3, 99, "abc", "1.5", "", nil} {
		resp, err := signRequest(t, b, s, "k", map[string]interface{}{"digest": digest, "version": version})
		refused(t, "a bad version", resp, err)
	}
}

func TestMinVersionRetiresOlderVersionsForGood(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	rotate(t, b, s, "k")
	rotate(t, b, s, "k")
	digest := testDigest()

	resp, err := config(t, b, s, "k", map[string]interface{}{"min_version": 4})
	refused(t, "a min_version above the latest version", resp, err)
	resp, err = config(t, b, s, "k", map[string]interface{}{"min_version": "two"})
	refused(t, "a min_version that is not a number", resp, err)

	resp, err = config(t, b, s, "k", map[string]interface{}{"min_version": 2})
	configured := succeeded(t, "raising min_version", resp, err)
	exactFields(t, "config", configured, configAnswer...)
	if configured["min_version"] != 2 || configured["deletion_allowed"] != false || configured["name"] != "k" {
		t.Fatalf("config: %v", configured)
	}
	resp, err = signRequest(t, b, s, "k", map[string]interface{}{"digest": "0x" + hex.EncodeToString(digest), "version": 1})
	if msg := refused(t, "signing with a retired version", resp, err); !strings.Contains(msg, "retired") {
		t.Fatalf("message: %s", msg)
	}
	signDigest(t, b, s, "k", 2, digest)
	signDigest(t, b, s, "k", 3, digest)

	for _, lower := range []int{1, 0, -5} {
		resp, err = config(t, b, s, "k", map[string]interface{}{"min_version": lower})
		refused(t, "lowering min_version", resp, err)
	}
	data := read(t, b, s, "k")
	versions := data["versions"].(map[string]interface{})
	if _, shown := versions["1"]; shown || len(versions) != 2 || data["min_version"] != 2 {
		t.Fatalf("a retired version must not be shown: %v", data)
	}
	// Setting the same floor again, or another field, must not lower it.
	resp, err = config(t, b, s, "k", map[string]interface{}{"min_version": 2, "deletion_allowed": true})
	if data := succeeded(t, "config", resp, err); data["min_version"] != 2 || data["deletion_allowed"] != true {
		t.Fatalf("config: %v", data)
	}
}

func TestDeleteNeedsDeletionAllowed(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s, "k")

	resp, err := call(t, b, s, logical.DeleteOperation, "keys/k", nil)
	refused(t, "deleting a key without deletion_allowed", resp, err)
	if signature, _ := signDigest(t, b, s, "k", 1, testDigest()); recoverAddress(t, testDigest(), signature) != address {
		t.Fatal("the key must still sign after a refused delete")
	}

	resp, err = config(t, b, s, "k", map[string]interface{}{"deletion_allowed": "maybe"})
	refused(t, "a deletion_allowed that is not a boolean", resp, err)
	resp, err = config(t, b, s, "k", map[string]interface{}{"deletion_allowed": true})
	succeeded(t, "allowing deletion", resp, err)
	if _, err := call(t, b, s, logical.DeleteOperation, "keys/k", nil); err != nil {
		t.Fatal(err)
	}
	if resp, err := call(t, b, s, logical.ReadOperation, "keys/k", nil); err != nil || resp != nil {
		t.Fatalf("key still readable: %v %v", err, resp)
	}
	if entry, _ := s.Get(context.Background(), keysPrefix+"k"); entry != nil {
		t.Fatal("the stored record is still there")
	}
	// A name can be made again after a delete, as a new key.
	if again := create(t, b, s, "k"); again == address {
		t.Fatal("a re-created key must be a new key")
	}
}

func TestCreateNeverReplacesAKey(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s, "k")
	for _, op := range []logical.Operation{logical.CreateOperation, logical.UpdateOperation} {
		resp, err := call(t, b, s, op, "keys/k", nil)
		refused(t, "creating a name that exists", resp, err)
	}
	data := read(t, b, s, "k")
	if data["latest_version"] != 1 || data["versions"].(map[string]interface{})["1"].(map[string]interface{})["address"] != address {
		t.Fatalf("the key changed: %v", data)
	}
}

func TestBadNames(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	for _, name := range []string{"K", "Evm-Submitter", "a_b", "a.b", "-a", "a-", "a-b-", strings.Repeat("a", maxNameLength+1)} {
		for _, req := range []struct {
			op   logical.Operation
			path string
		}{
			{logical.CreateOperation, "keys/" + name},
			{logical.ReadOperation, "keys/" + name},
			{logical.DeleteOperation, "keys/" + name},
			{logical.UpdateOperation, "keys/" + name + "/rotate"},
			{logical.UpdateOperation, "keys/" + name + "/config"},
			{logical.UpdateOperation, "keys/" + name + "/sign"},
			{logical.UpdateOperation, "keys/" + name + "/import"},
		} {
			resp, err := call(t, b, s, req.op, req.path, map[string]interface{}{})
			if err == nil && (resp == nil || !resp.IsError()) {
				t.Fatalf("%s %s must be refused", req.op, req.path)
			}
		}
	}
	if keys := list(t, b, s); len(keys) != 1 {
		t.Fatalf("a key was created under a bad name: %v", keys)
	}
	create(t, b, s, strings.Repeat("a", maxNameLength))
	create(t, b, s, "0-9-z")
}

// OpenBao's own path matching already turns away a name ending in a dash, so the rule is
// checked here directly.
func TestCheckName(t *testing.T) {
	for _, name := range []string{"a", "0", "a-b", "evm-gas-1", strings.Repeat("a", maxNameLength)} {
		if err := checkName(name); err != nil {
			t.Fatalf("%q must be a valid name: %v", name, err)
		}
	}
	for _, name := range []string{"", "-", "a-", "-a", "a-b-", "A", "a_b", "a.b", "a b", "a/b", strings.Repeat("a", maxNameLength+1)} {
		if checkName(name) == nil {
			t.Fatalf("%q must not be a valid name", name)
		}
	}
}

// A record this build did not store is refused by every endpoint and never written over.
func TestUnsupportedRecordsAreRefusedAndLeftUntouched(t *testing.T) {
	address := "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
	key := strings.Repeat("ab", 32)
	public := strings.Repeat("cd", 64)
	version := fmt.Sprintf(`{"address":%q,"private_key":%q,"public_key":%q,"created_at":"2026-12-01T00:00:00Z"}`, address, key, public)
	for what, stored := range map[string]string{
		"the earlier build's record": fmt.Sprintf(`{"address":%q,"private_key":%q,"public_key":%q}`, address, key, public),
		"a null version entry":       `{"latest_version":1,"min_version":1,"deletion_allowed":true,"versions":{"1":null}}`,
		"an empty version entry":     `{"latest_version":1,"min_version":1,"deletion_allowed":true,"versions":{"1":{}}}`,
		"no versions":                `{"latest_version":1,"min_version":1,"deletion_allowed":true,"versions":{}}`,
		"a missing live version":     `{"latest_version":2,"min_version":1,"deletion_allowed":true,"versions":{"1":` + version + `}}`,
		"latest_version of zero":     `{"latest_version":0,"min_version":0,"deletion_allowed":true,"versions":{"1":` + version + `}}`,
		"min_version above latest":   `{"latest_version":1,"min_version":2,"deletion_allowed":true,"versions":{"1":` + version + `}}`,
	} {
		b, s := setup(t)
		ctx := context.Background()
		// Import checks its ciphertext before the name, so this row needs a valid one.
		ciphertext := wrap(t, b, s, unhex(t, knownKey))
		if err := s.Put(ctx, &logical.StorageEntry{Key: keysPrefix + address, Value: []byte(stored)}); err != nil {
			t.Fatal(err)
		}
		digest := "0x" + strings.Repeat("11", 32)
		for _, req := range []struct {
			op   logical.Operation
			path string
			data map[string]interface{}
		}{
			{logical.ReadOperation, "keys/" + address, nil},
			{logical.UpdateOperation, "keys/" + address + "/sign", map[string]interface{}{"digest": digest, "version": 1}},
			{logical.UpdateOperation, "keys/" + address + "/rotate", nil},
			{logical.UpdateOperation, "keys/" + address + "/config", map[string]interface{}{"deletion_allowed": true}},
			{logical.UpdateOperation, "keys/" + address + "/config", map[string]interface{}{"min_version": 1}},
			{logical.UpdateOperation, "keys/" + address + "/import", map[string]interface{}{"ciphertext": ciphertext}},
			{logical.ReadOperation, "export/" + address + "/1", nil},
			{logical.UpdateOperation, "keys/" + address + "/sign-tx", map[string]interface{}{"transaction": viemTx, "version": 1}},
			{logical.ReadOperation, "keys/" + address + "/config", nil},
			{logical.UpdateOperation, "keys/" + address + "/config", testRules()},
			{logical.UpdateOperation, "keys/" + address, nil},
			{logical.CreateOperation, "keys/" + address, nil},
			{logical.DeleteOperation, "keys/" + address, nil},
		} {
			// Not through call(): its key-leak check reads the stored records, which here are unreadable.
			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: req.op, Path: req.path, Storage: s, Data: req.data})
			if err == nil && (resp == nil || !resp.IsError()) {
				t.Fatalf("%s: %s %s must be refused, got %v", what, req.op, req.path, resp)
			}
			if text := fmt.Sprintf("%v %v", resp, err); !strings.Contains(text, "earlier build") || strings.Contains(text, key) {
				t.Fatalf("%s: %s %s: wrong refusal: %s", what, req.op, req.path, text)
			}
			entry, getErr := s.Get(ctx, keysPrefix+address)
			if getErr != nil || entry == nil || string(entry.Value) != stored {
				t.Fatalf("%s: %s %s changed the stored record", what, req.op, req.path)
			}
		}
	}
}

func TestUnknownFieldsAreRefused(t *testing.T) {
	b, s := setup(t)
	secret := strings.Repeat("11", 32)

	// An import attempt: refused, nothing created, and the key is not echoed.
	for _, field := range []string{"private_key", "privateKey"} {
		resp, err := call(t, b, s, logical.CreateOperation, "keys/k", map[string]interface{}{field: secret})
		if msg := refused(t, "an import attempt", resp, err); strings.Contains(msg, secret) {
			t.Fatal("error message echoes the key")
		}
	}
	if keys := list(t, b, s); len(keys) != 0 {
		t.Fatalf("a key was created: %v", keys)
	}

	create(t, b, s, "k")
	digest := "0x" + strings.Repeat("ab", 32)
	resp, err := call(t, b, s, logical.UpdateOperation, "keys/k/rotate", map[string]interface{}{"private_key": secret})
	if msg := refused(t, "rotate with a field", resp, err); strings.Contains(msg, secret) {
		t.Fatal("error message echoes the key")
	}
	resp, err = config(t, b, s, "k", map[string]interface{}{"min_version": 1, "chainId": true})
	refused(t, "config with an unknown field", resp, err)
	resp, err = config(t, b, s, "k", map[string]interface{}{})
	refused(t, "config with no field", resp, err)
	resp, err = signRequest(t, b, s, "k", map[string]interface{}{"digest": digest, "version": 1, "chainId": "1"})
	refused(t, "sign with an unknown field", resp, err)
	if data := read(t, b, s, "k"); data["latest_version"] != 1 {
		t.Fatalf("a refused request changed the key: %v", data)
	}
}

func TestRemovedEndpointsAreGone(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	// The upstream plugins' endpoints: transaction building, raw signing, unnamed create, and export in any other shape.
	for _, path := range []string{"export/accounts/k/1", "export/k", "export", "accounts/k/sign", "accounts/k/signRaw", "accounts"} {
		for _, op := range []logical.Operation{logical.ReadOperation, logical.CreateOperation, logical.UpdateOperation, logical.ListOperation} {
			_, err := call(t, b, s, op, path, map[string]interface{}{"rsaPublicKey": "x", "to": "0x00", "data": "0x"})
			if !errors.Is(err, logical.ErrUnsupportedPath) {
				t.Fatalf("%s %s: expected unsupported path, got %v", op, path, err)
			}
		}
	}
	for _, op := range []logical.Operation{logical.CreateOperation, logical.UpdateOperation} {
		if _, err := call(t, b, s, op, "keys", nil); !errors.Is(err, logical.ErrUnsupportedOperation) {
			t.Fatalf("%s keys: a key needs a name, got %v", op, err)
		}
	}
}

func TestSignRejectsAnythingButA32ByteDigest(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	for _, payload := range []string{"", "0x", "0x" + strings.Repeat("ab", 31), "0x" + strings.Repeat("ab", 33), strings.Repeat("ab", 32), "0x" + strings.Repeat("zz", 32)} {
		resp, err := signRequest(t, b, s, "k", map[string]interface{}{"digest": payload, "version": 1})
		refused(t, "payload "+payload, resp, err)
	}
	resp, err := signRequest(t, b, s, "missing", map[string]interface{}{"digest": "0x" + strings.Repeat("ab", 32), "version": 1})
	refused(t, "signing with a key that does not exist", resp, err)
}

// Rotations at the same time must each add one version: none may be lost.
func TestConcurrentRotations(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	const rotations = 40
	var wg sync.WaitGroup
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := call(t, b, s, logical.UpdateOperation, "keys/k/rotate", nil); err != nil || resp.IsError() {
				t.Errorf("rotate: %v %v", err, resp)
			}
		}()
	}
	wg.Wait()
	data := read(t, b, s, "k")
	versions := data["versions"].(map[string]interface{})
	addresses := map[string]bool{}
	for _, v := range versions {
		addresses[v.(map[string]interface{})["address"].(string)] = true
	}
	if data["latest_version"] != rotations+1 || len(versions) != rotations+1 || len(addresses) != rotations+1 {
		t.Fatalf("lost a rotation: latest %v, %d versions, %d addresses", data["latest_version"], len(versions), len(addresses))
	}
}

// Address derivation and signing match a known Ethereum test vector.
func TestKnownVector(t *testing.T) {
	b, s := setup(t)
	// A published test key (web3.js docs), used nowhere else.
	keyHex := "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	keyBytes, _ := hex.DecodeString(keyHex)
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	address := ethereumAddress(priv.PubKey())
	if address != "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23" {
		t.Fatalf("address derivation: %s", address)
	}
	record := &keyRecord{LatestVersion: 1, MinVersion: 1, Versions: map[int]*keyVersion{1: {
		Address:    address,
		PrivateKey: keyHex,
		PublicKey:  hex.EncodeToString(priv.PubKey().SerializeUncompressed()[1:]),
		CreatedAt:  time.Now().UTC(),
	}}}
	if err := store(context.Background(), s, "vector", record); err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	digest[31] = 1
	signature, _ := signDigest(t, b, s, "vector", 1, digest)
	if got := recoverAddress(t, digest, signature); got != address {
		t.Fatalf("recovered %s, want %s", got, address)
	}
}

// Every endpoint, with good and bad input, after a create and after a rotate: no response
// may hold a stored private key. call checks each one; this test makes sure all are made.
func TestNoResponseHoldsAPrivateKey(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	rotate(t, b, s, "k")
	if len(storedPrivateKeys(t, s)) != 2 {
		t.Fatal("expected two stored private keys to look for")
	}
	digest := "0x" + strings.Repeat("ab", 32)
	read(t, b, s, "k")
	list(t, b, s)
	signDigest(t, b, s, "k", 1, testDigest())
	signDigest(t, b, s, "k", 2, testDigest())
	for _, req := range []struct {
		op   logical.Operation
		path string
		data map[string]interface{}
	}{
		{logical.CreateOperation, "keys/k", nil},
		{logical.UpdateOperation, "keys/k", nil},
		{logical.UpdateOperation, "keys/k/rotate", map[string]interface{}{"x": 1}},
		{logical.UpdateOperation, "keys/k/config", nil},
		{logical.UpdateOperation, "keys/k/config", map[string]interface{}{"min_version": 9}},
		{logical.UpdateOperation, "keys/k/config", map[string]interface{}{"min_version": 2, "deletion_allowed": false}},
		{logical.UpdateOperation, "keys/k/sign", map[string]interface{}{"digest": digest}},
		{logical.UpdateOperation, "keys/k/sign", map[string]interface{}{"digest": digest, "version": 1}},
		{logical.UpdateOperation, "keys/k/sign", map[string]interface{}{"digest": digest, "version": 3}},
		{logical.UpdateOperation, "keys/k/sign", map[string]interface{}{"digest": "0x00", "version": 2}},
		{logical.ReadOperation, "export/k/1", nil},
		{logical.ReadOperation, "export/k/9", nil},
		{logical.UpdateOperation, "keys/k/sign-tx", map[string]interface{}{"transaction": viemTx, "version": 2}},
		{logical.UpdateOperation, "keys/k/config", testRules()},
		{logical.ReadOperation, "keys/k/config", nil},
		{logical.UpdateOperation, "keys/k/sign-tx", map[string]interface{}{"transaction": viemTx, "version": 2}},
		{logical.UpdateOperation, "keys/k/sign-tx", map[string]interface{}{"transaction": viemTx, "version": 1}},
		{logical.UpdateOperation, "keys/k/sign-tx", map[string]interface{}{"transaction": viemLegacy, "version": 2}},
		{logical.UpdateOperation, "keys/k/sign-tx", map[string]interface{}{"transaction": viemTx + "00", "version": 2}},
		{logical.UpdateOperation, "keys/k/config", map[string]interface{}{"exportable": "maybe"}},
		{logical.DeleteOperation, "keys/k", nil},
		{logical.HelpOperation, "keys/k", nil},
		{logical.HelpOperation, "keys/k/sign", nil},
	} {
		// Errors are fine here: call fails the test if any answer holds a key.
		_, _ = call(t, b, s, req.op, req.path, req.data)
	}
	// The check itself must be able to fail: a response that does hold the key is caught.
	key := storedPrivateKeys(t, s)[0]
	probe := &testing.T{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		noPrivateKey(probe, s, logical.ReadOperation, "keys/k", &logical.Response{Data: map[string]interface{}{"d": strings.ToUpper(key)}}, nil)
	}()
	<-done
	if !probe.Failed() {
		t.Fatal("noPrivateKey did not notice a private key in a response")
	}
}

// Numbers and booleans are read strictly: the SDK alone turns true into 1 and 1.9 into 1.
func TestVersionAndConfigTypesAreStrict(t *testing.T) {
	b, s := setup(t)
	first := create(t, b, s, "k")
	rotate(t, b, s, "k")
	digest := testDigest()
	digestHex := "0x" + hex.EncodeToString(digest)

	for _, version := range []interface{}{true, false, 1.5, 1.9, json.Number("1.5"), "1.0", " 1", "+1", "0x1", "1e0", []interface{}{1}, map[string]interface{}{"n": 1}, json.Number("99999999999999999999"), 1e30} {
		resp, err := signRequest(t, b, s, "k", map[string]interface{}{"digest": digestHex, "version": version})
		refused(t, fmt.Sprintf("version %#v", version), resp, err)
	}
	// What a JSON body, the plugin transport and the CLI really send for version 1.
	for _, version := range []interface{}{1, int64(1), float64(1), json.Number("1"), "1"} {
		resp, err := signRequest(t, b, s, "k", map[string]interface{}{"digest": digestHex, "version": version})
		data := succeeded(t, fmt.Sprintf("version %#v", version), resp, err)
		if data["version"] != 1 || data["address"] != first {
			t.Fatalf("version %#v signed with %v", version, data)
		}
	}

	for _, minVersion := range []interface{}{true, 1.5, "1.5", "two", []interface{}{2}, nil} {
		resp, err := config(t, b, s, "k", map[string]interface{}{"min_version": minVersion})
		refused(t, fmt.Sprintf("min_version %#v", minVersion), resp, err)
	}
	for _, allowed := range []interface{}{1, 0, "yes", "1", "TRUE", nil, []interface{}{true}} {
		resp, err := config(t, b, s, "k", map[string]interface{}{"deletion_allowed": allowed})
		refused(t, fmt.Sprintf("deletion_allowed %#v", allowed), resp, err)
	}
	if data := read(t, b, s, "k"); data["min_version"] != 1 || data["deletion_allowed"] != false {
		t.Fatalf("a refused config changed the key: %v", data)
	}
	resp, err := config(t, b, s, "k", map[string]interface{}{"min_version": "2", "deletion_allowed": "true"})
	if data := succeeded(t, "config from the CLI's strings", resp, err); data["min_version"] != 2 || data["deletion_allowed"] != true {
		t.Fatalf("config: %v", data)
	}
}

// A refusal names the field, never the value: a value can be a digest or, later, a key.
func TestErrorsDoNotEchoValues(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	marker := strings.Repeat("c0ffee", 10)
	for _, req := range []struct {
		path string
		data map[string]interface{}
	}{
		{"keys/k/sign", map[string]interface{}{"digest": "0x" + marker, "version": 1}},
		{"keys/k/sign", map[string]interface{}{"digest": map[string]interface{}{"x": marker}, "version": 1}},
		{"keys/k/sign", map[string]interface{}{"digest": []interface{}{marker}, "version": 1}},
		{"keys/k/sign", map[string]interface{}{"digest": "0x" + strings.Repeat("ab", 32), "version": marker}},
		{"keys/k/sign", map[string]interface{}{"digest": "0x" + strings.Repeat("ab", 32), "version": 1, marker: marker}},
		{"keys/k/config", map[string]interface{}{"min_version": marker}},
		{"keys/k/config", map[string]interface{}{"chain_ids": marker}},
		{"keys/k/config", map[string]interface{}{"allowed_to": []interface{}{marker}}},
		{"keys/k/config", map[string]interface{}{"allowed_selectors": map[string]interface{}{marker: []interface{}{marker}}}},
		{"keys/k/config", map[string]interface{}{"max_value_wei": marker}},
		{"keys/k/config", map[string]interface{}{"max_fee_per_gas_wei": marker}},
		{"keys/k/config", map[string]interface{}{"max_gas": marker}},
		{"keys/k/config", map[string]interface{}{"allow_raw_digest": marker}},
		{"keys/k/sign-tx", map[string]interface{}{"transaction": "0x" + marker, "version": 1}},
		{"keys/k/sign-tx", map[string]interface{}{"transaction": marker, "version": 1}},
		{"keys/k/sign-tx", map[string]interface{}{"transaction": viemTx + marker, "version": 1}},
		{"keys/k/sign-tx", map[string]interface{}{"transaction": viemTx, "version": marker}},
		{"keys/k/sign-tx", map[string]interface{}{"transaction": viemTx, "version": 1, marker: marker}},
		{"keys/k/config", map[string]interface{}{"deletion_allowed": marker}},
		{"keys/k/config", map[string]interface{}{"deletion_allowed": map[string]interface{}{"x": marker}}},
		{"keys/k/rotate", map[string]interface{}{"private_key": marker}},
		{"keys/new", map[string]interface{}{"private_key": marker}},
	} {
		resp, err := call(t, b, s, logical.UpdateOperation, req.path, req.data)
		msg := refused(t, req.path, resp, err)
		// The unknown-field row names the field, which is the marker there: only one echo.
		if strings.Count(msg+fmt.Sprint(err), marker) > strings.Count(fmt.Sprint(mapNames(req.data)), marker) {
			t.Fatalf("%s: the error echoes a value: %s", req.path, msg)
		}
	}
}

func mapNames(m map[string]interface{}) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}
