// Copyright © 2026 deltaDAO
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
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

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

func call(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, Data: data})
}

func create(t *testing.T, b *backend, s logical.Storage) string {
	t.Helper()
	resp, err := call(t, b, s, logical.UpdateOperation, "keys", nil)
	if err != nil || resp.IsError() {
		t.Fatalf("create: %v %v", err, resp)
	}
	return resp.Data["address"].(string)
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

func signDigest(t *testing.T, b *backend, s logical.Storage, address string, digest []byte) []byte {
	t.Helper()
	resp, err := call(t, b, s, logical.UpdateOperation, "keys/"+address+"/sign", map[string]interface{}{
		"digest": "0x" + hex.EncodeToString(digest),
	})
	if err != nil || resp.IsError() {
		t.Fatalf("sign: %v %v", err, resp)
	}
	signature, err := hex.DecodeString(strings.TrimPrefix(resp.Data["signature"].(string), "0x"))
	if err != nil || len(signature) != 65 {
		t.Fatalf("signature: %v, %d bytes", err, len(signature))
	}
	return signature
}

func TestGenerateListReadSign(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s)
	if !addressPattern.MatchString(address) {
		t.Fatalf("address %q", address)
	}

	resp, err := call(t, b, s, logical.ListOperation, "keys", nil)
	if err != nil || len(resp.Data["keys"].([]string)) != 1 || resp.Data["keys"].([]string)[0] != address {
		t.Fatalf("list: %v %v", err, resp)
	}

	resp, err = call(t, b, s, logical.ReadOperation, "keys/"+address, nil)
	if err != nil || resp.Data["address"] != address {
		t.Fatalf("read: %v %v", err, resp)
	}
	fields(t, "read", resp, "address", "publicKey")
	pubHex := resp.Data["publicKey"].(string)
	pubBytes, _ := hex.DecodeString("04" + pubHex)
	pub, err := secp256k1.ParsePubKey(pubBytes)
	if err != nil || ethereumAddress(pub) != address {
		t.Fatalf("public key does not match the address: %v", err)
	}

	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	signature := signDigest(t, b, s, address, digest)
	if signature[64] > 1 {
		t.Fatalf("v must be the recovery id 0/1, got %d", signature[64])
	}
	if got := recoverAddress(t, digest, signature); got != address {
		t.Fatalf("recovered %s, want %s", got, address)
	}
	// EIP-2: s in the lower half of the curve order.
	halfOrder := new(big.Int).Rsh(secp256k1.Params().N, 1)
	if new(big.Int).SetBytes(signature[32:64]).Cmp(halfOrder) > 0 {
		t.Fatal("s is not normalised to the lower half")
	}
	// RFC 6979: the same digest gives the same signature.
	if again := signDigest(t, b, s, address, digest); hex.EncodeToString(again) != hex.EncodeToString(signature) {
		t.Fatal("signatures are not deterministic")
	}
}

// fields asserts a response holds exactly these fields: an extra one could be a key under any name.
func fields(t *testing.T, what string, resp *logical.Response, want ...string) {
	t.Helper()
	if resp == nil || len(resp.Data) != len(want) {
		t.Fatalf("%s must return exactly %v, got %v", what, want, resp)
	}
	for _, name := range want {
		if _, found := resp.Data[name]; !found {
			t.Fatalf("%s must return exactly %v, got %v", what, want, resp.Data)
		}
	}
}

// No endpoint may return the private key, under any field name or in any message.
func TestNoResponseHoldsThePrivateKey(t *testing.T) {
	b, s := setup(t)
	created, err := call(t, b, s, logical.UpdateOperation, "keys", nil)
	if err != nil || created.IsError() {
		t.Fatalf("create: %v %v", err, created)
	}
	fields(t, "create", created, "address")
	address := created.Data["address"].(string)

	entry, err := s.Get(context.Background(), keysPrefix+address)
	if err != nil || entry == nil {
		t.Fatalf("stored record: %v", err)
	}
	var stored key
	if err := entry.DecodeJSON(&stored); err != nil || len(stored.PrivateKey) != 64 {
		t.Fatalf("stored record: %v", err)
	}
	secretBytes, _ := hex.DecodeString(stored.PrivateKey)

	listed, _ := call(t, b, s, logical.ListOperation, "keys", nil)
	fields(t, "list", listed, "keys")
	read, _ := call(t, b, s, logical.ReadOperation, "keys/"+address, nil)
	fields(t, "read", read, "address", "publicKey")
	digest := "0x" + strings.Repeat("ab", 32)
	signed, _ := call(t, b, s, logical.UpdateOperation, "keys/"+address+"/sign", map[string]interface{}{"digest": digest})
	fields(t, "sign", signed, "signature")
	// Refusals too: an error message must not carry the key either.
	badSign, _ := call(t, b, s, logical.UpdateOperation, "keys/"+address+"/sign", map[string]interface{}{"digest": "0x00"})
	badCreate, _ := call(t, b, s, logical.UpdateOperation, "keys", map[string]interface{}{"privateKey": "x"})

	for what, resp := range map[string]*logical.Response{"create": created, "list": listed, "read": read, "sign": signed, "refused sign": badSign, "refused create": badCreate} {
		if resp == nil {
			t.Fatalf("%s: no response", what)
		}
		text := strings.ToLower(fmt.Sprintf("%v", resp.Data))
		if strings.Contains(text, stored.PrivateKey) || strings.Contains(fmt.Sprintf("%v", resp.Data), base64.StdEncoding.EncodeToString(secretBytes)) {
			t.Fatalf("the %s response holds the private key", what)
		}
	}
}

func TestImportIsRefused(t *testing.T) {
	b, s := setup(t)
	resp, err := call(t, b, s, logical.UpdateOperation, "keys", map[string]interface{}{
		"privateKey": strings.Repeat("11", 32),
	})
	if !errors.Is(err, logical.ErrInvalidRequest) || !resp.IsError() {
		t.Fatalf("import must be refused, got %v %v", err, resp)
	}
	// The refused key must not appear in the error.
	if strings.Contains(resp.Error().Error(), strings.Repeat("11", 32)) {
		t.Fatal("error message echoes the key")
	}
	list, _ := call(t, b, s, logical.ListOperation, "keys", nil)
	if keys, _ := list.Data["keys"].([]string); len(keys) != 0 {
		t.Fatal("a key was created")
	}
}

func TestRemovedEndpointsAreGone(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s)
	// The upstream plugin's endpoints: key export, transaction building, raw signing.
	for _, path := range []string{"export/accounts/" + address, "accounts/" + address + "/sign", "accounts/" + address + "/signRaw", "accounts"} {
		for _, op := range []logical.Operation{logical.ReadOperation, logical.CreateOperation, logical.UpdateOperation, logical.ListOperation} {
			_, err := call(t, b, s, op, path, map[string]interface{}{"rsaPublicKey": "x", "to": "0x00", "data": "0x"})
			if !errors.Is(err, logical.ErrUnsupportedPath) {
				t.Fatalf("%s %s: expected unsupported path, got %v", op, path, err)
			}
		}
	}
}

func TestSignRejectsAnythingButA32ByteDigest(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s)
	for _, payload := range []string{"", "0x", "0x" + strings.Repeat("ab", 31), "0x" + strings.Repeat("ab", 33), strings.Repeat("ab", 32), "0x" + strings.Repeat("zz", 32)} {
		resp, err := call(t, b, s, logical.UpdateOperation, "keys/"+address+"/sign", map[string]interface{}{"digest": payload})
		if !errors.Is(err, logical.ErrInvalidRequest) || !resp.IsError() {
			t.Fatalf("payload %q must be refused, got %v %v", payload, err, resp)
		}
	}
	resp, err := call(t, b, s, logical.UpdateOperation, "keys/"+address+"/sign", map[string]interface{}{
		"digest":  "0x" + strings.Repeat("ab", 32),
		"chainId": "1",
	})
	if !errors.Is(err, logical.ErrInvalidRequest) || !resp.IsError() {
		t.Fatalf("unexpected fields must be refused, got %v %v", err, resp)
	}
}

func TestUnknownKeysAndBadAddresses(t *testing.T) {
	b, s := setup(t)
	digest := "0x" + strings.Repeat("ab", 32)
	resp, err := call(t, b, s, logical.UpdateOperation, "keys/0x"+strings.Repeat("0", 40)+"/sign", map[string]interface{}{"digest": digest})
	if !errors.Is(err, logical.ErrInvalidRequest) || !resp.IsError() {
		t.Fatalf("unknown key: %v %v", err, resp)
	}
	address := create(t, b, s)
	for _, name := range []string{"not-an-address", "0x1234", "0x" + strings.Repeat("g", 40), "0x" + strings.ToUpper(address[2:]), address[2:]} {
		resp, err := call(t, b, s, logical.ReadOperation, "keys/"+name, nil)
		if err == nil && !resp.IsError() {
			t.Fatalf("name %q must be refused", name)
		}
	}
}

func TestDelete(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s)
	if _, err := call(t, b, s, logical.DeleteOperation, "keys/"+address, nil); err != nil {
		t.Fatal(err)
	}
	resp, err := call(t, b, s, logical.ReadOperation, "keys/"+address, nil)
	if err != nil || resp != nil {
		t.Fatalf("key still readable: %v %v", err, resp)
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
	entry, _ := logical.StorageEntryJSON(keysPrefix+address, &key{
		Address:    address,
		PrivateKey: keyHex,
		PublicKey:  hex.EncodeToString(priv.PubKey().SerializeUncompressed()[1:]),
	})
	if err := s.Put(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	digest[31] = 1
	if got := recoverAddress(t, digest, signDigest(t, b, s, address, digest)); got != address {
		t.Fatalf("recovered %s, want %s", got, address)
	}
}
