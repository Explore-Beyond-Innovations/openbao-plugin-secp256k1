// Copyright © 2026 Explore-Beyond-Innovations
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
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/openbao/openbao/sdk/v2/logical"
	kwp "github.com/tink-crypto/tink-go/v2/kwp/subtle"
)

// The published web3.js test key and its address.
const (
	knownKey     = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	knownAddress = "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wrappingPublicKey reads the mount's wrapping key the way a caller would.
func wrappingPublicKey(t *testing.T, b *backend, s logical.Storage) *rsa.PublicKey {
	t.Helper()
	resp, err := call(t, b, s, logical.ReadOperation, "wrapping_key", nil)
	data := succeeded(t, "wrapping_key", resp, err)
	exactFields(t, "wrapping_key", data, "public_key")
	block, _ := pem.Decode([]byte(data["public_key"].(string)))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatal("wrapping_key did not return a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(*rsa.PublicKey)
}

// wrapTo builds an import ciphertext for any RSA key and OAEP hash.
func wrapTo(t *testing.T, public *rsa.PublicKey, oaep hash.Hash, key []byte) []byte {
	t.Helper()
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatal(err)
	}
	first, err := rsa.EncryptOAEP(oaep, rand.Reader, public, aesKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := kwp.NewKWP(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := wrapper.Wrap(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(first, second...)
}

func wrap(t *testing.T, b *backend, s logical.Storage, key []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(wrapTo(t, wrappingPublicKey(t, b, s), sha256.New(), key))
}

func importRequest(t *testing.T, b *backend, s logical.Storage, name string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return call(t, b, s, logical.UpdateOperation, "keys/"+name+"/import", data)
}

// holdsKey reports whether a response or error carries the key in hex or base64.
func holdsKey(resp *logical.Response, err error, key []byte) bool {
	text := fmt.Sprintf("%+v %v", resp, err)
	return strings.Contains(strings.ToLower(text), hex.EncodeToString(key)) ||
		strings.Contains(text, base64.StdEncoding.EncodeToString(key))
}

func TestImport(t *testing.T) {
	b, s := setup(t)
	key := unhex(t, knownKey)

	t.Run("the known key gives the known address and signs", func(t *testing.T) {
		resp, err := importRequest(t, b, s, "known", map[string]interface{}{"ciphertext": wrap(t, b, s, key)})
		data := succeeded(t, "import", resp, err)
		exactFields(t, "import", data, "name", "version", "address")
		if data["address"] != knownAddress || data["version"] != 1 || data["name"] != "known" {
			t.Fatalf("import returned %v", data)
		}
		digest := testDigest()
		signature, address := signDigest(t, b, s, "known", 1, digest)
		if address != knownAddress || recoverAddress(t, digest, signature) != knownAddress {
			t.Fatal("the imported key does not sign as the known address")
		}
		// The same signature as the key gives outside the plugin.
		want, err := sign(secp256k1.PrivKeyFromBytes(key), digest)
		if err != nil || !bytes.Equal(signature, want) {
			t.Fatal("the imported key signs differently from the key itself")
		}
	})

	t.Run("read marks it imported, and a generated key not", func(t *testing.T) {
		create(t, b, s, "made")
		for name, want := range map[string]bool{"known": true, "made": false} {
			data := read(t, b, s, name)
			version := data["versions"].(map[string]interface{})["1"].(map[string]interface{})
			if data["imported"] != want || version["imported"] != want {
				t.Fatalf("%s: imported is %v and %v, want %v", name, data["imported"], version["imported"], want)
			}
		}
	})

	t.Run("an existing name is refused and its key stays", func(t *testing.T) {
		other := bytes.Repeat([]byte{7}, 32)
		for _, name := range []string{"known", "made"} {
			before := read(t, b, s, name)
			resp, err := importRequest(t, b, s, name, map[string]interface{}{"ciphertext": wrap(t, b, s, other)})
			if msg := refused(t, "import onto "+name, resp, err); !strings.Contains(msg, "already exists") {
				t.Fatalf("wrong reason: %s", msg)
			}
			if fmt.Sprint(read(t, b, s, name)) != fmt.Sprint(before) {
				t.Fatalf("%s changed", name)
			}
		}
	})

	t.Run("rotation generates, and the key stays marked imported", func(t *testing.T) {
		resp, err := call(t, b, s, logical.UpdateOperation, "keys/known/rotate", map[string]interface{}{"ciphertext": wrap(t, b, s, key)})
		refused(t, "rotate with a ciphertext", resp, err)
		if number, address := rotate(t, b, s, "known"); number != 2 || address == knownAddress {
			t.Fatalf("rotate gave version %d at %s", number, address)
		}
		data := read(t, b, s, "known")
		versions := data["versions"].(map[string]interface{})
		if versions["1"].(map[string]interface{})["imported"] != true || versions["2"].(map[string]interface{})["imported"] != false {
			t.Fatalf("versions are marked wrongly: %v", versions)
		}
		resp, err = config(t, b, s, "known", map[string]interface{}{"min_version": 2})
		succeeded(t, "config", resp, err)
		if data := read(t, b, s, "known"); data["imported"] != true {
			t.Fatal("the key lost its imported mark when version 1 was retired")
		}
	})

	t.Run("create takes no key", func(t *testing.T) {
		for _, field := range []string{"ciphertext", "private_key"} {
			resp, err := call(t, b, s, logical.CreateOperation, "keys/fresh", map[string]interface{}{field: wrap(t, b, s, key)})
			refused(t, "create with "+field, resp, err)
		}
	})
}

func TestImportRefusesBadKeys(t *testing.T) {
	b, s := setup(t)
	order := secp256k1.Params().N.Bytes()
	above := append([]byte{}, order...)
	above[31]++
	below := append([]byte{}, order...)
	below[31]--
	one := make([]byte, 32)
	one[31] = 1

	for what, test := range map[string]struct {
		key    []byte
		reason string
	}{
		"zero":            {make([]byte, 32), "zero or not below the curve order"},
		"the curve order": {order, "zero or not below the curve order"},
		"above the order": {above, "zero or not below the curve order"},
		"all ff":          {bytes.Repeat([]byte{0xff}, 32), "zero or not below the curve order"},
		"31 bytes":        {bytes.Repeat([]byte{7}, 31), "exactly 32 bytes"},
		"33 bytes":        {bytes.Repeat([]byte{7}, 33), "exactly 32 bytes"},
		"64 bytes":        {bytes.Repeat([]byte{7}, 64), "exactly 32 bytes"},
		"hex text":        {[]byte(knownKey), "exactly 32 bytes"},
	} {
		resp, err := importRequest(t, b, s, "bad", map[string]interface{}{"ciphertext": wrap(t, b, s, test.key)})
		if msg := refused(t, what, resp, err); !strings.Contains(msg, test.reason) {
			t.Fatalf("%s: wrong reason: %s", what, msg)
		}
		if holdsKey(resp, err, test.key) {
			t.Fatalf("%s: the refusal holds the key", what)
		}
	}
	if keys := list(t, b, s); len(keys) != 0 {
		t.Fatalf("a refused import stored a key: %v", keys)
	}

	// The two ends of the valid range are accepted.
	for name, key := range map[string][]byte{"lowest": one, "highest": below} {
		resp, err := importRequest(t, b, s, name, map[string]interface{}{"ciphertext": wrap(t, b, s, key)})
		succeeded(t, name, resp, err)
	}
}

func TestImportRefusesBadCiphertexts(t *testing.T) {
	b, s := setup(t)
	key := unhex(t, knownKey)
	public := wrappingPublicKey(t, b, s)
	good := wrapTo(t, public, sha256.New(), key)

	stranger, err := rsa.GenerateKey(rand.Reader, wrappingKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	flipped := func(at int) []byte {
		out := append([]byte{}, good...)
		out[at] ^= 1
		return out
	}
	unwrapFails := "could not be unwrapped"
	encode := base64.StdEncoding.EncodeToString
	for what, test := range map[string]struct {
		ciphertext interface{}
		reason     string
	}{
		"missing":                 {nil, "ciphertext is required"},
		"empty":                   {"", "ciphertext is required"},
		"not base64":              {"***" + knownKey, "must be base64"},
		"the key as plain hex":    {"0x" + knownKey, "must be base64"},
		"the key as plain base64": {encode(key), unwrapFails},
		"only the RSA block":      {encode(good[:wrappedAESKeyLength]), unwrapFails},
		"random bytes":            {encode(bytes.Repeat([]byte{3}, len(good))), unwrapFails},
		"another wrapping key":    {encode(wrapTo(t, &stranger.PublicKey, sha256.New(), key)), unwrapFails},
		"OAEP with SHA-1":         {encode(wrapTo(t, public, sha1.New(), key)), unwrapFails},
		"a bit flipped in RSA":    {encode(flipped(10)), unwrapFails},
		"a bit flipped in KWP":    {encode(flipped(len(good) - 3)), unwrapFails},
		"KWP cut short":           {encode(good[:len(good)-8]), unwrapFails},
		"bytes added":             {encode(append(append([]byte{}, good...), 0, 0, 0, 0, 0, 0, 0, 0)), unwrapFails},
	} {
		data := map[string]interface{}{}
		if test.ciphertext != nil {
			data["ciphertext"] = test.ciphertext
		}
		resp, err := importRequest(t, b, s, "bad", data)
		if msg := refused(t, what, resp, err); !strings.Contains(msg, test.reason) {
			t.Fatalf("%s: wrong reason: %s", what, msg)
		}
	}
	resp, err := importRequest(t, b, s, "bad", map[string]interface{}{"ciphertext": encode(good), "exportable": true})
	refused(t, "an extra field", resp, err)
	if keys := list(t, b, s); len(keys) != 0 {
		t.Fatalf("a refused import stored a key: %v", keys)
	}
	// The untouched ciphertext still works: the rows above failed for their own reasons.
	resp, err = importRequest(t, b, s, "good", map[string]interface{}{"ciphertext": encode(good)})
	succeeded(t, "the untouched ciphertext", resp, err)
}

// A malformed import must not come back in the refusal, whatever shape it has.
func TestImportErrorsDoNotEchoTheInput(t *testing.T) {
	b, s := setup(t)
	key := unhex(t, knownKey)
	marker := "0x" + knownKey
	for what, ciphertext := range map[string]interface{}{
		"hex string":  marker,
		"hex in list": []interface{}{marker},
		"hex in map":  map[string]interface{}{"key": marker},
		"nested list": []interface{}{[]interface{}{marker}},
		"base64":      base64.StdEncoding.EncodeToString(key),
		"bytes":       key,
	} {
		for _, path := range []string{"keys/new/import", "keys/new", "keys/new/rotate"} {
			resp, err := call(t, b, s, logical.UpdateOperation, path, map[string]interface{}{"ciphertext": ciphertext})
			refused(t, what+" to "+path, resp, err)
			if holdsKey(resp, err, key) {
				t.Fatalf("%s to %s: the refusal holds the key: %v %v", what, path, resp, err)
			}
		}
	}
}

func TestWrappingKey(t *testing.T) {
	b, s := setup(t)
	first := wrappingPublicKey(t, b, s)
	if first.N.BitLen() != wrappingKeyBits {
		t.Fatalf("wrapping key is %d bits", first.N.BitLen())
	}
	if second := wrappingPublicKey(t, b, s); !first.Equal(crypto.PublicKey(second)) {
		t.Fatal("the wrapping key changed between two reads")
	}
	// A second mount has its own wrapping key.
	otherBackend, otherStorage := setup(t)
	if other := wrappingPublicKey(t, otherBackend, otherStorage); first.Equal(crypto.PublicKey(other)) {
		t.Fatal("two mounts share a wrapping key")
	}
	// It is not listed as a key, and the response does not hold the private half.
	if keys := list(t, b, s); len(keys) != 0 {
		t.Fatalf("the wrapping key is listed as a key: %v", keys)
	}
	entry, err := s.Get(context.Background(), wrappingKeyPath)
	if err != nil || entry == nil {
		t.Fatalf("the wrapping key is not stored: %v", err)
	}
	var record wrappingKeyRecord
	if err := entry.DecodeJSON(&record); err != nil {
		t.Fatal(err)
	}
	private, err := x509.ParsePKCS8PrivateKey(record.PKCS8)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := call(t, b, s, logical.ReadOperation, "wrapping_key", nil)
	block, _ := pem.Decode([]byte(resp.Data["public_key"].(string)))
	prime := private.(*rsa.PrivateKey).Primes[0].Bytes()
	if bytes.Contains(block.Bytes, prime) || bytes.Contains(block.Bytes, private.(*rsa.PrivateKey).D.Bytes()) {
		t.Fatal("wrapping_key returns part of the private key")
	}
	for _, op := range []logical.Operation{logical.UpdateOperation, logical.CreateOperation, logical.DeleteOperation} {
		resp, err := call(t, b, s, op, "wrapping_key", map[string]interface{}{})
		if err == nil && (resp == nil || !resp.IsError()) {
			t.Fatalf("%s wrapping_key must be refused", op)
		}
	}
}

// A caller with no valid ciphertext must not learn which names are taken.
func TestImportDoesNotRevealNames(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "taken")
	stranger, err := rsa.GenerateKey(rand.Reader, wrappingKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	for what, ciphertext := range map[string]string{
		"random bytes":         encode(bytes.Repeat([]byte{3}, wrappedAESKeyLength+40)),
		"another wrapping key": encode(wrapTo(t, &stranger.PublicKey, sha256.New(), unhex(t, knownKey))),
		"a zero key":           wrap(t, b, s, make([]byte, 32)),
		"a short key":          wrap(t, b, s, bytes.Repeat([]byte{7}, 31)),
	} {
		var answers []string
		for _, name := range []string{"taken", "free"} {
			resp, err := importRequest(t, b, s, name, map[string]interface{}{"ciphertext": ciphertext})
			answers = append(answers, refused(t, what+" onto "+name, resp, err))
		}
		if answers[0] != answers[1] || strings.Contains(answers[0], "exists") {
			t.Fatalf("%s: a taken name answers %q and a free one %q", what, answers[0], answers[1])
		}
	}
}

// Two first reads at once must agree on one wrapping key.
func TestWrappingKeyFirstReadsAgree(t *testing.T) {
	b, s := setup(t)
	entered, both := make(chan struct{}, 2), make(chan struct{})
	// Both requests are generating before either may store.
	b.newWrappingKey = func() (*rsa.PrivateKey, error) {
		entered <- struct{}{}
		<-both
		return generateWrappingKey()
	}
	answers := make(chan string, 2)
	for range 2 {
		go func() {
			resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "wrapping_key", Storage: s})
			if err != nil || resp == nil || resp.IsError() {
				answers <- fmt.Sprintf("failed: %v", err)
				return
			}
			answers <- resp.Data["public_key"].(string)
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			close(both)
			t.Fatal("one first read made the other wait while it generated")
		}
	}
	close(both)
	first, second := <-answers, <-answers
	if !strings.Contains(first, "PUBLIC KEY") || first != second {
		t.Fatalf("two first reads gave different wrapping keys:\n%s\n%s", first, second)
	}
	if third := wrappingPublicKey(t, b, s); string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustPKIX(t, third)})) != first {
		t.Fatal("a later read gives another wrapping key than the first reads")
	}
}

func mustPKIX(t *testing.T, key *rsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Making the wrapping key is slow; signing and creating must not wait for it.
func TestWrappingKeyGenerationHoldsNothingUp(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "signer")
	allowRawDigest(t, s, "signer")
	started, release := make(chan struct{}), make(chan struct{})
	b.newWrappingKey = func() (*rsa.PrivateKey, error) {
		close(started)
		<-release
		return generateWrappingKey()
	}
	read := make(chan error, 1)
	go func() {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "wrapping_key", Storage: s})
		if err == nil && (resp == nil || resp.IsError()) {
			err = fmt.Errorf("wrapping_key was refused")
		}
		read <- err
	}()
	<-started

	others := make(chan error, 1)
	go func() {
		digest := map[string]interface{}{"digest": "0x" + hex.EncodeToString(testDigest()), "version": 1}
		for _, request := range []*logical.Request{
			{Operation: logical.UpdateOperation, Path: "keys/signer/sign", Storage: s, Data: digest},
			{Operation: logical.CreateOperation, Path: "keys/other", Storage: s},
		} {
			resp, err := b.HandleRequest(context.Background(), request)
			if err != nil || resp == nil || resp.IsError() {
				others <- fmt.Errorf("%s failed: %v", request.Path, err)
				return
			}
		}
		others <- nil
	}()
	select {
	case err := <-others:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sign or create waited for the wrapping key to be generated")
	}
	close(release)
	if err := <-read; err != nil {
		t.Fatal(err)
	}
}

// A ciphertext works once: a leftover copy must not bring a key back.
func TestImportCiphertextWorksOnce(t *testing.T) {
	b, s := setup(t)
	key := unhex(t, knownKey)
	create(t, b, s, "taken")
	ciphertext := map[string]interface{}{"ciphertext": wrap(t, b, s, key)}
	used := func(what, name string) {
		t.Helper()
		resp, err := importRequest(t, b, s, name, ciphertext)
		if msg := refused(t, what, resp, err); !strings.Contains(msg, "already been imported") {
			t.Fatalf("%s: wrong reason: %s", what, msg)
		}
	}

	// A refusal for a taken name does not use it up.
	resp, err := importRequest(t, b, s, "taken", ciphertext)
	if msg := refused(t, "onto a taken name", resp, err); !strings.Contains(msg, "already exists") {
		t.Fatalf("wrong reason: %s", msg)
	}
	resp, err = importRequest(t, b, s, "first", ciphertext)
	succeeded(t, "the first import", resp, err)

	used("a second name", "second")
	used("a taken name", "taken")
	used("its own name", "first")
	// The same bytes in another base64 layout are the same ciphertext.
	text := ciphertext["ciphertext"].(string)
	ciphertext = map[string]interface{}{"ciphertext": text[:64] + "\n" + text[64:] + "\n"}
	used("the same bytes with line breaks", "second")
	resp, err = config(t, b, s, "first", map[string]interface{}{"deletion_allowed": true})
	succeeded(t, "config", resp, err)
	if resp, err = call(t, b, s, logical.DeleteOperation, "keys/first", nil); err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("delete: %v %v", resp, err)
	}
	used("the name of the deleted key", "first")
	used("a new name after the delete", "third")
	if keys := list(t, b, s); len(keys) != 1 || keys[0] != "taken" {
		t.Fatalf("a used ciphertext stored a key: %v", keys)
	}

	// The limit: the same key wrapped again is a new ciphertext.
	resp, err = importRequest(t, b, s, "rewrapped", map[string]interface{}{"ciphertext": wrap(t, b, s, key)})
	if data := succeeded(t, "the key wrapped again", resp, err); data["address"] != knownAddress {
		t.Fatalf("the re-wrapped key gave %v", data["address"])
	}
}

// One ciphertext sent to several names at once makes one key.
func TestImportCiphertextWorksOnceUnderLoad(t *testing.T) {
	b, s := setup(t)
	ciphertext := map[string]interface{}{"ciphertext": wrap(t, b, s, unhex(t, knownKey))}
	const callers = 8
	results := make(chan bool, callers)
	for n := range callers {
		go func() {
			resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: fmt.Sprintf("keys/name-%d/import", n), Storage: s, Data: ciphertext})
			results <- err == nil && resp != nil && !resp.IsError()
		}()
	}
	accepted := 0
	for range callers {
		if <-results {
			accepted++
		}
	}
	if keys := list(t, b, s); accepted != 1 || len(keys) != 1 {
		t.Fatalf("%d imports were accepted and %d keys stored, want one of each", accepted, len(keys))
	}
}
