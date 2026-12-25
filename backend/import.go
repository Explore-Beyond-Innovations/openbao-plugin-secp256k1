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
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	kwp "github.com/tink-crypto/tink-go/v2/kwp/subtle"
)

const (
	wrappingKeyPath = "wrapping-key"
	// One empty entry per accepted ciphertext, named by its SHA-256. Never deleted.
	usedCiphertextPrefix = "used-ciphertexts/"
	wrappingKeyBits      = 4096
	// An RSA-OAEP block is as long as the wrapping key.
	wrappedAESKeyLength = wrappingKeyBits / 8
)

// wrappingKeyRecord is the mount's RSA key that import ciphertexts are encrypted to.
type wrappingKeyRecord struct {
	PKCS8 []byte `json:"pkcs8"`
}

// storedWrappingKey returns the mount's wrapping key, or nil when none is stored yet. The
// caller holds the lock.
func storedWrappingKey(ctx context.Context, storage logical.Storage) (*rsa.PrivateKey, error) {
	entry, err := storage.Get(ctx, wrappingKeyPath)
	if err != nil {
		return nil, fmt.Errorf("reading wrapping key: %w", err)
	}
	if entry == nil {
		return nil, nil
	}
	var record wrappingKeyRecord
	if err := entry.DecodeJSON(&record); err != nil {
		return nil, errors.New("decoding wrapping key: stored record is malformed")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(record.PKCS8)
	clear(record.PKCS8)
	if err != nil {
		return nil, errors.New("stored wrapping key is malformed")
	}
	key, isRSA := parsed.(*rsa.PrivateKey)
	if !isRSA {
		return nil, errors.New("stored wrapping key is malformed")
	}
	return key, nil
}

func generateWrappingKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, wrappingKeyBits)
}

// wrappingKey returns the mount's wrapping key and makes it on first use. The caller holds
// no lock: generating an RSA key is slow and must not hold up signing.
func (b *backend) wrappingKey(ctx context.Context, storage logical.Storage) (*rsa.PrivateKey, error) {
	b.lock.RLock()
	key, err := storedWrappingKey(ctx, storage)
	b.lock.RUnlock()
	if err != nil || key != nil {
		return key, err
	}

	fresh, err := b.newWrappingKey()
	if err != nil {
		return nil, errors.New("generating wrapping key")
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	// Another request may have stored one while this one was generating.
	key, err = storedWrappingKey(ctx, storage)
	if err != nil || key != nil {
		return key, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(fresh)
	if err != nil {
		return nil, errors.New("encoding wrapping key")
	}
	defer clear(der)
	entry, err := logical.StorageEntryJSON(wrappingKeyPath, &wrappingKeyRecord{PKCS8: der})
	if err != nil {
		return nil, errors.New("encoding wrapping key")
	}
	if err := storage.Put(ctx, entry); err != nil {
		return nil, fmt.Errorf("storing wrapping key: %w", err)
	}
	return fresh, nil
}

// readWrappingKey returns the public half, as PEM, for a caller to wrap a key to.
func (b *backend) readWrappingKey(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	key, err := b.wrappingKey(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, errors.New("encoding wrapping key")
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return &logical.Response{Data: map[string]interface{}{"public_key": string(public)}}, nil
}

// unwrap opens an import ciphertext: an RSA-OAEP (SHA-256) block holding a one-time AES-256
// key, then the private key wrapped with that key (AES-KWP, RFC 5649). No error says why it
// failed or holds any part of the input.
func unwrap(wrapping *rsa.PrivateKey, blob []byte) ([]byte, error) {
	failed := errors.New("ciphertext could not be unwrapped with this mount's wrapping key")
	if len(blob) <= wrappedAESKeyLength {
		return nil, failed
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, wrapping, blob[:wrappedAESKeyLength], nil)
	if err != nil {
		return nil, failed
	}
	defer clear(aesKey)
	if len(aesKey) != 32 {
		return nil, failed
	}
	wrapper, err := kwp.NewKWP(aesKey)
	if err != nil {
		return nil, failed
	}
	key, err := wrapper.Unwrap(blob[wrappedAESKeyLength:])
	if err != nil {
		return nil, failed
	}
	return key, nil
}

// privateKeyFrom accepts exactly 32 bytes that are a scalar from 1 to the curve order less 1.
func privateKeyFrom(keyBytes []byte) (*secp256k1.PrivateKey, error) {
	if len(keyBytes) != 32 {
		return nil, errors.New("the wrapped key must be exactly 32 bytes")
	}
	var scalar secp256k1.ModNScalar
	overflow := scalar.SetByteSlice(keyBytes)
	defer scalar.Zero()
	if overflow || scalar.IsZero() {
		return nil, errors.New("the wrapped key is not a valid secp256k1 private key: it is zero or not below the curve order")
	}
	return secp256k1.PrivKeyFromBytes(keyBytes), nil
}

// importKey stores a caller's key as version 1 of a new name. It never replaces a key,
// never adds a version (rotation only generates), and accepts each ciphertext once.
func (b *backend) importKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req, "ciphertext"); found {
		return badRequest("unexpected field %q: import takes only ciphertext", field)
	}
	ciphertext, _ := data.Get("ciphertext").(string)
	if ciphertext == "" {
		return badRequest("ciphertext is required: the key wrapped to this mount's wrapping key, as base64")
	}
	blob, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return badRequest("ciphertext must be base64")
	}

	// The ciphertext is checked before the name, so a caller without a valid one gets the
	// same answer for a taken name and a free one.
	wrapping, err := b.wrappingKey(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	keyBytes, err := unwrap(wrapping, blob)
	if err != nil {
		return badRequest("%s", err.Error())
	}
	defer clear(keyBytes)
	priv, err := privateKeyFrom(keyBytes)
	if err != nil {
		return badRequest("%s", err.Error())
	}
	defer priv.Zero()

	b.lock.Lock()
	defer b.lock.Unlock()
	// A ciphertext works once, so a leftover copy cannot bring back a deleted key. Checked
	// before the name, so a used one cannot probe for names either.
	sum := sha256.Sum256(blob)
	usedPath := usedCiphertextPrefix + hex.EncodeToString(sum[:])
	used, err := req.Storage.Get(ctx, usedPath)
	if err != nil {
		return nil, fmt.Errorf("reading used ciphertexts: %w", err)
	}
	if used != nil {
		return badRequest("this ciphertext has already been imported: a ciphertext works once, wrap the key again")
	}
	existing, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return badRequest("key already exists: a key can only be imported under a new name")
	}
	// Marked before the key is stored: a failure in between costs a re-wrap, never a reusable ciphertext.
	if err := req.Storage.Put(ctx, &logical.StorageEntry{Key: usedPath, Value: []byte("{}")}); err != nil {
		return nil, fmt.Errorf("storing used ciphertext: %w", err)
	}

	version := versionFrom(priv, true)
	record := &keyRecord{LatestVersion: 1, MinVersion: 1, Imported: true, Versions: map[int]*keyVersion{1: version}}
	if err := store(ctx, req.Storage, name, record); err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{"name": name, "version": 1, "address": version.Address}}, nil
}
