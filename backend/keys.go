// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: rewritten. Keys were only generated (never
// imported or exported), digests must be exactly 32 bytes, nothing about keys is logged,
// and signing uses github.com/decred/dcrd/dcrec/secp256k1. See CHANGELOG.md.
// Modifications copyright © 2026 Explore-Beyond-Innovations: keys have a name and numbered
// versions, and signing must name a version; a key can be imported wrapped (import.go).
// See CHANGELOG.md.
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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"golang.org/x/crypto/sha3"
)

const (
	keysPrefix    = "keys/"
	maxNameLength = 64
)

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	numberPattern = regexp.MustCompile(`^[0-9]{1,9}$`)
	digestPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
)

// keyVersion is one key. Each version has its own address.
type keyVersion struct {
	Address string `json:"address"`
	// Hex of the 32-byte scalar, without 0x.
	PrivateKey string `json:"private_key"`
	// Hex of the uncompressed public key without the 0x04 prefix (X || Y).
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
	// True when the caller brought this key in; false when the plugin generated it.
	Imported bool `json:"imported"`
}

// keyRecord is the stored record for one name (seal-wrapped where the seal supports it).
type keyRecord struct {
	LatestVersion   int  `json:"latest_version"`
	MinVersion      int  `json:"min_version"`
	DeletionAllowed bool `json:"deletion_allowed"`
	// True when version 1 was imported. It stays true after version 1 is retired.
	Imported bool `json:"imported"`
	// Whether the export path may return this key's private keys. Once true it stays true.
	Exportable bool                `json:"exportable"`
	Versions   map[int]*keyVersion `json:"versions"`
}

// ethereumAddress is the last 20 bytes of keccak256(X || Y), lower-case and 0x-prefixed.
func ethereumAddress(pub *secp256k1.PublicKey) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub.SerializeUncompressed()[1:])
	return "0x" + hex.EncodeToString(h.Sum(nil)[12:])
}

// checkName validates a key name from a request path.
func checkName(name string) error {
	if len(name) > maxNameLength || !namePattern.MatchString(name) {
		return fmt.Errorf("key name must be 1 to %d lower-case letters, digits and dashes, and must not start or end with a dash", maxNameLength)
	}
	return nil
}

func badRequest(format string, args ...interface{}) (*logical.Response, error) {
	return logical.ErrorResponse(format, args...), logical.ErrInvalidRequest
}

// unknownField returns the first request field that is not allowed. The name is safe to
// echo; a value never is.
func unknownField(req *logical.Request, allowed ...string) (string, bool) {
	for field := range req.Data {
		known := false
		for _, a := range allowed {
			if field == a {
				known = true
			}
		}
		if !known {
			return field, true
		}
	}
	return "", false
}

// wholeNumber reads a version number strictly: a JSON whole number, or its decimal string
// (the CLI sends strings). The SDK alone would turn true into 1 and 1.9 into 1.
func wholeNumber(raw interface{}) (int, bool) {
	switch value := raw.(type) {
	case int:
		return value, true
	case int64:
		if value != int64(int(value)) {
			return 0, false
		}
		return int(value), true
	case float64:
		if value != float64(int(value)) {
			return 0, false
		}
		return int(value), true
	case json.Number:
		return wholeNumber(value.String())
	case string:
		if !numberPattern.MatchString(value) {
			return 0, false
		}
		number, err := strconv.Atoi(value)
		return number, err == nil
	}
	return 0, false
}

// trueOrFalse reads a boolean strictly: true, false, or those words as strings (the CLI).
func trueOrFalse(raw interface{}) (bool, bool) {
	switch value := raw.(type) {
	case bool:
		return value, true
	case string:
		return value == "true", value == "true" || value == "false"
	}
	return false, false
}

// generateVersion makes a new key inside the plugin.
func generateVersion() (*keyVersion, error) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}
	defer priv.Zero()

	return versionFrom(priv, false), nil
}

// versionFrom builds the stored form of a key.
func versionFrom(priv *secp256k1.PrivateKey, imported bool) *keyVersion {
	keyBytes := priv.Serialize()
	defer clear(keyBytes)

	pub := priv.PubKey()
	return &keyVersion{
		Address:    ethereumAddress(pub),
		PrivateKey: hex.EncodeToString(keyBytes),
		PublicKey:  hex.EncodeToString(pub.SerializeUncompressed()[1:]),
		CreatedAt:  time.Now().UTC(),
		Imported:   imported,
	}
}

func load(ctx context.Context, storage logical.Storage, name string) (*keyRecord, error) {
	entry, err := storage.Get(ctx, keysPrefix+name)
	if err != nil {
		return nil, fmt.Errorf("reading key: %w", err)
	}
	if entry == nil {
		return nil, nil
	}
	var record keyRecord
	if err := entry.DecodeJSON(&record); err != nil {
		return nil, errors.New("decoding key: stored record is malformed")
	}
	if !record.wellFormed() {
		return nil, errUnsupportedRecord
	}
	return &record, nil
}

// errUnsupportedRecord refuses a record this build did not store, so nothing reads half of
// it or writes over it.
var errUnsupportedRecord = errors.New("this key was stored by an earlier build of the plugin and is not supported by this one: it is left untouched")

// wellFormed reports whether a record has every version from min_version to latest_version.
// A record from the earlier build (one flat key per address) decodes to an empty one.
func (r *keyRecord) wellFormed() bool {
	if r.MinVersion < 1 || r.MinVersion > r.LatestVersion {
		return false
	}
	for number := r.MinVersion; number <= r.LatestVersion; number++ {
		version := r.Versions[number]
		if version == nil || version.Address == "" || len(version.PrivateKey) != 64 || version.PublicKey == "" {
			return false
		}
	}
	return true
}

func store(ctx context.Context, storage logical.Storage, name string, record *keyRecord) error {
	entry, err := logical.StorageEntryJSON(keysPrefix+name, record)
	if err != nil {
		return errors.New("encoding key")
	}
	if err := storage.Put(ctx, entry); err != nil {
		return fmt.Errorf("storing key: %w", err)
	}
	return nil
}

func (b *backend) listKeys(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	b.lock.RLock()
	defer b.lock.RUnlock()
	keys, err := req.Storage.List(ctx, keysPrefix)
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	return logical.ListResponse(keys), nil
}

func (b *backend) keyExists(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	name := data.Get("name").(string)
	if checkName(name) != nil {
		// Not an error here: the handler refuses the name with a 400.
		return false, nil
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return false, err
	}
	return record != nil, nil
}

// createKey makes version 1 of a new name. It never replaces an existing key.
func (b *backend) createKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	// Creation takes no key; a key is imported on its own path, wrapped.
	if field, found := unknownField(req, "exportable"); found {
		return badRequest("unexpected field %q: a key is generated inside OpenBao; create takes only exportable", field)
	}
	exportable := false
	if raw, given := req.Data["exportable"]; given {
		value, valid := trueOrFalse(raw)
		if !valid {
			return badRequest("exportable must be true or false")
		}
		exportable = value
	}

	b.lock.Lock()
	defer b.lock.Unlock()
	existing, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return badRequest("key already exists; use rotate to add a version")
	}

	version, err := generateVersion()
	if err != nil {
		return nil, err
	}
	record := &keyRecord{LatestVersion: 1, MinVersion: 1, Exportable: exportable, Versions: map[int]*keyVersion{1: version}}
	if err := store(ctx, req.Storage, name, record); err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{"name": name, "version": 1, "address": version.Address}}, nil
}

// rotateKey adds the next version. Older versions keep signing until min_version passes them.
func (b *backend) rotateKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req); found {
		return badRequest("unexpected field %q: rotate takes no input", field)
	}

	b.lock.Lock()
	defer b.lock.Unlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return badRequest("key does not exist")
	}

	version, err := generateVersion()
	if err != nil {
		return nil, err
	}
	record.LatestVersion++
	record.Versions[record.LatestVersion] = version
	if err := store(ctx, req.Storage, name, record); err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{"name": name, "version": record.LatestVersion, "address": version.Address}}, nil
}

func (b *backend) readKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, nil
	}
	// Only live versions: one below min_version can no longer sign.
	versions := map[string]interface{}{}
	for number, version := range record.Versions {
		if number < record.MinVersion {
			continue
		}
		versions[strconv.Itoa(number)] = map[string]interface{}{
			"address":    version.Address,
			"public_key": version.PublicKey,
			"created_at": version.CreatedAt.Format(time.RFC3339),
			"imported":   version.Imported,
		}
	}
	return &logical.Response{Data: map[string]interface{}{
		"name":             name,
		"latest_version":   record.LatestVersion,
		"min_version":      record.MinVersion,
		"deletion_allowed": record.DeletionAllowed,
		"imported":         record.Imported,
		"exportable":       record.Exportable,
		"versions":         versions,
	}}, nil
}

// configKey raises min_version (never lowers it), sets deletion_allowed, and turns
// exportable on (never off).
func (b *backend) configKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req, "min_version", "deletion_allowed", "exportable"); found {
		return badRequest("unexpected field %q", field)
	}
	if len(req.Data) == 0 {
		return badRequest("give min_version, deletion_allowed or exportable")
	}

	b.lock.Lock()
	defer b.lock.Unlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return badRequest("key does not exist")
	}

	if raw, given := req.Data["min_version"]; given {
		minVersion, valid := wholeNumber(raw)
		if !valid {
			return badRequest("min_version must be a whole number")
		}
		if minVersion < record.MinVersion {
			return badRequest("min_version can only go up: it is %d", record.MinVersion)
		}
		if minVersion > record.LatestVersion {
			return badRequest("min_version cannot be above the latest version, %d", record.LatestVersion)
		}
		record.MinVersion = minVersion
	}
	if raw, given := req.Data["deletion_allowed"]; given {
		allowed, valid := trueOrFalse(raw)
		if !valid {
			return badRequest("deletion_allowed must be true or false")
		}
		record.DeletionAllowed = allowed
	}
	if raw, given := req.Data["exportable"]; given {
		exportable, valid := trueOrFalse(raw)
		if !valid {
			return badRequest("exportable must be true or false")
		}
		// The built-in engine ignores this request silently; a refusal cannot be mistaken for success.
		if record.Exportable && !exportable {
			return badRequest("exportable cannot be turned off once it is on")
		}
		record.Exportable = exportable
	}
	if err := store(ctx, req.Storage, name, record); err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"name":             name,
		"min_version":      record.MinVersion,
		"deletion_allowed": record.DeletionAllowed,
		"exportable":       record.Exportable,
	}}, nil
}

// deleteKey removes a name and every version of it, only once deletion_allowed is set.
func (b *backend) deleteKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, nil
	}
	if !record.DeletionAllowed {
		return badRequest("deletion is not allowed for this key: set deletion_allowed in its config first")
	}
	if err := req.Storage.Delete(ctx, keysPrefix+name); err != nil {
		return nil, fmt.Errorf("deleting key: %w", err)
	}
	return nil, nil
}

// signDigest signs with the version the caller names. There is no default version: after a
// rotation a default would sign with a key the caller does not expect.
func (b *backend) signDigest(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req, "digest", "version"); found {
		return badRequest("unexpected field %q", field)
	}

	digestHex, _ := data.Get("digest").(string)
	if !digestPattern.MatchString(digestHex) {
		return badRequest("digest must be 32 bytes as 0x-prefixed hex")
	}
	digest, err := hex.DecodeString(digestHex[2:])
	if err != nil {
		return badRequest("digest is not valid hex")
	}

	raw, given := req.Data["version"]
	if !given {
		return badRequest("version is required: name the key version to sign with")
	}
	number, valid := wholeNumber(raw)
	if !valid {
		return badRequest("version must be a whole number")
	}
	if number < 1 {
		return badRequest("version must be 1 or more")
	}

	b.lock.RLock()
	defer b.lock.RUnlock()
	record, err := load(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return badRequest("key does not exist")
	}
	if number < record.MinVersion {
		return badRequest("version %d is retired: min_version is %d", number, record.MinVersion)
	}
	version, found := record.Versions[number]
	if !found || number > record.LatestVersion {
		return badRequest("version %d does not exist", number)
	}

	keyBytes, err := hex.DecodeString(version.PrivateKey)
	if err != nil || len(keyBytes) != 32 {
		clear(keyBytes)
		return nil, errors.New("stored key is malformed")
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	clear(keyBytes)
	defer priv.Zero()

	signature, err := sign(priv, digest)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"signature": "0x" + hex.EncodeToString(signature),
		"version":   number,
		"address":   version.Address,
	}}, nil
}

// sign returns r || s || v (65 bytes) with v the recovery id 0 or 1 (go-ethereum's
// crypto.Sign format). RFC 6979 deterministic nonces; s is normalised to the lower half
// of the order (EIP-2).
func sign(priv *secp256k1.PrivateKey, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("digest must be 32 bytes")
	}
	compact := ecdsa.SignCompact(priv, digest, false)
	// compact = [27 + recovery id] || r || s
	recovery := compact[0] - 27
	if recovery > 1 {
		return nil, errors.New("unexpected recovery id")
	}
	out := make([]byte, 65)
	copy(out, compact[1:])
	out[64] = recovery
	return out, nil
}
