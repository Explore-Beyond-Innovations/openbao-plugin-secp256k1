// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: rewritten. Keys were only generated (never
// imported or exported), digests must be exactly 32 bytes, nothing about keys is logged,
// and signing uses github.com/decred/dcrd/dcrec/secp256k1. See CHANGELOG.md.
// Modifications copyright © 2026 Explore-Beyond-Innovations: keys have a name and numbered
// versions, and signing must name a version; a key can be imported wrapped (import.go);
// a key has rules on what it signs, and raw digests are signed only when allowed.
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
	"strings"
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
	// 128 KB, the size above which nodes refuse a transaction.
	maxTxBytes = 128 * 1024
)

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	numberPattern = regexp.MustCompile(`^[0-9]{1,9}$`)
	digestPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
	txPattern     = regexp.MustCompile(`^0x([0-9a-fA-F]{2})+$`)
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
	Exportable bool `json:"exportable"`
	// Whether the sign path may sign a bare digest, which no rule can check. Off by default.
	AllowRawDigest bool `json:"allow_raw_digest"`
	// What sign-tx may sign.
	Rules    signRules           `json:"rules"`
	Versions map[int]*keyVersion `json:"versions"`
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

var configFields = []string{
	"min_version", "deletion_allowed", "exportable", "allow_raw_digest",
	"chain_ids", "allowed_to", "allowed_selectors", "max_value_wei", "max_fee_per_gas_wei", "max_gas",
}

// configOf is the answer of both config calls: every setting, the rules included.
func configOf(name string, record *keyRecord) *logical.Response {
	selectors := map[string]interface{}{}
	for address, list := range record.Rules.AllowedSelectors {
		selectors[address] = list
	}
	chainIDs := []string{}
	for _, id := range record.Rules.ChainIDs {
		chainIDs = append(chainIDs, strconv.FormatUint(id, 10))
	}
	return &logical.Response{Data: map[string]interface{}{
		"name":                name,
		"min_version":         record.MinVersion,
		"deletion_allowed":    record.DeletionAllowed,
		"exportable":          record.Exportable,
		"allow_raw_digest":    record.AllowRawDigest,
		"chain_ids":           chainIDs,
		"allowed_to":          append([]string{}, record.Rules.AllowedTo...),
		"allowed_selectors":   selectors,
		"max_value_wei":       record.Rules.MaxValueWei,
		"max_fee_per_gas_wei": record.Rules.MaxFeePerGasWei,
		"max_gas":             strconv.FormatUint(record.Rules.MaxGas, 10),
	}}
}

// readConfig returns a key's settings and rules. It is its own path so that a token that
// may only sign and read addresses does not see the rules.
func (b *backend) readConfig(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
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
	return configOf(name, record), nil
}

// configKey raises min_version (never lowers it), sets deletion_allowed, turns exportable
// on (never off), and sets allow_raw_digest and the sign-tx rules.
func (b *backend) configKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req, configFields...); found {
		return badRequest("unexpected field %q", field)
	}
	if len(req.Data) == 0 {
		return badRequest("give at least one of: %s", strings.Join(configFields, ", "))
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
	if raw, given := req.Data["allow_raw_digest"]; given {
		allowed, valid := trueOrFalse(raw)
		if !valid {
			return badRequest("allow_raw_digest must be true or false")
		}
		record.AllowRawDigest = allowed
	}
	// Each rule given replaces that rule whole.
	rules := &record.Rules
	if raw, given := req.Data["chain_ids"]; given {
		ids, valid := parseChainIDs(raw)
		if !valid {
			return badRequest("chain_ids must be a list of whole numbers, 1 or more")
		}
		// The destinations and caps hold for one chain: the same address can be another contract elsewhere.
		if len(ids) > 1 {
			return badRequest("chain_ids takes one chain id: a key signs for one chain")
		}
		rules.ChainIDs = ids
	}
	if raw, given := req.Data["allowed_to"]; given {
		addresses, valid := parseAddresses(raw)
		if !valid {
			return badRequest("allowed_to must be a list of addresses, each 0x and 40 hex characters")
		}
		rules.AllowedTo = addresses
	}
	if raw, given := req.Data["allowed_selectors"]; given {
		selectors, valid := parseSelectors(raw)
		if !valid {
			return badRequest("allowed_selectors must map an address to a list of selectors, each 0x and 8 hex characters, or to [\"*\"] for any call, with each address given once")
		}
		rules.AllowedSelectors = selectors
	}
	// Checked on the result, so no request can leave a destination without its limit.
	if !rules.selectorsMatchDestinations() {
		return badRequest("allowed_selectors must have an entry for every address in allowed_to, and for no other: give both in one request")
	}
	for field, into := range map[string]*string{"max_value_wei": &rules.MaxValueWei, "max_fee_per_gas_wei": &rules.MaxFeePerGasWei} {
		if raw, given := req.Data[field]; given {
			amount, valid := decimal(raw)
			if !valid {
				return badRequest("%s must be a whole number of wei, as decimal digits", field)
			}
			*into = amount.String()
		}
	}
	if raw, given := req.Data["max_gas"]; given {
		gas, valid := decimal(raw)
		if !valid || !gas.IsUint64() || gas.Sign() == 0 {
			return badRequest("max_gas must be a whole number, 1 or more")
		}
		rules.MaxGas = gas.Uint64()
	}
	if err := store(ctx, req.Storage, name, record); err != nil {
		return nil, err
	}
	return configOf(name, record), nil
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

	number, reason := requestedVersion(req)
	if reason != "" {
		return badRequest("%s", reason)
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
	// No rule can check a bare digest, so it is signed only for a key that allows it.
	if !record.AllowRawDigest {
		return badRequest("allow_raw_digest is off for this key: use sign-tx, or set allow_raw_digest in the key's config")
	}
	version, reason := record.liveVersion(number)
	if reason != "" {
		return badRequest("%s", reason)
	}
	signature, err := version.sign(digest)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"signature": "0x" + hex.EncodeToString(signature),
		"version":   number,
		"address":   version.Address,
	}}, nil
}

// requestedVersion reads the version a signing request names. There is no default.
func requestedVersion(req *logical.Request) (int, string) {
	raw, given := req.Data["version"]
	if !given {
		return 0, "version is required: name the key version to sign with"
	}
	number, valid := wholeNumber(raw)
	if !valid {
		return 0, "version must be a whole number"
	}
	if number < 1 {
		return 0, "version must be 1 or more"
	}
	return number, ""
}

// liveVersion returns a version that may sign, or the reason it may not.
func (r *keyRecord) liveVersion(number int) (*keyVersion, string) {
	if number < r.MinVersion {
		return nil, fmt.Sprintf("version %d is retired: min_version is %d", number, r.MinVersion)
	}
	version, found := r.Versions[number]
	if !found || number > r.LatestVersion {
		return nil, fmt.Sprintf("version %d does not exist", number)
	}
	return version, ""
}

func (v *keyVersion) sign(digest []byte) ([]byte, error) {
	keyBytes, err := hex.DecodeString(v.PrivateKey)
	if err != nil || len(keyBytes) != 32 {
		clear(keyBytes)
		return nil, errors.New("stored key is malformed")
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	clear(keyBytes)
	defer priv.Zero()
	return sign(priv, digest)
}

// signTx signs an unsigned EIP-1559 transaction, only if the key's rules allow it.
func (b *backend) signTx(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	if field, found := unknownField(req, "transaction", "version"); found {
		return badRequest("unexpected field %q", field)
	}
	txHex, _ := req.Data["transaction"].(string)
	if !txPattern.MatchString(txHex) {
		return badRequest("transaction must be the unsigned transaction as 0x-prefixed hex")
	}
	// Nodes refuse a larger transaction, so a signature over one is of no use to the caller.
	if len(txHex) > 2+2*maxTxBytes {
		return badRequest("transaction size: a transaction over %d bytes is refused", maxTxBytes)
	}
	raw, err := hex.DecodeString(txHex[2:])
	if err != nil {
		return badRequest("transaction is not valid hex")
	}
	tx, reason := decodeUnsignedTx(raw)
	if reason != "" {
		return badRequest("%s", reason)
	}
	number, reason := requestedVersion(req)
	if reason != "" {
		return badRequest("%s", reason)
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
	version, reason := record.liveVersion(number)
	if reason != "" {
		return badRequest("%s", reason)
	}
	if reason := record.Rules.refusal(tx); reason != "" {
		return badRequest("%s", reason)
	}
	signature, err := version.sign(txHash(raw))
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"r":        "0x" + hex.EncodeToString(signature[:32]),
		"s":        "0x" + hex.EncodeToString(signature[32:64]),
		"y_parity": int(signature[64]),
		"version":  number,
		"address":  version.Address,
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
