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
	"errors"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func exportRequest(t *testing.T, b *backend, s logical.Storage, name, version string) (*logical.Response, error) {
	t.Helper()
	return call(t, b, s, logical.ReadOperation, "export/"+name+"/"+version, nil)
}

// exported returns the private key of one version and checks the answer's shape.
func exported(t *testing.T, b *backend, s logical.Storage, name, version string) (*secp256k1.PrivateKey, map[string]interface{}) {
	t.Helper()
	resp, err := exportRequest(t, b, s, name, version)
	data := succeeded(t, "export "+name+"/"+version, resp, err)
	exactFields(t, "export", data, "name", "version", "address", "private_key")
	text, _ := data["private_key"].(string)
	if !strings.HasPrefix(text, "0x") || len(text) != 66 {
		t.Fatalf("private_key is not 0x and 64 hex digits")
	}
	priv := secp256k1.PrivKeyFromBytes(unhex(t, text[2:]))
	if ethereumAddress(priv.PubKey()) != data["address"] {
		t.Fatal("the exported key does not give the address in the answer")
	}
	return priv, data
}

func setExportable(t *testing.T, b *backend, s logical.Storage, name string) {
	t.Helper()
	resp, err := config(t, b, s, name, map[string]interface{}{"exportable": true})
	data := succeeded(t, "config exportable", resp, err)
	exactFields(t, "config", data, "name", "min_version", "deletion_allowed", "exportable")
	if data["exportable"] != true {
		t.Fatalf("config answered exportable %v", data["exportable"])
	}
}

func notExportable(t *testing.T, b *backend, s logical.Storage, name string) {
	t.Helper()
	resp, err := exportRequest(t, b, s, name, "1")
	if msg := refused(t, "export of "+name, resp, err); !strings.Contains(msg, "not exportable") {
		t.Fatalf("wrong reason: %s", msg)
	}
	if read(t, b, s, name)["exportable"] != false {
		t.Fatalf("%s reads as exportable", name)
	}
}

func storedRecord(t *testing.T, s logical.Storage, name string) *keyRecord {
	t.Helper()
	entry, err := s.Get(context.Background(), keysPrefix+name)
	if err != nil || entry == nil {
		t.Fatalf("no stored record for %s: %v", name, err)
	}
	var record keyRecord
	if err := entry.DecodeJSON(&record); err != nil {
		t.Fatal(err)
	}
	return &record
}

func TestExport(t *testing.T) {
	b, s := setup(t)
	first := create(t, b, s, "k")
	_, second := rotate(t, b, s, "k")
	digest := testDigest()

	// Off by default, and other settings do not turn it on.
	notExportable(t, b, s, "k")
	resp, err := config(t, b, s, "k", map[string]interface{}{"deletion_allowed": true, "min_version": 1})
	succeeded(t, "config", resp, err)
	notExportable(t, b, s, "k")
	resp, err = config(t, b, s, "k", map[string]interface{}{"exportable": false})
	succeeded(t, "config exportable false on a key that is not", resp, err)
	notExportable(t, b, s, "k")

	setExportable(t, b, s, "k")
	if read(t, b, s, "k")["exportable"] != true {
		t.Fatal("read does not show exportable")
	}
	for version, address := range map[string]string{"1": first, "2": second} {
		priv, data := exported(t, b, s, "k", version)
		number := int(version[0] - '0')
		if data["address"] != address || data["version"] != number || data["name"] != "k" {
			t.Fatalf("export %s answered %v %v %v", version, data["name"], data["version"], data["address"])
		}
		// The exported key signs exactly as the plugin does with that version.
		want, _ := signDigest(t, b, s, "k", number, digest)
		got, err := sign(priv, digest)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the exported version %s signs differently from the plugin", version)
		}
	}
}

func TestExportableCannotBeTurnedOff(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	setExportable(t, b, s, "k")
	for _, off := range []interface{}{false, "false"} {
		resp, err := config(t, b, s, "k", map[string]interface{}{"exportable": off, "deletion_allowed": true})
		if msg := refused(t, "turning exportable off", resp, err); !strings.Contains(msg, "cannot be turned off") {
			t.Fatalf("wrong reason: %s", msg)
		}
	}
	// The refused request changed nothing else either, and the key still exports.
	if data := read(t, b, s, "k"); data["exportable"] != true || data["deletion_allowed"] != false {
		t.Fatalf("after the refusals the key reads %v", data)
	}
	exported(t, b, s, "k", "1")
	// Setting it again, and other config, leave it on.
	setExportable(t, b, s, "k")
	resp, err := config(t, b, s, "k", map[string]interface{}{"deletion_allowed": true})
	if data := succeeded(t, "config", resp, err); data["exportable"] != true {
		t.Fatal("another config change turned exportable off")
	}
	rotate(t, b, s, "k")
	if read(t, b, s, "k")["exportable"] != true {
		t.Fatal("a rotation turned exportable off")
	}
}

func TestExportRefusals(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	rotate(t, b, s, "k")
	rotate(t, b, s, "k")
	setExportable(t, b, s, "k")
	resp, err := config(t, b, s, "k", map[string]interface{}{"min_version": 2})
	succeeded(t, "config", resp, err)

	for version, reason := range map[string]string{
		"1":    "is retired",
		"4":    "does not exist",
		"0":    "whole number, 1 or more",
		"-1":   "whole number, 1 or more",
		"1.0":  "whole number, 1 or more",
		"2x":   "whole number, 1 or more",
		"true": "whole number, 1 or more",
		// A live version has one spelling: a policy on the exact path must not be sidestepped.
		"02":        "no leading zero",
		"000000003": "no leading zero",
	} {
		resp, err := exportRequest(t, b, s, "k", version)
		msg := refused(t, "export of version "+version, resp, err)
		if !strings.Contains(msg, reason) {
			t.Fatalf("version %s: wrong reason: %s", version, msg)
		}
		// No refusal holds a key.
		for _, stored := range storedRecord(t, s, "k").Versions {
			if strings.Contains(strings.ToLower(msg), stored.PrivateKey) {
				t.Fatalf("version %s: the refusal holds a private key", version)
			}
		}
	}
	resp, err = exportRequest(t, b, s, "missing", "1")
	if msg := refused(t, "export of a missing key", resp, err); !strings.Contains(msg, "does not exist") {
		t.Fatalf("wrong reason: %s", msg)
	}
	// The live versions still export, each its own key.
	two, _ := exported(t, b, s, "k", "2")
	three, _ := exported(t, b, s, "k", "3")
	if two.Key.Equals(&three.Key) {
		t.Fatal("two versions exported the same key")
	}
	// A stored entry above latest_version is not a version.
	record := storedRecord(t, s, "k")
	record.Versions[4] = record.Versions[3]
	if err := store(context.Background(), s, "k", record); err != nil {
		t.Fatal(err)
	}
	resp, err = exportRequest(t, b, s, "k", "4")
	if msg := refused(t, "export above latest_version", resp, err); !strings.Contains(msg, "does not exist") {
		t.Fatalf("wrong reason: %s", msg)
	}
	// Export only reads.
	for _, op := range []logical.Operation{logical.CreateOperation, logical.UpdateOperation, logical.DeleteOperation, logical.ListOperation} {
		if _, err := call(t, b, s, op, "export/k/2", map[string]interface{}{"exportable": true}); !errors.Is(err, logical.ErrUnsupportedOperation) {
			t.Fatalf("%s export/k/2: expected unsupported operation, got %v", op, err)
		}
	}
}

func TestExportableAtCreation(t *testing.T) {
	b, s := setup(t)
	for name, given := range map[string]interface{}{"yes": true, "yes-cli": "true", "no": false, "no-cli": "false"} {
		resp, err := call(t, b, s, logical.CreateOperation, "keys/"+name, map[string]interface{}{"exportable": given})
		data := succeeded(t, "create "+name, resp, err)
		exactFields(t, "create", data, "name", "version", "address")
		if strings.HasPrefix(name, "yes") {
			if _, answer := exported(t, b, s, name, "1"); answer["address"] != data["address"] {
				t.Fatalf("%s exported another address", name)
			}
		} else {
			notExportable(t, b, s, name)
		}
	}
	for _, bad := range []interface{}{"maybe", "TRUE", 1, "1"} {
		resp, err := call(t, b, s, logical.CreateOperation, "keys/bad", map[string]interface{}{"exportable": bad})
		refused(t, "create with a bad exportable", resp, err)
		resp, err = config(t, b, s, "no", map[string]interface{}{"exportable": bad})
		refused(t, "config with a bad exportable", resp, err)
	}
	notExportable(t, b, s, "no")
	if keys := list(t, b, s); len(keys) != 4 {
		t.Fatalf("a refused create stored a key: %v", keys)
	}
}

// An imported key follows the same rule: not exportable until its flag is set.
func TestExportOfAnImportedKey(t *testing.T) {
	b, s := setup(t)
	resp, err := importRequest(t, b, s, "known", map[string]interface{}{"ciphertext": wrap(t, b, s, unhex(t, knownKey))})
	succeeded(t, "import", resp, err)
	notExportable(t, b, s, "known")
	setExportable(t, b, s, "known")
	priv, data := exported(t, b, s, "known", "1")
	if data["address"] != knownAddress || !bytes.Equal(priv.Serialize(), unhex(t, knownKey)) {
		t.Fatal("the imported key did not come back as it went in")
	}
}
