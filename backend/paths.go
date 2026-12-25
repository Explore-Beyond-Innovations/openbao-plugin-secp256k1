// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: new API (keys, sign a digest); removed key
// import, key export and transaction building. See CHANGELOG.md.
// Modifications copyright © 2026 Explore-Beyond-Innovations: named, versioned keys
// and wrapped import.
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
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

//	LIST   keys                 list key names
//	POST   keys/<name>          generate version 1 of a new key: {exportable} (`create` in policies)
//	GET    keys/<name>          versions with their addresses and public keys
//	DELETE keys/<name>          delete a key, only once deletion_allowed is set
//	POST   keys/<name>/rotate   generate the next version (a new address)
//	POST   keys/<name>/config   {min_version, deletion_allowed, exportable}
//	POST   keys/<name>/sign     sign a 32-byte digest: {digest: 0x<64 hex>, version: n}
//	GET    wrapping_key         the public key an import is wrapped to
//	POST   keys/<name>/import   import a key as version 1 of a new name: {ciphertext}
//	GET    export/<name>/<n>    the private key of version n, only when the key is exportable
//
// A name is lower-case letters, digits and dashes, with no dash at either end.
func paths(b *backend) []*framework.Path {
	name := map[string]*framework.FieldSchema{
		"name": {Type: framework.TypeString, Description: "Key name: lower-case letters, digits and dashes, with no dash at either end."},
	}
	with := func(extra map[string]*framework.FieldSchema) map[string]*framework.FieldSchema {
		fields := map[string]*framework.FieldSchema{"name": name["name"]}
		for k, v := range extra {
			fields[k] = v
		}
		return fields
	}
	return []*framework.Path{
		{
			Pattern: "keys/?$",
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.ListOperation: b.listKeys,
			},
			HelpSynopsis:    "List keys.",
			HelpDescription: "LIST returns the key names.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("name") + "$",
			Fields: with(map[string]*framework.FieldSchema{
				"exportable": {Type: framework.TypeBool, Description: "Whether the key may be exported. Off unless given; it cannot be turned off later."},
			}),
			ExistenceCheck: b.keyExists,
			Callbacks: map[logical.Operation]framework.OperationFunc{
				// POST on a new name is a create; on an existing name it is an update, which createKey refuses.
				logical.CreateOperation: b.createKey,
				logical.UpdateOperation: b.createKey,
				logical.ReadOperation:   b.readKey,
				logical.DeleteOperation: b.deleteKey,
			},
			HelpSynopsis:    "Generate, read or delete a key.",
			HelpDescription: "POST generates version 1 of a new secp256k1 key inside OpenBao and returns its address; it never replaces an existing key. GET returns each live version's address and uncompressed public key. DELETE removes the key and all its versions, only once deletion_allowed is set.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("name") + "/rotate$",
			Fields:  name,
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.UpdateOperation: b.rotateKey,
			},
			HelpSynopsis:    "Generate the next version of a key.",
			HelpDescription: "Adds a new version with a new address. Earlier versions keep signing until min_version is raised past them.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("name") + "/config$",
			Fields: with(map[string]*framework.FieldSchema{
				"min_version":      {Type: framework.TypeInt, Description: "Lowest version that may sign. It can only go up."},
				"deletion_allowed": {Type: framework.TypeBool, Description: "Whether the key may be deleted."},
				"exportable":       {Type: framework.TypeBool, Description: "Whether the key may be exported. It can be turned on and never off."},
			}),
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.UpdateOperation: b.configKey,
			},
			HelpSynopsis:    "Configure a key.",
			HelpDescription: "Raises min_version, which retires older versions, sets deletion_allowed, and turns exportable on (it cannot be turned off). Restoring a raft snapshot taken before the change brings the old settings back.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("name") + "/sign$",
			Fields: with(map[string]*framework.FieldSchema{
				"digest":  {Type: framework.TypeString, Description: "The 32-byte digest to sign, as 0x-prefixed hex."},
				"version": {Type: framework.TypeInt, Description: "The key version to sign with. Required."},
			}),
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.UpdateOperation: b.signDigest,
			},
			HelpSynopsis:    "Sign a 32-byte digest with one version of a key.",
			HelpDescription: "Returns the 65-byte signature r || s || v as 0x-prefixed hex, with v the recovery id (0 or 1) and s in the lower half of the curve order, plus the version and its address.",
		},
		{
			Pattern: "wrapping_key$",
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.ReadOperation: b.readWrappingKey,
			},
			HelpSynopsis:    "Read the public key an import is wrapped to.",
			HelpDescription: "Returns this mount's RSA-4096 public key as PEM. It is made on first use and is not secret.",
		},
		{
			Pattern: "keys/" + framework.GenericNameRegex("name") + "/import$",
			Fields: with(map[string]*framework.FieldSchema{
				"ciphertext": {Type: framework.TypeString, Description: "Base64 of: a one-time AES-256 key encrypted to the wrapping key with RSA-OAEP (SHA-256), followed by the 32-byte private key wrapped with that AES key (AES-KWP)."},
			}),
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.UpdateOperation: b.importKey,
			},
			HelpSynopsis:    "Import a private key as version 1 of a new name.",
			HelpDescription: "Takes a key wrapped to this mount's wrapping key, the same format as the built-in transit engine. The name must not exist. The key is marked imported for good. Rotation never imports.",
		},
		{
			Pattern: "export/" + framework.GenericNameRegex("name") + "/(?P<version>[^/]+)$",
			Fields: with(map[string]*framework.FieldSchema{
				"version": {Type: framework.TypeString, Description: "The key version to export."},
			}),
			Callbacks: map[logical.Operation]framework.OperationFunc{
				logical.ReadOperation: b.exportKey,
			},
			HelpSynopsis:    "Export one version's private key.",
			HelpDescription: "Returns the private key of one version as 0x-prefixed hex, with its address. Refused unless the key's exportable flag is on, and for a retired version. Grant this path to no running service.",
		},
	}
}
