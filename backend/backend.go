// Copyright © 2020 Kaleido
// Modifications copyright © 2026 deltaDAO: reduced to key generation and digest signing,
// ported to the OpenBao SDK. See CHANGELOG.md.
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
	"crypto/rsa"
	"sync"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const backendHelp = `
The secp256k1 secrets engine generates secp256k1 keys inside OpenBao and signs EIP-1559
transactions with them, only those that the rules in the key's config allow. A bare
32-byte digest is signed only for a key whose allow_raw_digest is on. A key has a name and
numbered versions; each version has its own address, and signing must name the version. A key can be imported once, wrapped to the mount's
wrapping key, as version 1 of a new name. A private key is returned only by the export
path, and only for a key whose exportable flag has been turned on.
`

// Factory returns the backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := Backend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

// Backend returns the backend.
func Backend() *backend {
	var b backend
	b.newWrappingKey = generateWrappingKey
	b.Backend = &framework.Backend{
		Help:  backendHelp,
		Paths: paths(&b),
		PathsSpecial: &logical.Paths{
			// Seal-wrapped where the seal supports it (HSM/KMS seals).
			SealWrapStorage: []string{keysPrefix, wrappingKeyPath},
		},
		Secrets:     []*framework.Secret{},
		BackendType: logical.TypeLogical,
	}
	return &b
}

type backend struct {
	*framework.Backend
	// Guards each read-change-write of a key record (create, rotate, config, delete).
	lock sync.RWMutex
	// A field so a test can slow it down.
	newWrappingKey func() (*rsa.PrivateKey, error)
}
