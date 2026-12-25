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
	"strconv"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// exportKey returns one version's private key. It is the only handler that may, and only
// for a key whose exportable flag is on.
func (b *backend) exportKey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if err := checkName(name); err != nil {
		return badRequest("%s", err.Error())
	}
	// One spelling per version, so a policy or an alert on the exact path cannot be sidestepped.
	raw := data.Get("version").(string)
	number, valid := wholeNumber(raw)
	if !valid || number < 1 || strconv.Itoa(number) != raw {
		return badRequest("version must be a whole number, 1 or more, with no leading zero")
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
	if !record.Exportable {
		return badRequest("key is not exportable: set exportable in its config first")
	}
	if number < record.MinVersion {
		return badRequest("version %d is retired: min_version is %d", number, record.MinVersion)
	}
	version, found := record.Versions[number]
	if !found || number > record.LatestVersion {
		return badRequest("version %d does not exist", number)
	}
	return &logical.Response{Data: map[string]interface{}{
		"name":        name,
		"version":     number,
		"address":     version.Address,
		"private_key": "0x" + version.PrivateKey,
	}}, nil
}
