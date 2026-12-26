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
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var (
	addressPattern  = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	selectorPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{8}$`)
	amountPattern   = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	maxUint256      = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
)

// anyCall is the entry that lets a destination take any call data.
const anyCall = "*"

// signRules says what sign-tx may sign for a key. Every rule must be set before anything
// is signed: an unset rule refuses, it does not allow.
type signRules struct {
	// One id: a key signs for one chain.
	ChainIDs []uint64 `json:"chain_ids"`
	// Lower-case, 0x-prefixed.
	AllowedTo []string `json:"allowed_to"`
	// Destination -> the selectors its call data may start with, or [anyCall]. Every
	// destination has an entry.
	AllowedSelectors map[string][]string `json:"allowed_selectors"`
	// Decimal strings; empty means not set.
	MaxValueWei     string `json:"max_value_wei"`
	MaxFeePerGasWei string `json:"max_fee_per_gas_wei"`
	// 0 means not set.
	MaxGas uint64 `json:"max_gas"`
}

// decimal reads a whole number of at most 78 digits: a JSON number or its decimal string.
func decimal(raw interface{}) (*big.Int, bool) {
	var text string
	switch value := raw.(type) {
	case string:
		text = value
	case json.Number:
		text = value.String()
	case int:
		text = strconv.Itoa(value)
	case int64:
		text = strconv.FormatInt(value, 10)
	case float64:
		// A float holds whole numbers exactly only below 2^53.
		if value < 0 || value >= 1<<53 || value != math.Trunc(value) {
			return nil, false
		}
		text = strconv.FormatFloat(value, 'f', 0, 64)
	default:
		return nil, false
	}
	if !amountPattern.MatchString(text) {
		return nil, false
	}
	number, ok := new(big.Int).SetString(text, 10)
	return number, ok && number.Cmp(maxUint256) <= 0
}

// items reads a list: a JSON array, or one comma-separated string (the CLI).
func items(raw interface{}) ([]interface{}, bool) {
	switch value := raw.(type) {
	case []interface{}:
		return value, true
	case []string:
		out := make([]interface{}, len(value))
		for i, item := range value {
			out[i] = item
		}
		return out, true
	case string:
		if strings.TrimSpace(value) == "" {
			return nil, true
		}
		var out []interface{}
		for _, item := range strings.Split(value, ",") {
			out = append(out, strings.TrimSpace(item))
		}
		return out, true
	}
	return nil, false
}

func parseChainIDs(raw interface{}) ([]uint64, bool) {
	list, ok := items(raw)
	if !ok {
		return nil, false
	}
	ids := []uint64{}
	for _, item := range list {
		number, ok := decimal(item)
		if !ok || !number.IsUint64() || number.Sign() == 0 {
			return nil, false
		}
		ids = append(ids, number.Uint64())
	}
	return ids, true
}

func parseAddresses(raw interface{}) ([]string, bool) {
	list, ok := items(raw)
	if !ok {
		return nil, false
	}
	addresses := []string{}
	for _, item := range list {
		address, isString := item.(string)
		if !isString || !addressPattern.MatchString(address) {
			return nil, false
		}
		addresses = append(addresses, strings.ToLower(address))
	}
	return addresses, true
}

// parseSelectors reads {address: [selector, ...]}, a JSON object.
func parseSelectors(raw interface{}) (map[string][]string, bool) {
	object, ok := raw.(map[string]interface{})
	if !ok {
		return nil, false
	}
	selectors := map[string][]string{}
	for address, rawList := range object {
		list, ok := items(rawList)
		// The caller checks the address against allowed_to, and refuses an empty list as no entry.
		if !ok {
			return nil, false
		}
		key := strings.ToLower(address)
		// One address in two letter cases would merge two lists into one.
		if _, twice := selectors[key]; twice {
			return nil, false
		}
		selectors[key] = nil
		for _, item := range list {
			selector, isString := item.(string)
			// "*" stands alone: next to a selector it would silently widen the list.
			if isString && selector == anyCall && len(list) == 1 {
				selectors[key] = []string{anyCall}
				continue
			}
			if !isString || !selectorPattern.MatchString(selector) {
				return nil, false
			}
			selectors[key] = append(selectors[key], strings.ToLower(selector))
		}
	}
	return selectors, true
}

// selectorsMatchDestinations reports whether every destination has a selector entry and
// every entry is for a destination.
func (r *signRules) selectorsMatchDestinations() bool {
	for address := range r.AllowedSelectors {
		if !contains(r.AllowedTo, address) {
			return false
		}
	}
	for _, address := range r.AllowedTo {
		if len(r.AllowedSelectors[address]) == 0 {
			return false
		}
	}
	return true
}

func contains(list []string, wanted string) bool {
	for _, item := range list {
		if item == wanted {
			return true
		}
	}
	return false
}

// unset names the first required rule that is not set.
func (r *signRules) unset() (string, bool) {
	switch {
	case len(r.ChainIDs) == 0:
		return "chain_ids", true
	case len(r.AllowedTo) == 0:
		return "allowed_to", true
	case r.MaxValueWei == "":
		return "max_value_wei", true
	case r.MaxFeePerGasWei == "":
		return "max_fee_per_gas_wei", true
	case r.MaxGas == 0:
		return "max_gas", true
	}
	return "", false
}

// refusal returns why the rules refuse a transaction, naming the rule, or "" when they allow it.
func (r *signRules) refusal(tx *unsignedTx) string {
	if rule, missing := r.unset(); missing {
		return rule + " is not set: sign-tx is refused until every rule is set in the key's config"
	}
	chainAllowed := false
	for _, id := range r.ChainIDs {
		chainAllowed = chainAllowed || id == tx.ChainID
	}
	if !chainAllowed {
		return "chain_ids: the transaction is for another chain"
	}
	to := "0x" + hex.EncodeToString(tx.To)
	if !contains(r.AllowedTo, to) {
		return "allowed_to: the destination is not on the list"
	}
	// A destination with no entry signs nothing: a missing rule refuses.
	selectors := r.AllowedSelectors[to]
	if len(selectors) == 0 {
		return "allowed_selectors: the destination has no entry"
	}
	if !contains(selectors, anyCall) {
		if len(tx.Data) < 4 || !contains(selectors, "0x"+hex.EncodeToString(tx.Data[:4])) {
			return "allowed_selectors: the call is not on the destination's list"
		}
	}
	maxValue, validValue := new(big.Int).SetString(r.MaxValueWei, 10)
	maxFee, validFee := new(big.Int).SetString(r.MaxFeePerGasWei, 10)
	if !validValue || !validFee {
		return "the stored rules are malformed"
	}
	if tx.Value.Cmp(maxValue) > 0 {
		return "max_value_wei: the value is over the cap"
	}
	if tx.MaxFee.Cmp(maxFee) > 0 {
		return "max_fee_per_gas_wei: the fee per gas is over the cap"
	}
	if tx.Gas > r.MaxGas {
		return "max_gas: the gas limit is over the cap"
	}
	return ""
}
