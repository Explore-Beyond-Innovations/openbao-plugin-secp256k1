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
	"math/big"

	"golang.org/x/crypto/sha3"
)

// unsignedTx is an unsigned EIP-1559 transaction, decoded strictly.
type unsignedTx struct {
	ChainID        uint64
	Nonce          uint64
	MaxPriorityFee *big.Int
	MaxFee         *big.Int
	Gas            uint64
	// Always 20 bytes: a transaction with no destination is refused by the decoder.
	To    []byte
	Value *big.Int
	Data  []byte
}

const (
	notCanonical = "transaction encoding: not canonical RLP"
	onlyType2    = "only EIP-1559 (type 2) transactions are signed"
)

// rlpItem reads one item and returns its payload and what follows it. It accepts only the
// one canonical encoding of each item.
func rlpItem(b []byte) (payload []byte, isList bool, rest []byte, ok bool) {
	if len(b) == 0 {
		return nil, false, nil, false
	}
	prefix := b[0]
	if prefix < 0x80 {
		return b[:1], false, b[1:], true
	}
	var base, longBase byte = 0x80, 0xb7
	if prefix >= 0xc0 {
		isList, base, longBase = true, 0xc0, 0xf7
	}
	if prefix <= longBase {
		n := int(prefix - base)
		if len(b)-1 < n {
			return nil, false, nil, false
		}
		// A single byte below 0x80 is its own encoding.
		if !isList && n == 1 && b[1] < 0x80 {
			return nil, false, nil, false
		}
		return b[1 : 1+n], isList, b[1+n:], true
	}
	lengthBytes := int(prefix - longBase)
	if len(b)-1 < lengthBytes || b[1] == 0 {
		return nil, false, nil, false
	}
	n := 0
	// At most 8 bytes: on the 64-bit builds this ships as, a value past the int range is negative.
	for _, digit := range b[1 : 1+lengthBytes] {
		n = n<<8 | int(digit)
	}
	// The long form is only for 56 bytes and more, and the payload must be there.
	if n < 56 || n > len(b)-1-lengthBytes {
		return nil, false, nil, false
	}
	start := 1 + lengthBytes
	return b[start : start+n], isList, b[start+n:], true
}

// rlpNumber reads a number of at most maxBytes bytes: big-endian, with no leading zero.
func rlpNumber(b []byte, maxBytes int) (*big.Int, []byte, bool) {
	payload, isList, rest, ok := rlpItem(b)
	if !ok || isList || len(payload) > maxBytes || (len(payload) > 0 && payload[0] == 0) {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(payload), rest, true
}

// decodeUnsignedTx decodes 0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
// gas, to, value, data, accessList]). On a refusal it returns the reason.
func decodeUnsignedTx(raw []byte) (*unsignedTx, string) {
	if len(raw) == 0 {
		return nil, notCanonical
	}
	switch {
	case raw[0] >= 0xc0:
		return nil, "transaction type: a legacy transaction is refused, " + onlyType2
	case raw[0] == 0x01:
		return nil, "transaction type: an EIP-2930 transaction is refused, " + onlyType2
	case raw[0] != 0x02:
		return nil, "transaction type: " + onlyType2
	}
	body, isList, after, ok := rlpItem(raw[1:])
	if !ok || !isList {
		return nil, notCanonical
	}
	if len(after) != 0 {
		return nil, "transaction encoding: trailing bytes after the transaction"
	}

	tx := &unsignedTx{}
	var chainID, nonce, gas *big.Int
	numbers := []struct {
		into     **big.Int
		maxBytes int
	}{{&chainID, 8}, {&nonce, 8}, {&tx.MaxPriorityFee, 32}, {&tx.MaxFee, 32}, {&gas, 8}}
	for _, number := range numbers {
		if *number.into, body, ok = rlpNumber(body, number.maxBytes); !ok {
			return nil, notCanonical
		}
	}
	tx.ChainID, tx.Nonce, tx.Gas = chainID.Uint64(), nonce.Uint64(), gas.Uint64()

	if tx.To, isList, body, ok = rlpItem(body); !ok || isList {
		return nil, notCanonical
	}
	if len(tx.To) == 0 {
		return nil, "contract deploy: a transaction with no destination is refused"
	}
	if len(tx.To) != 20 {
		return nil, notCanonical
	}
	if tx.Value, body, ok = rlpNumber(body, 32); !ok {
		return nil, notCanonical
	}
	if tx.Data, isList, body, ok = rlpItem(body); !ok || isList {
		return nil, notCanonical
	}
	accessList, isList, body, ok := rlpItem(body)
	if !ok || !isList {
		return nil, notCanonical
	}
	if len(accessList) != 0 {
		return nil, "access list: a transaction with an access list is refused"
	}
	// A signed transaction has three more fields.
	if len(body) != 0 {
		return nil, "transaction encoding: an unsigned EIP-1559 transaction has 9 fields"
	}
	return tx, ""
}

// txHash is what an EIP-1559 signature covers: keccak256 of the bytes as given.
func txHash(raw []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(raw)
	return h.Sum(nil)
}
