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
	"encoding/hex"
	"encoding/json"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// A transaction and its hash as viem 2 gives them (serializeTransaction, keccak256):
// Sepolia, nonce 7, 1.5 gwei tip, 30 gwei fee, gas 250000, 0.001 ether, a transfer call.
const (
	viemTx   = "0x02f87483aa36a7078459682f008506fc23ac008303d0909400000000219ab540356cbb839cbe05303d7705fa87038d7ea4c68000b840a9059cbb000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c0"
	viemHash = "ac405c08f734d6075669e8c1af47a1d98de4e7bb5bade27a7c8bbc6627f40716"
	// The same transaction with an access list, a legacy one and an EIP-2930 one, also from viem.
	viemWithAccessList = "0x02f8ad83aa36a7078459682f008506fc23ac008303d0909400000000219ab540356cbb839cbe05303d7705fa87038d7ea4c68000b840a9059cbb000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f838f79400000000219ab540356cbb839cbe05303d7705fae1a00000000000000000000000000000000000000000000000000000000000000000"
	viemLegacy         = "0xe207018252089400000000219ab540356cbb839cbe05303d7705fa018083aa36a78080"
	viem2930           = "0x01e183aa36a707018252089400000000219ab540356cbb839cbe05303d7705fa0180c0"

	sepolia   = 11155111
	deposit   = "0x00000000219ab540356cbb839cbe05303d7705fa"
	other     = "0x1111111111111111111111111111111111111111"
	transfer  = "0xa9059cbb"
	approve   = "0x095ea7b3"
	oneEther  = "1000000000000000000"
	fiftyGwei = "50000000000"
)

// The tests encode RLP themselves, so that they can also build what the plugin must refuse.
func rlpLength(n int, short byte) []byte {
	if n < 56 {
		return []byte{short + byte(n)}
	}
	size := big.NewInt(int64(n)).Bytes()
	return append([]byte{short + 55 + byte(len(size))}, size...)
}

func rlpBytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return b
	}
	return append(rlpLength(len(b), 0x80), b...)
}

func rlpList(items ...[]byte) []byte {
	body := bytes.Join(items, nil)
	return append(rlpLength(len(body), 0xc0), body...)
}

func rlpInt(text string) []byte {
	number, _ := new(big.Int).SetString(text, 10)
	return rlpBytes(number.Bytes())
}

// testTx is the transaction the test rules allow. Each test changes one thing.
type testTx struct {
	chain, nonce, tip, fee, gas, value string
	to                                 string
	data                               string
	// Already encoded, to swap in a field the encoder above would not produce.
	override map[int][]byte
	extra    [][]byte
}

func allowedTx() testTx {
	return testTx{chain: "11155111", nonce: "7", tip: "1500000000", fee: "30000000000", gas: "250000", value: "1000000000000000",
		to: deposit, data: transfer + strings.Repeat("00", 60)}
}

func mustHex(text string) []byte {
	decoded, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil {
		panic(err)
	}
	return decoded
}

func (tx testTx) fields() [][]byte {
	fields := [][]byte{rlpInt(tx.chain), rlpInt(tx.nonce), rlpInt(tx.tip), rlpInt(tx.fee), rlpInt(tx.gas),
		rlpBytes(mustHex(tx.to)), rlpInt(tx.value), rlpBytes(mustHex(tx.data)), rlpList()}
	for index, encoded := range tx.override {
		fields[index] = encoded
	}
	return append(fields, tx.extra...)
}

func (tx testTx) hex() string {
	return "0x02" + hex.EncodeToString(rlpList(tx.fields()...))
}

func testRules() map[string]interface{} {
	return map[string]interface{}{
		"chain_ids":           []interface{}{json.Number("11155111")},
		"allowed_to":          []interface{}{"0x00000000219ab540356cBB839Cbe05303d7705Fa", other},
		"allowed_selectors":   map[string]interface{}{"0x00000000219ab540356cBB839Cbe05303d7705Fa": []interface{}{transfer, "0x095EA7B3"}, other: []interface{}{"*"}},
		"max_value_wei":       oneEther,
		"max_fee_per_gas_wei": fiftyGwei,
		"max_gas":             json.Number("300000"),
	}
}

// ruled makes a key with the test rules and returns its address.
func ruled(t *testing.T, b *backend, s logical.Storage, name string) string {
	t.Helper()
	address := create(t, b, s, name)
	resp, err := config(t, b, s, name, testRules())
	succeeded(t, "setting the rules", resp, err)
	return address
}

func signTxRequest(t *testing.T, b *backend, s logical.Storage, name string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return call(t, b, s, logical.UpdateOperation, "keys/"+name+"/sign-tx", data)
}

// signedBy signs a transaction and checks that the signature recovers to want over the
// keccak256 of the bytes that were sent.
func signedBy(t *testing.T, b *backend, s logical.Storage, name string, version int, txHex, want string) {
	t.Helper()
	resp, err := signTxRequest(t, b, s, name, map[string]interface{}{"transaction": txHex, "version": version})
	data := succeeded(t, "sign-tx", resp, err)
	exactFields(t, "sign-tx", data, "r", "s", "y_parity", "version", "address")
	r, s2, parity := data["r"].(string), data["s"].(string), data["y_parity"].(int)
	if len(r) != 66 || len(s2) != 66 || (parity != 0 && parity != 1) {
		t.Fatalf("sign-tx answered r %d chars, s %d chars, y_parity %d", len(r), len(s2), parity)
	}
	signature := append(append(mustHex(r), mustHex(s2)...), byte(parity))
	if got := recoverAddress(t, txHash(mustHex(txHex)), signature); got != want || data["address"] != want || data["version"] != version {
		t.Fatalf("the signature recovers to %s and the answer says %v version %v; want %s version %d", got, data["address"], data["version"], want, version)
	}
}

func txRefused(t *testing.T, b *backend, s logical.Storage, name string, version interface{}, txHex, reason string) {
	t.Helper()
	resp, err := signTxRequest(t, b, s, name, map[string]interface{}{"transaction": txHex, "version": version})
	msg := refused(t, "sign-tx", resp, err)
	if !strings.Contains(msg, reason) {
		t.Fatalf("wrong reason: got %q, want it to hold %q", msg, reason)
	}
	// A refusal never repeats any part of the transaction, the destination included.
	body := strings.ToLower(strings.TrimPrefix(txHex, "0x"))
	for i := 0; i+16 <= len(body); i++ {
		if strings.Contains(strings.ToLower(msg), body[i:i+16]) {
			t.Fatalf("the refusal repeats part of the transaction: %s", msg)
		}
	}
}

func TestViemVector(t *testing.T) {
	// The test encoder and viem agree byte for byte, so the cases below are real transactions.
	if allowedTx().hex() != viemTx {
		t.Fatalf("the test encoder gives %s", allowedTx().hex())
	}
	if got := hex.EncodeToString(txHash(mustHex(viemTx))); got != viemHash {
		t.Fatalf("hash %s, viem gives %s", got, viemHash)
	}
	tx, reason := decodeUnsignedTx(mustHex(viemTx))
	if reason != "" {
		t.Fatal(reason)
	}
	want := &unsignedTx{ChainID: sepolia, Nonce: 7, MaxPriorityFee: big.NewInt(1500000000), MaxFee: big.NewInt(30000000000), Gas: 250000,
		To: mustHex(deposit), Value: big.NewInt(1000000000000000), Data: mustHex(transfer + strings.Repeat("00", 60))}
	if !reflect.DeepEqual(tx, want) {
		t.Fatalf("decoded %+v", tx)
	}
}

func TestSignTx(t *testing.T) {
	b, s := setup(t)
	first := ruled(t, b, s, "k")
	_, second := rotate(t, b, s, "k")
	signedBy(t, b, s, "k", 1, viemTx, first)
	signedBy(t, b, s, "k", 2, viemTx, second)

	// Exactly at each cap, the other allowed chain, destination and selector, and data of every shape.
	for what, change := range map[string]func(*testTx){
		"value at the cap":            func(tx *testTx) { tx.value = oneEther },
		"fee at the cap":              func(tx *testTx) { tx.fee = fiftyGwei },
		"gas at the cap":              func(tx *testTx) { tx.gas = "300000" },
		"zero value, nonce and tip":   func(tx *testTx) { tx.value, tx.nonce, tx.tip = "0", "0", "0" },
		"the other selector":          func(tx *testTx) { tx.data = approve },
		"a destination with any call": func(tx *testTx) { tx.to, tx.data = other, "0xdeadbeef01" },
		"no data":                     func(tx *testTx) { tx.to, tx.data = other, "0x" },
		"one byte of data below 0x80": func(tx *testTx) { tx.to, tx.data = other, "0x7f" },
		"one byte of data from 0x80":  func(tx *testTx) { tx.to, tx.data = other, "0x80" },
		"55 bytes of data":            func(tx *testTx) { tx.to, tx.data = other, "0x"+strings.Repeat("ab", 55) },
		"56 bytes of data":            func(tx *testTx) { tx.to, tx.data = other, "0x"+strings.Repeat("ab", 56) },
		"a proof-sized call (15 KB)":  func(tx *testTx) { tx.data = transfer + strings.Repeat("cd", 15000) },
		"a transaction of 128 KB":     func(tx *testTx) { tx.data = transfer + strings.Repeat("cd", maxTxBytes-len(mustHex(viemTx))+56) },
		"a nonce of eight bytes":      func(tx *testTx) { tx.nonce = "18446744073709551615" },
		"a tip of thirty-two bytes":   func(tx *testTx) { tx.tip = maxUint256.String() },
	} {
		tx := allowedTx()
		change(&tx)
		t.Run(what, func(t *testing.T) { signedBy(t, b, s, "k", 1, tx.hex(), first) })
	}
	// Upper-case hex is the same bytes.
	signedBy(t, b, s, "k", 1, "0x"+strings.ToUpper(viemTx[2:]), first)
}

func TestSignTxRefusals(t *testing.T) {
	b, s := setup(t)
	ruled(t, b, s, "k")
	longForm := func(payload []byte) []byte { return append([]byte{0xb8, byte(len(payload))}, payload...) }

	for what, c := range map[string]struct {
		change func(*testTx)
		reason string
	}{
		"wrong chain":                        {func(tx *testTx) { tx.chain = "5" }, "chain_ids:"},
		"mainnet with a key for Sepolia":     {func(tx *testTx) { tx.chain = "1" }, "chain_ids:"},
		"destination not on the list":        {func(tx *testTx) { tx.to = "0x2222222222222222222222222222222222222222" }, "allowed_to:"},
		"selector not on the list":           {func(tx *testTx) { tx.data = "0x23b872dd" + strings.Repeat("00", 60) }, "allowed_selectors:"},
		"data shorter than a selector":       {func(tx *testTx) { tx.data = "0xa9059c" }, "allowed_selectors:"},
		"no data where a selector is needed": {func(tx *testTx) { tx.data = "0x" }, "allowed_selectors:"},
		"value over the cap":                 {func(tx *testTx) { tx.value = "1000000000000000001" }, "max_value_wei:"},
		"fee over the cap":                   {func(tx *testTx) { tx.fee = "50000000001" }, "max_fee_per_gas_wei:"},
		"gas over the cap":                   {func(tx *testTx) { tx.gas = "300001" }, "max_gas:"},
		"a transaction over 128 KB":          {func(tx *testTx) { tx.data = transfer + strings.Repeat("cd", maxTxBytes-len(mustHex(viemTx))+57) }, "transaction size:"},
		"a contract deploy":                  {func(tx *testTx) { tx.to = "0x" }, "contract deploy:"},
		"a destination of 19 bytes":          {func(tx *testTx) { tx.to = deposit[:40] }, notCanonical},
		"a destination of 21 bytes":          {func(tx *testTx) { tx.to = deposit + "00" }, notCanonical},
		"a signed transaction":               {func(tx *testTx) { tx.extra = [][]byte{rlpInt("1"), rlpInt("5"), rlpInt("6")} }, "9 fields"},
		"one field too many":                 {func(tx *testTx) { tx.extra = [][]byte{rlpInt("1")} }, "9 fields"},
		"a field missing":                    {func(tx *testTx) { tx.override = map[int][]byte{8: nil} }, notCanonical},
		"an access list": {func(tx *testTx) {
			tx.override = map[int][]byte{8: rlpList(rlpList(rlpBytes(mustHex(deposit)), rlpList()))}
		}, "access list:"},
		"an access list that is a string":   {func(tx *testTx) { tx.override = map[int][]byte{8: {0x80}} }, notCanonical},
		"a chain id with a leading zero":    {func(tx *testTx) { tx.override = map[int][]byte{0: {0x84, 0x00, 0xaa, 0x36, 0xa7}} }, notCanonical},
		"a value with a leading zero":       {func(tx *testTx) { tx.override = map[int][]byte{6: {0x82, 0x00, 0x01}} }, notCanonical},
		"zero written as a byte":            {func(tx *testTx) { tx.override = map[int][]byte{6: {0x00}} }, notCanonical},
		"a small byte with a length prefix": {func(tx *testTx) { tx.override = map[int][]byte{1: {0x81, 0x07}} }, notCanonical},
		"the long form for a short string":  {func(tx *testTx) { tx.override = map[int][]byte{7: longForm(mustHex(transfer))} }, notCanonical},
		"a length with a leading zero": {func(tx *testTx) {
			tx.override = map[int][]byte{7: append([]byte{0xb9, 0x00, 0x40}, mustHex(transfer+strings.Repeat("00", 60))...)}
		}, notCanonical},
		"a nonce of nine bytes":                    {func(tx *testTx) { tx.nonce = "18446744073709551616" }, notCanonical},
		"a gas limit of nine bytes":                {func(tx *testTx) { tx.gas = "18446744073709551616" }, notCanonical},
		"a chain id of nine bytes":                 {func(tx *testTx) { tx.chain = "18446744073709551616" }, notCanonical},
		"a value of thirty-three bytes":            {func(tx *testTx) { tx.value = new(big.Int).Add(maxUint256, big.NewInt(1)).String() }, notCanonical},
		"a number that is a list":                  {func(tx *testTx) { tx.override = map[int][]byte{1: rlpList()} }, notCanonical},
		"a destination that is a list":             {func(tx *testTx) { tx.override = map[int][]byte{5: rlpList(rlpBytes(mustHex(deposit)))} }, notCanonical},
		"a destination that is a list of 20 bytes": {func(tx *testTx) { tx.override = map[int][]byte{5: append([]byte{0xd4}, mustHex(other)...)} }, notCanonical},
		"call data that is a list":                 {func(tx *testTx) { tx.override = map[int][]byte{7: rlpList()} }, notCanonical},
	} {
		tx := allowedTx()
		c.change(&tx)
		t.Run(what, func(t *testing.T) { txRefused(t, b, s, "k", 1, tx.hex(), c.reason) })
	}

	body := viemTx[4:]
	for what, c := range map[string]struct{ tx, reason string }{
		"a legacy transaction":                  {viemLegacy, "a legacy transaction is refused"},
		"an EIP-2930 transaction":               {viem2930, "an EIP-2930 transaction is refused"},
		"a blob transaction (type 3)":           {"0x03" + body, "only EIP-1559"},
		"a type 4 transaction":                  {"0x04" + body, "only EIP-1559"},
		"type 0":                                {"0x00" + body, "only EIP-1559"},
		"viem's access list":                    {viemWithAccessList, "access list:"},
		"a trailing byte":                       {viemTx + "00", "trailing bytes"},
		"a trailing transaction":                {viemTx + body, "trailing bytes"},
		"a cut-off transaction":                 {viemTx[:len(viemTx)-2], notCanonical},
		"the type byte alone":                   {"0x02", notCanonical},
		"a body that is a string of the fields": {"0x02b874" + viemTx[8:], notCanonical},
		"a body that is a string":               {"0x0280", notCanonical},
		"a list length of eight 0xff bytes":     {"0x02ffffffffffffffffff" + body[4:], notCanonical},
		"a list length of 2^63-1":               {"0x02ff7fffffffffffffff" + body[4:], notCanonical},
		"a list length past the end":            {"0x02f9ffff" + body[4:], notCanonical},
		"no bytes":                              {"0x", "0x-prefixed hex"},
		"half a byte":                           {viemTx + "0", "0x-prefixed hex"},
		"no 0x":                                 {viemTx[2:], "0x-prefixed hex"},
		"not hex":                               {"0x02zz", "0x-prefixed hex"},
	} {
		t.Run(what, func(t *testing.T) { txRefused(t, b, s, "k", 1, c.tx, c.reason) })
	}

	// The version is named, live and whole, as for a digest.
	rotate(t, b, s, "k")
	resp, err := config(t, b, s, "k", map[string]interface{}{"min_version": 2})
	succeeded(t, "config", resp, err)
	txRefused(t, b, s, "k", 1, viemTx, "is retired")
	txRefused(t, b, s, "k", 3, viemTx, "does not exist")
	txRefused(t, b, s, "k", 0, viemTx, "1 or more")
	txRefused(t, b, s, "k", "2.0", viemTx, "version")
	txRefused(t, b, s, "k", 2.5, viemTx, "whole number")
	txRefused(t, b, s, "missing", 1, viemTx, "key does not exist")
	resp, err = signTxRequest(t, b, s, "k", map[string]interface{}{"transaction": viemTx})
	if msg := refused(t, "sign-tx with no version", resp, err); !strings.Contains(msg, "version is required") {
		t.Fatalf("wrong reason: %s", msg)
	}
	resp, err = signTxRequest(t, b, s, "k", map[string]interface{}{"transaction": viemTx, "version": 2, "digest": "0x00"})
	if msg := refused(t, "sign-tx with another field", resp, err); !strings.Contains(msg, "unexpected field") {
		t.Fatalf("wrong reason: %s", msg)
	}
	resp, err = signTxRequest(t, b, s, "k", map[string]interface{}{"version": 2})
	refused(t, "sign-tx with no transaction", resp, err)
}

// A rule that is not set refuses. Nothing is allowed by default.
func TestSignTxNeedsEveryRule(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "bare")
	txRefused(t, b, s, "bare", 1, viemTx, "chain_ids is not set")

	required := []string{"chain_ids", "allowed_to", "max_value_wei", "max_fee_per_gas_wei", "max_gas"}
	for _, missing := range required {
		name := "no-" + strings.ReplaceAll(missing, "_", "-")
		create(t, b, s, name)
		rules := testRules()
		delete(rules, missing)
		if missing == "allowed_to" {
			delete(rules, "allowed_selectors")
		}
		resp, err := config(t, b, s, name, rules)
		succeeded(t, "config", resp, err)
		txRefused(t, b, s, name, 1, viemTx, missing+" is not set")
	}
	// A destination with no selector entry cannot be stored, and one found in storage signs nothing.
	create(t, b, s, "no-selectors")
	rules := testRules()
	delete(rules, "allowed_selectors")
	resp, err := config(t, b, s, "no-selectors", rules)
	if msg := refused(t, "destinations with no selector entries", resp, err); !strings.Contains(msg, "an entry for every address") {
		t.Fatalf("wrong reason: %s", msg)
	}
	resp, err = config(t, b, s, "no-selectors", testRules())
	succeeded(t, "config", resp, err)
	record := storedRecord(t, s, "no-selectors")
	delete(record.Rules.AllowedSelectors, other)
	if err := store(context.Background(), s, "no-selectors", record); err != nil {
		t.Fatal(err)
	}
	tx := allowedTx()
	tx.to, tx.data = other, "0x"
	txRefused(t, b, s, "no-selectors", 1, tx.hex(), "allowed_selectors: the destination has no entry")
	signedBy(t, b, s, "no-selectors", 1, viemTx, record.Versions[1].Address)

	// A list set back to empty refuses again; a cap of zero is a cap, not "not set".
	first := ruled(t, b, s, "k")
	resp, err = config(t, b, s, "k", map[string]interface{}{"max_value_wei": "0"})
	succeeded(t, "config", resp, err)
	txRefused(t, b, s, "k", 1, viemTx, "max_value_wei:")
	tx = allowedTx()
	tx.value = "0"
	signedBy(t, b, s, "k", 1, tx.hex(), first)
	resp, err = config(t, b, s, "k", map[string]interface{}{"allowed_selectors": map[string]interface{}{}, "allowed_to": []interface{}{}})
	succeeded(t, "config", resp, err)
	txRefused(t, b, s, "k", 1, tx.hex(), "allowed_to is not set")
}

// Each destination keeps its own limit: no config request can drop it for one of them.
func TestSelectorLimitCannotBeDroppedForADestination(t *testing.T) {
	b, s := setup(t)
	address := create(t, b, s, "k")
	rules := testRules()
	rules["allowed_selectors"] = map[string]interface{}{deposit: []interface{}{transfer}, other: []interface{}{approve}}
	resp, err := config(t, b, s, "k", rules)
	succeeded(t, "config", resp, err)
	toDeposit := func(data string) string {
		tx := allowedTx()
		tx.data = data
		return tx.hex()
	}
	stillLimited := func(when string) {
		t.Helper()
		txRefused(t, b, s, "k", 1, toDeposit("0x23b872dd"), "allowed_selectors:")
		txRefused(t, b, s, "k", 1, toDeposit("0x"), "allowed_selectors:")
		signedBy(t, b, s, "k", 1, toDeposit(transfer), address)
		if got := readConfig(t, b, s, "k")["allowed_selectors"]; !reflect.DeepEqual(got, map[string]interface{}{deposit: []string{transfer}, other: []string{approve}}) {
			t.Fatalf("%s: the selectors read %v", when, got)
		}
	}
	stillLimited("at the start")
	for what, request := range map[string]map[string]interface{}{
		"a list for the other destination only": {"allowed_selectors": map[string]interface{}{other: []interface{}{"0x23b872dd"}}},
		"an empty map":                          {"allowed_selectors": map[string]interface{}{}},
		"a third destination with no entry":     {"allowed_to": []interface{}{deposit, other, "0x2222222222222222222222222222222222222222"}},
	} {
		resp, err := config(t, b, s, "k", request)
		if msg := refused(t, what, resp, err); !strings.Contains(msg, "an entry for every address") {
			t.Fatalf("%s: wrong reason: %s", what, msg)
		}
		stillLimited("after " + what)
	}
	// One address in two letter cases cannot merge "*" into its list.
	upper := "0x" + strings.ToUpper(deposit[2:])
	for what, entries := range map[string]map[string]interface{}{
		"any call under the other spelling":   {deposit: []interface{}{transfer}, upper: []interface{}{"*"}, other: []interface{}{approve}},
		"a selector under the other spelling": {deposit: []interface{}{transfer}, upper: []interface{}{"0x23b872dd"}, other: []interface{}{approve}},
	} {
		resp, err := config(t, b, s, "k", map[string]interface{}{"allowed_selectors": entries})
		if msg := refused(t, what, resp, err); !strings.Contains(msg, "each address given once") {
			t.Fatalf("%s: wrong reason: %s", what, msg)
		}
		stillLimited("after " + what)
	}
	// Any call is said out loud, per destination.
	resp, err = config(t, b, s, "k", map[string]interface{}{"allowed_selectors": map[string]interface{}{deposit: []interface{}{"*"}, other: []interface{}{approve}}})
	succeeded(t, "config", resp, err)
	signedBy(t, b, s, "k", 1, toDeposit("0x23b872dd"), address)
	signedBy(t, b, s, "k", 1, toDeposit("0x"), address)
	tx := allowedTx()
	tx.to, tx.data = other, "0x23b872dd"
	txRefused(t, b, s, "k", 1, tx.hex(), "allowed_selectors:")
}

func TestRawDigestIsOffByDefault(t *testing.T) {
	b, s := setup(t)
	address := ruled(t, b, s, "k")
	request := map[string]interface{}{"digest": "0x" + hex.EncodeToString(testDigest()), "version": 1}
	signRaw := func() (*logical.Response, error) {
		return call(t, b, s, logical.UpdateOperation, "keys/k/sign", request)
	}

	resp, err := signRaw()
	if msg := refused(t, "a digest with allow_raw_digest off", resp, err); !strings.Contains(msg, "allow_raw_digest is off") {
		t.Fatalf("wrong reason: %s", msg)
	}
	// The same key still signs a transaction its rules allow.
	signedBy(t, b, s, "k", 1, viemTx, address)

	resp, err = config(t, b, s, "k", map[string]interface{}{"allow_raw_digest": true})
	if data := succeeded(t, "config", resp, err); data["allow_raw_digest"] != true {
		t.Fatal("config does not show allow_raw_digest")
	}
	resp, err = signRaw()
	succeeded(t, "a digest with allow_raw_digest on", resp, err)
	// Other config leaves it on, and it can be turned off again.
	resp, err = config(t, b, s, "k", map[string]interface{}{"deletion_allowed": true})
	succeeded(t, "config", resp, err)
	resp, err = signRaw()
	succeeded(t, "a digest after another config change", resp, err)
	resp, err = config(t, b, s, "k", map[string]interface{}{"allow_raw_digest": "false"})
	succeeded(t, "config", resp, err)
	resp, err = signRaw()
	refused(t, "a digest with allow_raw_digest off again", resp, err)
	for _, bad := range []interface{}{1, "yes", nil} {
		resp, err = config(t, b, s, "k", map[string]interface{}{"allow_raw_digest": bad})
		refused(t, "a loose allow_raw_digest", resp, err)
	}
	// A rotation keeps the setting and the rules.
	_, second := rotate(t, b, s, "k")
	signedBy(t, b, s, "k", 2, viemTx, second)
	resp, err = call(t, b, s, logical.UpdateOperation, "keys/k/sign", map[string]interface{}{"digest": request["digest"], "version": 2})
	refused(t, "a digest after a rotation", resp, err)
}

func readConfig(t *testing.T, b *backend, s logical.Storage, name string) map[string]interface{} {
	t.Helper()
	resp, err := call(t, b, s, logical.ReadOperation, "keys/"+name+"/config", nil)
	data := succeeded(t, "read config", resp, err)
	exactFields(t, "read config", data, configAnswer...)
	return data
}

func TestRulesConfig(t *testing.T) {
	b, s := setup(t)
	create(t, b, s, "k")
	empty := map[string]interface{}{
		"name": "k", "min_version": 1, "deletion_allowed": false, "exportable": false, "allow_raw_digest": false,
		"chain_ids": []string{}, "allowed_to": []string{}, "allowed_selectors": map[string]interface{}{},
		"max_value_wei": "", "max_fee_per_gas_wei": "", "max_gas": "0",
	}
	if got := readConfig(t, b, s, "k"); !reflect.DeepEqual(got, empty) {
		t.Fatalf("a new key's config reads %v", got)
	}

	resp, err := config(t, b, s, "k", testRules())
	answer := succeeded(t, "config", resp, err)
	want := map[string]interface{}{
		"name": "k", "min_version": 1, "deletion_allowed": false, "exportable": false, "allow_raw_digest": false,
		"chain_ids": []string{"11155111"}, "allowed_to": []string{deposit, other},
		"allowed_selectors": map[string]interface{}{deposit: []string{transfer, approve}, other: []string{"*"}},
		"max_value_wei":     oneEther, "max_fee_per_gas_wei": fiftyGwei, "max_gas": "300000",
	}
	if !reflect.DeepEqual(answer, want) || !reflect.DeepEqual(readConfig(t, b, s, "k"), want) {
		t.Fatalf("config answered %v", answer)
	}
	// The key's own read does not show the rules: read() checks its exact fields.
	read(t, b, s, "k")

	// The forms the CLI sends, and one rule replaced whole while the others stay.
	resp, err = config(t, b, s, "k", map[string]interface{}{"chain_ids": " 8453 ", "allowed_to": other, "allowed_selectors": map[string]interface{}{other: "0xDEADBEEF"}, "max_gas": "21000", "max_value_wei": float64(5)})
	answer = succeeded(t, "config", resp, err)
	want["chain_ids"], want["allowed_to"], want["max_gas"], want["max_value_wei"] = []string{"8453"}, []string{other}, "21000", "5"
	want["allowed_selectors"] = map[string]interface{}{other: []string{"0xdeadbeef"}}
	if !reflect.DeepEqual(answer, want) {
		t.Fatalf("config answered %v", answer)
	}
	// Other settings do not touch the rules.
	resp, err = config(t, b, s, "k", map[string]interface{}{"deletion_allowed": true})
	answer = succeeded(t, "config", resp, err)
	want["deletion_allowed"] = true
	if !reflect.DeepEqual(answer, want) {
		t.Fatalf("config answered %v", answer)
	}

	for what, bad := range map[string]map[string]interface{}{
		"two chain ids":                                     {"chain_ids": []interface{}{json.Number("1"), json.Number("11155111")}},
		"two chain ids from the CLI":                        {"chain_ids": "10, 8453"},
		"the same chain id twice":                           {"chain_ids": "8453,8453"},
		"chain id 0":                                        {"chain_ids": []interface{}{0}},
		"a negative chain id":                               {"chain_ids": "-1"},
		"a chain id with a fraction":                        {"chain_ids": []interface{}{1.5}},
		"a chain id with a leading zero":                    {"chain_ids": "01"},
		"a chain id over 64 bits":                           {"chain_ids": "18446744073709551616"},
		"chain ids that are a number":                       {"chain_ids": 1},
		"a chain id that is a word":                         {"chain_ids": []interface{}{"sepolia"}},
		"a short address with its own entry":                {"allowed_to": []interface{}{deposit[:40]}, "allowed_selectors": map[string]interface{}{deposit[:40]: []interface{}{"*"}}},
		"an address with no 0x and its own entry":           {"allowed_to": []interface{}{deposit[2:] + "00"}, "allowed_selectors": map[string]interface{}{deposit[2:] + "00": []interface{}{"*"}}},
		"an address too short":                              {"allowed_to": []interface{}{deposit[:40]}},
		"an address with no 0x":                             {"allowed_to": deposit[2:] + "00"},
		"an address that is a number":                       {"allowed_to": []interface{}{1}},
		"addresses that are a map":                          {"allowed_to": map[string]interface{}{deposit: true}},
		"an empty selector map over a destination":          {"allowed_selectors": map[string]interface{}{}},
		"a destination added with no selector entry":        {"allowed_to": []interface{}{other, deposit}},
		"any call next to a selector":                       {"allowed_selectors": map[string]interface{}{other: []interface{}{"*", transfer}}},
		"any call twice":                                    {"allowed_selectors": map[string]interface{}{other: []interface{}{"*", "*"}}},
		"an entry for an address that is not a destination": {"allowed_selectors": map[string]interface{}{other: []interface{}{"*"}, deposit: []interface{}{transfer}}},
		"selectors for an unlisted address":                 {"allowed_selectors": map[string]interface{}{deposit: []interface{}{transfer}}},
		"a selector too long":                               {"allowed_selectors": map[string]interface{}{other: []interface{}{transfer + "00"}}},
		"an empty selector list":                            {"allowed_selectors": map[string]interface{}{other: []interface{}{}}},
		"selectors under a bad address":                     {"allowed_selectors": map[string]interface{}{"0x12": []interface{}{transfer}}},
		"selectors that are a list":                         {"allowed_selectors": []interface{}{transfer}},
		"selectors that are not JSON":                       {"allowed_selectors": "transfer"},
		"a destination removed from under its selectors":    {"allowed_to": []interface{}{deposit}},
		"a negative cap":                                    {"max_value_wei": "-1"},
		"a cap in hex":                                      {"max_value_wei": "0x10"},
		"a cap with a fraction":                             {"max_fee_per_gas_wei": 1.5},
		"a cap in scientific notation":                      {"max_fee_per_gas_wei": "1e18"},
		"a cap over 256 bits":                               {"max_value_wei": new(big.Int).Add(maxUint256, big.NewInt(1)).String()},
		"a cap that is true":                                {"max_value_wei": true},
		"a float too large to be exact":                     {"max_value_wei": float64(1 << 60)},
		"max_gas of zero":                                   {"max_gas": "0"},
		"max_gas over 64 bits":                              {"max_gas": "18446744073709551616"},
		"a bad rule next to a good one":                     {"max_gas": "5", "chain_ids": "x"},
	} {
		resp, err := config(t, b, s, "k", bad)
		if resp != nil && !resp.IsError() {
			t.Fatalf("%s must be refused, got %v", what, resp.Data)
		}
		refused(t, what, resp, err)
	}
	// No refusal changed anything.
	if got := readConfig(t, b, s, "k"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after the refusals the config reads %v", got)
	}
	// The largest cap is accepted.
	resp, err = config(t, b, s, "k", map[string]interface{}{"max_value_wei": maxUint256.String(), "max_gas": "18446744073709551615"})
	if data := succeeded(t, "config", resp, err); data["max_value_wei"] != maxUint256.String() || data["max_gas"] != "18446744073709551615" {
		t.Fatalf("config answered %v", data)
	}

	resp, err = call(t, b, s, logical.ReadOperation, "keys/missing/config", nil)
	if err != nil || resp != nil {
		t.Fatalf("the config of a missing key: %v %v", resp, err)
	}
}
