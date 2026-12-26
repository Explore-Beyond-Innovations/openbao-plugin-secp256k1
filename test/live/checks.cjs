// Live checks against a real OpenBao and Anvil. Started by run.sh; exits non-zero on the first failure.
const { execFileSync, spawnSync } = require('node:child_process');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const v = require('viem');
const { toAccount, privateKeyToAccount, sign: signWithKey } = require('viem/accounts');
const { anvil } = require('viem/chains');

const BAO = process.env.BAO_ADDR;
const RPC = process.env.ANVIL_RPC;
const SHA = process.env.PLUGIN_SHA256;
const CONTAINER = process.env.BAO_CONTAINER;
const MOUNT = 'secp';
const CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

let passed = 0;
function ok(condition, what) {
  if (!condition) throw new Error(`FAILED: ${what}`);
  passed++;
  console.log(`ok  ${what}`);
}

async function bao(method, path, { token, body } = {}) {
  const res = await fetch(`${BAO}/v1/${path}`, {
    method,
    headers: token ? { 'X-Vault-Token': token } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'error',
  });
  const text = await res.text();
  // No refusal from the plugin may hold 32 bytes of hex: a key, a digest or half a signature.
  if (res.status >= 400 && path.startsWith(`${MOUNT}/`) && /[0-9a-fA-F]{64}/.test(text)) throw new Error(`FAILED: ${method} ${path}: the refusal holds 32 bytes of hex`);
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  return { status: res.status, json, text };
}

// For the raft snapshot, which is binary both ways.
async function raw(method, path, { token, body } = {}) {
  const res = await fetch(`${BAO}/v1/${path}`, { method, headers: { 'X-Vault-Token': token }, body, redirect: 'error' });
  return { status: res.status, bytes: Buffer.from(await res.arrayBuffer()) };
}

async function must(method, path, opts) {
  const r = await bao(method, path, opts);
  if (r.status >= 300) throw new Error(`${method} ${path}: ${r.status} ${r.text}`);
  return r.json;
}

async function waitFor(what, fn, tries = 120) {
  for (let i = 0; i < tries; i++) {
    try { if (await fn()) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`timed out waiting for ${what}`);
}

// A response must hold exactly these fields: an extra one could be a leaked key under any name.
const onlyFields = (data, ...names) => JSON.stringify(Object.keys(data || {}).sort()) === JSON.stringify([...names].sort());

const randomDigest = () => `0x${crypto.randomBytes(32).toString('hex')}`;

(async () => {
  if (!BAO || !RPC || !SHA || !CONTAINER) throw new Error('run this through run.sh');

  // --- start: initialise and unseal -------------------------------------------------
  await waitFor('OpenBao to listen', async () => (await bao('GET', 'sys/seal-status')).status === 200);
  const init = await must('PUT', 'sys/init', { body: { secret_shares: 1, secret_threshold: 1 } });
  const root = init.root_token;
  const unsealKey = init.keys[0];
  const unseal = () => must('PUT', 'sys/unseal', { body: { key: unsealKey } });
  const active = async () => (await bao('GET', 'sys/health')).status === 200;
  await unseal();
  await waitFor('OpenBao to become active', active);

  // --- register: a wrong hash is refused, the right one mounts ----------------------
  const wrong = SHA.slice(0, -1) + (SHA.endsWith('0') ? '1' : '0');
  const reg = (sha256) => bao('PUT', 'sys/plugins/catalog/secret/secp256k1', { token: root, body: { sha256, command: 'secp256k1' } });
  const mount = () => bao('POST', `sys/mounts/${MOUNT}`, { token: root, body: { type: 'secp256k1' } });
  const regWrong = await reg(wrong);
  const mountWrong = regWrong.status < 300 ? await mount() : regWrong;
  ok(mountWrong.status >= 400 && /checksum/i.test(mountWrong.text), 'a wrong sha256 is refused (checksum mismatch)');
  ok((await bao('GET', `sys/mounts/${MOUNT}`, { token: root })).status >= 400, 'nothing is mounted after the wrong sha256');
  ok((await reg(SHA)).status < 300, 'the right sha256 registers');
  const mounted = await mount();
  ok(mounted.status < 300, `the plugin mounts at ${MOUNT}/ (${mounted.status} ${mounted.text})`);

  // --- keys: exact fields, so a leaked key under any field name fails -----------------
  const NAME = 'evm-submitter';
  const OTHER = 'evm-other';
  const errorsOf = (r) => ((r.json && r.json.errors) || []).join(' | ');
  const addressOf = (publicKey) => `0x${v.keccak256(`0x${publicKey}`).slice(-40)}`;
  const VERSION_FIELDS = ['address', 'public_key', 'created_at', 'imported'];
  const CONFIG_FIELDS = ['name', 'min_version', 'deletion_allowed', 'exportable', 'allow_raw_digest', 'chain_ids', 'allowed_to', 'allowed_selectors', 'max_value_wei', 'max_fee_per_gas_wei', 'max_gas'];
  // The older checks sign digests, which a key refuses until its config allows it.
  const allowRawDigest = (name) => must('POST', `${MOUNT}/keys/${name}/config`, { token: root, body: { allow_raw_digest: true } });
  const READ_FIELDS = ['name', 'latest_version', 'min_version', 'deletion_allowed', 'imported', 'exportable', 'versions'];
  // Reads a key and checks the shape of the whole answer, each version entry included.
  async function readKey(name = NAME, token = root) {
    const data = (await must('GET', `${MOUNT}/keys/${name}`, { token })).data;
    if (!onlyFields(data, ...READ_FIELDS)) throw new Error(`FAILED: read returned unexpected fields: ${Object.keys(data)}`);
    for (const [number, version] of Object.entries(data.versions)) {
      if (!onlyFields(version, ...VERSION_FIELDS)) throw new Error(`FAILED: read, version ${number}, returned unexpected fields: ${Object.keys(version)}`);
      if (addressOf(version.public_key) !== version.address) throw new Error(`FAILED: version ${number}: the address is not derived from the public key`);
      if (Number.isNaN(Date.parse(version.created_at))) throw new Error(`FAILED: version ${number}: created_at is not a time`);
    }
    return data;
  }

  const key = (await must('POST', `${MOUNT}/keys/${NAME}`, { token: root })).data;
  ok(onlyFields(key, 'name', 'version', 'address') && key.name === NAME && key.version === 1, 'creating a key returns the name, version 1 and the address, and nothing else');
  await must('POST', `${MOUNT}/keys/${OTHER}`, { token: root });
  const addr1 = key.address;
  const read = await readKey();
  ok(read.latest_version === 1 && read.min_version === 1 && read.deletion_allowed === false && Object.keys(read.versions).join() === '1' && read.versions['1'].address === addr1,
    'reading a key returns its settings and, per version, the address, public key and creation time, and nothing else');
  const listed = (await must('LIST', `${MOUNT}/keys`, { token: root })).data;
  ok(onlyFields(listed, 'keys') && JSON.stringify([...listed.keys].sort()) === JSON.stringify([NAME, OTHER].sort()), 'listing returns the key names and nothing else');

  // --- a sign-only token ------------------------------------------------------------
  const policy = `path "${MOUNT}/keys/${NAME}/sign" { capabilities = ["update"] }\npath "${MOUNT}/keys/${NAME}" { capabilities = ["read"] }\n`;
  await must('PUT', 'sys/policies/acl/signer', { token: root, body: { policy } });
  const signer = (await must('POST', 'auth/token/create', { token: root, body: { policies: ['signer'], no_default_policy: true } })).auth.client_token;

  // Signs with one named version. The answer must be exactly {signature, version, address}.
  async function signDigest(digest, version = 1, { token = signer, name = NAME } = {}) {
    const r = await bao('POST', `${MOUNT}/keys/${name}/sign`, { token, body: { digest, version } });
    if (r.status !== 200) throw Object.assign(new Error(`sign: ${r.status} ${r.text}`), { status: r.status });
    if (!onlyFields(r.json.data, 'signature', 'version', 'address')) throw new Error(`FAILED: sign returned unexpected fields: ${Object.keys(r.json.data)}`);
    if (r.json.data.version !== version) throw new Error(`FAILED: asked for version ${version}, signed with ${r.json.data.version}`);
    const s = r.json.data.signature;
    const yParity = parseInt(s.slice(130), 16);
    return { r: `0x${s.slice(2, 66)}`, s: `0x${s.slice(66, 130)}`, yParity, v: 27n + BigInt(yParity), address: r.json.data.address };
  }
  const recovers = async (hash, sig) => (await v.recoverAddress({ hash, signature: sig })).toLowerCase();
  const statusOf = async (method, path, opts) => (await bao(method, path, opts)).status;

  const digest = randomDigest();
  const offByDefault = await bao('POST', `${MOUNT}/keys/${NAME}/sign`, { token: signer, body: { digest, version: 1 } });
  ok(offByDefault.status === 400 && errorsOf(offByDefault).includes('allow_raw_digest is off'), 'a new key refuses to sign a bare digest (400)');
  await allowRawDigest(NAME);
  const first = await signDigest(digest);
  ok(first.address === addr1 && (await recovers(digest, first)) === addr1, 'the sign-only token signs with version 1, and signing returns the signature, version and address and nothing else');
  ok((await readKey(NAME, signer)).versions['1'].address === addr1, 'the sign-only token reads its key');
  const denied = [
    ['signing with another key', 'POST', `${MOUNT}/keys/${OTHER}/sign`, { digest, version: 1 }],
    ['reading another key', 'GET', `${MOUNT}/keys/${OTHER}`],
    ['list', 'LIST', `${MOUNT}/keys`],
    ['creating a new name', 'POST', `${MOUNT}/keys/evm-new`],
    ['creating over its own key', 'POST', `${MOUNT}/keys/${NAME}`],
    ['rotate', 'POST', `${MOUNT}/keys/${NAME}/rotate`],
    ['config (min_version)', 'POST', `${MOUNT}/keys/${NAME}/config`, { min_version: 1 }],
    ['config (deletion_allowed)', 'POST', `${MOUNT}/keys/${NAME}/config`, { deletion_allowed: true }],
    ['delete', 'DELETE', `${MOUNT}/keys/${NAME}`],
    ['system paths', 'GET', 'sys/mounts'],
  ];
  for (const [what, method, path, body] of denied) {
    const r = await bao(method, path, { token: signer, body });
    ok(r.status === 403 && errorsOf(r).includes('permission denied'), `sign-only token: ${what} is refused (403)`);
  }
  const untouched = await readKey();
  ok(untouched.latest_version === 1 && untouched.deletion_allowed === false && (await statusOf('GET', `${MOUNT}/keys/evm-new`, { token: root })) === 404,
    'the refused requests changed nothing');

  // --- bad input --------------------------------------------------------------------
  const signPath = `${MOUNT}/keys/${NAME}/sign`;
  const configPath = `${MOUNT}/keys/${NAME}/config`;
  const secret = '11'.repeat(32);
  const bad = [
    ['an import attempt', 'POST', `${MOUNT}/keys/evm-import`, { private_key: secret }, 'unexpected field "private_key"'],
    ['creating a name that exists', 'POST', `${MOUNT}/keys/${NAME}`, undefined, 'key already exists'],
    ['an upper-case name', 'POST', `${MOUNT}/keys/Evm-Submitter`, undefined, 'key name must be'],
    ['a name with a dot', 'POST', `${MOUNT}/keys/evm.submitter`, undefined, 'key name must be'],
    ['a 31-byte digest', 'POST', signPath, { digest: `0x${'ab'.repeat(31)}`, version: 1 }, 'digest must be 32 bytes'],
    ['a 33-byte digest', 'POST', signPath, { digest: `0x${'ab'.repeat(33)}`, version: 1 }, 'digest must be 32 bytes'],
    ['a digest without 0x', 'POST', signPath, { digest: 'ab'.repeat(32), version: 1 }, 'digest must be 32 bytes'],
    ['an extra field', 'POST', signPath, { digest, version: 1, chainId: '1' }, 'unexpected field "chainId"'],
    ['signing with no version', 'POST', signPath, { digest }, 'version is required'],
    ['a version that is not a number ("abc")', 'POST', signPath, { digest, version: 'abc' }, 'field "version"'],
    ['a version of true', 'POST', signPath, { digest, version: true }, 'version must be a whole number'],
    ['a version of 1.5', 'POST', signPath, { digest, version: 1.5 }, 'version must be a whole number'],
    ['a version of "1.0"', 'POST', signPath, { digest, version: '1.0' }, 'field "version"'],
    ['version 0', 'POST', signPath, { digest, version: 0 }, 'version must be 1 or more'],
    ['a version that does not exist yet', 'POST', signPath, { digest, version: 2 }, 'version 2 does not exist'],
    ['signing under an upper-case name', 'POST', `${MOUNT}/keys/EVM-SUBMITTER/sign`, { digest, version: 1 }, 'key name must be'],
    ['signing with an unknown key', 'POST', `${MOUNT}/keys/missing/sign`, { digest, version: 1 }, 'key does not exist'],
    ['rotate with a field', 'POST', `${MOUNT}/keys/${NAME}/rotate`, { private_key: secret }, 'rotate takes no input'],
    ['rotating an unknown key', 'POST', `${MOUNT}/keys/missing/rotate`, undefined, 'key does not exist'],
    ['config with an unknown field', 'POST', configPath, { min_version: 1, chainId: true }, 'unexpected field "chainId"'],
    ['an exportable of 1', 'POST', configPath, { exportable: 1 }, 'exportable must be true or false'],
    ['config with no field', 'POST', configPath, {}, 'give at least one of'],
    ['a min_version above the latest version', 'POST', configPath, { min_version: 2 }, 'cannot be above the latest version'],
    ['a min_version of 0', 'POST', configPath, { min_version: 0 }, 'min_version can only go up'],
    ['a min_version of true', 'POST', configPath, { min_version: true }, 'min_version must be a whole number'],
    ['a deletion_allowed of 1', 'POST', configPath, { deletion_allowed: 1 }, 'deletion_allowed must be true or false'],
    ['a deletion_allowed of "TRUE"', 'POST', configPath, { deletion_allowed: 'TRUE' }, 'deletion_allowed must be true or false'],
    ['deleting a key without deletion_allowed', 'DELETE', `${MOUNT}/keys/${NAME}`, undefined, 'deletion is not allowed'],
  ];
  // The reason is checked too: a row must not pass because of some other refusal.
  for (const [what, method, path, body, reason] of bad) {
    const r = await bao(method, path, { token: root, body });
    if (r.status !== 400 || !errorsOf(r).includes(reason)) throw new Error(`FAILED: ${what} must be refused with 400 and '${reason}', got ${r.status} '${errorsOf(r)}'`);
    ok(true, `${what} is refused (400, '${reason}')`);
    if (r.text.includes(secret)) throw new Error(`FAILED: ${what}: the refusal echoes the key`);
  }
  ok((await statusOf('GET', `${MOUNT}/keys/evm-import`, { token: root })) === 404, 'a refused import creates nothing and does not echo the key');
  ok((await statusOf('POST', `${MOUNT}/keys`, { token: root })) === 405, 'creating a key with no name is not supported (405)');
  for (const path of [`export/accounts/${NAME}/1`, `export/${NAME}`, `export`, `accounts/${NAME}/sign`, `keys/${NAME}/export`]) {
    ok((await statusOf('GET', `${MOUNT}/${path}`, { token: root })) === 404, `${path} does not exist (404)`);
  }
  const afterBad = await readKey();
  ok(afterBad.latest_version === 1 && afterBad.min_version === 1 && afterBad.deletion_allowed === false && afterBad.versions['1'].address === addr1, 'the refused requests left the key as it was');

  // --- transactions on Anvil, through viem ------------------------------------------
  // One viem account per key version: it signs with that version and no other.
  const accountFor = (address, version) => toAccount({
    address: v.getAddress(address),
    async signMessage({ message }) { return v.serializeSignature(await signDigest(v.hashMessage(message), version)); },
    async signTransaction(tx, { serializer = v.serializeTransaction } = {}) {
      return serializer(tx, await signDigest(v.keccak256(serializer(tx)), version));
    },
    async signTypedData(td) { return v.serializeSignature(await signDigest(v.hashTypedData(td), version)); },
  });
  const account = accountFor(addr1, 1);
  const transport = v.http(RPC);
  const pub = v.createPublicClient({ chain: anvil, transport });
  const wallet = v.createWalletClient({ account, chain: anvil, transport });
  const test = v.createTestClient({ mode: 'anvil', chain: anvil, transport });
  await waitFor('Anvil to listen', async () => (await pub.getChainId()) === anvil.id);
  await test.setBalance({ address: account.address, value: v.parseEther('10') });

  const dead = '0x000000000000000000000000000000000000dEaD';
  for (const type of ['eip1559', 'legacy', 'eip2930']) {
    const hash = await wallet.sendTransaction({ to: dead, value: v.parseEther('0.1'), type });
    const receipt = await pub.waitForTransactionReceipt({ hash });
    const tx = await pub.getTransaction({ hash });
    ok(receipt.status === 'success' && v.getAddress(tx.from) === account.address && tx.type === type, `Anvil accepts a ${type} transfer signed with version 1, from version 1's address`);
  }
  // A tiny contract whose code returns 42.
  const deployHash = await wallet.sendTransaction({ data: '0x600a600c600039600a6000f3602a60005260206000f3' });
  const deployed = await pub.waitForTransactionReceipt({ hash: deployHash });
  const out = await pub.call({ to: deployed.contractAddress });
  ok(deployed.status === 'success' && BigInt(out.data) === 42n, 'a contract deploy and a call to it succeed');
  ok((await pub.getBalance({ address: dead })) === v.parseEther('0.3'), 'the three transfers arrived');

  const message = await account.signMessage({ message: 'hello' });
  ok(await v.verifyMessage({ address: account.address, message: 'hello', signature: message }), 'signMessage verifies');
  const typed = { domain: { name: 'T', version: '1', chainId: anvil.id }, types: { M: [{ name: 'x', type: 'uint256' }] }, primaryType: 'M', message: { x: 7n } };
  ok(await v.verifyTypedData({ address: account.address, ...typed, signature: await account.signTypedData(typed) }), 'signTypedData verifies');

  // --- rotate: a new version is a new address ---------------------------------------
  const rotated = (await must('POST', `${MOUNT}/keys/${NAME}/rotate`, { token: root })).data;
  ok(onlyFields(rotated, 'name', 'version', 'address') && rotated.name === NAME && rotated.version === 2 && rotated.address !== addr1, 'rotate returns the name, version 2 and a new address, and nothing else');
  const addr2 = rotated.address;
  const both = await readKey();
  ok(both.latest_version === 2 && both.min_version === 1 && Object.keys(both.versions).sort().join() === '1,2' && both.versions['1'].address === addr1 && both.versions['2'].address === addr2,
    'after a rotate the key shows both versions, each with its own address');
  const [sig1, sig2] = [await signDigest(digest, 1), await signDigest(digest, 2)];
  ok(sig1.address === addr1 && (await recovers(digest, sig1)) === addr1 && sig1.r === first.r && sig1.s === first.s, "after a rotate, signing with version 1 recovers to version 1's address");
  ok(sig2.address === addr2 && (await recovers(digest, sig2)) === addr2, "after a rotate, signing with version 2 recovers to version 2's address");
  const noVersion = await bao('POST', signPath, { token: signer, body: { digest } });
  ok(noVersion.status === 400 && errorsOf(noVersion).includes('version is required'), 'after a rotate, signing with no version is still refused (400): there is no default version');
  const tooNew = await bao('POST', signPath, { token: signer, body: { digest, version: 3 } });
  ok(tooNew.status === 400 && errorsOf(tooNew).includes('version 3 does not exist'), 'a version above the latest is refused (400)');

  const account2 = accountFor(addr2, 2);
  const wallet2 = v.createWalletClient({ account: account2, chain: anvil, transport });
  ok((await pub.getBalance({ address: account2.address })) === 0n, "the new version's address starts with no funds");
  await test.setBalance({ address: account2.address, value: v.parseEther('5') });
  const hash2 = await wallet2.sendTransaction({ to: dead, value: v.parseEther('0.1') });
  const receipt2 = await pub.waitForTransactionReceipt({ hash: hash2 });
  const tx2 = await pub.getTransaction({ hash: hash2 });
  ok(receipt2.status === 'success' && v.getAddress(tx2.from) === account2.address && tx2.from.toLowerCase() !== addr1, "once funded, Anvil accepts a transfer signed with version 2, from version 2's address");
  const hash1 = await wallet.sendTransaction({ to: dead, value: v.parseEther('0.1') });
  const receipt1 = await pub.waitForTransactionReceipt({ hash: hash1 });
  ok(receipt1.status === 'success' && v.getAddress((await pub.getTransaction({ hash: hash1 })).from) === account.address, "after the rotate, version 1 still sends from version 1's address");

  // --- signatures -------------------------------------------------------------------
  const digests = Array.from({ length: 100 }, randomDigest);
  digests.push(`0x${'00'.repeat(32)}`, `0x${'ff'.repeat(32)}`, `0x${CURVE_ORDER.toString(16)}`);
  let wrongSigner = 0;
  let highS = 0;
  for (const [i, d] of digests.entries()) {
    const version = 1 + (i % 2);
    const sig = await signDigest(d, version);
    if (BigInt(sig.s) > CURVE_ORDER / 2n) highS++;
    if ((await recovers(d, sig)) !== (version === 1 ? addr1 : addr2) || sig.address !== (version === 1 ? addr1 : addr2)) wrongSigner++;
  }
  ok(wrongSigner === 0, `${digests.length} digests, half per version, all recover to that version's address`);
  ok(highS === 0, 'no signature has a high S value');
  const second = await signDigest(digest);
  ok(first.r === second.r && first.s === second.s, 'the same digest gives the same signature (RFC 6979)');
  const parallel = await Promise.all(Array.from({ length: 50 }, async (_, i) => {
    const d = randomDigest();
    return (await recovers(d, await signDigest(d, 1 + (i % 2)))) === (i % 2 ? addr2 : addr1);
  }));
  ok(parallel.every(Boolean), '50 signatures at once are all correct');

  // --- audit log --------------------------------------------------------------------
  const audit = execFileSync('docker', ['exec', CONTAINER, 'cat', '/openbao/logs/audit.log'], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  ok(audit.includes(`${MOUNT}/keys/${NAME}/sign`), 'the audit log records signing by key path');
  ok(!audit.includes(digest.slice(2)), 'the audit log does not hold a digest in clear');
  ok(!audit.includes(first.r.slice(2)) && !audit.includes(first.s.slice(2)), 'the audit log does not hold a signature in clear');

  // --- upgrade procedure, as UPGRADING.md gives it ------------------------------------
  // The plugin process is killed after each step: a restart at any point must still sign.
  const inContainer = (...args) => execFileSync('docker', ['exec', CONTAINER, ...args], { encoding: 'utf8' });
  const killPlugin = () => { try { inContainer('pkill', '-f', '/openbao/plugins/secp256k1'); } catch { /* not running */ } };
  // One retry on a 500: a sign can land while OpenBao is still starting the killed plugin again.
  const signAfterKill = () => signDigest(digest).catch((e) => { if (e.status !== 500) throw e; return signDigest(digest); });
  const stillSigns = async () => { killPlugin(); const sig = await signAfterKill(); return sig.r === first.r && sig.s === first.s; };
  inContainer('cp', '/openbao/plugins/secp256k1', '/openbao/plugins/secp256k1-next');
  ok(await stillSigns(), 'upgrade: with the new binary installed under a new file name, signing goes on');
  await must('PUT', 'sys/plugins/catalog/secret/secp256k1', { token: root, body: { sha256: SHA, command: 'secp256k1-next' } });
  ok(await stillSigns(), 'upgrade: after registering the new file name and hash, signing goes on');
  await must('PUT', 'sys/plugins/reload/backend', { token: root, body: { plugin: 'secp256k1' } });
  await signDigest(digest);
  ok(inContainer('ps').includes('/openbao/plugins/secp256k1-next'), 'upgrade: after the reload the new file is the one running');
  inContainer('rm', '/openbao/plugins/secp256k1');
  ok(await stillSigns(), 'upgrade: with the old file removed, signing goes on');

  // --- seal and unseal --------------------------------------------------------------
  await must('PUT', 'sys/seal', { token: root });
  let sealed = null;
  try { await signDigest(digest); } catch (e) { sealed = e.status; }
  ok(sealed === 503, 'a sealed server refuses to sign (503)');
  await unseal();
  await waitFor('OpenBao to become active again', active);
  let after = null;
  await waitFor('the key to sign again', async () => { after = await signDigest(digest); return true; });
  ok(after.r === first.r && after.s === first.s, 'after unseal the same key signs again');

  // --- restart: the key is on disk, not only in memory -------------------------------
  // Both versions must come back with the same addresses and the same signatures.
  const sameKey = async () => {
    const now = await readKey();
    const [a, b] = [await signDigest(digest, 1), await signDigest(digest, 2)];
    return now.latest_version === 2 && now.versions['1'].address === addr1 && now.versions['2'].address === addr2
      && a.address === addr1 && a.r === sig1.r && a.s === sig1.s && b.address === addr2 && b.r === sig2.r && b.s === sig2.s;
  };
  execFileSync('docker', ['restart', CONTAINER], { encoding: 'utf8' });
  await waitFor('OpenBao to listen after the restart', async () => (await bao('GET', 'sys/seal-status')).json.sealed === true);
  await unseal();
  await waitFor('OpenBao to become active after the restart', active);
  await waitFor('the key to sign after the restart', async () => { await signDigest(digest); return true; });
  ok(await sameKey(), 'after a container restart both versions have the same addresses and give the same signatures');

  // --- raft snapshot: a deleted key comes back ---------------------------------------
  const snapshot = await raw('GET', 'sys/storage/raft/snapshot', { token: root });
  ok(snapshot.status === 200 && snapshot.bytes.length > 0, 'a raft snapshot is taken');
  // Retire version 1 after the snapshot: the restore below must bring it back, as the documents say.
  await must('POST', configPath, { token: root, body: { min_version: 2 } });
  const retiredAfterSnapshot = await bao('POST', signPath, { token: signer, body: { digest, version: 1 } });
  ok(retiredAfterSnapshot.status === 400 && errorsOf(retiredAfterSnapshot).includes('version 1 is retired'), 'version 1, retired after the snapshot, is refused (400)');
  const allowed = (await must('POST', configPath, { token: root, body: { deletion_allowed: true } })).data;
  ok(onlyFields(allowed, ...CONFIG_FIELDS) && allowed.name === NAME && allowed.min_version === 2 && allowed.deletion_allowed === true, 'config returns the name, min_version and deletion_allowed, and nothing else');
  ok((await statusOf('DELETE', `${MOUNT}/keys/${NAME}`, { token: root })) === 204, 'with deletion_allowed set, the key is deleted');
  const gone = await bao('POST', signPath, { token: signer, body: { digest, version: 1 } });
  ok((await statusOf('GET', `${MOUNT}/keys/${NAME}`, { token: root })) === 404 && gone.status === 400 && errorsOf(gone).includes('key does not exist'), 'the deleted key cannot be read or signed with');
  const restored = await raw('POST', 'sys/storage/raft/snapshot-force', { token: root, body: snapshot.bytes });
  ok(restored.status < 300, `the snapshot is restored (${restored.status})`);
  await waitFor('OpenBao to answer after the restore', async () => {
    const status = (await bao('GET', 'sys/seal-status')).json;
    if (status.sealed) await unseal();
    return (await active()) && (await statusOf('GET', `${MOUNT}/keys/${NAME}`, { token: root })) === 200;
  });
  await waitFor('the key to sign after the restore', async () => { await signDigest(digest); return true; });
  ok((await sameKey()) && (await readKey()).deletion_allowed === false, 'after the restore both versions are back, sign the same, and deletion is off again');
  const unretired = await signDigest(digest, 1);
  ok((await readKey()).min_version === 1 && unretired.r === sig1.r && unretired.s === sig1.s, 'after the restore min_version is 1 again and version 1, retired after the snapshot, signs again');

  // --- min_version: retiring a version is for good -----------------------------------
  const retire = (min_version) => bao('POST', configPath, { token: root, body: { min_version } });
  const raised = await retire(2);
  ok(raised.status === 200 && onlyFields(raised.json.data, ...CONFIG_FIELDS) && raised.json.data.min_version === 2, 'min_version is raised to 2');
  const retired = await bao('POST', signPath, { token: signer, body: { digest, version: 1 } });
  ok(retired.status === 400 && errorsOf(retired).includes('version 1 is retired'), 'a version below min_version is refused (400)');
  const live2 = await signDigest(digest, 2);
  ok(live2.r === sig2.r && live2.s === sig2.s && live2.address === addr2, 'version 2 still signs');
  for (const lower of [1, 0]) {
    const r = await retire(lower);
    ok(r.status === 400 && errorsOf(r).includes('min_version can only go up'), `lowering min_version to ${lower} is refused (400)`);
  }
  const stillRetired = await bao('POST', signPath, { token: signer, body: { digest, version: 1 } });
  const finalRead = await readKey();
  ok(stillRetired.status === 400 && finalRead.min_version === 2 && Object.keys(finalRead.versions).join() === '2' && finalRead.versions['2'].address === addr2, 'version 1 stays retired and is no longer shown');

  // --- import: a key wrapped to the mount's wrapping key ------------------------------
  // The published web3.js test key. Wrapped here with OpenSSL (through Node), not with the plugin's library.
  const KNOWN_KEY = Buffer.from('4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318', 'hex');
  const KNOWN_ADDRESS = '0x2c7536e3605d9c16a7a3d7b1898e529396a65c23';
  const IMPORTED = 'evm-imported';
  const wrappingKey = (await must('GET', `${MOUNT}/wrapping_key`, { token: root })).data;
  const wrappingPem = wrappingKey.public_key;
  ok(onlyFields(wrappingKey, 'public_key') && crypto.createPublicKey(wrappingPem).asymmetricKeyDetails.modulusLength === 4096
    && (await must('GET', `${MOUNT}/wrapping_key`, { token: root })).data.public_key === wrappingPem,
  'the wrapping key is an RSA-4096 public key, the same on each read, and nothing else is returned');
  const wrap = (keyBytes, { pem = wrappingPem, oaepHash = 'sha256' } = {}) => {
    const aes = crypto.randomBytes(32);
    const first = crypto.publicEncrypt({ key: pem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash }, aes);
    const kwp = crypto.createCipheriv('id-aes256-wrap-pad', aes, Buffer.from('a65959a6', 'hex'));
    return Buffer.concat([first, kwp.update(keyBytes), kwp.final()]).toString('base64');
  };
  const importPath = (name) => `${MOUNT}/keys/${name}/import`;
  const importKey = (name, ciphertext, token = root) => bao('POST', importPath(name), { token, body: { ciphertext } });

  // Tokens: one that may only import, and one that may create keys but has no import line.
  await must('PUT', 'sys/policies/acl/importer', { token: root, body: { policy: `path "${MOUNT}/wrapping_key" { capabilities = ["read"] }\npath "${MOUNT}/keys/+/import" { capabilities = ["update"] }\n` } });
  await must('PUT', 'sys/policies/acl/creator', { token: root, body: { policy: `path "${MOUNT}/wrapping_key" { capabilities = ["read"] }\npath "${MOUNT}/keys/+" { capabilities = ["create", "update", "read"] }\n` } });
  const tokenFor = async (policy) => (await must('POST', 'auth/token/create', { token: root, body: { policies: [policy], no_default_policy: true } })).auth.client_token;
  const importer = await tokenFor('importer');
  const creator = await tokenFor('creator');
  ok((await importKey(IMPORTED, wrap(KNOWN_KEY), signer)).status === 403 && (await statusOf('GET', `${MOUNT}/wrapping_key`, { token: signer })) === 403,
    'the sign-only token cannot import or read the wrapping key (403)');
  ok((await importKey(IMPORTED, wrap(KNOWN_KEY), creator)).status === 403, 'a token that may create keys cannot import without its own policy line (403)');

  // Refusals. The bao() helper also fails any refusal that holds 32 bytes of hex.
  const order = Buffer.from(CURVE_ORDER.toString(16), 'hex');
  const refusedImport = async (what, ciphertext, reason, secret) => {
    const r = await importKey(IMPORTED, ciphertext, importer);
    ok(r.status === 400 && errorsOf(r).includes(reason) && !(secret && (r.text.includes(secret.toString('base64')) || r.text.toLowerCase().includes(secret.toString('hex')))),
      `import: ${what} is refused (400, "${reason}"), and the refusal does not hold it`);
  };
  for (const [what, keyBytes, reason] of [
    ['a zero key', Buffer.alloc(32), 'zero or not below the curve order'],
    ['the curve order', order, 'zero or not below the curve order'],
    ['a key above the curve order', Buffer.alloc(32, 0xff), 'zero or not below the curve order'],
    ['a 31-byte key', KNOWN_KEY.subarray(1), 'exactly 32 bytes'],
    ['a 33-byte key', Buffer.concat([KNOWN_KEY, Buffer.from([1])]), 'exactly 32 bytes'],
  ]) await refusedImport(what, wrap(keyBytes), reason, keyBytes);
  const otherPair = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
  const hexKey = `0x${KNOWN_KEY.toString('hex')}`;
  await refusedImport('a key as plain hex', hexKey, 'must be base64', KNOWN_KEY);
  await refusedImport('a key as plain base64', KNOWN_KEY.toString('base64'), 'could not be unwrapped', KNOWN_KEY);
  await refusedImport('a key wrapped to another RSA key', wrap(KNOWN_KEY, { pem: otherPair.publicKey.export({ type: 'spki', format: 'pem' }) }), 'could not be unwrapped', KNOWN_KEY);
  await refusedImport('a key wrapped with SHA-1 OAEP', wrap(KNOWN_KEY, { oaepHash: 'sha1' }), 'could not be unwrapped', KNOWN_KEY);
  // Wrong shapes are refused before the plugin's own checks: the text is OpenBao's, and must not quote the value.
  for (const [what, shape] of [['in a list', [hexKey]], ['in an object', { key: hexKey }], ['as a number', 12345]]) {
    const r = await importKey(IMPORTED, shape, importer);
    ok(r.status === 400 && !r.text.toLowerCase().includes(KNOWN_KEY.toString('hex')), `import: a plain key sent ${what} is refused (400), and the refusal does not quote it`);
  }
  const extra = await bao('POST', importPath(IMPORTED), { token: importer, body: { ciphertext: wrap(KNOWN_KEY), exportable: true } });
  ok(extra.status === 400 && errorsOf(extra).includes('unexpected field'), 'import: an extra field is refused (400)');
  const plainCreate = await bao('POST', `${MOUNT}/keys/${IMPORTED}`, { token: root, body: { private_key: hexKey } });
  ok(plainCreate.status === 400 && errorsOf(plainCreate).includes('unexpected field'), 'creating a key with a plain private_key is refused (400)');
  ok((await statusOf('GET', `${MOUNT}/keys/${IMPORTED}`, { token: root })) === 404, 'no refused import left a key behind');

  // The import itself, by the import-only token.
  const importedCiphertext = wrap(KNOWN_KEY);
  const imported = await importKey(IMPORTED, importedCiphertext, importer);
  ok(imported.status === 200 && onlyFields(imported.json.data, 'name', 'version', 'address') && imported.json.data.address === KNOWN_ADDRESS && imported.json.data.version === 1,
    `importing the known key gives ${KNOWN_ADDRESS} as version 1, and nothing else is returned`);
  ok((await statusOf('GET', `${MOUNT}/keys/${IMPORTED}`, { token: importer })) === 403 && (await statusOf('POST', `${MOUNT}/keys/${IMPORTED}/sign`, { token: importer, body: { digest, version: 1 } })) === 403
    && (await statusOf('POST', `${MOUNT}/keys/import-made`, { token: importer })) === 403, 'the import-only token cannot read, sign or create (403)');
  const importedRead = await readKey(IMPORTED);
  ok(importedRead.imported === true && importedRead.versions['1'].imported === true && importedRead.versions['1'].address === KNOWN_ADDRESS, 'reading the imported key shows imported: true');
  const generatedRead = await readKey(NAME);
  ok(generatedRead.imported === false && Object.values(generatedRead.versions).every((version) => version.imported === false), 'a generated key shows imported: false');
  const expected = await signWithKey({ hash: digest, privateKey: hexKey });
  await allowRawDigest(IMPORTED);
  const importedSig = await signDigest(digest, 1, { token: root, name: IMPORTED });
  ok(importedSig.address === KNOWN_ADDRESS && importedSig.r === expected.r && importedSig.s === expected.s, 'the imported key signs exactly as the same key does in viem');

  for (const name of [IMPORTED, NAME]) {
    const again = await importKey(name, wrap(crypto.randomBytes(32)), importer);
    ok(again.status === 400 && errorsOf(again).includes('already exists'), `importing onto the existing name ${name} is refused (400)`);
  }
  ok((await readKey(IMPORTED)).versions['1'].address === KNOWN_ADDRESS && (await readKey(NAME)).versions['2'].address === addr2, 'the refused imports changed neither key');
  // Without a valid ciphertext, the import-only token cannot tell a taken name from a free one.
  const garbage = crypto.randomBytes(552).toString('base64');
  const probes = [];
  for (const name of [IMPORTED, NAME, 'evm-free-name']) probes.push(await importKey(name, garbage, importer));
  ok(probes.every((r) => r.status === 400 && r.text === probes[0].text) && errorsOf(probes[0]).includes('could not be unwrapped'),
    'a garbage ciphertext gets the same refusal for a taken name and a free one');

  const knownAccount = accountFor(KNOWN_ADDRESS, 1);
  // accountFor signs with the sign-only token's key name, so sign for the imported name here.
  const importedAccount = toAccount({
    address: knownAccount.address,
    async signMessage() { throw new Error('not used'); },
    async signTypedData() { throw new Error('not used'); },
    async signTransaction(tx, { serializer = v.serializeTransaction } = {}) {
      return serializer(tx, await signDigest(v.keccak256(serializer(tx)), 1, { token: root, name: IMPORTED }));
    },
  });
  const importedWallet = v.createWalletClient({ account: importedAccount, chain: anvil, transport });
  await test.setBalance({ address: importedAccount.address, value: v.parseEther('5') });
  const importedHash = await importedWallet.sendTransaction({ to: dead, value: v.parseEther('0.1') });
  const importedTx = await pub.getTransaction({ hash: importedHash });
  ok((await pub.waitForTransactionReceipt({ hash: importedHash })).status === 'success' && v.getAddress(importedTx.from) === v.getAddress(KNOWN_ADDRESS), 'Anvil accepts a transfer from the imported key\'s address');

  const rotateWithKey = await bao('POST', `${MOUNT}/keys/${IMPORTED}/rotate`, { token: root, body: { ciphertext: wrap(KNOWN_KEY) } });
  ok(rotateWithKey.status === 400 && errorsOf(rotateWithKey).includes('unexpected field'), 'rotate does not take a key to import (400)');
  const importedRotated = (await must('POST', `${MOUNT}/keys/${IMPORTED}/rotate`, { token: root })).data;
  const afterImportRotate = await readKey(IMPORTED);
  ok(importedRotated.version === 2 && importedRotated.address !== KNOWN_ADDRESS && afterImportRotate.imported === true && afterImportRotate.versions['1'].imported === true && afterImportRotate.versions['2'].imported === false,
    'rotating an imported key generates version 2; the key stays marked imported and version 2 is not');

  // A ciphertext works once: not under a second name, and not after its key is deleted.
  const usedTwice = await importKey('evm-imported-again', importedCiphertext, importer);
  ok(usedTwice.status === 400 && errorsOf(usedTwice).includes('already been imported') && (await statusOf('GET', `${MOUNT}/keys/evm-imported-again`, { token: root })) === 404,
    'the same ciphertext is refused under a second name (400)');
  const usedProbe = [await importKey(IMPORTED, importedCiphertext, importer), await importKey(NAME, importedCiphertext, importer)];
  ok(usedProbe.every((r) => r.status === 400 && r.text === usedTwice.text), 'a used ciphertext gets the same refusal for a taken name and a free one');
  const ONCE = 'evm-imported-once';
  const onceCiphertext = wrap(KNOWN_KEY);
  ok((await importKey(ONCE, onceCiphertext, importer)).status === 200, 'the key wrapped again is a new ciphertext and imports under another name');
  await must('POST', `${MOUNT}/keys/${ONCE}/config`, { token: root, body: { deletion_allowed: true } });
  ok((await statusOf('DELETE', `${MOUNT}/keys/${ONCE}`, { token: root })) === 204, 'that imported key is deleted');
  const afterDelete = [await importKey(ONCE, onceCiphertext, importer), await importKey('evm-imported-back', onceCiphertext, importer)];
  ok(afterDelete.every((r) => r.status === 400 && errorsOf(r).includes('already been imported')) && (await statusOf('GET', `${MOUNT}/keys/${ONCE}`, { token: root })) === 404,
    'its ciphertext cannot bring the deleted key back, under the old name or a new one (400)');

  // Nowhere on disk or in a log may the imported key be readable: hex, base64 or raw bytes.
  const holdsKnownKey = (buffer) => [KNOWN_KEY, Buffer.from(KNOWN_KEY.toString('hex')), Buffer.from(KNOWN_KEY.toString('hex').toUpperCase()), Buffer.from(KNOWN_KEY.toString('base64'))].some((needle) => buffer.includes(needle));
  const big = { maxBuffer: 1024 * 1024 * 1024 };
  const auditAfter = execFileSync('docker', ['exec', CONTAINER, 'cat', '/openbao/logs/audit.log'], big);
  ok(auditAfter.includes(importPath(IMPORTED)) && !holdsKnownKey(auditAfter) && !auditAfter.includes(importedCiphertext), 'the audit log records the import by path and holds neither the key nor the ciphertext');
  const logs = spawnSync('docker', ['logs', CONTAINER], big);
  const serverLog = Buffer.concat([logs.stdout, logs.stderr]);
  ok(logs.status === 0 && serverLog.includes('secp256k1') && !holdsKnownKey(serverLog) && !serverLog.includes(importedCiphertext), 'the server log holds neither the key nor the ciphertext');
  const raftFiles = execFileSync('docker', ['exec', CONTAINER, 'tar', '-cf', '-', '/openbao/file'], big);
  ok(raftFiles.length > 100000 && !holdsKnownKey(raftFiles), 'the raft files do not hold the key in clear');
  const importSnapshot = await raw('GET', 'sys/storage/raft/snapshot', { token: root });
  const unpacked = zlib.gunzipSync(importSnapshot.bytes);
  ok(importSnapshot.status === 200 && unpacked.length > 10000 && !holdsKnownKey(importSnapshot.bytes) && !holdsKnownKey(unpacked), 'a raft snapshot, unpacked, does not hold the key in clear');

  // --- export: off by default, a one-way switch, its own policy line ------------------
  const EXPORTED = 'evm-exportable';
  const exportPath = (name, version) => `${MOUNT}/export/${name}/${version}`;
  const exportedConfig = `${MOUNT}/keys/${EXPORTED}/config`;
  const made = (await must('POST', `${MOUNT}/keys/${EXPORTED}`, { token: root })).data;
  await must('PUT', 'sys/policies/acl/exporter', { token: root, body: { policy: `path "${MOUNT}/export/${EXPORTED}/*" { capabilities = ["read"] }\n` } });
  const exporter = await tokenFor('exporter');
  const notExportable = async (name, token) => { const r = await bao('GET', exportPath(name, 1), { token }); return r.status === 400 && errorsOf(r).includes('not exportable'); };
  ok((await notExportable(EXPORTED, root)) && (await notExportable(EXPORTED, exporter)) && (await notExportable(IMPORTED, root)) && (await readKey(EXPORTED)).exportable === false,
    'export of a default key and of an imported key is refused (400), also for the root token');
  ok((await statusOf('GET', exportPath(NAME, 2), { token: signer })) === 403 && (await statusOf('GET', exportPath(EXPORTED, 1), { token: signer })) === 403
    && (await statusOf('POST', `${MOUNT}/keys/${NAME}/config`, { token: signer, body: { exportable: true } })) === 403 && (await readKey(NAME)).exportable === false,
  'the sign-only token cannot export and cannot turn exportable on (403)');
  ok((await statusOf('POST', exportedConfig, { token: exporter, body: { exportable: true } })) === 403 && (await notExportable(EXPORTED, root)), 'the export-only token cannot turn exportable on (403)');

  const flagged = (await must('POST', exportedConfig, { token: root, body: { exportable: true } })).data;
  ok(onlyFields(flagged, ...CONFIG_FIELDS) && flagged.exportable === true && (await readKey(EXPORTED)).exportable === true, 'exportable is turned on through config, and read shows it');
  const exportedOne = await bao('GET', exportPath(EXPORTED, 1), { token: exporter });
  const exportedKey = exportedOne.status === 200 ? exportedOne.json.data.private_key : '';
  const localAccount = privateKeyToAccount(exportedKey);
  ok(onlyFields(exportedOne.json.data, 'name', 'version', 'address', 'private_key') && /^0x[0-9a-f]{64}$/.test(exportedKey) && exportedOne.json.data.address === made.address
    && exportedOne.json.data.version === 1 && v.getAddress(localAccount.address) === v.getAddress(made.address),
  'the export-only token exports version 1: exactly {name, version, address, private_key}, and the key gives the version\'s address');
  await allowRawDigest(EXPORTED);
  const pluginSig = await signDigest(digest, 1, { token: root, name: EXPORTED });
  const localSig = await signWithKey({ hash: digest, privateKey: exportedKey });
  ok(pluginSig.r === localSig.r && pluginSig.s === localSig.s, 'the exported key signs exactly as the plugin does with that version');
  await test.setBalance({ address: localAccount.address, value: v.parseEther('5') });
  const localHash = await v.createWalletClient({ account: localAccount, chain: anvil, transport }).sendTransaction({ to: dead, value: v.parseEther('0.1') });
  const localTx = await pub.getTransaction({ hash: localHash });
  ok((await pub.waitForTransactionReceipt({ hash: localHash })).status === 'success' && v.getAddress(localTx.from) === v.getAddress(made.address), 'Anvil accepts a transfer signed locally with the exported key, from the version\'s address');

  for (const off of [false, 'false']) {
    const r = await bao('POST', exportedConfig, { token: root, body: { exportable: off, deletion_allowed: true } });
    ok(r.status === 400 && errorsOf(r).includes('cannot be turned off'), `setting exportable back to ${JSON.stringify(off)} is refused (400)`);
  }
  const stillOn = await readKey(EXPORTED);
  ok(stillOn.exportable === true && stillOn.deletion_allowed === false && (await statusOf('GET', exportPath(EXPORTED, 1), { token: exporter })) === 200, 'the flag still reads true, the refused request changed nothing, and the key still exports');
  for (const spelling of ['01', '000000001']) {
    const r = await bao('GET', exportPath(EXPORTED, spelling), { token: exporter });
    ok(r.status === 400 && errorsOf(r).includes('no leading zero') && !JSON.stringify(r.json).includes(exportedKey.slice(2)), `export of version 1 spelled ${spelling} is refused (400)`);
  }
  const exporterMayNot = [
    ['sign', 'POST', `${MOUNT}/keys/${EXPORTED}/sign`, { digest, version: 1 }], ['rotate', 'POST', `${MOUNT}/keys/${EXPORTED}/rotate`, undefined],
    ['config', 'POST', exportedConfig, { deletion_allowed: true }], ['read', 'GET', `${MOUNT}/keys/${EXPORTED}`, undefined],
    ['delete', 'DELETE', `${MOUNT}/keys/${EXPORTED}`, undefined], ['list', 'LIST', `${MOUNT}/keys`, undefined],
    ['export another key', 'GET', exportPath(NAME, 2), undefined], ['import', 'POST', importPath('evm-by-exporter'), { ciphertext: wrap(KNOWN_KEY) }],
  ];
  for (const [what, method, target, body] of exporterMayNot) ok((await statusOf(method, target, { token: exporter, body })) === 403, `the export-only token cannot ${what} (403)`);

  const exportedTwo = (await must('POST', `${MOUNT}/keys/${EXPORTED}/rotate`, { token: root })).data;
  await must('POST', exportedConfig, { token: root, body: { min_version: 2 } });
  const retiredExport = await bao('GET', exportPath(EXPORTED, 1), { token: exporter });
  const secondExport = await bao('GET', exportPath(EXPORTED, 2), { token: exporter });
  ok(retiredExport.status === 400 && errorsOf(retiredExport).includes('is retired'), 'export of a retired version is refused (400)');
  ok(secondExport.status === 200 && secondExport.json.data.address === exportedTwo.address && secondExport.json.data.private_key !== exportedKey
    && v.getAddress(privateKeyToAccount(secondExport.json.data.private_key).address) === v.getAddress(exportedTwo.address) && (await readKey(EXPORTED)).exportable === true,
  'after a rotation the key is still exportable, and version 2 exports its own key');
  for (const [what, version, reason] of [['a version that does not exist', 3, 'does not exist'], ['version 0', 0, 'whole number'], ['a version of "1.0"', '1.0', 'whole number']]) {
    const r = await bao('GET', exportPath(EXPORTED, version), { token: exporter });
    ok(r.status === 400 && errorsOf(r).includes(reason), `export of ${what} is refused (400)`);
  }
  const atCreation = (await must('POST', `${MOUNT}/keys/evm-exportable-new`, { token: root, body: { exportable: true } })).data;
  const atCreationExport = await bao('GET', exportPath('evm-exportable-new', 1), { token: root });
  ok(onlyFields(atCreation, 'name', 'version', 'address') && atCreationExport.status === 200 && atCreationExport.json.data.address === atCreation.address, 'a key made with exportable: true exports');
  ok(await notExportable(NAME, root), 'the signing key, never made exportable, still refuses export');

  // The recommended ceremony policy: everything but the exportable flag.
  const CEREMONY = 'evm-ceremony';
  await must('PUT', 'sys/policies/acl/ceremony', { token: root, body: { policy:
    `path "${MOUNT}/keys/${CEREMONY}" { capabilities = ["create", "read"] denied_parameters = { "exportable" = [] } }\n`
    + `path "${MOUNT}/keys/${CEREMONY}/config" { capabilities = ["update"] denied_parameters = { "exportable" = [] } }\n` } });
  const ceremony = await tokenFor('ceremony');
  const ceremonyConfig = `${MOUNT}/keys/${CEREMONY}/config`;
  ok((await statusOf('POST', `${MOUNT}/keys/${CEREMONY}`, { token: ceremony, body: { exportable: true } })) === 403 && (await statusOf('GET', `${MOUNT}/keys/${CEREMONY}`, { token: root })) === 404,
    'the ceremony token cannot make a key with exportable (403), and no key is made');
  ok((await statusOf('POST', `${MOUNT}/keys/${CEREMONY}`, { token: ceremony })) === 200 && (await statusOf('POST', ceremonyConfig, { token: ceremony, body: { deletion_allowed: true } })) === 200,
    'the ceremony token makes a plain key and changes its other settings');
  ok((await statusOf('POST', ceremonyConfig, { token: ceremony, body: { exportable: true } })) === 403 && (await statusOf('POST', ceremonyConfig, { token: ceremony, body: { exportable: false } })) === 403
    && (await notExportable(CEREMONY, root)), 'the ceremony token cannot send exportable to config (403), and the key stays not exportable');
  // Turning export on is its own policy, on its own token; added to the ceremony policy, the denial still wins.
  await must('PUT', 'sys/policies/acl/export-on', { token: root, body: { policy: `path "${MOUNT}/keys/${CEREMONY}/config" { capabilities = ["update"] allowed_parameters = { "exportable" = [] } }\n` } });
  const ceremonyAndOn = (await must('POST', 'auth/token/create', { token: root, body: { policies: ['ceremony', 'export-on'], no_default_policy: true } })).auth.client_token;
  ok((await statusOf('POST', ceremonyConfig, { token: ceremonyAndOn, body: { exportable: true } })) === 403 && (await notExportable(CEREMONY, root)), 'a token with the ceremony policy and the export-on policy still cannot turn exportable on (403)');
  const exportOn = await tokenFor('export-on');
  ok((await statusOf('POST', ceremonyConfig, { token: exportOn, body: { allow_raw_digest: true } })) === 403 && (await statusOf('POST', ceremonyConfig, { token: exportOn, body: { exportable: true, max_gas: 1 } })) === 403
    && (await statusOf('POST', ceremonyConfig, { token: exportOn, body: { allowed_to: [], allowed_selectors: {} } })) === 403 && (await notExportable(CEREMONY, root)),
  'the export-on token cannot change the signing rules or turn bare-digest signing on (403)');
  ok((await statusOf('POST', ceremonyConfig, { token: exportOn, body: { exportable: true } })) === 200 && (await readKey(CEREMONY)).exportable === true
    && (await statusOf('GET', exportPath(CEREMONY, 1), { token: exportOn })) === 403, 'the export-on token turns exportable on, and cannot export (403)');

  // The exported keys may be in no log; the flag change and each export must be in the audit log.
  const exportedKeys = [exportedKey, secondExport.json.data.private_key, atCreationExport.json.data.private_key].map((hex) => Buffer.from(hex.slice(2), 'hex'));
  const holdsExported = (buffer) => exportedKeys.some((key) => [key, Buffer.from(key.toString('hex')), Buffer.from(key.toString('hex').toUpperCase()), Buffer.from(key.toString('base64'))].some((needle) => buffer.includes(needle)));
  const auditExport = execFileSync('docker', ['exec', CONTAINER, 'cat', '/openbao/logs/audit.log'], big);
  const exportLogs = spawnSync('docker', ['logs', CONTAINER], big);
  ok(!holdsExported(auditExport) && exportLogs.status === 0 && !holdsExported(Buffer.concat([exportLogs.stdout, exportLogs.stderr])), 'no exported key is in the audit log or the server log');
  const entries = auditExport.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).filter((entry) => entry.type === 'response' && entry.request);
  const answered = (target, policy) => entries.filter((entry) => entry.request.path === target && !entry.error && entry.auth && (entry.auth.policies || []).includes(policy));
  const flagEntries = answered(exportedConfig, 'root').filter((entry) => entry.request.data && 'exportable' in entry.request.data && entry.response.data.exportable === true);
  ok(flagEntries.length === 1, 'the audit log has one entry for the flag change, with the caller\'s policy');
  const exportEntries = answered(exportPath(EXPORTED, 1), 'exporter');
  ok(exportEntries.length === 2 && answered(exportPath(EXPORTED, 2), 'exporter').length === 1 && exportEntries.every((entry) => String(entry.response.data.private_key).startsWith('hmac-sha256:')),
    'the audit log has one entry for each export, with the caller\'s policy, and the key only as an HMAC');

  // --- sign-tx: a key signs only what its rules allow ----------------------------------
  const RULED = 'evm-ruled';
  const ruledPath = `${MOUNT}/keys/${RULED}`;
  const ruled = (await must('POST', ruledPath, { token: root })).data;
  await must('PUT', 'sys/policies/acl/tx-signer', { token: root, body: { policy: `path "${ruledPath}/sign-tx" { capabilities = ["update"] }\npath "${ruledPath}" { capabilities = ["read"] }\n` } });
  const txSigner = await tokenFor('tx-signer');
  const contract = v.getAddress(deployed.contractAddress);
  const SELECTOR = '0xa9059cbb';
  const CAPS = { value: v.parseEther('1'), fee: v.parseGwei('100'), gas: 500000n };
  const signTx = (transaction, { token = txSigner, version = 1, name = RULED } = {}) => bao('POST', `${MOUNT}/keys/${name}/sign-tx`, { token, body: { transaction, version } });
  const fees = await pub.estimateFeesPerGas();
  const base = { type: 'eip1559', chainId: anvil.id, nonce: 0, maxPriorityFeePerGas: fees.maxPriorityFeePerGas, maxFeePerGas: fees.maxFeePerGas, gas: 100000n, to: dead, value: v.parseEther('0.1') };
  const refusedTx = async (transaction, reason, opts) => { const r = await signTx(transaction, opts); return r.status === 400 && errorsOf(r).includes(reason); };

  ok(await refusedTx(v.serializeTransaction(base), 'chain_ids is not set'), 'a key with no rules refuses every sign-tx (400)');
  const rules = { chain_ids: [anvil.id], allowed_to: [dead, contract], allowed_selectors: { [contract]: [SELECTOR], [dead]: ['*'] }, max_value_wei: CAPS.value.toString(), max_fee_per_gas_wei: CAPS.fee.toString(), max_gas: Number(CAPS.gas) };
  ok((await statusOf('POST', `${ruledPath}/config`, { token: txSigner, body: rules })) === 403 && (await statusOf('POST', `${ruledPath}/config`, { token: txSigner, body: { allow_raw_digest: true } })) === 403
    && (await statusOf('GET', `${ruledPath}/config`, { token: txSigner })) === 403 && (await refusedTx(v.serializeTransaction(base), 'chain_ids is not set')),
  'the sign-tx token cannot set or read the rules (403), and they stay not set');
  const setRules = (await must('POST', `${ruledPath}/config`, { token: root, body: rules })).data;
  const readRules = (await must('GET', `${ruledPath}/config`, { token: root })).data;
  ok(onlyFields(setRules, ...CONFIG_FIELDS) && JSON.stringify(setRules) === JSON.stringify(readRules) && JSON.stringify(readRules.chain_ids) === JSON.stringify([String(anvil.id)])
    && JSON.stringify(readRules.allowed_to) === JSON.stringify([dead.toLowerCase(), contract.toLowerCase()]) && JSON.stringify(readRules.allowed_selectors[contract.toLowerCase()]) === JSON.stringify([SELECTOR]) && JSON.stringify(readRules.allowed_selectors[dead.toLowerCase()]) === JSON.stringify(['*']) && Object.keys(readRules.allowed_selectors).length === 2
    && readRules.max_value_wei === CAPS.value.toString() && readRules.max_fee_per_gas_wei === CAPS.fee.toString() && readRules.max_gas === CAPS.gas.toString() && readRules.allow_raw_digest === false,
  'the rules are set through config, and reading the config shows them');
  ok((await readKey(RULED, txSigner)).versions['1'].address === ruled.address, 'the sign-tx token reads its key, and the answer does not hold the rules');
  ok((await statusOf('POST', `${ruledPath}/sign`, { token: txSigner, body: { digest, version: 1 } })) === 403, 'the sign-tx token cannot use the digest path (403)');
  const rawRefused = await bao('POST', `${ruledPath}/sign`, { token: root, body: { digest, version: 1 } });
  ok(rawRefused.status === 400 && errorsOf(rawRefused).includes('allow_raw_digest is off'), 'with allow_raw_digest off the digest path is refused for the key, also for the root token (400)');
  ok((await statusOf('POST', `${MOUNT}/keys/${NAME}/sign-tx`, { token: txSigner, body: { transaction: v.serializeTransaction(base), version: 2 } })) === 403, 'the sign-tx token cannot sign with another key (403)');

  // A viem account that hands the unsigned transaction to sign-tx and checks who signed.
  const ruledAccount = toAccount({
    address: v.getAddress(ruled.address),
    async signMessage() { throw new Error('not supported'); },
    async signTypedData() { throw new Error('not supported'); },
    async signTransaction(tx, { serializer = v.serializeTransaction } = {}) {
      const unsigned = serializer(tx);
      const r = await signTx(unsigned);
      if (r.status !== 200) throw new Error(`sign-tx: ${r.status} ${r.text}`);
      if (!onlyFields(r.json.data, 'r', 's', 'y_parity', 'version', 'address')) throw new Error(`FAILED: sign-tx returned unexpected fields: ${Object.keys(r.json.data)}`);
      const signature = { r: r.json.data.r, s: r.json.data.s, yParity: r.json.data.y_parity };
      if ((await recovers(v.keccak256(unsigned), signature)) !== ruled.address) throw new Error('FAILED: the sign-tx signature does not recover to the key');
      return serializer(tx, signature);
    },
  });
  const ruledWallet = v.createWalletClient({ account: ruledAccount, chain: anvil, transport });
  await test.setBalance({ address: ruledAccount.address, value: v.parseEther('5') });
  const deadBefore = await pub.getBalance({ address: dead });
  const allowedHash = await ruledWallet.sendTransaction({ to: dead, value: v.parseEther('0.1'), type: 'eip1559' });
  const allowedSent = await pub.getTransaction({ hash: allowedHash });
  ok((await pub.waitForTransactionReceipt({ hash: allowedHash })).status === 'success' && v.getAddress(allowedSent.from) === ruledAccount.address && (await pub.getBalance({ address: dead })) - deadBefore === v.parseEther('0.1'),
    'Anvil accepts an allowed transfer signed through sign-tx, from the key\'s address');
  const callHash = await ruledWallet.sendTransaction({ to: contract, data: `${SELECTOR}${'00'.repeat(64)}`, type: 'eip1559' });
  ok((await pub.waitForTransactionReceipt({ hash: callHash })).status === 'success', 'Anvil accepts an allowed contract call signed through sign-tx');

  const unsignedBytes = v.hexToBytes(v.serializeTransaction(base));
  const refusals = [
    ['the wrong chain', v.serializeTransaction({ ...base, chainId: 1 }), 'chain_ids:'],
    ['a destination not on the list', v.serializeTransaction({ ...base, to: addr1 }), 'allowed_to:'],
    ['a selector not on the list', v.serializeTransaction({ ...base, to: contract, value: 0n, data: '0x095ea7b3' }), 'allowed_selectors:'],
    ['a value over the cap', v.serializeTransaction({ ...base, value: CAPS.value + 1n }), 'max_value_wei:'],
    ['a fee over the cap', v.serializeTransaction({ ...base, maxFeePerGas: CAPS.fee + 1n }), 'max_fee_per_gas_wei:'],
    ['a gas limit over the cap', v.serializeTransaction({ ...base, gas: CAPS.gas + 1n }), 'max_gas:'],
    ['a contract deploy', v.serializeTransaction({ ...base, to: undefined, data: '0x600a600c600039600a6000f3602a60005260206000f3' }), 'contract deploy:'],
    ['a legacy transaction', v.serializeTransaction({ type: 'legacy', chainId: anvil.id, nonce: 0, gasPrice: fees.maxFeePerGas, gas: 100000n, to: dead, value: 1n }), 'a legacy transaction is refused'],
    ['an EIP-2930 transaction', v.serializeTransaction({ type: 'eip2930', chainId: anvil.id, nonce: 0, gasPrice: fees.maxFeePerGas, gas: 100000n, to: dead, value: 1n }), 'an EIP-2930 transaction is refused'],
    ['a transaction with an access list', v.serializeTransaction({ ...base, accessList: [{ address: dead, storageKeys: [] }] }), 'access list:'],
    ['trailing bytes', `${v.serializeTransaction(base)}00`, 'trailing bytes'],
    // The nonce 0 written as the byte 0x00, where the one canonical form is 0x80.
    ['a non-canonical encoding', v.serializeTransaction(base).replace(v.toHex(anvil.id).slice(2) + '80', v.toHex(anvil.id).slice(2) + '00'), 'not canonical'],
    ['a transaction over 128 KB', v.serializeTransaction({ ...base, data: `0x${'ab'.repeat(128 * 1024)}` }), 'transaction size:'],
    ['a transaction that is already signed', v.serializeTransaction(base, { r: `0x${'11'.repeat(32)}`, s: `0x${'22'.repeat(32)}`, yParity: 1 }), '9 fields'],
  ];
  for (const [what, transaction, reason] of refusals) {
    const r = await signTx(transaction);
    if (transaction === v.serializeTransaction(base)) throw new Error(`FAILED: the case for ${what} did not change the transaction`);
    ok(r.status === 400 && errorsOf(r).includes(reason) && !r.text.includes(transaction.slice(2, 60)), `sign-tx of ${what} is refused (400, '${reason}')`);
  }
  ok(unsignedBytes[0] === 2 && (await signTx(v.serializeTransaction(base))).status === 200, 'the transaction those cases were made from signs');

  const twoChains = await bao('POST', `${ruledPath}/config`, { token: root, body: { chain_ids: [1, anvil.id] } });
  ok(twoChains.status === 400 && errorsOf(twoChains).includes('takes one chain id') && (await refusedTx(v.serializeTransaction({ ...base, chainId: 1 }), 'chain_ids:')),
    'a second chain id is refused (400): a key signs for one chain');

  // No config request can drop one destination's selector limit by naming only the other.
  const otherCall = v.serializeTransaction({ ...base, to: contract, value: 0n, data: '0x095ea7b3' });
  const dropOne = await bao('POST', `${ruledPath}/config`, { token: root, body: { allowed_selectors: { [dead]: ['*'] } } });
  const dropAll = await bao('POST', `${ruledPath}/config`, { token: root, body: { allowed_selectors: {} } });
  ok(dropOne.status === 400 && dropAll.status === 400 && errorsOf(dropOne).includes('an entry for every address') && errorsOf(dropAll).includes('an entry for every address')
    && (await refusedTx(otherCall, 'allowed_selectors:')) && (await refusedTx(v.serializeTransaction({ ...base, to: contract, value: 0n }), 'allowed_selectors:'))
    && JSON.stringify((await must('GET', `${ruledPath}/config`, { token: root })).data) === JSON.stringify(readRules),
  'a selector list that leaves a destination out, or an empty one, is refused (400), and the destination stays limited');

  // The same address in two letter cases cannot merge "*" into the destination's list.
  const twice = await bao('POST', `${ruledPath}/config`, { token: root, body: { allowed_selectors: { [contract.toLowerCase()]: [SELECTOR], [`0x${contract.slice(2).toUpperCase()}`]: ['*'], [dead]: ['*'] } } });
  ok(twice.status === 400 && errorsOf(twice).includes('each address given once') && (await refusedTx(otherCall, 'allowed_selectors:'))
    && JSON.stringify((await must('GET', `${ruledPath}/config`, { token: root })).data) === JSON.stringify(readRules),
  'an address given twice in two letter cases is refused (400), and the destination stays limited');

  // 200 random transactions inside the rules: the signature recovers to the key over viem's hash of the same bytes.
  const pick = (n) => crypto.randomInt(0, n);
  const below = (cap) => (BigInt(`0x${crypto.randomBytes(16).toString('hex')}`) % (cap + 1n));
  let agreed = 0;
  for (let i = 0; i < 200; i++) {
    const toContract = pick(2) === 1;
    const maxFeePerGas = below(CAPS.fee);
    const tx = {
      type: 'eip1559', chainId: anvil.id, nonce: pick(2) ? pick(1000000) : 0, maxFeePerGas, maxPriorityFeePerGas: below(maxFeePerGas), gas: below(CAPS.gas),
      to: toContract ? contract : dead, value: pick(4) ? below(CAPS.value) : 0n,
      data: toContract ? `${SELECTOR}${crypto.randomBytes(pick(400)).toString('hex')}` : `0x${crypto.randomBytes(pick(3) ? pick(400) : 0).toString('hex')}`,
    };
    const unsigned = v.serializeTransaction(tx);
    const r = await signTx(unsigned);
    if (r.status !== 200) throw new Error(`FAILED: random transaction ${i} was refused: ${r.text} ${unsigned}`);
    const signature = { r: r.json.data.r, s: r.json.data.s, yParity: r.json.data.y_parity };
    const parsed = v.parseTransaction(v.serializeTransaction(tx, signature));
    if ((await recovers(v.keccak256(unsigned), signature)) === ruled.address && BigInt(signature.s) <= CURVE_ORDER / 2n && parsed.to.toLowerCase() === tx.to.toLowerCase() && (parsed.value ?? 0n) === tx.value) agreed++;
    else throw new Error(`FAILED: random transaction ${i} does not agree: ${unsigned}`);
  }
  ok(agreed === 200, '200 random allowed transactions built with viem: each signature recovers to the key over viem\'s hash of the same bytes');

  // After a rotation the rules still hold, and each version signs for its own address.
  const ruledTwo = (await must('POST', `${ruledPath}/rotate`, { token: root })).data;
  const byTwo = await signTx(v.serializeTransaction(base), { version: 2 });
  ok(byTwo.status === 200 && byTwo.json.data.address === ruledTwo.address && (await recovers(v.keccak256(v.serializeTransaction(base)), { r: byTwo.json.data.r, s: byTwo.json.data.s, yParity: byTwo.json.data.y_parity })) === ruledTwo.address
    && (await refusedTx(v.serializeTransaction({ ...base, chainId: 1 }), 'chain_ids:', { version: 2 })), 'after a rotation version 2 signs for its own address, under the same rules');

  // A refusal is in the audit log as an entry with an error; the reason itself is there only as an HMAC.
  const auditTx = execFileSync('docker', ['exec', CONTAINER, 'cat', '/openbao/logs/audit.log'], big).toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line))
    .filter((entry) => entry.type === 'response' && entry.request && entry.request.path === `${ruledPath}/sign-tx`);
  const auditRefused = auditTx.filter((entry) => entry.error && (entry.auth.policies || []).includes('tx-signer'));
  ok(auditRefused.length >= refusals.length && auditRefused.every((entry) => String(entry.response.data.error).startsWith('hmac-sha256:') && String(entry.request.data.transaction).startsWith('hmac-sha256:'))
    && auditTx.filter((entry) => !entry.error).length >= 200,
  'the audit log has each sign-tx by key path, and each refusal as an entry with an error and the caller\'s policy');

  // "make up": leave what a person needs to try the running stack by hand.
  if (process.env.KEEP_STACK) {
    const dir = path.join(__dirname, '.stack');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const env = { BAO_ADDR: BAO, ANVIL_RPC: RPC, ROOT_TOKEN: root, UNSEAL_KEY: unsealKey, SIGNER_TOKEN: signer, KEY_NAME: NAME, KEY_VERSION: 2, KEY_ADDRESS: addr2, BAO_CONTAINER: CONTAINER };
    fs.writeFileSync(path.join(dir, 'stack.env'), Object.entries(env).map(([k, val]) => `${k}='${val}'\n`).join(''), { mode: 0o600 });
  }

  console.log(`\n${passed} checks passed`);
})().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
