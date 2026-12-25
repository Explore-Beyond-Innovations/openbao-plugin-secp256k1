// Live checks against a real OpenBao and Anvil. Started by run.sh; exits non-zero on the first failure.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const v = require('viem');
const { toAccount } = require('viem/accounts');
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
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  return { status: res.status, json, text };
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

  // --- keys and a sign-only token ---------------------------------------------------
  const key = (await must('POST', `${MOUNT}/keys`, { token: root })).data;
  ok(onlyFields(key, 'address'), 'creating a key returns the address and nothing else');
  const other = (await must('POST', `${MOUNT}/keys`, { token: root })).data;
  const addr = key.address;
  const read = (await must('GET', `${MOUNT}/keys/${addr}`, { token: root })).data;
  ok(v.getAddress(`0x${v.keccak256(`0x${read.publicKey}`).slice(-40)}`) === v.getAddress(addr), 'the address is derived from the public key');
  ok(onlyFields(read, 'address', 'publicKey'), 'reading a key returns the address and public key and nothing else');
  const listed = (await must('LIST', `${MOUNT}/keys`, { token: root })).data;
  ok(onlyFields(listed, 'keys') && JSON.stringify([...listed.keys].sort()) === JSON.stringify([addr, other.address].sort()), 'listing returns the key addresses and nothing else');

  const policy = `path "${MOUNT}/keys/${addr}/sign" { capabilities = ["update"] }\npath "${MOUNT}/keys/${addr}" { capabilities = ["read"] }\n`;
  await must('PUT', 'sys/policies/acl/signer', { token: root, body: { policy } });
  const signer = (await must('POST', 'auth/token/create', { token: root, body: { policies: ['signer'], no_default_policy: true } })).auth.client_token;

  async function signDigest(digest, token = signer, address = addr) {
    const r = await bao('POST', `${MOUNT}/keys/${address}/sign`, { token, body: { digest } });
    if (r.status !== 200) throw Object.assign(new Error(`sign: ${r.status} ${r.text}`), { status: r.status });
    if (!onlyFields(r.json.data, 'signature')) throw new Error(`sign returned unexpected fields: ${Object.keys(r.json.data)}`);
    const s = r.json.data.signature;
    const yParity = parseInt(s.slice(130), 16);
    return { r: `0x${s.slice(2, 66)}`, s: `0x${s.slice(66, 130)}`, yParity, v: 27n + BigInt(yParity) };
  }
  const statusOf = async (method, path, opts) => (await bao(method, path, opts)).status;

  ok((await signDigest(randomDigest())).r.length === 66, 'the sign-only token signs with its key, and signing returns the signature and nothing else');
  ok((await statusOf('GET', `${MOUNT}/keys/${addr}`, { token: signer })) === 200, 'the sign-only token reads its key');
  const digest = randomDigest();
  ok((await statusOf('POST', `${MOUNT}/keys/${other.address}/sign`, { token: signer, body: { digest } })) === 403, 'sign-only token: another key is refused (403)');
  ok((await statusOf('LIST', `${MOUNT}/keys`, { token: signer })) === 403, 'sign-only token: list is refused (403)');
  ok((await statusOf('POST', `${MOUNT}/keys`, { token: signer })) === 403, 'sign-only token: create is refused (403)');
  ok((await statusOf('DELETE', `${MOUNT}/keys/${addr}`, { token: signer })) === 403, 'sign-only token: delete is refused (403)');
  ok((await statusOf('GET', 'sys/mounts', { token: signer })) === 403, 'sign-only token: system paths are refused (403)');

  // --- bad input --------------------------------------------------------------------
  const signPath = `${MOUNT}/keys/${addr}/sign`;
  const bad = [
    ['an import attempt', 'POST', `${MOUNT}/keys`, { privateKey: '11'.repeat(32) }, 'importing a key is not supported'],
    ['a 31-byte digest', 'POST', signPath, { digest: `0x${'ab'.repeat(31)}` }, 'digest must be 32 bytes'],
    ['a 33-byte digest', 'POST', signPath, { digest: `0x${'ab'.repeat(33)}` }, 'digest must be 32 bytes'],
    ['a digest without 0x', 'POST', signPath, { digest: 'ab'.repeat(32) }, 'digest must be 32 bytes'],
    ['an extra field', 'POST', signPath, { digest, chainId: '1' }, 'unexpected field'],
    ['an upper-case address', 'POST', `${MOUNT}/keys/0x${addr.slice(2).toUpperCase()}/sign`, { digest }, 'address must be a lower-case'],
    ['an unknown address', 'POST', `${MOUNT}/keys/0x${'0'.repeat(40)}/sign`, { digest }, 'key does not exist'],
  ];
  // The reason is checked too: a row must not pass because of some other refusal.
  for (const [what, method, path, body, reason] of bad) {
    const r = await bao(method, path, { token: root, body });
    ok(r.status === 400 && r.text.includes(reason), `${what} is refused (400, "${reason}")`);
  }
  ok(!(await bao('POST', `${MOUNT}/keys`, { token: root, body: { privateKey: '11'.repeat(32) } })).text.includes('11'.repeat(32)), 'a refused import does not echo the key');
  for (const path of [`export/accounts/${addr}`, `export/${addr}`, `accounts/${addr}/sign`]) {
    ok((await statusOf('GET', `${MOUNT}/${path}`, { token: root })) === 404, `${path} does not exist (404)`);
  }

  // --- transactions on Anvil, through viem ------------------------------------------
  const account = toAccount({
    address: v.getAddress(addr),
    async signMessage({ message }) { return v.serializeSignature(await signDigest(v.hashMessage(message))); },
    async signTransaction(tx, { serializer = v.serializeTransaction } = {}) {
      return serializer(tx, await signDigest(v.keccak256(serializer(tx))));
    },
    async signTypedData(td) { return v.serializeSignature(await signDigest(v.hashTypedData(td))); },
  });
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
    ok(receipt.status === 'success' && v.getAddress(tx.from) === account.address && tx.type === type, `Anvil accepts a ${type} transfer from the key's address`);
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

  // --- signatures -------------------------------------------------------------------
  const digests = Array.from({ length: 100 }, randomDigest);
  digests.push(`0x${'00'.repeat(32)}`, `0x${'ff'.repeat(32)}`, `0x${CURVE_ORDER.toString(16)}`);
  let wrongSigner = 0;
  let highS = 0;
  for (const d of digests) {
    const sig = await signDigest(d);
    if (BigInt(sig.s) > CURVE_ORDER / 2n) highS++;
    if ((await v.recoverAddress({ hash: d, signature: sig })) !== account.address) wrongSigner++;
  }
  ok(wrongSigner === 0, `${digests.length} digests all recover to the key's address`);
  ok(highS === 0, 'no signature has a high S value');
  const [first, second] = [await signDigest(digest), await signDigest(digest)];
  ok(first.r === second.r && first.s === second.s, 'the same digest gives the same signature (RFC 6979)');
  const parallel = await Promise.all(Array.from({ length: 50 }, async () => {
    const d = randomDigest();
    return v.recoverAddress({ hash: d, signature: await signDigest(d) });
  }));
  ok(parallel.every((a) => a === account.address), '50 signatures at once are all correct');

  // --- audit log --------------------------------------------------------------------
  const audit = execFileSync('docker', ['exec', CONTAINER, 'cat', '/openbao/logs/audit.log'], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  ok(audit.includes(`${MOUNT}/keys/${addr}/sign`), 'the audit log records signing by key path');
  ok(!audit.includes(digest.slice(2)), 'the audit log does not hold a digest in clear');
  ok(!audit.includes(first.r.slice(2)) && !audit.includes(first.s.slice(2)), 'the audit log does not hold a signature in clear');

  // --- upgrade procedure, as UPGRADING.md gives it ------------------------------------
  // The plugin process is killed after each step: a restart at any point must still sign.
  const inContainer = (...args) => execFileSync('docker', ['exec', CONTAINER, ...args], { encoding: 'utf8' });
  const killPlugin = () => { try { inContainer('pkill', '-f', '/openbao/plugins/secp256k1'); } catch { /* not running */ } };
  const stillSigns = async () => { killPlugin(); const sig = await signDigest(digest); return sig.r === first.r && sig.s === first.s; };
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

  // "make up": leave what a person needs to try the running stack by hand.
  if (process.env.KEEP_STACK) {
    const dir = path.join(__dirname, '.stack');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const env = { BAO_ADDR: BAO, ANVIL_RPC: RPC, ROOT_TOKEN: root, UNSEAL_KEY: unsealKey, SIGNER_TOKEN: signer, KEY_ADDRESS: addr, BAO_CONTAINER: CONTAINER };
    fs.writeFileSync(path.join(dir, 'stack.env'), Object.entries(env).map(([k, val]) => `${k}='${val}'\n`).join(''), { mode: 0o600 });
  }

  console.log(`\n${passed} checks passed`);
})().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
