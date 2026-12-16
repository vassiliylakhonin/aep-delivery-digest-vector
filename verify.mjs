// Offline verifier for the delivery-digest external-profile vector pair.
// Usage: node verify.mjs [path-to-aep-repo-vectors-dir]
// Optionally replays the official (a), (b), and (h) fixtures for rc.2 or v1.0.3.
// This package's external profile pair remains an rc.2 fixture.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { jcs } from './jcs.mjs';

const fixture = (filename) => new URL(filename, import.meta.url);
const keys = JSON.parse(fs.readFileSync(fixture('keys.json'), 'utf8'));
const seed = Buffer.from(keys.seed_base64, 'base64');
const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const pub = crypto.createPublicKey(priv);
const derivedPubB64 = pub.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');

const rc2 = 'aep-1.0.3-rc.2';
const stable = 'aep-1.0.3';
const chainTypes = {
  [rc2]: ['discovery', 'referral', 'intent', 'delegation', 'policy', 'cart', 'authorization', 'fulfillment'],
  [stable]: ['discovery', 'referral', 'intent', 'policy', 'cart', 'authorization', 'fulfillment'],
};
let failures = 0;
const check = (label, cond) => { console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`); if (!cond) failures++; };
const digestOf = canon => crypto.createHash('sha256').update(canon, 'utf8').digest();
const hashStr = canon => 'sha256:' + digestOf(canon).toString('hex');

console.log('== key ==');
check('derived Ed25519 public key matches keys.json (published test key)', derivedPubB64 === keys.public_key_base64);

function verifyChainFile(file, label = file) {
  const v = JSON.parse(fs.readFileSync(file, 'utf8'));
  console.log(`\n== ${label} ==`);
  let prev = null, allHash = true, allSig = true, allLink = true, allCanon = true;
  for (const art of v.artifacts) {
    const canon = jcs(art.hash_input);
    const dg = digestOf(canon);
    const canonOk = canon === art.canonical_json;
    const hashOk = 'sha256:' + dg.toString('hex') === art.current_hash;
    const linkOk = prev === null ? art.hash_input.previous_hash === null : art.hash_input.previous_hash === prev;
    const sigOk = crypto.verify(null, dg, pub, Buffer.from(art.server_signature, 'base64'));
    allCanon &&= canonOk; allHash &&= hashOk; allLink &&= linkOk; allSig &&= sigOk;
    console.log(`  seq ${art.sequence_number} ${art.artifact_type}: canon=${canonOk} hash=${hashOk} link=${linkOk} sig=${sigOk}`);
    prev = art.current_hash;
  }
  check('canonical bytes reproduced (RFC 8785 + NFC)', allCanon);
  check('hash recomputation matches stored current_hash', allHash);
  check('hash_chain_intact (previous_hash linkage)', allLink);
  check('signatures_valid (Ed25519 over raw digest bytes)', allSig);
  const seal = v.artifacts.find(a => a.artifact_type === 'authorization');
  const sealOk = Boolean(seal) && seal.current_hash === v.sealed_bundle_hash;
  check('sealed_bundle_hash == authorization current_hash (seal at authorization, §2.5)', sealOk);
  const types = Object.hasOwn(chainTypes, v.spec_version) ? chainTypes[v.spec_version] : null;
  check('supported fixture version', types !== null);
  const complete = Boolean(types) && v.transaction_type === 'ai_referral_agent_session'
    && v.artifacts.length === types.length
    && v.artifacts.every((art, i) => art.sequence_number === i + 1
      && art.artifact_type === types[i] && art.hash_input.artifact_type === types[i]);
  check(`fixture chain shape (${v.spec_version})`, complete);
  const core = { valid: allCanon && allHash && allLink && allSig && sealOk && complete,
    hash_chain_intact: allLink, signatures_valid: allSig, chain_complete: complete };
  return { v, core };
}

function verifyProfile(file) {
  const { v, core } = verifyChainFile(fixture(file), file);
  const prof = v.application_profile;
  const intent = v.artifacts.find(a => a.artifact_type === 'intent');
  const ful = v.artifacts.find(a => a.artifact_type === 'fulfillment');
  const expected = intent.hash_input.payload[prof.criterion_field.split('.').pop()];
  const observed = ful.hash_input.payload[prof.observed_field.split('.').pop()];
  const fileDig = 'sha256:' + crypto.createHash('sha256').update(fs.readFileSync(fixture(prof.delivered_bytes_file))).digest('hex');
  check('recorded delivered digest equals sha256 of the delivered bytes', observed === fileDig);
  const verdict = expected === observed ? 'delivery meets the agreed digest criterion' : 'delivery fails the agreed digest criterion';
  console.log(`  criterion (sealed at intent, seq 3): ${expected}`);
  console.log(`  observed  (recorded at fulfillment): ${observed}`);
  console.log(`  core result:    ${JSON.stringify(core)}`);
  console.log(`  profile verdict: ${verdict}`);
  check('core result matches expected_core_result', JSON.stringify(core) === JSON.stringify(prof.expected_core_result));
  check('profile verdict matches expected_profile_verdict', verdict === prof.expected_profile_verdict);
}

// 1. Normative repo vectors, when the repo vector directory is provided.
const repoDir = process.argv[2];
if (repoDir) {
  console.log('\n== official fixture replay (a), (b), (h) ==');
  const a = JSON.parse(fs.readFileSync(path.join(repoDir, 'a-genesis.json'), 'utf8'));
  const ca = jcs(a.hash_input);
  check('(a) canonical bytes byte-for-byte', ca === a.canonical_json);
  check('(a) expected_sha256', hashStr(ca) === a.expected_sha256);
  const h = JSON.parse(fs.readFileSync(path.join(repoDir, 'h-canonicalization.json'), 'utf8'));
  for (const c of h.cases) {
    for (const input of c.inputs) {
      check(`(h) ${c.name}`, jcs(input) === c.expected_canonical && hashStr(jcs(input)) === c.expected_sha256);
    }
  }
  const { v, core } = verifyChainFile(path.join(repoDir, 'b-chain.json'));
  if (v.spec_version === stable) {
    const fields = ['chain_id', 'merchant_id', 'session_id_hash', 'spec_version'];
    check('v1.0.3 fixture has the signed metadata fields', v.artifacts.every(({ hash_input: h }) =>
      fields.every(key => typeof h.metadata?.[key] === 'string' && h.metadata[key].length > 0)
        && h.metadata.spec_version === stable
        && typeof h.payload?.captured_at === 'string' && typeof h.payload?.idempotency_key === 'string'));
    const actual = { ...core, artifacts_verified: v.artifacts.length };
    check('v1.0.3 fixture matches expected_verification',
      Boolean(v.expected_verification) && jcs(actual) === jcs(v.expected_verification));
  }
}

// 2. This package's pair.
console.log('\n== external-profile pair ==');
verifyProfile('vector-p-valid-chain-unmet-criterion.json');
verifyProfile('vector-c-valid-chain-matching-control.json');

console.log(failures === 0 ? '\nALL CHECKS PASSED' : `\n${failures} CHECK(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);
