import crypto from 'node:crypto';
import fs from 'node:fs';
import { jcs } from './jcs.mjs';

const fixture = (filename) => new URL(filename, import.meta.url);
const keys = JSON.parse(fs.readFileSync(fixture('keys.json'), 'utf8'));
const seed = Buffer.from(keys.seed_base64, 'base64');
const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const pubRawB64 = keys.public_key_base64;

const fileDigest = f => 'sha256:' + crypto.createHash('sha256').update(fs.readFileSync(fixture(f))).digest('hex');
const DELIVERED = fileDigest('delivered-artifact.json');
const EXPECTED = fileDigest('expected-artifact.json');
console.log('delivered digest:', DELIVERED);
console.log('expected digest :', EXPECTED);

const sha = s => 'sha256:' + crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const USER = 'hmac:' + crypto.createHash('sha256').update('ddv-consumer-pseudonym', 'utf8').digest('hex');
const ADDR = sha('delivery-email:customer@example.com');
const IPH = sha('ddv-consumer-ip'), UAH = sha('ddv-user-agent');
const META = { merchant_id: 'acct_vector_merchant', spec_version: 'aep-1.0.3-rc.2' };
const NAME = 'Précis Firmware 2.4 (digital delivery)';

function hashInputs(expectedDigest, deliveredDigest) {
  return [
    { artifact_type: 'discovery', actor_type: 'agent', actor_id: 'chatgpt', interaction_channel: 'text_chat',
      payload: { platform: 'chatgpt', attribution_method: 'url_params', attribution_confidence: 'high',
        product_url_cited: 'https://merchant.example/products/precis-firmware-2.4',
        captured_at: '2026-11-06T12:00:00Z', idempotency_key: 'ddv-discovery-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:00:00Z' },
    { artifact_type: 'referral', actor_type: 'user', actor_id: USER, interaction_channel: 'text_chat',
      payload: { referral_event_id: 'f1e2d3c4-b5a6-47b8-89c0-d1e2f3a4b5c6', consumer_ip_hash: IPH,
        consumer_ip_country: 'US', user_agent_hash: UAH, consent_gpc: false, consent_cookie: 'granted',
        captured_at: '2026-11-06T12:01:00Z', idempotency_key: 'ddv-referral-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:01:00Z' },
    { artifact_type: 'intent', actor_type: 'agent', actor_id: 'chatgpt', interaction_channel: 'text_chat',
      payload: { intent_id: '0a1b2c3d-4e5f-46a7-b8c9-d0e1f2a3b4c5', product_id: 'precis-firmware-2.4',
        product_name: NAME, quantity: 1, unit_price: 4900, currency: 'USD',
        price_displayed_at: '2026-11-06T12:02:00Z',
        expected_delivery_artifact_digest: expectedDigest,
        captured_at: '2026-11-06T12:02:00Z', idempotency_key: 'ddv-intent-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:02:00Z' },
    { artifact_type: 'delegation', actor_type: 'agent', actor_id: 'chatgpt', interaction_channel: 'text_chat',
      payload: { protocol_metadata: { protocol: 'GENERIC', protocol_version: '1.0',
        captured_at: '2026-11-06T12:03:00Z', agent_identity: null, consumer_authorization: null,
        session_binding_acp: null, session_binding_ucp: null, tool_invocation: null, http_payment: null,
        request_binding: null } },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:03:00Z' },
    { artifact_type: 'policy', actor_type: 'merchant', actor_id: 'acct_vector_merchant', interaction_channel: null,
      payload: { decision_id: '1b2c3d4e-5f6a-47b8-c9d0-e1f2a3b4c5d6', policy_engine_vendor: 'a-comm',
        policy_version: 'default-v1', outcome: 'approved', escalated: false, risk_score: 0,
        rules_triggered: [], evaluated_at: '2026-11-06T12:04:00Z',
        captured_at: '2026-11-06T12:04:00Z', idempotency_key: 'ddv-policy-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:04:00Z' },
    { artifact_type: 'cart', actor_type: 'user', actor_id: USER, interaction_channel: 'text_chat',
      payload: { cart_id: '2c3d4e5f-6a7b-48c9-d0e1-f2a3b4c5d6e7', confirmed: true,
        items: [{ product_id: 'precis-firmware-2.4', product_name: NAME, quantity: 1, unit_price: 4900 }],
        subtotal: 4900, shipping: 0, tax: 0, discounts: 0, total: 4900, currency: 'USD',
        shipping_address_hash: ADDR, billing_address_hash: ADDR, payment_method_token: 'pm_ddv_token_001',
        cart_confirmed_at: '2026-11-06T12:05:00Z', captured_at: '2026-11-06T12:05:00Z',
        idempotency_key: 'ddv-cart-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:05:00Z' },
    { artifact_type: 'authorization', actor_type: 'psp', actor_id: 'stripe', interaction_channel: null,
      payload: { psp: 'stripe', payment_intent_id: 'pi_ddv_001', charge_id: 'ch_ddv_001',
        payment_method_token: 'pm_ddv_token_001', payment_method_type: 'card', result: 'approved',
        amount: 4900, currency: 'USD', auth_code: 'AUTH02', authorized_at: '2026-11-06T12:06:00Z',
        settlement_rail: 'card', stablecoin: null, network_transaction_id: 'MCC0000000002',
        card_brand: 'visa', card_last4: '4242', card_funding: 'credit', card_country: 'US',
        avs_result: 'Y', cvv_result: 'M', three_ds_result: 'not_applicable', three_ds_version: null,
        fraud_score: null, fraud_engine: null },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:06:00Z' },
    { artifact_type: 'fulfillment', actor_type: 'fulfillment_provider', actor_id: 'merchant_cdn', interaction_channel: null,
      payload: { fulfillment_id: '3d4e5f6a-7b8c-49d0-e1f2-a3b4c5d6e7f8', platform_order_id: 'ord_ddv_001',
        carrier: 'merchant_cdn', tracking_number: 'dl_9f8e7d6c5b4a3',
        tracking_url: 'https://merchant.example/downloads/dl_9f8e7d6c5b4a3', status: 'delivered',
        shipped_at: '2026-11-06T12:06:30Z', delivered_at: '2026-11-06T12:07:05Z',
        delivery_address_hash: ADDR, delivery_address_match: true,
        delivered_artifact_digest: deliveredDigest,
        captured_at: '2026-11-06T12:07:10Z', idempotency_key: 'ddv-fulfillment-001' },
      metadata: META, previous_hash: null, timestamp: '2026-11-06T12:07:10Z' },
  ];
}

function buildChain(expectedDigest, deliveredDigest) {
  const inputs = hashInputs(expectedDigest, deliveredDigest);
  let prev = null;
  return inputs.map((hi, i) => {
    hi.previous_hash = prev;
    const canon = jcs(hi);
    const digest = crypto.createHash('sha256').update(canon, 'utf8').digest();
    const current = 'sha256:' + digest.toString('hex');
    prev = current;
    return { sequence_number: i + 1, artifact_type: hi.artifact_type, hash_input: hi,
      canonical_json: canon, current_hash: current,
      server_signature: crypto.sign(null, digest, priv).toString('base64') };
  });
}

function vectorFile(desc, expectedDigest, verdict) {
  const artifacts = buildChain(expectedDigest, DELIVERED);
  const seal = artifacts.find(a => a.artifact_type === 'authorization').current_hash;
  return {
    description: desc,
    spec_version: 'aep-1.0.3-rc.2',
    transaction_type: 'ai_referral_agent_session',
    application_profile: {
      profile_id: 'aep-app-profile/delivery-digest-criterion',
      profile_version: '0.1.0',
      profile_document: 'profile.delivery-digest-criterion.json',
      criterion_field: 'intent.payload.expected_delivery_artifact_digest',
      observed_field: 'fulfillment.payload.delivered_artifact_digest',
      delivered_bytes_file: 'delivered-artifact.json',
      expected_bytes_file: 'expected-artifact.json',
      expected_core_result: { valid: true, hash_chain_intact: true, signatures_valid: true, chain_complete: true },
      expected_profile_verdict: verdict,
    },
    ed25519_public_key_base64: pubRawB64,
    sealed_bundle_hash: seal,
    artifacts,
  };
}

const P = vectorFile(
  'Vector P (test): full 8-artifact ai_referral_agent_session chain, rc.2. The chain is cryptographically valid end to end. The fulfillment artifact records the digest of the actually delivered bytes (delivered-artifact.json) via the external profile field delivered_artifact_digest. The earlier acceptance criterion (intent.payload.expected_delivery_artifact_digest, sealed pre-delivery) names the digest of expected-artifact.json, which differs. Expected outcomes: AEP core "evidence chain valid" (§5), plus profile verdict "delivery fails the agreed digest criterion". Acceptance and settlement are left to the consuming application (Discussion #114).',
  EXPECTED, 'delivery fails the agreed digest criterion');
const C = vectorFile(
  'Vector C (control): identical setup to vector P, but the agreed expected digest equals the digest of the actually delivered bytes. Expected outcomes: AEP core "evidence chain valid" (§5), plus profile verdict "delivery meets the agreed digest criterion". The matching-digest control for the pair (Discussion #114).',
  DELIVERED, 'delivery meets the agreed digest criterion');

fs.writeFileSync(fixture('vector-p-valid-chain-unmet-criterion.json'), JSON.stringify(P, null, 2) + '\n');
fs.writeFileSync(fixture('vector-c-valid-chain-matching-control.json'), JSON.stringify(C, null, 2) + '\n');
console.log('P seal:', P.sealed_bundle_hash);
console.log('C seal:', C.sealed_bundle_hash);
console.log('wrote vector P and C');
