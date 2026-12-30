// Checks a HELM receipt in this browser: the thirteen signed members in one
// order (RFC 8785), Ed25519, and the SHA-256 that ties the binding document to
// it. The key comes from the gateway's published keyring.
//
// quantum_posture: checks classical Ed25519 only; no hybrid or post-quantum claim.
const SIGNED = ['args_hash', 'decision_id', 'effect_id', 'lamport_clock', 'output_hash', 'policy_hash', 'prev_hash', 'reason_code', 'receipt_id', 'session_id', 'signature_version', 'status', 'verdict'];
const utf8 = new TextEncoder();
const unhex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

export async function check(receipt, binding, keys) {
  const payload = utf8.encode(JSON.stringify(Object.fromEntries(SIGNED.map((k) => [k, receipt[k] ?? (k === 'lamport_clock' ? 0 : '')]))));
  let signed = false;
  for (const k of keys) {
    const key = await crypto.subtle.importKey('raw', unhex(k.ed25519_public_key_hex), 'Ed25519', false, ['verify']);
    signed ||= await crypto.subtle.verify('Ed25519', key, unhex(receipt.signature ?? ''), payload);
  }
  const digest = hex(await crypto.subtle.digest('SHA-256', binding));
  return { signed, bound: (receipt.output_hash ?? '').replace(/^sha256:/, '') === digest };
}
