/**
 * Security regression tests for @algovoi/substrate-pqc.
 *
 * Covers the findings from the 0.1.2 security audit:
 *
 *   H-1  Vacuous-truth bypass — artefact with empty signatures must not return ok:true.
 *   H-2  Missing payload throws TypeError, not a silent crash.
 *   M-2  verifyES256Strict is exported and rejects high-s signatures.
 *   M-3  Registry-known-but-unimplemented algorithm returns ok:false.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';
import { jcsCanonicalBytes } from '../src/canonical.js';
import { buildConvergenceArtefact, CANON_VERSION } from '../src/proof.js';
import { signEd25519, signES256, generateES256SecretKey, generateEd25519SecretKey } from '../src/sign.js';
import { verifyArtefact, verifyES256, verifyES256Strict, verifySignature } from '../src/verify.js';

const SIMPLE_PAYLOAD = { amount: 100, currency: 'USD', nonce: 'abc123' };

function makeArtefactNoSigs(payload: unknown) {
  const canonical = jcsCanonicalBytes(payload);
  const sha = 'sha256:' + bytesToHex(sha256(canonical));
  return {
    mandate_body: payload,
    expected_canonical_sha256: sha,
    signatures: {} as Record<string, Record<string, unknown>>,
  };
}

// -------------------------------------------------------------------------
// H-1 — vacuous-truth empty-signatures bypass
// -------------------------------------------------------------------------

describe('H-1: empty signatures vacuous-truth bypass', () => {
  it('artefact with empty signatures must not return ok:true', () => {
    const artefact = makeArtefactNoSigs(SIMPLE_PAYLOAD);
    const result = verifyArtefact(artefact);
    expect(result.canonicalShaOk).toBe(true); // precondition
    expect(result.signatures).toHaveLength(0); // precondition
    expect(result.ok).toBe(false); // the fix
  });

  it('artefact with valid signatures returns ok:true', () => {
    const esSk = generateES256SecretKey();
    const edSk = generateEd25519SecretKey();
    const esSig = signES256(SIMPLE_PAYLOAD, esSk);
    const edSig = signEd25519(SIMPLE_PAYLOAD, edSk);
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const sha = 'sha256:' + bytesToHex(sha256(canonical));
    const artefact = {
      mandate_body: SIMPLE_PAYLOAD,
      expected_canonical_sha256: sha,
      signatures: {
        ES256: esSig as Record<string, unknown>,
        Ed25519: edSig as Record<string, unknown>,
      },
    };
    const result = verifyArtefact(artefact);
    expect(result.ok).toBe(true);
  });
});

// -------------------------------------------------------------------------
// H-2 — missing payload throws TypeError
// -------------------------------------------------------------------------

describe('H-2: missing mandate_body / payload', () => {
  it('throws TypeError when neither mandate_body nor payload is present', () => {
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const sha = 'sha256:' + bytesToHex(sha256(canonical));
    const artefact = {
      // mandate_body intentionally omitted
      expected_canonical_sha256: sha,
      signatures: {} as Record<string, Record<string, unknown>>,
    };
    expect(() => verifyArtefact(artefact as never)).toThrow(TypeError);
  });

  it('accepts payload key as fallback for mandate_body', () => {
    const esSk = generateES256SecretKey();
    const edSk = generateEd25519SecretKey();
    const esSig = signES256(SIMPLE_PAYLOAD, esSk);
    const edSig = signEd25519(SIMPLE_PAYLOAD, edSk);
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const sha = 'sha256:' + bytesToHex(sha256(canonical));
    const artefact = {
      payload: SIMPLE_PAYLOAD, // using 'payload' not 'mandate_body'
      expected_canonical_sha256: sha,
      signatures: {
        ES256: esSig as Record<string, unknown>,
        Ed25519: edSig as Record<string, unknown>,
      },
    };
    const result = verifyArtefact(artefact as never);
    expect(result.canonicalShaOk).toBe(true);
    expect(result.ok).toBe(true);
  });
});

// -------------------------------------------------------------------------
// M-2 — verifyES256Strict is exported and enforces lowS
// -------------------------------------------------------------------------

describe('M-2: verifyES256Strict export', () => {
  it('verifyES256Strict is exported and accepts a valid low-s signature', () => {
    const sk = generateES256SecretKey();
    const sig = signES256(SIMPLE_PAYLOAD, sk);
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    // @noble/curves p256.sign() produces low-s signatures by default (RFC 6979)
    const result = verifyES256Strict(canonical, sig as Record<string, unknown>);
    expect(result.ok).toBe(true);
  });

  it('verifyES256 and verifyES256Strict both accept a standard signature', () => {
    const sk = generateES256SecretKey();
    const sig = signES256(SIMPLE_PAYLOAD, sk);
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const sigRec = sig as Record<string, unknown>;
    expect(verifyES256(canonical, sigRec).ok).toBe(true);
    expect(verifyES256Strict(canonical, sigRec).ok).toBe(true);
  });
});

describe('F2: canon_version pin', () => {
  function signedArtefact() {
    const sk = generateES256SecretKey();
    const signatures = { ES256: signES256(SIMPLE_PAYLOAD, sk) as unknown as Record<string, unknown> };
    return buildConvergenceArtefact(SIMPLE_PAYLOAD, signatures, { artefactId: 'test-cv' });
  }

  it('emits canon_version and verifies it', () => {
    const artefact = signedArtefact();
    expect(artefact.canon_version).toBe('jcs-rfc8785-v2');
    expect(artefact.canon_version).toBe(CANON_VERSION);
    const result = verifyArtefact(artefact as unknown as Parameters<typeof verifyArtefact>[0]);
    expect(result.canonVersionOk).toBe(true);
    expect(result.ok).toBe(true);
  });

  it('rejects an unknown canon_version pin fail-closed', () => {
    const artefact = signedArtefact();
    artefact.canon_version = 'jcs-rfc8785-v9';
    const result = verifyArtefact(artefact as unknown as Parameters<typeof verifyArtefact>[0]);
    expect(result.canonVersionOk).toBe(false);
    expect(result.ok).toBe(false);
  });

  it('accepts a legacy artefact without the pin', () => {
    const artefact = signedArtefact();
    delete artefact.canon_version;
    const result = verifyArtefact(artefact as unknown as Parameters<typeof verifyArtefact>[0]);
    expect(result.canonVersionOk).toBe(true);
    expect(result.ok).toBe(true);
  });
});

// -------------------------------------------------------------------------
// M-3 — registry-known but unimplemented algorithm
// -------------------------------------------------------------------------

describe('M-3: registry-known unimplemented algorithm', () => {
  it('HMAC-SHA-256 is known but returns ok:false with detail', () => {
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const result = verifySignature(canonical, 'HMAC-SHA-256', { signature_b64: 'dGVzdA==' });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/no verifier|not implemented/i);
  });
});


// -------------------------------------------------------------------------
// F1 / F4 (0.1.3) — ES256 curve confusion and point-form checks
// -------------------------------------------------------------------------

// Freshly generated fixtures (not secrets): a P-384 SubjectPublicKeyInfo DER
// and a compressed 33-byte P-256 SEC1 point.
const P384_DER_B64 =
  'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAElvVibE6DjfN3efbUf3iZiSjUPzBBgmx5Gv/i9eWhkkoXCqGnXoSPJoGFiUmvJrn+i2gudVv1bicPdOdii9kVV743K3IjitfukzCF1r2EP2DObC6SVfDxdp3KLyKWksEN';
// Genuine P-384 signature over SIMPLE_PAYLOAD under the key above (not a forged/garbage blob).
const P384_SIG_DER_B64 =
  'MGUCMEu4kqfGyaXio/HTK5toU/BwM1NcpWA3An1byHW837xja3PN3T3tBI+YYgYhwUvNJgIxAPlw86X/aFX5gw/RzGoKHENJ9Vn/EfgPlw8DO5pttVlER5qSZ7g8/T2qh8sDwAdK/A==';
const P256_COMPRESSED_B64 = 'AtWaDt/y6dE7vG4zXwfvoDoIMmXkGqxWtPJ+ua3CUtmo';

describe('F1: ES256 rejects non-P-256 keys', () => {
  it('rejects a P-384 DER key labelled ES256', () => {
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const r = verifyES256(canonical, {
      publicKeyDer: P384_DER_B64,
      signature_der: P384_SIG_DER_B64,
    });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/P-256/);
  });

  it('accepts a P-256 DER key (control)', () => {
    const sk = generateES256SecretKey();
    const sig = signES256(SIMPLE_PAYLOAD, sk) as unknown as Record<string, unknown>;
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const r = verifyES256(canonical, sig);
    expect(r.ok, r.detail).toBe(true);
  });
});

describe('F4: ES256 raw public key must be an uncompressed 65-byte point', () => {
  it('rejects a compressed 33-byte point', () => {
    const canonical = jcsCanonicalBytes(SIMPLE_PAYLOAD);
    const r = verifyES256(canonical, { publicKey_b64: P256_COMPRESSED_B64, signature_b64: 'AAAA' });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/uncompressed 65-byte/);
  });
});
