/**
 * Substrate-author verification — wraps upstream primitives with fail-closed discipline.
 *
 * Per-scheme verifiers plus end-to-end artefact verification.
 *
 * The verifier discipline:
 *
 * 1. Recompute JCS canonical bytes from the artefact `mandate_body` (or
 *    explicit `canonical_bytes`).
 * 2. Confirm the recomputed canonical SHA-256 matches the artefact-declared
 *    `expected_canonical_sha256` byte-anchor.
 * 3. For each declared signature, look up the `signature_algorithm`
 *    identifier in the registry (case-sensitive). If unknown, throw
 *    `UnknownSignatureAlgorithmError` — the fail-closed substrate rule.
 * 4. Dispatch to the per-scheme verifier.
 */

import { p256 } from '@noble/curves/nist.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { falcon1024 } from '@noble/post-quantum/falcon.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

import { jcsCanonicalBytes } from './canonical.js';
import { CANON_VERSION } from './proof.js';
import { lookupSignatureAlgorithm } from './registry.js';

function b64d(s: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(s, 'base64'));
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * DER content bytes of the id-ecPublicKey and prime256v1 (P-256) OIDs.
 * ES256 (RFC 7518 §3.4) is ECDSA P-256 SHA-256 only: a SubjectPublicKeyInfo
 * on any other curve (P-384, secp256k1, Ed25519, …) must be rejected.
 */
const EC_PUBLIC_KEY_OID = Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
const PRIME256V1_OID = Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);

interface DerElement {
  tag: number;
  contentStart: number;
  end: number;
}

function readDerElement(der: Uint8Array, offset: number): DerElement {
  if (offset + 2 > der.length) {
    throw new Error('truncated DER element');
  }
  const tag = der[offset]!;
  let length = der[offset + 1]!;
  let header = 2;
  if ((length & 0x80) !== 0) {
    const n = length & 0x7f;
    if (n === 0 || n > 4 || offset + 2 + n > der.length) {
      throw new Error('unsupported DER length encoding');
    }
    length = 0;
    for (let i = 0; i < n; i++) {
      length = (length << 8) | der[offset + 2 + i]!;
    }
    header = 2 + n;
  }
  const contentStart = offset + header;
  const end = contentStart + length;
  if (end > der.length) {
    throw new Error('truncated DER value');
  }
  return { tag, contentStart, end };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Extract the raw uncompressed P-256 public-key point (65 bytes, leading 0x04)
 * from a DER-encoded SubjectPublicKeyInfo blob.
 *
 * The DER structure is fixed for P-256: a SEQUENCE containing an
 * AlgorithmIdentifier SEQUENCE (id-ecPublicKey + prime256v1, no parameters)
 * and a BIT STRING containing the raw uncompressed point. Any other curve OID
 * or point encoding is rejected.
 */
function extractP256RawFromDer(der: Uint8Array): Uint8Array {
  const seq = readDerElement(der, 0);
  if (seq.tag !== 0x30 || seq.end !== der.length) {
    throw new Error('ES256 publicKeyDer must be a single DER SEQUENCE');
  }
  const alg = readDerElement(der, seq.contentStart);
  if (alg.tag !== 0x30) {
    throw new Error('ES256 publicKeyDer missing AlgorithmIdentifier SEQUENCE');
  }
  const keyOid = readDerElement(der, alg.contentStart);
  if (
    keyOid.tag !== 0x06 ||
    !bytesEqual(der.slice(keyOid.contentStart, keyOid.end), EC_PUBLIC_KEY_OID)
  ) {
    throw new Error('ES256 requires an id-ecPublicKey SubjectPublicKeyInfo');
  }
  const curveOid = readDerElement(der, keyOid.end);
  if (
    curveOid.tag !== 0x06 ||
    !bytesEqual(der.slice(curveOid.contentStart, curveOid.end), PRIME256V1_OID)
  ) {
    throw new Error('ES256 requires a P-256 (prime256v1) public key DER');
  }
  if (curveOid.end !== alg.end) {
    throw new Error('ES256 publicKeyDer AlgorithmIdentifier has unexpected parameters');
  }
  const bitString = readDerElement(der, alg.end);
  if (bitString.tag !== 0x03 || bitString.end !== seq.end) {
    throw new Error('ES256 publicKeyDer missing public-key BIT STRING');
  }
  const valueLength = bitString.end - bitString.contentStart;
  if (
    valueLength !== 66 ||
    der[bitString.contentStart] !== 0x00 ||
    der[bitString.contentStart + 1] !== 0x04
  ) {
    throw new Error('ES256 publicKeyDer must contain an uncompressed 65-byte SEC1 point');
  }
  return der.slice(bitString.contentStart + 1, bitString.end);
}

export interface VerifyResult {
  algorithm: string;
  ok: boolean;
  detail?: string;
}

export interface ArtefactVerifyResult {
  canonicalShaOk: boolean;
  canonVersionOk: boolean;
  canonicalShaRecomputed: string;
  canonicalShaExpected: string;
  signatures: VerifyResult[];
  ok: boolean;
}

function safeVerify(algorithm: string, fn: () => boolean): VerifyResult {
  try {
    const ok = fn();
    const result: VerifyResult = { algorithm, ok };
    if (!ok) {
      result.detail = 'signature did not verify';
    }
    return result;
  } catch (err) {
    const e = err as Error;
    return {
      algorithm,
      ok: false,
      detail: `${e.name}: ${e.message}`,
    };
  }
}

/**
 * Internal ES256 verifier — shared by `verifyES256` (interop mode, lowS:false)
 * and `verifyES256Strict` (malleability-resistant mode, lowS:true).
 */
function verifyES256WithOptions(
  canonical: Uint8Array,
  sig: Record<string, unknown>,
  options: { lowS: boolean },
): VerifyResult {
  return safeVerify('ES256', () => {
    // Public key: prefer raw `publicKey_b64`; fall back to extracting the raw
    // uncompressed point from DER-encoded `publicKeyDer` if present.
    let pub: Uint8Array;
    if (typeof sig['publicKey_b64'] === 'string') {
      pub = b64d(sig['publicKey_b64']);
      if (pub.length !== 65 || pub[0] !== 0x04) {
        throw new Error(
          `ES256 publicKey_b64 must be an uncompressed 65-byte SEC1 point (0x04 || X || Y); got ${pub.length} bytes`,
        );
      }
    } else if (typeof sig['publicKeyDer'] === 'string') {
      pub = extractP256RawFromDer(b64d(sig['publicKeyDer']));
    } else {
      throw new TypeError('ES256 signature missing publicKey_b64 or publicKeyDer');
    }

    const compactStr =
      (sig['signature_b64'] ?? sig['signature_compact_b64']) as string | undefined;
    const derStr = sig['signature_der'] as string | undefined;
    if (typeof compactStr === 'string') {
      return p256.verify(b64d(compactStr), canonical, pub, { lowS: options.lowS });
    }
    if (typeof derStr === 'string') {
      return p256.verify(b64d(derStr), canonical, pub, { format: 'der', lowS: options.lowS });
    }
    throw new TypeError(
      'ES256 signature missing signature_b64 / signature_compact_b64 / signature_der',
    );
  });
}

/**
 * ES256 verifier — interop mode (`lowS: false`).
 *
 * Accepts any valid ECDSA signature regardless of whether `s` is in the lower
 * half of the curve order. This is required for cross-implementation interop
 * because many producers (including the Python `cryptography` library) emit
 * signatures without the `lowS` constraint. Use `verifyES256Strict` when
 * malleability protection is required (e.g. after a signature has been
 * accepted into a ledger and must not be re-malleable).
 */
export function verifyES256(canonical: Uint8Array, sig: Record<string, unknown>): VerifyResult {
  return verifyES256WithOptions(canonical, sig, { lowS: false });
}

/**
 * ES256 verifier — strict malleability-resistant mode (`lowS: true`).
 *
 * Rejects signatures where `s > n/2` (high-s form). Use this when you need
 * to guarantee that signatures cannot be re-malleated by a third party.
 * Note that high-s signatures from some producers (including the Python
 * `cryptography` library on certain platforms) will fail this check even
 * though they are cryptographically valid — prefer `verifyES256` for
 * cross-implementation verification.
 */
export function verifyES256Strict(
  canonical: Uint8Array,
  sig: Record<string, unknown>,
): VerifyResult {
  return verifyES256WithOptions(canonical, sig, { lowS: true });
}

export function verifyEd25519(canonical: Uint8Array, sig: Record<string, unknown>): VerifyResult {
  return safeVerify('Ed25519', () => {
    const pub = b64d(sig['publicKey_b64'] as string);
    const sigBytes = b64d(sig['signature_b64'] as string);
    return ed25519.verify(sigBytes, canonical, pub);
  });
}

export function verifyFalcon1024(
  canonical: Uint8Array,
  sig: Record<string, unknown>,
): VerifyResult {
  return safeVerify('Falcon-1024', () => {
    const pub = b64d(sig['publicKey_b64'] as string);
    const sigBytes = b64d(sig['signature_b64'] as string);
    return falcon1024.verify(sigBytes, canonical, pub);
  });
}

export function verifyMLDSA65(canonical: Uint8Array, sig: Record<string, unknown>): VerifyResult {
  return safeVerify('ML-DSA-65', () => {
    const pub = b64d(sig['publicKey_b64'] as string);
    const sigBytes = b64d(sig['signature_b64'] as string);
    return ml_dsa65.verify(sigBytes, canonical, pub);
  });
}

// The VERIFIERS dispatch table uses interop-mode ES256 (lowS:false) so that
// artefacts produced by any conforming implementation verify cleanly.
// Callers that need malleability protection should call verifyES256Strict
// directly, not rely on the artefact-level verifyArtefact dispatch.
const VERIFIERS: Record<string, (c: Uint8Array, s: Record<string, unknown>) => VerifyResult> = {
  ES256: verifyES256,
  Ed25519: verifyEd25519,
  'Falcon-1024': verifyFalcon1024,
  'ML-DSA-65': verifyMLDSA65,
};

/**
 * Dispatch verification for a single signature.
 *
 * Applies the fail-closed substrate rule: unknown `algorithm` throws
 * `UnknownSignatureAlgorithmError`.
 */
export function verifySignature(
  canonical: Uint8Array,
  algorithm: string,
  sig: Record<string, unknown>,
): VerifyResult {
  lookupSignatureAlgorithm(algorithm); // throws UnknownSignatureAlgorithmError
  const verifier = VERIFIERS[algorithm];
  if (!verifier) {
    return {
      algorithm,
      ok: false,
      detail: `algorithm "${algorithm}" is in the recommended-values registry but no verifier is implemented in this package`,
    };
  }
  return verifier(canonical, sig);
}

export interface Artefact {
  mandate_body?: unknown;
  payload?: unknown;
  canon_version?: string;
  expected_canonical_sha256: string;
  signatures: Record<string, Record<string, unknown>>;
}

/**
 * Verify an AP2 PQC v0 artefact end-to-end.
 *
 * If `mandate_body` is present, it is canonicalised to derive the bytes-anchor.
 * Otherwise `payload` is used. Either way the recomputed SHA-256 is compared
 * to `expected_canonical_sha256` before any per-signature verification.
 */
export function verifyArtefact(artefact: Artefact): ArtefactVerifyResult {
  const payload =
    artefact.mandate_body !== undefined ? artefact.mandate_body : artefact.payload;
  if (payload === undefined) {
    throw new TypeError('artefact must declare either `mandate_body` or `payload`');
  }
  const canonical = jcsCanonicalBytes(payload);
  const recomputed = 'sha256:' + bytesToHex(sha256(canonical));
  const expected = artefact.expected_canonical_sha256;
  const canonicalShaOk = recomputed === expected;
  const canonVersionOk =
    artefact.canon_version === undefined || artefact.canon_version === CANON_VERSION;

  const signatures: VerifyResult[] = [];
  for (const [algorithm, sig] of Object.entries(artefact.signatures ?? {})) {
    signatures.push(verifySignature(canonical, algorithm, sig));
  }

  return {
    canonicalShaOk,
    canonVersionOk,
    canonicalShaRecomputed: recomputed,
    canonicalShaExpected: expected,
    signatures,
    // An artefact with zero declared signatures is never valid.
    // `[].every(...)` vacuously returns true — the fail-closed substrate rule
    // requires an explicit positive signal from at least one verified scheme.
    ok:
      canonicalShaOk &&
      canonVersionOk &&
      signatures.length > 0 &&
      signatures.every((s) => s.ok),
  };
}
