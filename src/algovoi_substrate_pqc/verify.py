"""Substrate-author verification — wraps upstream primitives with fail-closed discipline.

This module provides the AlgoVoi-substrate verifier discipline:

1. Recompute JCS canonical bytes from the artefact payload.
2. Confirm the recomputed canonical SHA-256 matches the artefact-declared
   ``expected_canonical_sha256`` byte-anchor.
3. For each declared signature, look up the ``signature_algorithm`` identifier
   in the registry (case-sensitive). If unknown, raise
   :class:`UnknownSignatureAlgorithm` — the fail-closed substrate rule.
4. Dispatch to the per-scheme verifier (ES256, Ed25519, Falcon-1024, ML-DSA-65)
   over the recomputed canonical bytes.

**Payload size limits**: This module does not enforce a maximum payload size.
Callers should apply their own size cap before invoking :func:`verify_artefact`
to prevent excessive memory or CPU use from pathologically large payloads.

The cryptographic primitives are not AlgoVoi-authored. See the README for the
upstream-attribution table.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

import pqcrypto.sign.falcon_1024 as _falcon_1024
import pqcrypto.sign.ml_dsa_65 as _ml_dsa_65
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .canonical import CANON_VERSION, jcs_canonical_bytes
from .registry import (
    KNOWN_SIGNATURE_ALGORITHMS,
    UnknownSignatureAlgorithm,
    lookup_signature_algorithm,
)

_MISSING_CANON_VERSION = object()


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


@dataclass
class VerifyResult:
    """Per-scheme verification outcome."""

    algorithm: str
    ok: bool
    detail: str = ""

    def __bool__(self) -> bool:
        return self.ok


@dataclass
class ArtefactVerifyResult:
    """Aggregate verification outcome over the full artefact."""

    canonical_sha_ok: bool
    canonical_sha_recomputed: str
    canonical_sha_expected: str
    signatures: list[VerifyResult]
    canon_version: str | None = None
    canon_version_ok: bool = False

    @property
    def ok(self) -> bool:
        """``True`` iff canonical SHA matches AND at least one signature is present AND all pass.

        An artefact with zero declared signatures is *never* considered valid.
        ``all([])`` would otherwise vacuously return ``True`` — the fail-closed
        substrate rule requires an explicit positive signal from at least one
        verified scheme.

        A ``canon_version`` pin, when present, must equal :data:`CANON_VERSION`
        (``jcs-rfc8785-v2``); an unknown pin fails closed.
        """
        return (
            self.canonical_sha_ok
            and self.canon_version_ok
            and bool(self.signatures)
            and all(s.ok for s in self.signatures)
        )


def _load_p256_public_key(sig: dict[str, Any]):
    """Load a P-256 public key from either DER (publicKeyDer) or raw
    uncompressed-point form (publicKey_b64 → 65-byte 0x04|X|Y).

    AP2 PQ v0 fixtures historically use DER (from Python cryptography); the
    TypeScript producer emits raw uncompressed bytes. The substrate-author
    convention accepts both.

    ES256 is ECDSA P-256 SHA-256 only (RFC 7518 §3.4): a DER key on any other
    curve (P-384, secp256k1, …) is rejected, and the raw form must be an
    uncompressed 65-byte SEC1 point (0x04 || X || Y), not a compressed
    33-byte point.
    """
    if isinstance(sig.get("publicKeyDer"), str):
        pub = serialization.load_der_public_key(_b64d(sig["publicKeyDer"]))
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
            pub.curve, ec.SECP256R1
        ):
            curve_name = getattr(getattr(pub, "curve", None), "name", type(pub).__name__)
            raise ValueError(
                f"ES256 requires a P-256 (secp256r1) public key; got {curve_name}"
            )
        return pub
    if isinstance(sig.get("publicKey_b64"), str):
        raw = _b64d(sig["publicKey_b64"])
        if len(raw) != 65 or raw[0] != 0x04:
            raise ValueError(
                "ES256 publicKey_b64 must be an uncompressed 65-byte SEC1 point "
                f"(0x04 || X || Y); got {len(raw)} bytes"
            )
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    raise KeyError("ES256 signature missing publicKey_b64 / publicKeyDer")


def _ecdsa_signature_bytes(sig: dict[str, Any]) -> tuple[bytes, str]:
    """Return (signature_bytes, format) — format is 'der' or 'compact-64'."""
    if isinstance(sig.get("signature_der"), str):
        return _b64d(sig["signature_der"]), "der"
    for key in ("signature_b64", "signature_compact_b64"):
        if isinstance(sig.get(key), str):
            return _b64d(sig[key]), "compact-64"
    raise KeyError("ES256 signature missing signature_b64 / signature_compact_b64 / signature_der")


def _compact_to_der_ecdsa(compact: bytes) -> bytes:
    """Convert 64-byte r||s compact ECDSA signature to ASN.1 DER form."""
    if len(compact) != 64:
        raise ValueError(f"expected 64-byte compact ECDSA signature, got {len(compact)}")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    r = int.from_bytes(compact[:32], "big")
    s = int.from_bytes(compact[32:], "big")
    return encode_dss_signature(r, s)


def verify_es256(canonical: bytes, sig: dict[str, Any]) -> VerifyResult:
    """ES256 verifier — accepts DER or raw key + DER or compact signature.

    The AlgoVoi substrate-author convention accepts every standard ES256
    public-key encoding (DER-encoded SubjectPublicKeyInfo OR raw uncompressed
    65-byte SEC1) and every standard ES256 signature encoding (ASN.1 DER OR
    64-byte compact r||s). This makes the convention producer-symmetric:
    Python-side (DER) and TypeScript-side (raw + compact) artefacts both
    verify without translation.
    """
    try:
        pub = _load_p256_public_key(sig)
        sig_bytes, fmt = _ecdsa_signature_bytes(sig)
        if fmt == "compact-64":
            sig_bytes = _compact_to_der_ecdsa(sig_bytes)
        pub.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
        return VerifyResult(algorithm="ES256", ok=True)
    except InvalidSignature:
        return VerifyResult(algorithm="ES256", ok=False, detail="signature invalid")
    except Exception as exc:
        return VerifyResult(algorithm="ES256", ok=False, detail=f"{type(exc).__name__}: {exc}")


def verify_ed25519(canonical: bytes, sig: dict[str, Any]) -> VerifyResult:
    """Ed25519 verifier per the AP2 PQC v0 ``signatures[].Ed25519`` shape."""
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(sig["publicKey_b64"]))
        pub.verify(_b64d(sig["signature_b64"]), canonical)
        return VerifyResult(algorithm="Ed25519", ok=True)
    except InvalidSignature:
        return VerifyResult(algorithm="Ed25519", ok=False, detail="signature invalid")
    except Exception as exc:
        return VerifyResult(algorithm="Ed25519", ok=False, detail=f"{type(exc).__name__}: {exc}")


def verify_falcon_1024(canonical: bytes, sig: dict[str, Any]) -> VerifyResult:
    """Falcon-1024 verifier per the AP2 PQC v0 ``signatures[].Falcon-1024`` shape.

    The Falcon-1024 primitive is PQClean reference C via the ``pqcrypto`` PyPI
    package. This function applies the AlgoVoi-substrate verifier discipline
    around that primitive.
    """
    try:
        ok = _falcon_1024.verify(
            _b64d(sig["publicKey_b64"]),
            canonical,
            _b64d(sig["signature_b64"]),
        )
        return VerifyResult(
            algorithm="Falcon-1024",
            ok=ok,
            detail="" if ok else "pqcrypto.falcon_1024.verify returned False",
        )
    except Exception as exc:
        return VerifyResult(
            algorithm="Falcon-1024", ok=False, detail=f"{type(exc).__name__}: {exc}"
        )


def verify_ml_dsa_65(canonical: bytes, sig: dict[str, Any]) -> VerifyResult:
    """ML-DSA-65 verifier per the AP2 PQC v0 ``signatures[].ML-DSA-65`` shape.

    The ML-DSA-65 primitive is PQClean reference C via the ``pqcrypto`` PyPI
    package. This function applies the AlgoVoi-substrate verifier discipline
    around that primitive.
    """
    try:
        ok = _ml_dsa_65.verify(
            _b64d(sig["publicKey_b64"]),
            canonical,
            _b64d(sig["signature_b64"]),
        )
        return VerifyResult(
            algorithm="ML-DSA-65",
            ok=ok,
            detail="" if ok else "pqcrypto.ml_dsa_65.verify returned False",
        )
    except Exception as exc:
        return VerifyResult(
            algorithm="ML-DSA-65", ok=False, detail=f"{type(exc).__name__}: {exc}"
        )


_VERIFIERS = {
    "ES256": verify_es256,
    "Ed25519": verify_ed25519,
    "Falcon-1024": verify_falcon_1024,
    "ML-DSA-65": verify_ml_dsa_65,
}


def verify_signature(
    canonical: bytes,
    algorithm: str,
    sig: dict[str, Any],
) -> VerifyResult:
    """Dispatch verification for a single signature.

    Applies the fail-closed substrate rule: unknown ``algorithm`` raises
    :class:`UnknownSignatureAlgorithm`. The signing-side caller is expected
    to use only registered values.
    """
    lookup_signature_algorithm(algorithm)  # raises UnknownSignatureAlgorithm
    verifier = _VERIFIERS.get(algorithm)
    if verifier is None:
        # algorithm is in the registry but no verifier is implemented in this
        # package (e.g. SLH-DSA, HMAC). Caller can extend by registering its
        # own verifier; this is intentional substrate vs. implementation
        # separation.
        return VerifyResult(
            algorithm=algorithm,
            ok=False,
            detail=(
                f"algorithm {algorithm!r} is in the recommended-values registry "
                f"but no verifier is implemented in this package; provide your "
                f"own verifier or use an extension"
            ),
        )
    return verifier(canonical, sig)


_MISSING = object()


def verify_artefact(artefact: dict[str, Any]) -> ArtefactVerifyResult:
    """Verify an AP2 PQC v0 artefact end-to-end.

    Steps:

    1. Recompute JCS canonical bytes from ``artefact["mandate_body"]`` (or
       ``artefact["payload"]`` as a fallback — both keys are accepted so that
       producers using either convention verify cleanly).
    2. Confirm the recomputed SHA-256 matches ``artefact["expected_canonical_sha256"]``.
    3. For each declared signature, dispatch the per-scheme verifier.
       Unknown identifiers cause :class:`UnknownSignatureAlgorithm` to be
       raised — this is the fail-closed substrate rule.

    Raises :exc:`ValueError` if neither ``mandate_body`` nor ``payload`` is
    present, or if ``expected_canonical_sha256`` is absent.

    Returns :class:`ArtefactVerifyResult` carrying the canonical-bytes check
    plus the per-signature outcomes.
    """
    payload = artefact.get("mandate_body", _MISSING)
    if payload is _MISSING:
        payload = artefact.get("payload", _MISSING)
    if payload is _MISSING:
        raise ValueError("artefact must declare either 'mandate_body' or 'payload'")

    expected_sha = artefact.get("expected_canonical_sha256", _MISSING)
    if expected_sha is _MISSING:
        raise ValueError("artefact is missing required field 'expected_canonical_sha256'")

    canonical = jcs_canonical_bytes(payload)
    recomputed_sha = "sha256:" + hashlib.sha256(canonical).hexdigest()
    sha_ok = recomputed_sha == expected_sha

    canon_version = artefact.get("canon_version", _MISSING_CANON_VERSION)
    canon_version_ok = (
        canon_version is _MISSING_CANON_VERSION or canon_version == CANON_VERSION
    )

    results: list[VerifyResult] = []
    for algorithm, sig in artefact.get("signatures", {}).items():  # type: ignore[union-attr]
        results.append(verify_signature(canonical, algorithm, sig))

    return ArtefactVerifyResult(
        canonical_sha_ok=sha_ok,
        canonical_sha_recomputed=recomputed_sha,
        canonical_sha_expected=expected_sha,
        signatures=results,
        canon_version=(
            None if canon_version is _MISSING_CANON_VERSION else canon_version
        ),
        canon_version_ok=canon_version_ok,
    )


__all__ = [
    "VerifyResult",
    "ArtefactVerifyResult",
    "UnknownSignatureAlgorithm",
    "verify_es256",
    "verify_ed25519",
    "verify_falcon_1024",
    "verify_ml_dsa_65",
    "verify_signature",
    "verify_artefact",
    "KNOWN_SIGNATURE_ALGORITHMS",
]
