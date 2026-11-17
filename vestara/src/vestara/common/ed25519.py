# SPDX-License-Identifier: GPL-3.0-or-later
"""Ed25519 signing, key isolation, and trusted public-key registry (RFC 8032).

Security policy (v0.1.1+):
- Production signing and verification require Debian's `python3-cryptography`
  (OpenSSL C backend). If `python3-cryptography` is absent, operations fail
  closed unless `VESTARA_ALLOW_TEST_CRYPTO=1` is explicitly set in the
  environment (used only for offline unit-test runners without C wheels).
- Private signing keys are stored in an isolated `0700` key store outside the
  case workspace (`~/.config/vestara/keys` or `VESTARA_KEY_STORE`). Only the
  public key (`.ed25519.pub`) is stored inside `<case_dir>/keys/`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
from typing import Any

from vestara.common.time import utc_now_iso

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _CryptoPrivKey,
        Ed25519PublicKey as _CryptoPubKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _Encoding,
        PublicFormat as _PublicFormat,
    )

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - exercised when cryptography is absent
    HAS_CRYPTOGRAPHY = False


def _ensure_crypto_backend() -> None:
    """Fail closed if python3-cryptography is unavailable unless test crypto is explicitly enabled."""
    if HAS_CRYPTOGRAPHY:
        return
    if os.environ.get("VESTARA_ALLOW_TEST_CRYPTO") == "1":
        return
    raise RuntimeError(
        "Production cryptographic backend (python3-cryptography) is required but not installed. "
        "Refusing to fall back to pure-Python reference Ed25519 in production mode."
    )


def get_default_key_store_dir() -> Path:
    """Return the isolated directory for private signing keys and the trusted keyring."""
    env_dir = os.environ.get("VESTARA_KEY_STORE", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".config" / "vestara" / "keys").resolve()


def compute_public_key_fingerprint(public_key_hex: str) -> str:
    """Return the full 64-character lowercase SHA-256 hex fingerprint of a 32-byte Ed25519 public key."""
    pub_bytes = bytes.fromhex(public_key_hex.strip())
    if len(pub_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes (64 hex chars)")
    return hashlib.sha256(pub_bytes).hexdigest()


# ---- Pure-Python RFC 8032 Ed25519 test reference implementation -------------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)

_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_ZERO = (0, 1, 1, 0)


def _point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _scalar_mult(
    s: int, p: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    res = _ZERO
    cur = p
    while s > 0:
        if s & 1:
            res = _point_add(res, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return res


def _point_encode(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    out[31] |= (xp & 1) << 7
    return bytes(out)


def _point_decode(enc: bytes) -> tuple[int, int, int, int]:
    if len(enc) != 32:
        raise ValueError("Invalid Ed25519 point length")
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    x_sign = (enc[31] >> 7) & 1
    if y >= _P:
        raise ValueError("Invalid Ed25519 y-coordinate")
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("Point is not on the Ed25519 curve")
    if x == 0 and x_sign == 1:
        raise ValueError("Invalid Ed25519 x=0 sign bit")
    if (x & 1) != x_sign:
        x = _P - x
    return x, y, 1, (x * y) % _P


def _pure_public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _point_encode(_scalar_mult(a, _B))


def _pure_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _point_encode(_scalar_mult(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_scalar_mult(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _pure_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_enc = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        a_pt = _point_decode(public_key)
        r_pt = _point_decode(r_enc)
    except ValueError:
        return False
    k = int.from_bytes(
        hashlib.sha512(r_enc + public_key + message).digest(), "little"
    ) % _L
    lhs = _scalar_mult(8, _scalar_mult(s, _B))
    rhs = _scalar_mult(8, _point_add(r_pt, _scalar_mult(k, a_pt)))
    return _point_encode(lhs) == _point_encode(rhs)


# ---- Public API -------------------------------------------------------------
@dataclass(frozen=True)
class SigningKeyPair:
    """Ed25519 signing keypair used for custody checkpoints and manifests."""

    private_seed_hex: str
    public_key_hex: str
    key_id: str

    @property
    def fingerprint_sha256(self) -> str:
        return compute_public_key_fingerprint(self.public_key_hex)

    @classmethod
    def generate(cls) -> SigningKeyPair:
        seed = secrets.token_bytes(32)
        return cls.from_seed(seed)

    @classmethod
    def from_seed(cls, seed: bytes) -> SigningKeyPair:
        _ensure_crypto_backend()
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        if HAS_CRYPTOGRAPHY:
            priv = _CryptoPrivKey.from_private_bytes(seed)
            pub_bytes = priv.public_key().public_bytes(
                encoding=_Encoding.Raw, format=_PublicFormat.Raw
            )
        else:
            pub_bytes = _pure_public_key_from_seed(seed)
        pub_hex = pub_bytes.hex()
        key_id = hashlib.sha256(pub_bytes).hexdigest()[:16]
        return cls(
            private_seed_hex=seed.hex(),
            public_key_hex=pub_hex,
            key_id=key_id,
        )

    def save_public_key_file(self, pub_dir: Path) -> Path:
        """Save only the public key (.ed25519.pub) inside the case workspace."""
        pub_dir.mkdir(parents=True, exist_ok=True)
        pub_path = pub_dir / f"{self.key_id}.ed25519.pub"
        pub_payload = {
            "algorithm": "Ed25519",
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "fingerprint_sha256": self.fingerprint_sha256,
        }
        pub_path.write_text(json.dumps(pub_payload, indent=2) + "\n", encoding="utf-8")
        return pub_path

    def save_private_key_file(self, priv_store_dir: Path) -> Path:
        """Save the private key (.ed25519.key) with 0600 permissions in an isolated store."""
        priv_store_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(priv_store_dir, 0o700)
        except OSError:
            pass
        priv_path = priv_store_dir / f"{self.key_id}.ed25519.key"
        priv_payload = {
            "algorithm": "Ed25519",
            "key_id": self.key_id,
            "private_seed_hex": self.private_seed_hex,
            "public_key_hex": self.public_key_hex,
            "fingerprint_sha256": self.fingerprint_sha256,
        }
        priv_path.write_text(json.dumps(priv_payload, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass
        return priv_path

    def save_keypair_files(
        self,
        pub_dir: Path,
        priv_store_dir: Path | None = None,
    ) -> tuple[Path, Path]:
        """Save private key in isolated `priv_store_dir` and public key in `pub_dir`."""
        effective_priv_dir = Path(priv_store_dir).resolve() if priv_store_dir else pub_dir.resolve()
        priv_path = self.save_private_key_file(effective_priv_dir)
        pub_path = self.save_public_key_file(pub_dir)
        return priv_path, pub_path

    @classmethod
    def load_private_key_file(cls, priv_path: Path) -> SigningKeyPair:
        data = json.loads(priv_path.read_text(encoding="utf-8"))
        seed = bytes.fromhex(data["private_seed_hex"])
        kp = cls.from_seed(seed)
        if kp.public_key_hex != data.get("public_key_hex") or kp.key_id != data.get("key_id"):
            raise ValueError("Corrupted Ed25519 key file: public key or key_id mismatch")
        return kp


def load_public_key_spec(spec_or_path: str | Path) -> str:
    """Resolve a public key from a .pub JSON file path or raw 64-char hex string."""
    raw = str(spec_or_path).strip()
    candidate = Path(raw)
    if candidate.is_file():
        data = json.loads(candidate.read_text(encoding="utf-8"))
        pub_hex = str(data.get("public_key_hex", "")).strip().lower()
    else:
        pub_hex = raw.lower()
    if len(bytes.fromhex(pub_hex)) != 32:
        raise ValueError(f"Invalid Ed25519 public key specification: {spec_or_path!r}")
    return pub_hex


class TrustedKeyStore:
    """Manages an examiner's independent trusted public-key registry (`trusted_keys.json`)."""

    def __init__(self, store_dir: Path | str | None = None) -> None:
        self.store_dir = Path(store_dir).resolve() if store_dir else get_default_key_store_dir()
        self.registry_path = self.store_dir / "trusted_keys.json"

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.registry_path.is_file():
            return {}
        data = json.loads(self.registry_path.read_text(encoding="utf-8"))
        return data.get("keys", {})

    def _save(self, keys: dict[str, dict[str, Any]]) -> None:
        self.store_dir.mkdir(parents=True, exist_ok=True)
        payload = {"schema": "vestara.trusted-keys.v1", "keys": keys}
        self.registry_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def add_key(self, public_key_hex: str, label: str = "") -> dict[str, Any]:
        pub_hex = load_public_key_spec(public_key_hex)
        fp = compute_public_key_fingerprint(pub_hex)
        key_id = fp[:16]
        keys = self._load()
        entry = {
            "key_id": key_id,
            "public_key_hex": pub_hex,
            "fingerprint_sha256": fp,
            "label": label,
            "status": "TRUSTED",
            "added_at": utc_now_iso(),
        }
        keys[key_id] = entry
        self._save(keys)
        return entry

    def revoke_key(self, key_id_or_pub: str) -> dict[str, Any]:
        keys = self._load()
        target_id = key_id_or_pub.strip().lower()[:16]
        if target_id not in keys:
            raise KeyError(f"Key ID {target_id!r} not found in trusted key store")
        keys[target_id]["status"] = "REVOKED"
        keys[target_id]["revoked_at"] = utc_now_iso()
        self._save(keys)
        return keys[target_id]

    def list_keys(self) -> list[dict[str, Any]]:
        keys = self._load()
        return [keys[k] for k in sorted(keys.keys())]

    def evaluate_key_trust(
        self,
        public_key_hex: str,
        explicit_trusted_pubkey: str | Path | None = None,
    ) -> tuple[str, str | None]:
        """Return `(trust_state, error_message)` where `trust_state` is TRUSTED, UNTRUSTED, or REVOKED."""
        pub_norm = public_key_hex.strip().lower()
        fp = compute_public_key_fingerprint(pub_norm)
        key_id = fp[:16]

        if explicit_trusted_pubkey is not None:
            expected_pub = load_public_key_spec(explicit_trusted_pubkey)
            if pub_norm != expected_pub:
                return (
                    "UNTRUSTED",
                    f"Signer public key ({key_id}) does not match explicitly required trusted key "
                    f"({compute_public_key_fingerprint(expected_pub)[:16]})",
                )
            return ("TRUSTED", None)

        keys = self._load()
        rec = keys.get(key_id)
        if rec is None:
            return ("UNTRUSTED", None)
        if rec.get("public_key_hex") != pub_norm:
            return ("UNTRUSTED", f"Key ID collision or mismatch for {key_id}")
        if rec.get("status") == "REVOKED":
            return ("REVOKED", f"Signing key {key_id} is marked REVOKED in trusted key store")
        if rec.get("status") == "TRUSTED":
            return ("TRUSTED", None)
        return ("UNTRUSTED", None)


def sign_bytes(private_seed_hex: str, message: bytes) -> str:
    """Return the 64-byte Ed25519 signature as lowercase hex."""
    _ensure_crypto_backend()
    seed = bytes.fromhex(private_seed_hex)
    if HAS_CRYPTOGRAPHY:
        priv = _CryptoPrivKey.from_private_bytes(seed)
        return priv.sign(message).hex()
    return _pure_sign(seed, message).hex()


def verify_signature(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """Verify an Ed25519 signature (hex) against a public key (hex) and message."""
    _ensure_crypto_backend()
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    if HAS_CRYPTOGRAPHY:
        try:
            pub = _CryptoPubKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, message)
            return True
        except (_CryptoInvalidSignature, ValueError):
            return False
    return _pure_verify(pub_bytes, message, sig_bytes)
