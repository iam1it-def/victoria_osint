"""Encryption for third-party API keys stored in the credential vault.

``settings.secret_key`` already signs JWTs (``core/security.py``). Reusing it directly as an
AES/Fernet key would mean a single secret does two cryptographically distinct jobs — a
compromise or future algorithm change to one now has blast radius on the other, and key
separation is free to get right up front. HKDF (RFC 5869) derives a purpose-specific key from
the same secret, with an ``info`` string that scopes it to this use only; nothing exotic is
needed here (no per-record salt, no rotation scheme) so HKDF-Expand's simplicity is enough —
a full random-salt HKDF-Extract would add nothing since the input keying material is already
high-entropy.

Fernet (AES-128-CBC + HMAC-SHA256, both authenticated) is used for the actual encryption.
Fernet tokens are self-contained: the IV and the HMAC both live inside the token bytes, so
there is nothing meaningful to split out into the ``Credential.nonce`` column. Rather than
inventing a fake nonce, ``nonce`` is left as an empty ``bytes`` — the whole token goes in
``ciphertext``. (The alternative was raw AES-GCM via ``cryptography.hazmat...aead.AESGCM``
with a real random nonce column; Fernet was chosen because it is the simpler, harder-to-
misuse API and this data is small, textual API keys, not a high-throughput binary stream.)
"""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import Settings

#: Scopes the derived key to this exact purpose so it can never collide with a key derived
#: for something else from the same secret.
_HKDF_INFO = b"victoria.credentials.fernet.v1"


class DecryptionError(Exception):
    """The stored ciphertext could not be decrypted with the current secret key.

    Never includes the ciphertext or any plaintext in its message.
    """


def _derive_fernet_key(settings: Settings) -> bytes:
    """HKDF-Expand-SHA256(secret_key, info) -> 32 bytes -> urlsafe-base64, as Fernet requires."""
    prk = settings.secret_key.encode("utf-8")
    # A single HKDF-Expand step (RFC 5869 §2.3) with T(0) = empty string is sufficient to
    # produce one 32-byte block; a second round is unnecessary since HMAC-SHA256's output is
    # already the full 32 bytes we need.
    okm = hmac.new(prk, _HKDF_INFO + b"\x01", hashlib.sha256).digest()
    return base64.urlsafe_b64encode(okm)


def encrypt_api_key(plaintext: str, settings: Settings) -> tuple[bytes, bytes]:
    """Encrypt an API key for storage. Returns ``(ciphertext, nonce)`` for the model's
    columns; ``nonce`` is always empty (see module docstring)."""
    fernet = Fernet(_derive_fernet_key(settings))
    token = fernet.encrypt(plaintext.encode("utf-8"))
    return token, b""


def decrypt_api_key(ciphertext: bytes, nonce: bytes, settings: Settings) -> str:  # noqa: ARG001
    """Decrypt a stored API key. Raises ``DecryptionError`` on any failure — corrupt data,
    a rotated secret key, tampering — never leaking why beyond that fact."""
    fernet = Fernet(_derive_fernet_key(settings))
    try:
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken as exc:
        raise DecryptionError("credential could not be decrypted") from exc
    return plaintext.decode("utf-8")
