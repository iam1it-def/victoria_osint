"""TOTP multi-factor authentication (ARCHITECTURE Phase 3).

The stored secret is encrypted with the same HKDF-then-Fernet construction
``services.credentials`` uses for third-party API keys, but derived with its own ``info``
string — a compromised MFA secret and a compromised connector API key are different
severities of incident, and deriving them from the same secret with different scoping is
what keeps a future key-rotation or algorithm change to one from having to reason about
the other (see ``services.credentials``' module docstring for the fuller argument; this
module deliberately does not import that one, to keep the two independent rather than
accidentally coupled through a shared private helper).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import UTC, datetime

import pyotp
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import Settings

_HKDF_INFO = b"victoria.mfa.totp.fernet.v1"

#: TOTP's own spec (RFC 6238) already tolerates modest clock drift; one step on either
#: side of "now" is standard practice for not locking out a user over a few seconds of
#: skew, without opening a window wide enough to make brute-forcing meaningfully easier.
_VALID_WINDOW = 1


class MfaError(Exception):
    """A TOTP code was rejected — wrong, expired, or already used. No further detail."""


def _derive_fernet_key(settings: Settings) -> bytes:
    prk = settings.secret_key.encode("utf-8")
    okm = hmac.new(prk, _HKDF_INFO + b"\x01", hashlib.sha256).digest()
    return base64.urlsafe_b64encode(okm)


def generate_secret() -> str:
    """A fresh base32 TOTP secret — one per enrollment attempt, never reused."""
    return pyotp.random_base32()


def provisioning_uri(secret: str, *, email: str, issuer: str = "OSINT Victoria") -> str:
    """The ``otpauth://`` URI an authenticator app scans as a QR code."""
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def encrypt_secret(secret: str, settings: Settings) -> str:
    return Fernet(_derive_fernet_key(settings)).encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str, settings: Settings) -> str:
    try:
        token = ciphertext.encode("ascii")
        return Fernet(_derive_fernet_key(settings)).decrypt(token).decode("utf-8")
    except InvalidToken as exc:
        raise MfaError("stored MFA secret could not be decrypted") from exc


def verify_code(secret: str, code: str, *, last_used_step: int | None) -> int:
    """Verify a TOTP code and return the time-step it was valid for.

    Raises ``MfaError`` for a wrong code *or* a correct-but-already-used one — a caller
    that received an ``MfaError`` cannot distinguish which, by design: telling an attacker
    "that code was right but already spent" is strictly more information than "wrong".
    """
    totp = pyotp.TOTP(secret)
    now = datetime.now(UTC)
    step = totp.timecode(now)
    # `valid_window` accepts a code from a nearby step, but verification must still land
    # on the specific step actually presented — mixing "which step matched" into a range
    # check would make one accepted call ambiguous about what to record as spent.
    matched = None
    for offset in range(-_VALID_WINDOW, _VALID_WINDOW + 1):
        candidate_step = step + offset
        candidate_time = datetime.fromtimestamp(candidate_step * totp.interval, tz=UTC)
        if totp.verify(code, for_time=candidate_time):
            matched = candidate_step
            break
    if matched is None:
        raise MfaError("invalid MFA code")
    if last_used_step is not None and matched <= last_used_step:
        raise MfaError("MFA code already used")
    return matched
