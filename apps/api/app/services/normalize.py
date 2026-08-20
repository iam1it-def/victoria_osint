"""Selector detection and canonicalisation.

Normalisation is the foundation of deduplication ([D-4]): two observations refer to the
same entity iff their ``(type, value_normalized)`` pair matches. Getting this wrong either
splits one real identity across many nodes or merges two distinct people — both are
investigation-ruining failures, so the rules here are conservative and explicit.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from app.models.enums import EntityType

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,39}$", re.IGNORECASE)
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{5,20}$")
_BTC_RE = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
_ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")

#: Providers that ignore dots and everything after a "+" in the local part. Folding these
#: is what links "john.doe+shopping@gmail.com" to "johndoe@gmail.com" — and applying the
#: rule to a provider that does NOT do this would wrongly merge two different people.
_DOT_FOLDING_DOMAINS = {"gmail.com", "googlemail.com"}
_PLUS_ADDRESSING_DOMAINS = _DOT_FOLDING_DOMAINS | {
    "outlook.com",
    "hotmail.com",
    "live.com",
    "protonmail.com",
    "proton.me",
    "fastmail.com",
    "yahoo.com",
    "icloud.com",
}


class NormalizationError(ValueError):
    """Raised when a value cannot be canonicalised as the requested type."""


@dataclass(frozen=True, slots=True)
class Selector:
    """A user-supplied input, resolved to a type and canonical form."""

    type: EntityType
    value: str
    value_normalized: str


def detect_type(value: str) -> EntityType:
    """Best-effort type inference for a free-text selector.

    Order matters: an IP looks like nothing else, an email is unambiguous, and a bare
    token could be either a domain or a username — domains win because they carry a TLD.
    """
    v = value.strip()
    if not v:
        raise NormalizationError("empty selector")

    try:
        ipaddress.ip_address(v)
        return EntityType.IP
    except ValueError:
        pass

    if v.lower().startswith(("http://", "https://")):
        return EntityType.URL
    if _EMAIL_RE.match(v):
        return EntityType.EMAIL
    if _ETH_RE.match(v) or _BTC_RE.match(v):
        return EntityType.WALLET
    if _DOMAIN_RE.match(v):
        return EntityType.DOMAIN
    if _PHONE_RE.match(v) and sum(c.isdigit() for c in v) >= 7:
        return EntityType.PHONE
    if _USERNAME_RE.match(v):
        return EntityType.USERNAME
    if " " in v:
        return EntityType.PERSON
    raise NormalizationError(f"cannot infer a selector type for {value!r}")


def normalize(value: str, entity_type: EntityType) -> str:
    """Return the canonical identity form for ``value``."""
    v = value.strip()
    if not v:
        raise NormalizationError("empty value")
    handler = _NORMALIZERS.get(entity_type)
    return handler(v) if handler else v.lower()


def make_selector(value: str, entity_type: EntityType | None = None) -> Selector:
    etype = entity_type or detect_type(value)
    return Selector(type=etype, value=value.strip(), value_normalized=normalize(value, etype))


# ---------------------------------------------------------------------------------------
# Per-type normalisers
# ---------------------------------------------------------------------------------------


def _norm_email(v: str) -> str:
    if not _EMAIL_RE.match(v):
        raise NormalizationError(f"{v!r} is not an email address")
    local, _, domain = v.rpartition("@")
    domain = _norm_domain(domain)
    local = local.lower()
    if domain in _PLUS_ADDRESSING_DOMAINS:
        local = local.split("+", 1)[0]
    if domain in _DOT_FOLDING_DOMAINS:
        local = local.replace(".", "")
    # googlemail.com and gmail.com are the same mailbox.
    if domain == "googlemail.com":
        domain = "gmail.com"
    if not local:
        raise NormalizationError(f"{v!r} normalises to an empty local part")
    return f"{local}@{domain}"


def _norm_domain(v: str) -> str:
    d = v.strip().lower().rstrip(".")
    if d.startswith("*."):  # wildcard cert entries
        d = d[2:]
    try:
        d = d.encode("idna").decode("ascii")  # punycode, defeats homograph tricks
    except UnicodeError as exc:
        raise NormalizationError(f"{v!r} is not a valid domain") from exc
    if not _DOMAIN_RE.match(d):
        raise NormalizationError(f"{v!r} is not a valid domain")
    return d


def _norm_ip(v: str) -> str:
    try:
        # Collapses IPv6 forms: 2001:0db8::0001 and 2001:db8::1 are one address.
        return str(ipaddress.ip_address(v.strip()))
    except ValueError as exc:
        raise NormalizationError(f"{v!r} is not an IP address") from exc


def _norm_phone(v: str) -> str:
    """Digits-only E.164-ish form.

    NOTE: proper E.164 requires a default region, which the analyst supplies per case.
    Phase 1 swaps this for ``phonenumbers.parse`` with the case's default region; until
    then a number without a country code stays as typed and is flagged in attributes.
    """
    digits = re.sub(r"[^\d+]", "", v)
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    if not digits.lstrip("+").isdigit() or len(digits.lstrip("+")) < 6:
        raise NormalizationError(f"{v!r} is not a phone number")
    return digits


def _norm_username(v: str) -> str:
    return v.strip().lstrip("@").lower()


def _norm_wallet(v: str) -> str:
    s = v.strip()
    # EVM addresses are case-insensitive (the mixed case is only an EIP-55 checksum);
    # Bitcoin base58 addresses are NOT, so they must be preserved verbatim.
    return s.lower() if _ETH_RE.match(s) else s


def _norm_url(v: str) -> str:
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(v.strip())
    netloc = parts.netloc.lower()
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _norm_person(v: str) -> str:
    return " ".join(v.split()).lower()


def _norm_mac(v: str) -> str:
    if not _MAC_RE.match(v.strip()):
        raise NormalizationError(f"{v!r} is not a MAC address")
    # Colon-separated uppercase-hex is the canonical form; "-" and lowercase are just as
    # common in the wild (Windows ipconfig uses "-"), so both must collapse to one identity.
    return v.strip().replace("-", ":").upper()


_NORMALIZERS = {
    EntityType.EMAIL: _norm_email,
    EntityType.DOMAIN: _norm_domain,
    EntityType.SUBDOMAIN: _norm_domain,
    EntityType.IP: _norm_ip,
    EntityType.PHONE: _norm_phone,
    EntityType.USERNAME: _norm_username,
    EntityType.WALLET: _norm_wallet,
    EntityType.URL: _norm_url,
    EntityType.PERSON: _norm_person,
    EntityType.ORGANIZATION: _norm_person,
    EntityType.MAC_ADDRESS: _norm_mac,
}
