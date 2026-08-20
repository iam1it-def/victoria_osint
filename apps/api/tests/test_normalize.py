"""Normalisation rules — the foundation of entity deduplication."""

from __future__ import annotations

import pytest

from app.models.enums import EntityType
from app.services.normalize import NormalizationError, detect_type, make_selector, normalize


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("alice@example.com", EntityType.EMAIL),
        ("example.com", EntityType.DOMAIN),
        ("8.8.8.8", EntityType.IP),
        ("2001:db8::1", EntityType.IP),
        ("https://example.com/a", EntityType.URL),
        ("alice_smith", EntityType.USERNAME),
        ("+1 415 555 0132", EntityType.PHONE),
        ("0x" + "a" * 40, EntityType.WALLET),
        ("Jane Q Public", EntityType.PERSON),
    ],
)
def test_detect_type(value: str, expected: EntityType) -> None:
    assert detect_type(value) == expected


def test_gmail_dot_and_plus_folding_merge_to_one_identity() -> None:
    """The whole point of normalisation: these are one mailbox, so one node."""
    canonical = "johndoe@gmail.com"
    for variant in [
        "john.doe@gmail.com",
        "JohnDoe+shopping@gmail.com",
        "j.o.h.n.d.o.e@googlemail.com",
    ]:
        assert normalize(variant, EntityType.EMAIL) == canonical


def test_dot_folding_is_not_applied_to_other_providers() -> None:
    """Folding dots at a provider that treats them as significant would merge two people."""
    assert normalize("john.doe@example.com", EntityType.EMAIL) == "john.doe@example.com"


def test_plus_addressing_is_stripped_at_known_providers() -> None:
    assert normalize("user+tag@outlook.com", EntityType.EMAIL) == "user@outlook.com"


def test_domain_normalisation_strips_wildcards_and_punycodes() -> None:
    assert normalize("*.Example.COM.", EntityType.DOMAIN) == "example.com"
    assert normalize("bücher.de", EntityType.DOMAIN) == "xn--bcher-kva.de"


def test_ipv6_forms_collapse() -> None:
    assert normalize("2001:0DB8:0000::0001", EntityType.IP) == "2001:db8::1"


def test_evm_wallet_is_lowercased_but_bitcoin_is_not() -> None:
    evm = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    assert normalize(evm, EntityType.WALLET) == evm.lower()
    btc = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
    assert normalize(btc, EntityType.WALLET) == btc  # base58 is case-sensitive


def test_username_at_prefix_is_dropped() -> None:
    assert normalize("@Alice", EntityType.USERNAME) == "alice"


def test_invalid_values_raise() -> None:
    with pytest.raises(NormalizationError):
        normalize("not an email", EntityType.EMAIL)
    with pytest.raises(NormalizationError):
        detect_type("")


def test_make_selector_infers_and_normalises() -> None:
    selector = make_selector("  Alice+news@Gmail.com ")
    assert selector.type is EntityType.EMAIL
    assert selector.value_normalized == "alice@gmail.com"
    assert selector.value == "Alice+news@Gmail.com"  # display form preserved
