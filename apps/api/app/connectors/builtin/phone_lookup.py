"""Offline phone-number intelligence via Google's ``libphonenumber`` (the ``phonenumbers``
port, used by real-world OSINT tooling such as PhoneInfoga for exactly this step).

This connector makes no network request at all — everything it reports (validity, number
type guess, region, carrier, timezone) comes from ``phonenumbers``' bundled metadata tables,
which is itself real OSINT tradecraft: carrier/geocoder/timezone lookups from the number's
structure are the first, keyless pass every phone-OSINT workflow runs before touching a paid
lookup API. Because there is no upstream to fail, this connector has no "not found" path
distinct from "not a parseable number" — an unparseable input is an empty result, not an
error.

The finding this connector must never overstate: carrier/region metadata describes the
*number range*, not the current subscriber. Numbers are ported between carriers and resold
constantly, so this is corroborating context for an analyst, not an identity claim — hence
the same conservative confidence ceiling the rest of this module's siblings use for anything
derived rather than directly observed.
"""

from __future__ import annotations

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorResult,
    EntityFinding,
    RawRecord,
)
from app.models.enums import EntityType, LegalClass, Method, SourceCategory

try:
    import phonenumbers
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import timezone as pn_timezone
except ImportError:  # pragma: no cover - dependency is declared; guards a broken install
    phonenumbers = None  # type: ignore[assignment]

#: Regions tried, in order, when the number carries no country code of its own. Best-effort:
#: a bare national number is genuinely ambiguous without case context, so this is a guess,
#: not an authority — the attributes record which region (if any) made it parse.
_FALLBACK_REGIONS = ("US", "GB", "DE", "FR", "RU", "UA", "IN", "CN", "BR", "NG")

_NUMBER_TYPE_NAMES = (
    {
        phonenumbers.PhoneNumberType.FIXED_LINE if phonenumbers else -1: "fixed_line",
        phonenumbers.PhoneNumberType.MOBILE if phonenumbers else -2: "mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE if phonenumbers else -3: (
            "fixed_line_or_mobile"
        ),
        phonenumbers.PhoneNumberType.TOLL_FREE if phonenumbers else -4: "toll_free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE if phonenumbers else -5: "premium_rate",
        phonenumbers.PhoneNumberType.SHARED_COST if phonenumbers else -6: "shared_cost",
        phonenumbers.PhoneNumberType.VOIP if phonenumbers else -7: "voip",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER if phonenumbers else -8: "personal_number",
        phonenumbers.PhoneNumberType.PAGER if phonenumbers else -9: "pager",
        phonenumbers.PhoneNumberType.UAN if phonenumbers else -10: "uan",
        phonenumbers.PhoneNumberType.VOICEMAIL if phonenumbers else -11: "voicemail",
        phonenumbers.PhoneNumberType.UNKNOWN if phonenumbers else -12: "unknown",
    }
    if phonenumbers
    else {}
)


def _parse(entity_value: str) -> phonenumbers.PhoneNumber | None:
    if entity_value.startswith("+"):
        try:
            return phonenumbers.parse(entity_value, None)
        except phonenumbers.NumberParseException:
            return None
    for region in _FALLBACK_REGIONS:
        try:
            parsed = phonenumbers.parse(entity_value, region)
        except phonenumbers.NumberParseException:
            continue
        if phonenumbers.is_valid_number(parsed):
            return parsed
    return None


class PhoneLookupConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="phone_lookup",
        name="Phone number analysis",
        category=SourceCategory.IDENTITY,
        upstream_family="libphonenumber",
        accepts=frozenset({EntityType.PHONE}),
        reliability=0.6,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        # No network egress at all, so this can run far hotter than the rate-limited
        # keyless HTTP connectors without touching anyone's infrastructure.
        rate_limit_per_second=50.0,
        description=(
            "Offline validity, type, region, carrier and timezone analysis of a phone "
            "number via libphonenumber's bundled metadata — no network request made."
        ),
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        del ctx  # unused: this connector makes no HTTP calls
        if phonenumbers is None:  # pragma: no cover - dependency guard
            return ConnectorResult(empty_reason="phonenumbers library is not installed")

        parsed = _parse(entity_value)
        if parsed is None or not phonenumbers.is_valid_number(parsed):
            return ConnectorResult(
                empty_reason=f"{entity_value!r} does not parse as a valid phone number"
            )

        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        international = phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        )
        region = phonenumbers.region_code_for_number(parsed)
        number_type = _NUMBER_TYPE_NAMES.get(phonenumbers.number_type(parsed), "unknown")
        carrier_name = pn_carrier.name_for_number(parsed, "en") or None
        region_description = pn_geocoder.description_for_number(parsed, "en") or None
        timezones = list(pn_timezone.time_zones_for_number(parsed))

        attributes = {
            "e164": e164,
            "international_format": international,
            "country_code": parsed.country_code,
            "region": region,
            "number_type": number_type,
            "carrier": carrier_name,
            "geo_description": region_description,
            "timezones": timezones,
            "possible": phonenumbers.is_possible_number(parsed),
        }

        rationale_bits = [f"valid {number_type} number"]
        if region:
            rationale_bits.append(f"region {region}")
        if carrier_name:
            rationale_bits.append(f"carrier range {carrier_name}")
        rationale = "libphonenumber: " + ", ".join(rationale_bits)

        raw = RawRecord(
            content=repr(attributes).encode(),
            content_type="text/plain",
            request_meta={"source": "phonenumbers offline metadata", "input": entity_value},
        )

        result = ConnectorResult(raw=[raw])
        result.entities.append(
            EntityFinding(
                type=EntityType.PHONE,
                value=e164,
                attributes=attributes,
                method=Method.HEURISTIC,
                confidence=0.65,
                rationale=rationale,
            )
        )
        result.stats = {"e164": e164, "number_type": number_type}
        return result
