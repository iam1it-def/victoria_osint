"""Connector tests.

CI never touches the network: connectors are driven through a fake ``HttpClient`` serving
recorded fixtures. A test that depends on crt.sh being up is a test that fails for reasons
unrelated to our code.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.connectors.base import ConnectorContext, ConnectorError, ConnectorSkipped, RawRecord
from app.connectors.builtin import username_enum as username_enum_mod
from app.connectors.builtin.abuseipdb import ABUSEIPDB_URL, AbuseIpDbConnector
from app.connectors.builtin.btc_wallet import BTC_RAWADDR_URL, BtcWalletConnector
from app.connectors.builtin.censys import CENSYS_HOST_URL, CensysConnector
from app.connectors.builtin.crtsh import CrtShConnector
from app.connectors.builtin.dns import DOH_URL, DnsConnector
from app.connectors.builtin.email_derive import EmailDeriveConnector
from app.connectors.builtin.etherscan import ETHERSCAN_URL, EtherscanConnector
from app.connectors.builtin.hibp import HIBP_PASTE_URL, HIBP_URL, HibpConnector
from app.connectors.builtin.hunter import HUNTER_URL, HunterConnector
from app.connectors.builtin.ip_geolocation import IP_API_URL, IpGeolocationConnector
from app.connectors.builtin.mac_vendor import MACVENDORS_URL, MacVendorConnector
from app.connectors.builtin.netlas import NETLAS_DOMAIN_URL, NETLAS_HOST_URL, NetlasConnector
from app.connectors.builtin.pastebin_dump import PSBDMP_URL, PastebinDumpConnector
from app.connectors.builtin.phone_lookup import PhoneLookupConnector
from app.connectors.builtin.rdap_domain import RDAP_URL as RDAP_DOMAIN_URL
from app.connectors.builtin.rdap_domain import RdapDomainConnector
from app.connectors.builtin.rdap_ip import RDAP_AUTNUM_URL, RDAP_IP_URL, RdapIpConnector
from app.connectors.builtin.shodan import SHODAN_HOST_URL, ShodanConnector
from app.connectors.builtin.username_enum import UsernameEnumConnector
from app.connectors.builtin.virustotal import VT_DOMAIN_URL, VT_IP_URL, VirusTotalConnector
from app.connectors.builtin.wayback import CDX_URL, WaybackConnector
from app.connectors.registry import ConnectorRegistry
from app.models.enums import EntityType, RelationshipType


class FakeHttp:
    """Stand-in for the runtime HTTP client."""

    def __init__(self, payload: Any = None, error: Exception | None = None) -> None:
        self.payload = payload
        self.error = error
        self.calls: list[str] = []

    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]:
        self.calls.append(url)
        if self.error is not None:
            raise self.error
        body = json.dumps(self.payload).encode()
        return self.payload, RawRecord(content=body, request_meta={"url": url})

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]:
        self.calls.append(url)
        return "", RawRecord(content=b"", request_meta={"url": url})


CT_FIXTURE = [
    {
        "name_value": "www.example.com\nexample.com",
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "not_before": "2024-01-05T00:00:00",
        "id": 1,
    },
    {
        "name_value": "*.api.example.com",
        "issuer_name": "CN=R3",
        "not_before": "2024-02-01T00:00:00",
    },
    # A shared certificate covering an unrelated domain — must NOT be ingested.
    {"name_value": "unrelated-tenant.net", "issuer_name": "CN=R3"},
    # SAN carrying an email address — not a hostname.
    {"name_value": "admin@example.com", "issuer_name": "CN=R3"},
]


async def test_email_derive_produces_domain_and_username() -> None:
    result = await EmailDeriveConnector().collect(
        ConnectorContext(http=FakeHttp()), "johndoe@gmail.com"
    )
    by_type = {e.type: e for e in result.entities}
    assert by_type[EntityType.DOMAIN].value == "gmail.com"
    assert by_type[EntityType.DOMAIN].confidence == 1.0
    assert by_type[EntityType.USERNAME].value == "johndoe"
    assert len(result.relationships) == 2
    assert all(r.rationale for r in result.relationships), "every edge needs an explanation"


async def test_corporate_local_part_is_a_weaker_username_signal() -> None:
    free = await EmailDeriveConnector().collect(ConnectorContext(http=FakeHttp()), "jdoe@gmail.com")
    corp = await EmailDeriveConnector().collect(ConnectorContext(http=FakeHttp()), "jdoe@acme.com")
    free_user = next(e for e in free.entities if e.type is EntityType.USERNAME)
    corp_user = next(e for e in corp.entities if e.type is EntityType.USERNAME)
    assert corp_user.confidence < free_user.confidence


async def test_email_derive_makes_no_network_calls() -> None:
    http = FakeHttp()
    await EmailDeriveConnector().collect(ConnectorContext(http=http), "a@b.com")
    assert http.calls == []


async def test_crtsh_extracts_hosts_and_rejects_out_of_scope() -> None:
    result = await CrtShConnector().collect(
        ConnectorContext(http=FakeHttp(CT_FIXTURE)), "example.com"
    )
    hosts = {e.value for e in result.entities if e.type is not EntityType.CERTIFICATE}
    assert hosts == {"example.com", "www.example.com", "api.example.com"}
    assert "unrelated-tenant.net" not in hosts, "shared certs must not drag in other tenants"
    assert "admin@example.com" not in hosts, "email SANs are not hostnames"
    assert result.raw, "a network connector must retain its raw payload for provenance"


async def test_crtsh_edges_link_subdomains_to_the_apex() -> None:
    result = await CrtShConnector().collect(
        ConnectorContext(http=FakeHttp(CT_FIXTURE)), "example.com"
    )
    apex_targets = {
        r.target[1] for r in result.relationships if r.target[0] is not EntityType.CERTIFICATE
    }
    assert apex_targets == {"www.example.com", "api.example.com"}  # apex is not its own child


async def test_crtsh_shared_certificate_becomes_a_pivot_entity() -> None:
    """`id: 1` covers both www.example.com and example.com — that shared certificate must
    surface as its own node connecting the two hostnames, since a SAN cert shared across
    seemingly unrelated hosts is exactly the pivot an OSINT analyst wants to see."""
    result = await CrtShConnector().collect(
        ConnectorContext(http=FakeHttp(CT_FIXTURE)), "example.com"
    )
    cert_entities = [e for e in result.entities if e.type is EntityType.CERTIFICATE]
    assert len(cert_entities) == 1
    cert = cert_entities[0]
    assert cert.value == "crtsh:1"
    assert cert.attributes["issuer"] == "C=US, O=Let's Encrypt, CN=R3"
    assert cert.attributes["crtsh_id"] == 1
    assert cert.confidence == 0.95

    cert_edges = [
        r
        for r in result.relationships
        if r.type is RelationshipType.ISSUED_FOR and r.target == (EntityType.CERTIFICATE, "crtsh:1")
    ]
    assert len(cert_edges) == 2
    sources = {r.source[1] for r in cert_edges}
    assert sources == {"www.example.com", "example.com"}

    # The row without an `id` (the *.api.example.com wildcard) must not fabricate a
    # certificate node — crt.sh gave us no stable identifier for it.
    assert "api.example.com" not in sources
    assert result.stats["certificates"] == 1


async def test_crtsh_empty_result_is_not_an_error() -> None:
    result = await CrtShConnector().collect(ConnectorContext(http=FakeHttp([])), "example.com")
    assert result.entities == []
    assert result.empty_reason is not None


async def test_crtsh_upstream_failure_becomes_a_recoverable_error() -> None:
    """One dead source must be reportable, never fatal to a run."""
    ctx = ConnectorContext(http=FakeHttp(error=TimeoutError("upstream down")))
    with pytest.raises(ConnectorError):
        await CrtShConnector().collect(ctx, "example.com")


def test_registry_filters_by_input_type_and_missing_keys() -> None:
    reg = ConnectorRegistry()
    reg.register(EmailDeriveConnector())
    reg.register(CrtShConnector())

    assert [c.descriptor.id for c in reg.for_entity_type(EntityType.EMAIL)] == ["email_derive"]
    assert [c.descriptor.id for c in reg.for_entity_type(EntityType.DOMAIN)] == ["crtsh"]
    # A case that enabled only crt.sh must not run email_derive.
    assert reg.for_entity_type(EntityType.EMAIL, enabled={"crtsh"}) == []


def test_registry_rejects_duplicate_ids() -> None:
    reg = ConnectorRegistry()
    reg.register(EmailDeriveConnector())
    with pytest.raises(ValueError, match="duplicate"):
        reg.register(EmailDeriveConnector())


class RoutedHttp:
    """Serves canned responses keyed by exact URL; an un-routed URL fails the test loudly
    rather than silently returning something the connector didn't ask for."""

    def __init__(
        self,
        routes: dict[str, Any] | None = None,
        errors: dict[str, Exception] | None = None,
        text_routes: dict[str, str] | None = None,
        text_errors: dict[str, Exception] | None = None,
    ) -> None:
        self.routes = routes or {}
        self.errors = errors or {}
        self.text_routes = text_routes or {}
        self.text_errors = text_errors or {}
        self.calls: list[str] = []
        #: kwargs (e.g. ``headers=``) each call was made with, keyed by call order.
        self.call_kwargs: list[dict[str, Any]] = []

    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]:
        self.calls.append(url)
        self.call_kwargs.append(kwargs)
        if url in self.errors:
            raise self.errors[url]
        if url not in self.routes:
            raise AssertionError(f"unrouted url in test: {url}")
        payload = self.routes[url]
        body = json.dumps(payload).encode()
        return payload, RawRecord(content=body, request_meta={"url": url})

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]:
        self.calls.append(url)
        self.call_kwargs.append(kwargs)
        if url in self.text_errors:
            raise self.text_errors[url]
        if url in self.text_routes:
            text = self.text_routes[url]
            return text, RawRecord(content=text.encode(), request_meta={"url": url})
        if url in self.errors:
            raise self.errors[url]
        return "", RawRecord(content=b"", request_meta={"url": url})


# ---------------------------------------------------------------------------------------
# dns.py
# ---------------------------------------------------------------------------------------


def _doh_url(domain: str, rtype: str) -> str:
    return DOH_URL.format(domain=domain, rtype=rtype)


async def test_dns_extracts_records_across_types() -> None:
    domain = "example.com"
    routes = {
        _doh_url(domain, "A"): {
            "Status": 0,
            "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}],
        },
        _doh_url(domain, "AAAA"): {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": 28,
                    "TTL": 300,
                    "data": "2606:2800:220:1:248:1893:25c8:1946",
                }
            ],
        },
        _doh_url(domain, "MX"): {
            "Status": 0,
            "Answer": [
                {"name": "example.com.", "type": 15, "TTL": 300, "data": "10 mail.example.com."}
            ],
        },
        _doh_url(domain, "NS"): {
            "Status": 0,
            "Answer": [{"name": "example.com.", "type": 2, "TTL": 300, "data": "ns1.example.com."}],
        },
        _doh_url(domain, "TXT"): {
            "Status": 0,
            "Answer": [{"name": "example.com.", "type": 16, "TTL": 300, "data": "v=spf1 -all"}],
        },
    }
    result = await DnsConnector().collect(ConnectorContext(http=RoutedHttp(routes)), domain)

    ips = {e.value for e in result.entities if e.type is EntityType.IP}
    assert ips == {"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
    domains = {e.value for e in result.entities if e.type is EntityType.DOMAIN}
    assert domains == {"mail.example.com", "ns1.example.com"}
    assert any(r.type is RelationshipType.RESOLVES_TO for r in result.relationships)
    assert result.stats["spf_present"] is True
    assert result.stats["dmarc_present"] is False
    assert result.empty_reason is None


async def test_dns_nxdomain_is_not_an_error() -> None:
    domain = "no-such-domain-xyz.test"
    routes = {_doh_url(domain, rtype): {"Status": 3} for rtype in ("A", "AAAA", "MX", "NS", "TXT")}
    result = await DnsConnector().collect(ConnectorContext(http=RoutedHttp(routes)), domain)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# rdap_domain.py
# ---------------------------------------------------------------------------------------

RDAP_DOMAIN_FIXTURE = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
        {"objectClassName": "nameserver", "ldhName": "B.IANA-SERVERS.NET"},
    ],
    "status": ["client transfer prohibited"],
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, LLC"]],
            ],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-08-14T07:04:47Z"},
    ],
}


async def test_rdap_domain_extracts_registrar_and_nameservers() -> None:
    url = RDAP_DOMAIN_URL.format(domain="example.com")
    result = await RdapDomainConnector().collect(
        ConnectorContext(http=RoutedHttp({url: RDAP_DOMAIN_FIXTURE})), "example.com"
    )
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Registrar, LLC"}
    nameservers = {e.value for e in result.entities if e.type is EntityType.DOMAIN}
    assert nameservers == {"a.iana-servers.net", "b.iana-servers.net"}
    assert any(r.type is RelationshipType.REGISTERED_BY for r in result.relationships)
    assert set(result.stats["events"]) == {"registration", "expiration", "last changed"}


async def test_rdap_domain_404_is_empty_not_error() -> None:
    domain = "definitely-unregistered-xyz.test"
    url = RDAP_DOMAIN_URL.format(domain=domain)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")})
    )
    result = await RdapDomainConnector().collect(ctx, domain)
    assert result.entities == []
    assert result.empty_reason is not None


async def test_rdap_domain_other_upstream_failure_still_raises() -> None:
    domain = "example.com"
    url = RDAP_DOMAIN_URL.format(domain=domain)
    ctx = ConnectorContext(http=RoutedHttp(errors={url: ConnectorError("upstream unreachable")}))
    with pytest.raises(ConnectorError):
        await RdapDomainConnector().collect(ctx, domain)


# ---------------------------------------------------------------------------------------
# rdap_ip.py
# ---------------------------------------------------------------------------------------

RDAP_IP_FIXTURE = {
    "objectClassName": "ip network",
    "handle": "NET-93-184-216-0-1",
    "name": "EDGECAST-NETBLK-03",
    "startAddress": "93.184.216.0",
    "endAddress": "93.184.216.255",
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Edgecast Inc."]]],
        }
    ],
    "arin_originas0_originautnums": [15133],
}


async def test_rdap_ip_extracts_org_and_asn() -> None:
    ip = "93.184.216.34"
    ip_url = RDAP_IP_URL.format(ip=ip)
    autnum_url = RDAP_AUTNUM_URL.format(asn=15133)
    routes = {ip_url: RDAP_IP_FIXTURE, autnum_url: {"handle": "AS15133"}}
    result = await RdapIpConnector().collect(ConnectorContext(http=RoutedHttp(routes)), ip)

    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Edgecast Inc."}
    asns = {e.value for e in result.entities if e.type is EntityType.ASN}
    assert asns == {"AS15133"}
    assert all(r.type is RelationshipType.RELATED_TO for r in result.relationships)


async def test_rdap_ip_404_is_empty_not_error() -> None:
    ip = "203.0.113.7"
    url = RDAP_IP_URL.format(ip=ip)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")})
    )
    result = await RdapIpConnector().collect(ctx, ip)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# username_enum.py
#
# The site list now comes from data/sherlock_sites.json (dozens of platforms). Rather than
# hand-routing every URL per test, ``_default_miss_fixture`` routes the whole list to "not
# found" (404 for status-check sites, the configured error string for error-body sites like
# Steam) and individual tests layer explicit hits/errors on top via ``_fixture``.
# ---------------------------------------------------------------------------------------

_SITES_BY_NAME = {s.name: s for s in username_enum_mod._load_sites()}


def _site_url(name: str, username: str) -> str:
    return _SITES_BY_NAME[name].url.format(u=username)


def _fixture(
    username: str,
    hits: dict[str, Any] | None = None,
    extra_errors: dict[str, Exception] | None = None,
) -> RoutedHttp:
    """A ``RoutedHttp`` where every known site defaults to "not found", with ``hits``
    (site name -> payload/body) and ``extra_errors`` (site name -> exception) layered on."""
    routes: dict[str, Any] = {}
    errors: dict[str, Exception] = {}
    text_routes: dict[str, str] = {}

    for site in _SITES_BY_NAME.values():
        url = site.url.format(u=username)
        if site.check == "error_body":
            text_routes[url] = f"<html>{site.error_string} — {username}</html>"
        else:
            errors[url] = ConnectorError(f"upstream {url} returned 404: Not Found")

    for name, payload in (hits or {}).items():
        site = _SITES_BY_NAME[name]
        url = site.url.format(u=username)
        if site.check == "error_body":
            text_routes[url] = payload
        elif site.response == "json":
            routes[url] = payload
            errors.pop(url, None)
        else:
            text_routes[url] = str(payload)
            errors.pop(url, None)

    for name, exc in (extra_errors or {}).items():
        errors[_site_url(name, username)] = exc

    return RoutedHttp(routes=routes, errors=errors, text_routes=text_routes)


async def test_username_enum_finds_hits_and_skips_misses() -> None:
    username = "octocat"
    ctx = ConnectorContext(
        http=_fixture(
            username,
            hits={
                "github": {"login": "octocat", "html_url": "https://github.com/octocat"},
                "gitlab": [],  # empty list -> list_nonempty is False -> still a miss
                "hackernews": None,  # not a dict -> field_present is False -> still a miss
            },
        )
    )
    result = await UsernameEnumConnector().collect(ctx, username)

    profiles = {e.value for e in result.entities if e.type is EntityType.SOCIAL_PROFILE}
    assert profiles == {"github:octocat"}
    assert all(e.confidence <= 0.7 for e in result.entities), (
        "collision-prone signal, capped confidence"
    )
    assert result.stats["hits"] == ["github"]
    assert result.stats["errors"] == {}, "404s and absent error-body markers are misses, not errors"


async def test_username_enum_invalid_handle_is_empty_with_no_network_calls() -> None:
    http = RoutedHttp()
    result = await UsernameEnumConnector().collect(ConnectorContext(http=http), "not a handle!")
    assert result.empty_reason is not None
    assert http.calls == []


async def test_username_enum_one_platform_failure_does_not_sink_the_others() -> None:
    username = "resilient-user"
    ctx = ConnectorContext(
        http=_fixture(
            username,
            hits={"gitlab": [{"username": username}]},
            extra_errors={
                "github": ConnectorError("upstream github.com returned 503: Service Unavailable"),
            },
        )
    )
    result = await UsernameEnumConnector().collect(ctx, username)

    assert result.stats["hits"] == ["gitlab"]
    assert "github" in result.stats["errors"]
    assert "npm" not in result.stats["errors"], "a 404 is a miss, not an error"


async def test_username_enum_error_body_site_detects_hit_and_miss() -> None:
    """Steam-style sites always answer 200; existence hinges on a marker string."""
    username = "realuser"
    ctx = ConnectorContext(
        http=_fixture(username, hits={"steam": "<html>realuser's profile page</html>"})
    )
    result = await UsernameEnumConnector().collect(ctx, username)
    assert "steam" in result.stats["hits"]
    assert result.stats["errors"] == {}


async def test_username_enum_error_body_site_default_is_a_miss() -> None:
    username = "nosuchuser"
    ctx = ConnectorContext(http=_fixture(username))
    result = await UsernameEnumConnector().collect(ctx, username)
    assert "steam" not in result.stats["hits"]


async def test_username_enum_path_field_present_detects_wikipedia_hit() -> None:
    username = "Jimbo_Wales"
    ctx = ConnectorContext(
        http=_fixture(
            username,
            hits={"wikipedia_user": {"query": {"users": [{"userid": 8}]}}},
        )
    )
    result = await UsernameEnumConnector().collect(ctx, username)
    assert "wikipedia_user" in result.stats["hits"]


async def test_username_enum_covers_dozens_of_sites() -> None:
    assert len(_SITES_BY_NAME) >= 30


# ---------------------------------------------------------------------------------------
# shodan.py, hibp.py, hunter.py, virustotal.py
#
# These four are key-gated connectors against services with no available test credentials
# in this environment (see the task write-up). They are exercised only against a fake
# HttpClient driven by fixtures shaped like each service's documented public API response —
# never against the real upstream. Live-upstream response shape is therefore unverified.
# ---------------------------------------------------------------------------------------


async def test_key_gated_connectors_skip_without_a_key() -> None:
    ctx = ConnectorContext(http=RoutedHttp())
    for connector in (
        ShodanConnector(),
        HibpConnector(),
        HunterConnector(),
        VirusTotalConnector(),
        CensysConnector(),
        NetlasConnector(),
    ):
        with pytest.raises(ConnectorSkipped):
            await connector.collect(ctx, "example.com")


# ---- shodan --------------------------------------------------------------------------

SHODAN_FIXTURE = {
    "org": "Example Hosting Inc.",
    "isp": "Example Hosting Inc.",
    "hostnames": ["www.example.com", "example.com"],
    "data": [
        {"port": 80, "transport": "tcp", "product": "nginx", "version": "1.18.0"},
        {"port": 443, "transport": "tcp", "product": "nginx", "version": "1.18.0"},
    ],
}


async def test_shodan_extracts_org_hostnames_and_ports() -> None:
    ip = "93.184.216.34"
    url = SHODAN_HOST_URL.format(ip=ip, api_key="test-key")
    ctx = ConnectorContext(http=RoutedHttp({url: SHODAN_FIXTURE}), api_key="test-key")
    result = await ShodanConnector().collect(ctx, ip)

    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Hosting Inc."}
    domains = {e.value for e in result.entities if e.type is EntityType.DOMAIN}
    assert domains == {"www.example.com", "example.com"}
    assert result.stats["open_ports"] == [80, 443]
    assert len(result.stats["services"]) == 2
    assert all(r.type is RelationshipType.RELATED_TO for r in result.relationships)


async def test_shodan_404_is_empty_not_error() -> None:
    ip = "203.0.113.9"
    url = SHODAN_HOST_URL.format(ip=ip, api_key="test-key")
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="test-key",
    )
    result = await ShodanConnector().collect(ctx, ip)
    assert result.entities == []
    assert result.empty_reason is not None


# ---- hibp ----------------------------------------------------------------------------

HIBP_FIXTURE = [
    {
        "Name": "ExampleBreach",
        "BreachDate": "2019-01-01",
        "DataClasses": ["Email addresses", "Passwords"],
    }
]

HIBP_PASTE_FIXTURE = [
    {
        "Source": "Pastebin",
        "Id": "abc123",
        "Title": "leaked creds",
        "Date": "2020-05-01T00:00:00Z",
    }
]


async def test_hibp_extracts_breaches_as_stats_not_entities() -> None:
    email = "alice@example.com"
    url = HIBP_URL.format(email=email)
    paste_url = HIBP_PASTE_URL.format(email=email)
    http = RoutedHttp({url: HIBP_FIXTURE, paste_url: []})
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await HibpConnector().collect(ctx, email)

    assert result.entities == [], "breach data corroborates the email, it is not a new entity"
    assert result.stats["breach_count"] == 1
    assert result.stats["breaches"][0]["name"] == "ExampleBreach"
    assert result.stats["paste_count"] == 0
    assert result.stats["pastes"] == []
    assert result.empty_reason is None
    # The key must travel as a header, never baked into the URL.
    assert http.call_kwargs[0]["headers"]["hibp-api-key"] == "test-key"


async def test_hibp_404_means_no_breaches_not_an_error() -> None:
    email = "clean@example.com"
    url = HIBP_URL.format(email=email)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="test-key",
    )
    result = await HibpConnector().collect(ctx, email)
    assert result.entities == []
    assert result.stats == {}
    assert result.empty_reason is not None


async def test_hibp_non_404_upstream_failure_still_raises() -> None:
    email = "alice@example.com"
    url = HIBP_URL.format(email=email)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError("upstream unreachable")}),
        api_key="test-key",
    )
    with pytest.raises(ConnectorError):
        await HibpConnector().collect(ctx, email)


async def test_hibp_extracts_pastes_as_stats() -> None:
    email = "alice@example.com"
    url = HIBP_URL.format(email=email)
    paste_url = HIBP_PASTE_URL.format(email=email)
    http = RoutedHttp({url: [], paste_url: HIBP_PASTE_FIXTURE})
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await HibpConnector().collect(ctx, email)

    assert result.entities == [], "paste data corroborates the email, it is not a new entity"
    assert result.stats["paste_count"] == 1
    paste = result.stats["pastes"][0]
    assert paste["source"] == "Pastebin"
    assert paste["title"] == "leaked creds"
    assert paste["id"] == "abc123"
    assert paste["date"] == "2020-05-01T00:00:00Z"
    assert result.empty_reason is None, "a hit on pastes alone is not an empty result"


async def test_hibp_paste_404_means_no_pastes_not_an_error() -> None:
    email = "clean@example.com"
    url = HIBP_URL.format(email=email)
    paste_url = HIBP_PASTE_URL.format(email=email)
    http = RoutedHttp(
        {url: []},
        errors={paste_url: ConnectorError(f"upstream {paste_url} returned 404: Not Found")},
    )
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await HibpConnector().collect(ctx, email)
    assert result.stats["paste_count"] == 0
    assert "paste_lookup_error" not in result.stats
    assert result.empty_reason is not None, "both breaches and pastes are empty"


async def test_hibp_paste_failure_does_not_discard_breach_results() -> None:
    """A transient failure on the paste endpoint must not lose breach findings the connector
    already gathered — the two lookups are independently resilient."""
    email = "alice@example.com"
    url = HIBP_URL.format(email=email)
    paste_url = HIBP_PASTE_URL.format(email=email)
    http = RoutedHttp(
        {url: HIBP_FIXTURE},
        errors={paste_url: ConnectorError("upstream rate-limited")},
    )
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await HibpConnector().collect(ctx, email)

    assert result.stats["breach_count"] == 1
    assert result.stats["breaches"][0]["name"] == "ExampleBreach"
    assert "paste_lookup_error" in result.stats
    assert result.stats["paste_count"] == 0
    assert result.empty_reason is None, "breach data was found, so this is not an empty result"


# ---- hunter --------------------------------------------------------------------------

HUNTER_FIXTURE = {
    "data": {
        "organization": "Example Corp",
        "emails": [
            {"value": "jane@example.com", "position": "CEO", "confidence": 90},
            {"value": "invalid-not-an-email", "position": None, "confidence": 10},
        ],
    }
}


async def test_hunter_extracts_emails_and_org() -> None:
    domain = "example.com"
    url = HUNTER_URL.format(domain=domain, api_key="test-key")
    ctx = ConnectorContext(http=RoutedHttp({url: HUNTER_FIXTURE}), api_key="test-key")
    result = await HunterConnector().collect(ctx, domain)

    emails = {e.value for e in result.entities if e.type is EntityType.EMAIL}
    assert emails == {"jane@example.com"}
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Corp"}
    assert result.stats["emails_found_total"] == 2
    assert result.stats["emails_emitted"] == 1
    assert all(r.type is RelationshipType.RELATED_TO for r in result.relationships)


async def test_hunter_caps_emails_at_max_and_reports_the_cap() -> None:
    from app.connectors.builtin.hunter import MAX_EMAILS

    domain = "bigco.com"
    many_emails = [
        {"value": f"user{i}@bigco.com", "position": None, "confidence": 50}
        for i in range(MAX_EMAILS + 20)
    ]
    fixture = {"data": {"organization": None, "emails": many_emails}}
    url = HUNTER_URL.format(domain=domain, api_key="test-key")
    ctx = ConnectorContext(http=RoutedHttp({url: fixture}), api_key="test-key")
    result = await HunterConnector().collect(ctx, domain)

    assert result.stats["emails_emitted"] == MAX_EMAILS
    assert result.stats["emails_found_total"] == MAX_EMAILS + 20
    assert result.stats["cap"] == MAX_EMAILS


async def test_hunter_empty_result_is_not_an_error() -> None:
    domain = "nobody-home.example"
    fixture = {"data": {"organization": None, "emails": []}}
    url = HUNTER_URL.format(domain=domain, api_key="test-key")
    ctx = ConnectorContext(http=RoutedHttp({url: fixture}), api_key="test-key")
    result = await HunterConnector().collect(ctx, domain)
    assert result.entities == []
    assert result.empty_reason is not None


# ---- virustotal ------------------------------------------------------------------------

VT_DOMAIN_FIXTURE = {
    "data": {
        "attributes": {
            "reputation": -5,
            "last_analysis_stats": {
                "malicious": 2,
                "suspicious": 1,
                "harmless": 60,
                "undetected": 10,
            },
            "last_dns_records": [
                {"type": "A", "value": "93.184.216.34"},
                {"type": "MX", "value": "mail.example.com"},
            ],
        }
    }
}

VT_IP_FIXTURE = {
    "data": {
        "attributes": {
            "reputation": 3,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 70,
                "undetected": 5,
            },
            "as_owner": "Example Networks LLC",
            "asn": 15169,
        }
    }
}


async def test_virustotal_domain_extracts_reputation_and_resolved_ip() -> None:
    domain = "example.com"
    url = VT_DOMAIN_URL.format(domain=domain)
    http = RoutedHttp({url: VT_DOMAIN_FIXTURE})
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await VirusTotalConnector().collect(ctx, domain)

    assert result.stats["reputation"] == -5
    assert result.stats["last_analysis_stats"]["malicious"] == 2
    ips = {e.value for e in result.entities if e.type is EntityType.IP}
    assert ips == {"93.184.216.34"}
    assert any(r.type is RelationshipType.RESOLVES_TO for r in result.relationships)
    assert http.call_kwargs[0]["headers"]["x-apikey"] == "test-key"


async def test_virustotal_ip_extracts_reputation_and_org_asn() -> None:
    ip = "8.8.8.8"
    url = VT_IP_URL.format(ip=ip)
    ctx = ConnectorContext(http=RoutedHttp({url: VT_IP_FIXTURE}), api_key="test-key")
    result = await VirusTotalConnector().collect(ctx, ip)

    assert result.stats["reputation"] == 3
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Networks LLC"}
    asns = {e.value for e in result.entities if e.type is EntityType.ASN}
    assert asns == {"AS15169"}


async def test_virustotal_404_is_empty_not_error() -> None:
    domain = "unknown-to-vt.example"
    url = VT_DOMAIN_URL.format(domain=domain)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="test-key",
    )
    result = await VirusTotalConnector().collect(ctx, domain)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# censys.py, netlas.py
#
# Phase 3 internet-scan connectors, same "no real credential available" situation as the
# four key-gated connectors above: exercised only against a fake HttpClient driven by
# fixtures shaped like each service's documented public API response, never the real
# upstream. Live-upstream response shape is therefore unverified.
# ---------------------------------------------------------------------------------------

# ---- censys ----------------------------------------------------------------------------

CENSYS_FIXTURE = {
    "code": 200,
    "status": "OK",
    "result": {
        "ip": "93.184.216.34",
        "services": [
            {"port": 80, "service_name": "HTTP", "transport_protocol": "TCP"},
            {"port": 443, "service_name": "HTTPS", "transport_protocol": "TCP"},
        ],
        "autonomous_system": {"asn": 15169, "name": "GOOGLE"},
        "location": {"country": "United States", "city": "Mountain View"},
    },
}


async def test_censys_extracts_org_asn_and_ports() -> None:
    ip = "93.184.216.34"
    url = CENSYS_HOST_URL.format(ip=ip)
    ctx = ConnectorContext(http=RoutedHttp({url: CENSYS_FIXTURE}), api_key="id123:secret456")
    result = await CensysConnector().collect(ctx, ip)

    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"GOOGLE"}
    asns = {e.value for e in result.entities if e.type is EntityType.ASN}
    assert asns == {"AS15169"}
    assert result.stats["open_ports"] == [80, 443]
    assert len(result.stats["services"]) == 2
    assert all(r.type is RelationshipType.RELATED_TO for r in result.relationships)


async def test_censys_sends_basic_auth_header_from_id_secret() -> None:
    import base64

    ip = "93.184.216.34"
    url = CENSYS_HOST_URL.format(ip=ip)
    http = RoutedHttp({url: CENSYS_FIXTURE})
    ctx = ConnectorContext(http=http, api_key="my-id:my-secret")
    await CensysConnector().collect(ctx, ip)

    expected_token = base64.b64encode(b"my-id:my-secret").decode()
    assert http.call_kwargs[0]["headers"]["Authorization"] == f"Basic {expected_token}"


async def test_censys_malformed_credential_raises_specific_message() -> None:
    ctx = ConnectorContext(http=RoutedHttp(), api_key="no-colon-in-here")
    with pytest.raises(ConnectorSkipped, match="malformed"):
        await CensysConnector().collect(ctx, "93.184.216.34")


async def test_censys_404_is_empty_not_error() -> None:
    ip = "203.0.113.9"
    url = CENSYS_HOST_URL.format(ip=ip)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="id:secret",
    )
    result = await CensysConnector().collect(ctx, ip)
    assert result.entities == []
    assert result.empty_reason is not None


async def test_censys_does_not_accept_domains() -> None:
    assert not CensysConnector().accepts(EntityType.DOMAIN)
    assert CensysConnector().accepts(EntityType.IP)


# ---- netlas ----------------------------------------------------------------------------

NETLAS_HOST_FIXTURE = {
    "data": [
        {"port": 80, "service": {"protocol": "http"}},
        {"port": 443, "service": {"protocol": "https"}},
    ],
    "whois": {"asn": {"num": 15169, "org": "GOOGLE"}},
}


async def test_netlas_host_extracts_org_asn_and_ports() -> None:
    ip = "93.184.216.34"
    url = NETLAS_HOST_URL.format(ip=ip)
    http = RoutedHttp({url: NETLAS_HOST_FIXTURE})
    ctx = ConnectorContext(http=http, api_key="test-key")
    result = await NetlasConnector().collect(ctx, ip)

    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"GOOGLE"}
    asns = {e.value for e in result.entities if e.type is EntityType.ASN}
    assert asns == {"AS15169"}
    assert result.stats["open_ports"] == [80, 443]
    assert http.call_kwargs[0]["headers"]["X-Api-Key"] == "test-key"


async def test_netlas_host_404_is_empty_not_error() -> None:
    ip = "203.0.113.9"
    url = NETLAS_HOST_URL.format(ip=ip)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="test-key",
    )
    result = await NetlasConnector().collect(ctx, ip)
    assert result.entities == []
    assert result.empty_reason is not None


NETLAS_DOMAIN_FIXTURE = {
    "data": {
        "a": ["93.184.216.34"],
        "whois": {"registrar": {"name": "Example Registrar, LLC"}},
    }
}


async def test_netlas_domain_extracts_resolved_ip_and_registrar() -> None:
    domain = "example.com"
    url = NETLAS_DOMAIN_URL.format(domain=domain)
    ctx = ConnectorContext(http=RoutedHttp({url: NETLAS_DOMAIN_FIXTURE}), api_key="test-key")
    result = await NetlasConnector().collect(ctx, domain)

    ips = {e.value for e in result.entities if e.type is EntityType.IP}
    assert ips == {"93.184.216.34"}
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Registrar, LLC"}
    assert any(r.type is RelationshipType.RESOLVES_TO for r in result.relationships)
    assert any(r.type is RelationshipType.REGISTERED_BY for r in result.relationships)


async def test_netlas_domain_skips_redacted_registrar() -> None:
    domain = "private.example"
    url = NETLAS_DOMAIN_URL.format(domain=domain)
    fixture = {
        "data": {
            "a": ["198.51.100.7"],
            "whois": {"registrar": {"name": "REDACTED FOR PRIVACY"}},
        }
    }
    ctx = ConnectorContext(http=RoutedHttp({url: fixture}), api_key="test-key")
    result = await NetlasConnector().collect(ctx, domain)

    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == set()
    ips = {e.value for e in result.entities if e.type is EntityType.IP}
    assert ips == {"198.51.100.7"}


async def test_netlas_domain_404_is_empty_not_error() -> None:
    domain = "unknown-to-netlas.example"
    url = NETLAS_DOMAIN_URL.format(domain=domain)
    ctx = ConnectorContext(
        http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")}),
        api_key="test-key",
    )
    result = await NetlasConnector().collect(ctx, domain)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# phone_lookup.py
#
# Entirely offline (libphonenumber's bundled metadata) — no HTTP client involved, so
# ``ConnectorContext`` is built with a client that fails the test if it's ever called.
# ---------------------------------------------------------------------------------------


class _UncalledHttp:
    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]:
        raise AssertionError(f"phone_lookup must not make network calls, tried {url}")

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]:
        raise AssertionError(f"phone_lookup must not make network calls, tried {url}")


async def test_phone_lookup_valid_e164_number() -> None:
    ctx = ConnectorContext(http=_UncalledHttp())
    result = await PhoneLookupConnector().collect(ctx, "+18005551234")

    assert len(result.entities) == 1
    finding = result.entities[0]
    assert finding.type is EntityType.PHONE
    assert finding.value == "+18005551234"
    assert finding.attributes["region"] == "US"
    assert finding.attributes["country_code"] == 1
    assert result.stats["e164"] == "+18005551234"
    assert result.empty_reason is None


async def test_phone_lookup_rejects_unparseable_input() -> None:
    ctx = ConnectorContext(http=_UncalledHttp())
    result = await PhoneLookupConnector().collect(ctx, "not-a-phone-number")
    assert result.entities == []
    assert result.empty_reason is not None


async def test_phone_lookup_registered_in_registry() -> None:
    from app.connectors.builtin import registry as builtin_registry

    assert "phone_lookup" in {c.descriptor.id for c in builtin_registry.all()}


# ---------------------------------------------------------------------------------------
# wayback.py
# ---------------------------------------------------------------------------------------

WAYBACK_FIXTURE = [
    ["timestamp", "original", "statuscode"],
    ["20200101000000", "http://example.com/", "200"],
    ["20230601000000", "http://example.com/admin", "200"],
]


async def test_wayback_extracts_urls_and_dates() -> None:
    domain = "example.com"
    url = CDX_URL.format(domain=domain, limit=500)
    result = await WaybackConnector().collect(
        ConnectorContext(http=RoutedHttp({url: WAYBACK_FIXTURE})), domain
    )
    urls = {e.value for e in result.entities}
    assert urls == {"http://example.com/", "http://example.com/admin"}
    assert result.stats["capture_count"] == 2
    assert result.stats["first_seen"].startswith("2020-01-01")
    assert result.stats["last_seen"].startswith("2023-06-01")
    assert all(r.type is RelationshipType.RELATED_TO for r in result.relationships)


async def test_wayback_empty_captures_is_not_an_error() -> None:
    domain = "neverarchived.example"
    url = CDX_URL.format(domain=domain, limit=500)
    result = await WaybackConnector().collect(ConnectorContext(http=RoutedHttp({url: []})), domain)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# ip_geolocation.py
# ---------------------------------------------------------------------------------------


async def test_ip_geolocation_extracts_location_and_org() -> None:
    ip = "93.184.216.34"
    url = IP_API_URL.format(ip=ip)
    payload = {
        "status": "success",
        "country": "United States",
        "regionName": "Virginia",
        "city": "Ashburn",
        "lat": 39.0,
        "lon": -77.5,
        "isp": "Example ISP",
        "org": "Example Org",
        "as": "AS15133 Example",
        "query": ip,
    }
    result = await IpGeolocationConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), ip
    )
    locations = {e.value for e in result.entities if e.type is EntityType.LOCATION}
    assert locations == {"Ashburn, Virginia, United States"}
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Example Org"}
    assert result.stats["country"] == "United States"


async def test_ip_geolocation_failed_status_is_empty_not_error() -> None:
    ip = "10.0.0.1"
    url = IP_API_URL.format(ip=ip)
    payload = {"status": "fail", "message": "private range"}
    result = await IpGeolocationConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), ip
    )
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# pastebin_dump.py
# ---------------------------------------------------------------------------------------


async def test_pastebin_dump_extracts_dumps() -> None:
    email = "alice@example.com"
    url = PSBDMP_URL.format(query=email)
    payload = {"data": [{"id": "abc123", "time": "2021-01-01"}]}
    result = await PastebinDumpConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), email
    )
    assert result.stats["dump_count"] == 1
    assert result.stats["dumps"][0]["id"] == "abc123"
    assert result.empty_reason is None


async def test_pastebin_dump_no_results_is_empty_not_error() -> None:
    email = "clean@example.com"
    url = PSBDMP_URL.format(query=email)
    payload = {"count": 0, "data": []}
    result = await PastebinDumpConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), email
    )
    assert result.stats["dump_count"] == 0
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# mac_vendor.py
# ---------------------------------------------------------------------------------------


async def test_mac_vendor_extracts_vendor() -> None:
    mac = "28:CF:E9:11:22:33"
    url = MACVENDORS_URL.format(mac=mac)
    result = await MacVendorConnector().collect(
        ConnectorContext(http=RoutedHttp(text_routes={url: "Apple, Inc."})), mac
    )
    orgs = {e.value for e in result.entities if e.type is EntityType.ORGANIZATION}
    assert orgs == {"Apple, Inc."}
    assert result.relationships[0].type is RelationshipType.RELATED_TO


async def test_mac_vendor_locally_administered_is_skipped_without_a_call() -> None:
    mac = "02:00:00:00:00:01"  # U/L bit set — randomised, no IEEE OUI to look up
    http = RoutedHttp()
    result = await MacVendorConnector().collect(ConnectorContext(http=http), mac)
    assert result.entities == []
    assert result.empty_reason is not None
    assert http.calls == []


async def test_mac_vendor_404_is_empty_not_error() -> None:
    mac = "AA:BB:CC:11:22:33"
    url = MACVENDORS_URL.format(mac=mac)
    result = await MacVendorConnector().collect(
        ConnectorContext(
            http=RoutedHttp(errors={url: ConnectorError(f"upstream {url} returned 404: Not Found")})
        ),
        mac,
    )
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# btc_wallet.py
# ---------------------------------------------------------------------------------------


async def test_btc_wallet_extracts_activity() -> None:
    address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    url = BTC_RAWADDR_URL.format(address=address)
    payload = {
        "n_tx": 3,
        "total_received": 500000,
        "total_sent": 200000,
        "final_balance": 300000,
        "txs": [{"time": 1600000000}, {"time": 1650000000}],
    }
    result = await BtcWalletConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), address
    )
    assert result.stats["n_tx"] == 3
    assert result.stats["first_seen_unix"] == 1600000000
    assert len(result.entities) == 1


async def test_btc_wallet_rejects_eth_address_without_a_call() -> None:
    address = "0x" + "a" * 40
    http = RoutedHttp()
    with pytest.raises(ConnectorSkipped):
        await BtcWalletConnector().collect(ConnectorContext(http=http), address)
    assert http.calls == []


async def test_btc_wallet_no_activity_is_empty_not_error() -> None:
    address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    url = BTC_RAWADDR_URL.format(address=address)
    payload = {"n_tx": 0, "total_received": 0, "total_sent": 0, "final_balance": 0, "txs": []}
    result = await BtcWalletConnector().collect(
        ConnectorContext(http=RoutedHttp({url: payload})), address
    )
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# etherscan.py
# ---------------------------------------------------------------------------------------


async def test_etherscan_extracts_balance() -> None:
    address = "0x" + "a" * 40
    url = ETHERSCAN_URL.format(address=address, api_key="test-key")
    payload = {"status": "1", "message": "OK", "result": str(2 * 10**18)}
    ctx = ConnectorContext(http=RoutedHttp({url: payload}), api_key="test-key")
    result = await EtherscanConnector().collect(ctx, address)
    assert result.stats["balance_eth"] == 2.0
    assert len(result.entities) == 1


async def test_etherscan_rejects_btc_address_without_a_call() -> None:
    address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    http = RoutedHttp()
    with pytest.raises(ConnectorSkipped):
        await EtherscanConnector().collect(ConnectorContext(http=http, api_key="test-key"), address)
    assert http.calls == []


async def test_etherscan_requires_api_key() -> None:
    address = "0x" + "a" * 40
    with pytest.raises(ConnectorSkipped):
        await EtherscanConnector().collect(ConnectorContext(http=RoutedHttp()), address)


async def test_etherscan_zero_balance_is_empty_not_error() -> None:
    address = "0x" + "a" * 40
    url = ETHERSCAN_URL.format(address=address, api_key="test-key")
    payload = {"status": "1", "message": "OK", "result": "0"}
    ctx = ConnectorContext(http=RoutedHttp({url: payload}), api_key="test-key")
    result = await EtherscanConnector().collect(ctx, address)
    assert result.entities == []
    assert result.empty_reason is not None


# ---------------------------------------------------------------------------------------
# abuseipdb.py
# ---------------------------------------------------------------------------------------


async def test_abuseipdb_extracts_reputation() -> None:
    ip = "203.0.113.50"
    url = ABUSEIPDB_URL.format(ip=ip)
    payload = {
        "data": {
            "abuseConfidenceScore": 80,
            "totalReports": 12,
            "isWhitelisted": False,
            "countryCode": "US",
            "usageType": "Data Center",
            "isp": "Example Hosting",
            "lastReportedAt": "2024-01-01T00:00:00Z",
        }
    }
    ctx = ConnectorContext(http=RoutedHttp({url: payload}), api_key="test-key")
    result = await AbuseIpDbConnector().collect(ctx, ip)
    assert result.stats["abuse_confidence_score"] == 80
    assert result.stats["total_reports"] == 12
    assert result.empty_reason is None


async def test_abuseipdb_no_reports_is_empty_not_error() -> None:
    ip = "203.0.113.51"
    url = ABUSEIPDB_URL.format(ip=ip)
    payload = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
    ctx = ConnectorContext(http=RoutedHttp({url: payload}), api_key="test-key")
    result = await AbuseIpDbConnector().collect(ctx, ip)
    assert result.empty_reason is not None


async def test_abuseipdb_requires_api_key() -> None:
    with pytest.raises(ConnectorSkipped):
        await AbuseIpDbConnector().collect(ConnectorContext(http=RoutedHttp()), "203.0.113.52")


async def test_abuseipdb_key_travels_as_header() -> None:
    ip = "203.0.113.53"
    url = ABUSEIPDB_URL.format(ip=ip)
    payload = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
    http = RoutedHttp({url: payload})
    ctx = ConnectorContext(http=http, api_key="test-key")
    await AbuseIpDbConnector().collect(ctx, ip)
    assert http.call_kwargs[0]["headers"]["Key"] == "test-key"


def test_new_connectors_registered_in_registry() -> None:
    from app.connectors.builtin import registry as builtin_registry

    ids = {c.descriptor.id for c in builtin_registry.all()}
    assert {
        "wayback",
        "ip_geolocation",
        "pastebin_dump",
        "mac_vendor",
        "btc_wallet",
        "etherscan",
        "abuseipdb",
    } <= ids
