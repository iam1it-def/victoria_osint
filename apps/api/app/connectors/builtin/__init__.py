"""Built-in connectors.

Importing this module registers every shipped connector. Phase 1 added `dns`, `rdap_domain`,
`rdap_ip` and `username_enum`; Phase 2 added the key-gated set (`shodan`, `virustotal`,
`hunter`, `hibp`) behind the credential vault; Phase 3 adds the internet-scan connectors
`censys` and `netlas` alongside `shodan`; a later pass widened `username_enum` to a
Sherlock-derived multi-site list and added `phone_lookup` (offline libphonenumber analysis,
no network egress); a further pass added `wayback` (historical URL captures),
`ip_geolocation` (approximate geo/ISP for an IP), `pastebin_dump` (independent paste-index
search alongside HIBP's own), `mac_vendor` (OUI vendor lookup), `btc_wallet` and `etherscan`
(on-chain wallet activity, keyless and key-gated respectively), `abuseipdb` (key-gated
IP reputation), and `image_forensics` (offline EXIF/hash/C2PA-marker extraction — real and
tested, but not yet reachable in a run: no ingest path creates IMAGE/FILE entities yet, see
PLAN.md).
"""

from app.connectors.builtin.abuseipdb import AbuseIpDbConnector
from app.connectors.builtin.btc_wallet import BtcWalletConnector
from app.connectors.builtin.censys import CensysConnector
from app.connectors.builtin.crtsh import CrtShConnector
from app.connectors.builtin.dns import DnsConnector
from app.connectors.builtin.email_derive import EmailDeriveConnector
from app.connectors.builtin.etherscan import EtherscanConnector
from app.connectors.builtin.hibp import HibpConnector
from app.connectors.builtin.hunter import HunterConnector
from app.connectors.builtin.image_forensics import ImageForensicsConnector
from app.connectors.builtin.ip_geolocation import IpGeolocationConnector
from app.connectors.builtin.mac_vendor import MacVendorConnector
from app.connectors.builtin.netlas import NetlasConnector
from app.connectors.builtin.pastebin_dump import PastebinDumpConnector
from app.connectors.builtin.phone_lookup import PhoneLookupConnector
from app.connectors.builtin.rdap_domain import RdapDomainConnector
from app.connectors.builtin.rdap_ip import RdapIpConnector
from app.connectors.builtin.shodan import ShodanConnector
from app.connectors.builtin.username_enum import UsernameEnumConnector
from app.connectors.builtin.virustotal import VirusTotalConnector
from app.connectors.builtin.wayback import WaybackConnector
from app.connectors.registry import registry

registry.register(EmailDeriveConnector())
registry.register(CrtShConnector())
registry.register(DnsConnector())
registry.register(RdapDomainConnector())
registry.register(RdapIpConnector())
registry.register(UsernameEnumConnector())
registry.register(PhoneLookupConnector())
registry.register(ShodanConnector())
registry.register(VirusTotalConnector())
registry.register(HunterConnector())
registry.register(HibpConnector())
registry.register(CensysConnector())
registry.register(NetlasConnector())
registry.register(ImageForensicsConnector())
registry.register(WaybackConnector())
registry.register(IpGeolocationConnector())
registry.register(PastebinDumpConnector())
registry.register(MacVendorConnector())
registry.register(BtcWalletConnector())
registry.register(EtherscanConnector())
registry.register(AbuseIpDbConnector())

__all__ = [
    "AbuseIpDbConnector",
    "BtcWalletConnector",
    "CensysConnector",
    "CrtShConnector",
    "DnsConnector",
    "EmailDeriveConnector",
    "EtherscanConnector",
    "HibpConnector",
    "HunterConnector",
    "ImageForensicsConnector",
    "IpGeolocationConnector",
    "MacVendorConnector",
    "NetlasConnector",
    "PastebinDumpConnector",
    "PhoneLookupConnector",
    "RdapDomainConnector",
    "RdapIpConnector",
    "ShodanConnector",
    "UsernameEnumConnector",
    "VirusTotalConnector",
    "WaybackConnector",
    "registry",
]
