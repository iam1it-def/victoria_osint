"""Shared enumerations.

These are stored as short strings rather than native PG enums: adding an entity type must
never require a migration + downtime, and the value set is validated at the Pydantic layer.
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    """Workspace roles, ordered from most to least privileged."""

    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"

    @property
    def rank(self) -> int:
        return _ROLE_RANK[self]

    def can(self, required: Role) -> bool:
        return self.rank >= required.rank


_ROLE_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2, Role.OWNER: 3}


class CaseStatus(StrEnum):
    OPEN = "open"
    ARCHIVED = "archived"
    CLOSED = "closed"


class EntityType(StrEnum):
    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    URL = "url"
    PERSON = "person"
    ORGANIZATION = "organization"
    WALLET = "wallet"
    SOCIAL_PROFILE = "social_profile"
    CERTIFICATE = "certificate"
    ASN = "asn"
    LOCATION = "location"
    IMAGE = "image"
    FILE = "file"
    MAC_ADDRESS = "mac_address"


class RelationshipType(StrEnum):
    RESOLVES_TO = "resolves_to"
    REGISTERED_BY = "registered_by"
    SAME_OWNER_AS = "same_owner_as"
    LINKED_ACCOUNT = "linked_account"
    HOSTED_ON = "hosted_on"
    ISSUED_FOR = "issued_for"
    MEMBER_OF = "member_of"
    MENTIONS = "mentions"
    TRANSACTED_WITH = "transacted_with"
    APPEARS_IN = "appears_in"
    DERIVED_FROM = "derived_from"
    RELATED_TO = "related_to"


class Method(StrEnum):
    """How a claim was derived — a primary input to confidence scoring."""

    EXACT_MATCH = "exact_match"
    NORMALIZED_MATCH = "normalized_match"
    HEURISTIC = "heuristic"
    ML_INFERENCE = "ml_inference"
    ANALYST_ASSERTION = "analyst_assertion"


#: Multiplier applied to a source's reliability, per derivation method.
METHOD_WEIGHT: dict[Method, float] = {
    Method.ANALYST_ASSERTION: 1.0,
    Method.EXACT_MATCH: 1.0,
    Method.NORMALIZED_MATCH: 0.9,
    Method.HEURISTIC: 0.55,
    Method.ML_INFERENCE: 0.4,
}


class Verdict(StrEnum):
    """Analyst judgement, which overrides computed confidence when set."""

    UNSET = "unset"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class SubjectType(StrEnum):
    ENTITY = "entity"
    RELATIONSHIP = "relationship"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


class LegalClass(StrEnum):
    """Governs whether a connector is enabled by default. See ARCHITECTURE §7."""

    #: Public data, no interaction with the target's own infrastructure.
    PASSIVE = "passive"
    #: Touches target infrastructure (DNS lookups against their NS, HTTP probes).
    ACTIVE = "active"
    #: Permitted only where the operator accepts responsibility for the source's terms.
    TOS_SENSITIVE = "tos_sensitive"


class SourceCategory(StrEnum):
    INFRASTRUCTURE = "infrastructure"
    IDENTITY = "identity"
    SOCIAL = "social"
    MEDIA = "media"
    BREACH = "breach"
    BLOCKCHAIN = "blockchain"
    RECORDS = "records"
    DERIVED = "derived"
