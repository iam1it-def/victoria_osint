"""Regression test for a bug caught in review: ``PivotPlanner`` must be constructed with
``available_keys`` populated from the workspace's configured credentials, or every
key-gated connector (shodan, virustotal, hunter, hibp) is silently excluded from every
plan forever — ``ConnectorRegistry.for_entity_type`` treats ``available_keys=None`` as
"no key-gated connector is available", not "unknown, don't filter". This is exactly the
call site in ``services.correlation.orchestrator._execute`` that constructs the planner.
"""

from __future__ import annotations

from app.connectors import builtin  # noqa: F401 - registers every connector
from app.models.enums import EntityType
from app.services.correlation.pivot import PivotPlanner


def test_key_gated_connector_excluded_without_available_keys() -> None:
    planner = PivotPlanner(available_keys=None)
    ids = {c.descriptor.id for c in planner.plan_for(EntityType.EMAIL, depth=0)}
    assert "hibp" not in ids


def test_key_gated_connector_excluded_when_no_credential_configured() -> None:
    planner = PivotPlanner(available_keys=set())
    ids = {c.descriptor.id for c in planner.plan_for(EntityType.EMAIL, depth=0)}
    assert "hibp" not in ids


def test_key_gated_connector_included_once_credentialed() -> None:
    planner = PivotPlanner(available_keys={"hibp"})
    ids = {c.descriptor.id for c in planner.plan_for(EntityType.EMAIL, depth=0)}
    assert "hibp" in ids


def test_key_gated_connector_not_included_by_an_unrelated_credential() -> None:
    planner = PivotPlanner(available_keys={"shodan"})
    ids = {c.descriptor.id for c in planner.plan_for(EntityType.EMAIL, depth=0)}
    assert "hibp" not in ids
