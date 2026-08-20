"""Confidence scoring, especially the independence rule."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.models.enums import Method, Verdict
from app.services.scoring import MAX_AUTOMATED_CONFIDENCE, ScoredObservation, score_observations


def obs(
    family: str,
    *,
    source: str = "s",
    reliability: float = 0.9,
    method: Method = Method.EXACT_MATCH,
    confidence: float = 0.9,
    observed_at: datetime | None = None,
) -> ScoredObservation:
    return ScoredObservation(
        source_id=source,
        upstream_family=family,
        source_reliability=reliability,
        method=method,
        confidence=confidence,
        observed_at=observed_at,
    )


def test_no_observations_means_no_confidence() -> None:
    assert score_observations([]).confidence == 0.0


def test_independent_sources_corroborate() -> None:
    single = score_observations([obs("ct")]).confidence
    double = score_observations([obs("ct"), obs("dns", source="dns")]).confidence
    assert double > single


def test_same_upstream_family_barely_corroborates() -> None:
    """Ten mirrors of one dataset are one piece of evidence, not ten.

    This is the single most important anti-false-positive control in the system.
    """
    one = score_observations([obs("leakdb")]).confidence
    ten = score_observations([obs("leakdb", source=f"reseller{i}") for i in range(10)]).confidence
    two_families = score_observations([obs("leakdb"), obs("ct", source="crtsh")]).confidence

    assert ten - one < 0.2, "mirrors of one source must not stack into certainty"
    assert two_families > ten, "genuine independent corroboration must beat repetition"


def test_automated_confidence_is_capped_below_certainty() -> None:
    many = [obs(f"family{i}", reliability=1.0, confidence=1.0) for i in range(20)]
    assert score_observations(many).confidence <= MAX_AUTOMATED_CONFIDENCE


def test_analyst_verdict_overrides_computation() -> None:
    weak = [obs("guess", reliability=0.2, method=Method.ML_INFERENCE, confidence=0.2)]
    assert score_observations(weak, verdict=Verdict.CONFIRMED).confidence == 1.0
    strong = [obs("ct", reliability=1.0, confidence=1.0)]
    assert score_observations(strong, verdict=Verdict.REJECTED).confidence == 0.0


def test_method_weighting_penalises_inference() -> None:
    exact = score_observations([obs("x", method=Method.EXACT_MATCH)]).confidence
    inferred = score_observations([obs("x", method=Method.ML_INFERENCE)]).confidence
    assert inferred < exact


def test_older_observations_decay_but_never_to_zero() -> None:
    now = datetime.now(UTC)
    fresh = score_observations([obs("ct", observed_at=now)], now=now).confidence
    old = score_observations(
        [obs("ct", observed_at=now - timedelta(days=365 * 10))], now=now
    ).confidence
    assert old < fresh
    assert old >= fresh * 0.5


def test_rationale_explains_every_family() -> None:
    result = score_observations([obs("ct", source="crtsh"), obs("dns", source="dns")])
    families = {entry["family"] for entry in result.rationale}
    assert families == {"ct", "dns"}
    assert all("observations" in entry for entry in result.rationale)
