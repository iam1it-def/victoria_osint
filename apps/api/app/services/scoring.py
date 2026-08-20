"""Confidence scoring (ARCHITECTURE §6).

The rule that matters most: **corroboration only counts across independent sources.**
Two connectors that resell the same upstream leak dump are one piece of evidence. Ignoring
that is the fastest way to manufacture a confident, wrong conclusion — so evidence is
grouped by ``upstream_family`` before anything is combined.

Combination is sub-additive within a family (the best observation dominates, extras add a
little) and probabilistically independent across families, so confidence rises with genuine
corroboration but never reaches certainty from repetition alone.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime

from app.models.enums import METHOD_WEIGHT, Method, Verdict

#: How much weight the 2nd, 3rd, ... observation *within one family* retains. At 0.25 the
#: fourth mirror of a dataset contributes under 2% — repetition is visible but near-inert.
INTRA_FAMILY_DECAY = 0.25

#: Ceiling for purely automated conclusions. Only an analyst verdict reaches 1.0 — the
#: machine proposes, the human decides.
MAX_AUTOMATED_CONFIDENCE = 0.97

#: Observations decay: infrastructure moves, accounts get abandoned. Half-life in days,
#: per method — a cryptographic exact match ages far more slowly than an ML inference.
HALF_LIFE_DAYS: dict[Method, float] = {
    Method.ANALYST_ASSERTION: 3650.0,
    Method.EXACT_MATCH: 730.0,
    Method.NORMALIZED_MATCH: 365.0,
    Method.HEURISTIC: 180.0,
    Method.ML_INFERENCE: 90.0,
}


@dataclass(frozen=True, slots=True)
class ScoredObservation:
    """The scoring input — deliberately decoupled from the ORM so this module is pure."""

    source_id: str
    upstream_family: str
    source_reliability: float
    method: Method
    confidence: float
    observed_at: datetime | None = None

    def __post_init__(self) -> None:
        # Enum-typed ORM columns round-trip as plain strings on both SQLite and Postgres
        # (neither driver maps back to the Python enum automatically) — callers building
        # this from a row should not each have to remember to coerce it.
        if not isinstance(self.method, Method):
            object.__setattr__(self, "method", Method(self.method))


@dataclass(frozen=True, slots=True)
class ScoreResult:
    confidence: float
    #: Per-family breakdown rendered by the UI's "why does this edge exist?" panel.
    rationale: list[dict[str, object]]


def decay_factor(
    observed_at: datetime | None, method: Method, *, now: datetime | None = None
) -> float:
    """Exponential decay on the age of an observation, floored at 0.5.

    The floor matters: a five-year-old certificate is weaker evidence than a fresh one, but
    it is still a signed record of something that genuinely happened. Historical facts do
    not become false with age, so decay expresses *current relevance*, not truth.
    """
    if observed_at is None:
        return 1.0
    now = now or datetime.now(UTC)
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=UTC)
    age_days = max((now - observed_at).total_seconds() / 86400.0, 0.0)
    half_life = HALF_LIFE_DAYS.get(method, 365.0)
    return max(0.5, 0.5 ** (age_days / half_life))


def score_observations(
    observations: list[ScoredObservation],
    *,
    verdict: Verdict = Verdict.UNSET,
    now: datetime | None = None,
) -> ScoreResult:
    """Combine observations into one confidence value plus its explanation."""
    if not isinstance(verdict, Verdict):
        verdict = Verdict(verdict)
    if verdict is Verdict.CONFIRMED:
        return ScoreResult(1.0, [{"reason": "Confirmed by an analyst", "weight": 1.0}])
    if verdict is Verdict.REJECTED:
        return ScoreResult(0.0, [{"reason": "Rejected by an analyst", "weight": 0.0}])
    if not observations:
        return ScoreResult(0.0, [{"reason": "No supporting observation", "weight": 0.0}])

    by_family: dict[str, list[float]] = defaultdict(list)
    detail: dict[str, list[dict[str, object]]] = defaultdict(list)

    for obs in observations:
        weight = (
            _clamp(obs.source_reliability)
            * METHOD_WEIGHT.get(obs.method, 0.5)
            * _clamp(obs.confidence)
            * decay_factor(obs.observed_at, obs.method, now=now)
        )
        by_family[obs.upstream_family].append(weight)
        detail[obs.upstream_family].append(
            {"source_id": obs.source_id, "method": obs.method.value, "weight": round(weight, 4)}
        )

    # Within a family: the strongest observation dominates and each additional one
    # contributes a geometrically smaller share of the remaining gap, so the total
    # converges close to the best single observation. Ten mirrors of one leak dump must
    # never add up to proof — only genuinely independent families do that.
    family_scores: dict[str, float] = {}
    for family, weights in by_family.items():
        weights.sort(reverse=True)
        score = weights[0]
        for rank, extra in enumerate(weights[1:], start=1):
            score += (1.0 - score) * extra * (INTRA_FAMILY_DECAY**rank)
        family_scores[family] = _clamp(score)

    # Across families: treat as independent evidence — 1 - Π(1 - s).
    combined = 1.0
    for score in family_scores.values():
        combined *= 1.0 - score
    confidence = _clamp(1.0 - combined, upper=MAX_AUTOMATED_CONFIDENCE)

    rationale = [
        {
            "family": family,
            "score": round(score, 4),
            "independent": True,
            "observations": detail[family],
        }
        for family, score in sorted(family_scores.items(), key=lambda kv: -kv[1])
    ]
    return ScoreResult(round(confidence, 4), rationale)


def _clamp(value: float, *, lower: float = 0.0, upper: float = 1.0) -> float:
    return max(lower, min(upper, value))
