"""The auth kill switch: a DB-persisted flag that lets a real deployment be tested without
a login flow, without touching the deployment profile or restarting the process.

Deliberately a plain per-request read rather than an in-process cache: the server profile
can run multiple replicas behind a load balancer, and a cached flag would let one instance
keep enforcing auth while another has silently opened up — exactly the kind of
inconsistency a security toggle must never have. One indexed primary-key lookup per
request is the price of that guarantee.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.system import SystemSetting

_AUTH_KEY = "auth_enabled"


async def is_auth_enabled(session: AsyncSession) -> bool:
    """Default ON: a missing row means the flag was never touched, i.e. normal auth."""
    row = await session.get(SystemSetting, _AUTH_KEY)
    if row is None:
        return True
    return bool(row.value.get("enabled", True))


async def set_auth_enabled(session: AsyncSession, enabled: bool) -> None:
    row = await session.get(SystemSetting, _AUTH_KEY)
    if row is None:
        session.add(SystemSetting(key=_AUTH_KEY, value={"enabled": enabled}))
    else:
        row.value = {"enabled": enabled}
    await session.commit()
