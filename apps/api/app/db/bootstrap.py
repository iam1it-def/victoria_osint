"""Schema creation (local profile) and connector-registry seeding."""

from __future__ import annotations

import logging

from sqlalchemy import select

from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_engine, get_sessionmaker

logger = logging.getLogger("victoria.bootstrap")


async def bootstrap_database(settings: Settings) -> None:
    import app.connectors.builtin  # noqa: F401  — registers every connector
    import app.models  # noqa: F401  — registers every table on Base.metadata

    if settings.is_local:
        # Offline installs have no migration operator; the desktop app must be able to
        # create its own database on first launch. The server profile uses Alembic.
        engine = get_engine(settings)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        logger.info("local schema ensured")

    await seed_sources()


async def seed_sources() -> None:
    """Mirror connector descriptors into the ``sources`` table.

    Code is authoritative for identity and category; the operator-tunable fields
    (``reliability``, ``enabled_by_default``) are only written on first insert so a local
    policy decision is not silently reverted on the next deploy.
    """
    from app.connectors.registry import registry
    from app.models.graph import Source

    async with get_sessionmaker()() as session:
        existing = {s.id for s in (await session.scalars(select(Source))).all()}
        added = 0
        for desc in registry.descriptors():
            if desc.id in existing:
                continue
            session.add(
                Source(
                    id=desc.id,
                    name=desc.name,
                    category=desc.category,
                    upstream_family=desc.upstream_family,
                    reliability=desc.reliability,
                    requires_key=desc.requires_key,
                    legal_class=desc.legal_class,
                    enabled_by_default=desc.enabled_by_default,
                    docs_url=desc.docs_url,
                )
            )
            added += 1
        if added:
            await session.commit()
            logger.info("seeded %d connector source rows", added)
