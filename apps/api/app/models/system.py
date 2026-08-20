"""Process-wide, DB-persisted toggles — currently just the auth kill switch.

A single-row-per-key table rather than a dedicated boolean column on some other table:
this is the only place a runtime operational toggle (as opposed to a per-workspace or
per-case setting) belongs, and a generic key is cheaper than a migration every time a new
one is needed.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONVariant


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict)
