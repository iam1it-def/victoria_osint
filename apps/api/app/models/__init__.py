"""Model package — importing it registers every table on ``Base.metadata``."""

from app.db.base import Base
from app.models.collab import AuditLog, Credential, EntityTag, Evidence, Note, Tag
from app.models.graph import Case, Entity, Observation, RawPayload, Relationship, Source
from app.models.monitor import Monitor, MonitorRun
from app.models.run import InvestigationRun, RunTask
from app.models.system import SystemSetting
from app.models.user import RefreshToken, User, Workspace, WorkspaceMember

__all__ = [
    "AuditLog",
    "Base",
    "Case",
    "Credential",
    "Entity",
    "EntityTag",
    "Evidence",
    "InvestigationRun",
    "Monitor",
    "MonitorRun",
    "Note",
    "Observation",
    "RawPayload",
    "RefreshToken",
    "Relationship",
    "RunTask",
    "Source",
    "SystemSetting",
    "Tag",
    "User",
    "Workspace",
    "WorkspaceMember",
]
