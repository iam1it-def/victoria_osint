"""Offline image/file metadata forensics: EXIF, hashes, and a C2PA-marker presence check.

**Integration boundary, stated plainly:** this connector is correctly wired into the
runtime (``ConnectorContext.blob_reader``, see ``connectors/base.py``) but there is, as of
this writing, no ingest path in this codebase that creates ``EntityType.IMAGE``/``FILE``
entities from an uploaded file — Phase 4 "media & visual intelligence" (PLAN.md) hasn't
landed. So in a real run today, the pivot planner has nothing to hand this connector; the
extraction logic itself (``services/media_forensics.py``) is fully real and tested, this
connector's job is only to bridge "entity value" to "bytes" and shape the result the way
every other connector does, ready for the day an upload endpoint exists. This is the same
kind of honest gap PLAN.md already documents for PDF rendering: real code, not yet reachable
by every path that should eventually reach it.

Convention: for this connector, an entity's ``value`` is a blob store URI — the same
``BlobRef.storage_uri`` recorded on a ``RawPayload`` row (``services/blobs.py``) — not a
filename or a hash. That is the only identifier this codebase's blob store can resolve back
to bytes.
"""

from __future__ import annotations

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorResult,
    ConnectorSkipped,
    EntityFinding,
    RawRecord,
    RelationshipFinding,
)
from app.models.enums import EntityType, LegalClass, Method, RelationshipType, SourceCategory
from app.services.blobs import BlobAccessError, BlobNotFoundError
from app.services.media_forensics import extract_image_metadata


class ImageForensicsConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="image_forensics",
        name="Image/file metadata forensics",
        category=SourceCategory.MEDIA,
        upstream_family="offline_media_forensics",
        accepts=frozenset({EntityType.IMAGE, EntityType.FILE}),
        reliability=0.6,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        # No network egress: this reads bytes already in the case's own blob store.
        rate_limit_per_second=50.0,
        description=(
            "Offline EXIF, hash, and C2PA-marker-presence extraction from a stored image or "
            "file — reports embedded indicators, not a verdict on authenticity."
        ),
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.blob_reader is None:
            raise ConnectorSkipped("no blob reader configured in this run context")

        try:
            data = await ctx.blob_reader(entity_value)
        except BlobNotFoundError as exc:
            return ConnectorResult(empty_reason=f"blob not found: {exc}")
        except BlobAccessError as exc:
            raise ConnectorSkipped(f"blob URI rejected: {exc}") from exc

        report = extract_image_metadata(data)

        attributes = {
            "size_bytes": report.size_bytes,
            "md5": report.md5,
            "sha1": report.sha1,
            "sha256": report.sha256,
            "format": report.format,
            "width": report.width,
            "height": report.height,
            "camera_make": report.camera_make,
            "camera_model": report.camera_model,
            "software": report.software,
            "datetime_original": report.datetime_original,
            "has_possible_c2pa_marker": report.has_possible_c2pa_marker,
            "exif_tag_count": len(report.exif_tags),
        }

        rationale_bits = [f"{report.format or 'unknown format'}, {report.size_bytes} bytes"]
        if report.camera_make or report.camera_model:
            rationale_bits.append(f"camera: {report.camera_make} {report.camera_model}".strip())
        if report.has_possible_c2pa_marker:
            rationale_bits.append("possible C2PA/JUMBF manifest marker present")

        result = ConnectorResult(
            raw=[
                RawRecord(
                    content=repr(attributes).encode(),
                    content_type="text/plain",
                    request_meta={"source": "offline media forensics", "blob_uri": entity_value},
                )
            ]
        )
        # entity_value carries no type of its own (connectors see only a string); if Pillow
        # actually parsed an image out of the bytes, re-emit as IMAGE, otherwise as FILE —
        # re-emitting under the wrong type would create a spurious duplicate entity, since
        # dedup keys on (type, value).
        self_type = EntityType.IMAGE if report.format else EntityType.FILE
        result.entities.append(
            EntityFinding(
                type=self_type,
                value=entity_value,
                attributes=attributes,
                method=Method.HEURISTIC,
                confidence=0.6,
                rationale="; ".join(rationale_bits),
            )
        )

        if report.has_gps:
            location_value = f"{report.gps_latitude:.6f},{report.gps_longitude:.6f}"
            gps_rationale = "GPS coordinates embedded in image EXIF metadata"
            result.entities.append(
                EntityFinding(
                    type=EntityType.LOCATION,
                    value=location_value,
                    attributes={
                        "latitude": report.gps_latitude,
                        "longitude": report.gps_longitude,
                        "source": "exif_gps",
                    },
                    method=Method.EXACT_MATCH,
                    # EXIF GPS is a direct embedded reading, not an inference — but it
                    # describes where the *camera* was, not necessarily anything about the
                    # subject, so this stays below an authoritative-source ceiling.
                    confidence=0.75,
                    rationale=gps_rationale,
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(self_type, entity_value),
                    target=(EntityType.LOCATION, location_value),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=gps_rationale,
                )
            )

        result.stats = {
            "has_exif": len(report.exif_tags) > 0,
            "has_gps": report.has_gps,
            "has_possible_c2pa_marker": report.has_possible_c2pa_marker,
        }
        return result
