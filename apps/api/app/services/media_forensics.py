"""Offline image/file forensics: EXIF extraction, hashing, and a C2PA-marker presence check.

Everything here operates on raw bytes already in hand — no network call, no upstream to be
down. This is deliberately an *indicators* tool, not a verdict tool: EXIF can be stripped or
forged trivially, and detecting a C2PA/JUMBF box only says a manifest is *present*, not that
it is valid or unaltered (parsing and verifying C2PA's actual signature chain is real scope
left for later — see PLAN.md). Presenting anything beyond "here is what is embedded in this
file" would overstate what a metadata read can prove, the same caution this codebase already
applies to AI geolocation and deepfake detection (README "Honest limitations").
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any

from PIL import ExifTags, Image
from PIL.ExifTags import GPS, IFD

#: JUMBF (ISO/IEC 19566-5) box type + the "c2pa" URN fragment C2PA manifests embed under it.
#: A byte-level grep is a presence check, not a parser — good enough to flag "worth a closer
#: look", not to certify anything.
_C2PA_MARKERS = (b"jumb", b"c2pa", b"urn:c2pa")


@dataclass(slots=True)
class ImageMetadataReport:
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    format: str | None = None
    width: int | None = None
    height: int | None = None
    camera_make: str | None = None
    camera_model: str | None = None
    software: str | None = None
    datetime_original: str | None = None
    gps_latitude: float | None = None
    gps_longitude: float | None = None
    has_possible_c2pa_marker: bool = False
    exif_tags: dict[str, str] = field(default_factory=dict)

    @property
    def has_gps(self) -> bool:
        return self.gps_latitude is not None and self.gps_longitude is not None


def _dms_to_decimal(dms: tuple[float, float, float], ref: str) -> float:
    degrees, minutes, seconds = dms
    value = degrees + minutes / 60.0 + seconds / 3600.0
    return -value if ref in ("S", "W") else value


def _gps_decimal(gps_ifd: dict[int, Any]) -> tuple[float, float] | None:
    lat = gps_ifd.get(GPS.GPSLatitude)
    lat_ref = gps_ifd.get(GPS.GPSLatitudeRef)
    lon = gps_ifd.get(GPS.GPSLongitude)
    lon_ref = gps_ifd.get(GPS.GPSLongitudeRef)
    if not (lat and lon and lat_ref and lon_ref):
        return None
    try:
        latitude = _dms_to_decimal(tuple(float(v) for v in lat), str(lat_ref))
        longitude = _dms_to_decimal(tuple(float(v) for v in lon), str(lon_ref))
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    return latitude, longitude


def extract_image_metadata(data: bytes) -> ImageMetadataReport:
    """Parse EXIF + compute hashes for an image's raw bytes. Never raises on a malformed or
    non-image file — a report with no EXIF fields set is a legitimate, honest result."""
    report = ImageMetadataReport(
        size_bytes=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        has_possible_c2pa_marker=any(marker in data for marker in _C2PA_MARKERS),
    )

    try:
        image = Image.open(BytesIO(data))
        report.format = image.format
        report.width, report.height = image.size
        exif = image.getexif()
    except Exception:  # noqa: BLE001 - not an image, or an image PIL can't parse; hashes stand
        return report

    if not exif:
        return report

    tag_names = ExifTags.TAGS
    for tag_id, value in exif.items():
        name = tag_names.get(tag_id, str(tag_id))
        if isinstance(value, bytes):
            continue  # binary blobs (thumbnails etc.) aren't useful as a string attribute
        report.exif_tags[name] = str(value)

    report.camera_make = report.exif_tags.get("Make")
    report.camera_model = report.exif_tags.get("Model")
    report.software = report.exif_tags.get("Software")

    try:
        exif_ifd = exif.get_ifd(IFD.Exif)
    except (KeyError, ValueError, AttributeError):
        exif_ifd = {}
    if exif_ifd:
        original = exif_ifd.get(ExifTags.Base.DateTimeOriginal)
        if original:
            report.datetime_original = str(original)
    if report.datetime_original is None:
        report.datetime_original = report.exif_tags.get("DateTime")

    try:
        gps_ifd = exif.get_ifd(IFD.GPSInfo)
    except (KeyError, ValueError, AttributeError):
        gps_ifd = {}
    if gps_ifd:
        decimal = _gps_decimal(gps_ifd)
        if decimal is not None:
            report.gps_latitude, report.gps_longitude = decimal

    return report
