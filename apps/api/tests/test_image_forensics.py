"""Tests for offline image/file forensics: services/media_forensics.py + the
image_forensics connector. A synthetic JPEG with known EXIF tags is built with Pillow
rather than shipping a binary fixture — deterministic and self-documenting.
"""

from __future__ import annotations

import hashlib
from io import BytesIO
from typing import Any

import piexif
import pytest
from PIL import Image

from app.connectors.base import ConnectorContext, ConnectorSkipped, RawRecord
from app.connectors.builtin.image_forensics import ImageForensicsConnector
from app.models.enums import EntityType, RelationshipType
from app.services.blobs import BlobAccessError, BlobNotFoundError
from app.services.media_forensics import extract_image_metadata


def _dms(value: float) -> tuple[tuple[int, int], tuple[int, int], tuple[int, int]]:
    degrees = int(value)
    minutes_float = (value - degrees) * 60
    minutes = int(minutes_float)
    seconds = round((minutes_float - minutes) * 60 * 100)
    return (degrees, 1), (minutes, 1), (seconds, 100)


def _jpeg_with_exif(*, gps: tuple[float, float] | None = None) -> bytes:
    image = Image.new("RGB", (4, 4), color="red")
    zeroth = {
        piexif.ImageIFD.Make: b"Victoria Test Camera Co.",
        piexif.ImageIFD.Model: b"Model X",
        piexif.ImageIFD.Software: b"pytest",
    }
    exif_ifd = {piexif.ExifIFD.DateTimeOriginal: b"2024:01:15 10:30:00"}
    gps_ifd: dict[int, Any] = {}
    if gps is not None:
        lat, lon = gps
        gps_ifd = {
            piexif.GPSIFD.GPSLatitudeRef: b"N" if lat >= 0 else b"S",
            piexif.GPSIFD.GPSLatitude: _dms(abs(lat)),
            piexif.GPSIFD.GPSLongitudeRef: b"E" if lon >= 0 else b"W",
            piexif.GPSIFD.GPSLongitude: _dms(abs(lon)),
        }
    exif_bytes = piexif.dump({"0th": zeroth, "Exif": exif_ifd, "GPS": gps_ifd})
    buf = BytesIO()
    image.save(buf, format="jpeg", exif=exif_bytes)
    return buf.getvalue()


# --------------------------------------------------------------------------------------
# services/media_forensics.py
# --------------------------------------------------------------------------------------


def test_extract_image_metadata_reads_camera_and_hashes() -> None:
    data = _jpeg_with_exif()
    report = extract_image_metadata(data)

    assert report.format == "JPEG"
    assert report.width == 4 and report.height == 4
    assert report.camera_make == "Victoria Test Camera Co."
    assert report.camera_model == "Model X"
    assert report.software == "pytest"
    assert report.datetime_original == "2024:01:15 10:30:00"
    assert report.sha256 == hashlib.sha256(data).hexdigest()
    assert report.md5 == hashlib.md5(data, usedforsecurity=False).hexdigest()
    assert report.has_gps is False


def test_extract_image_metadata_converts_gps_dms_to_decimal() -> None:
    data = _jpeg_with_exif(gps=(40.7128, -74.0060))  # New York
    report = extract_image_metadata(data)

    assert report.has_gps is True
    assert report.gps_latitude == pytest.approx(40.7128, abs=1e-3)
    assert report.gps_longitude == pytest.approx(-74.0060, abs=1e-3)


def test_extract_image_metadata_handles_southern_western_hemisphere() -> None:
    data = _jpeg_with_exif(gps=(-33.8688, 151.2093))  # Sydney: S lat, E lon
    report = extract_image_metadata(data)
    assert report.gps_latitude == pytest.approx(-33.8688, abs=1e-3)
    assert report.gps_longitude == pytest.approx(151.2093, abs=1e-3)


def test_extract_image_metadata_on_non_image_bytes_returns_hashes_only() -> None:
    data = b"this is not an image at all, just some plain bytes"
    report = extract_image_metadata(data)

    assert report.format is None
    assert report.camera_make is None
    assert report.has_gps is False
    assert report.sha256 == hashlib.sha256(data).hexdigest()


def test_extract_image_metadata_flags_c2pa_style_marker() -> None:
    data = b"---jumb---urn:c2pa:00000000-marker-bytes---" + _jpeg_with_exif()
    report = extract_image_metadata(data)
    assert report.has_possible_c2pa_marker is True


def test_extract_image_metadata_no_marker_by_default() -> None:
    report = extract_image_metadata(_jpeg_with_exif())
    assert report.has_possible_c2pa_marker is False


# --------------------------------------------------------------------------------------
# connectors/builtin/image_forensics.py
# --------------------------------------------------------------------------------------


class _UncalledHttp:
    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]:
        raise AssertionError(f"image_forensics must not make network calls, tried {url}")

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]:
        raise AssertionError(f"image_forensics must not make network calls, tried {url}")


def _reader_for(blob_uri: str, content: bytes):
    async def _read(uri: str) -> bytes:
        if uri != blob_uri:
            raise BlobNotFoundError(uri)
        return content

    return _read


async def test_image_forensics_without_blob_reader_is_skipped() -> None:
    ctx = ConnectorContext(http=_UncalledHttp())
    with pytest.raises(ConnectorSkipped):
        await ImageForensicsConnector().collect(ctx, "file:///blobs/ab/cd/deadbeef")


async def test_image_forensics_missing_blob_is_empty_not_error() -> None:
    ctx = ConnectorContext(
        http=_UncalledHttp(),
        blob_reader=_reader_for("file:///blobs/known", b"unused"),
    )
    result = await ImageForensicsConnector().collect(ctx, "file:///blobs/missing")
    assert result.entities == []
    assert result.empty_reason is not None


async def test_image_forensics_rejects_blob_uri_escape() -> None:
    async def _read(uri: str) -> bytes:
        raise BlobAccessError(uri)

    ctx = ConnectorContext(http=_UncalledHttp(), blob_reader=_read)
    with pytest.raises(ConnectorSkipped):
        await ImageForensicsConnector().collect(ctx, "file:///../../etc/passwd")


async def test_image_forensics_emits_self_entity_and_location_on_gps() -> None:
    blob_uri = "file:///blobs/ab/cd/abcd1234"
    data = _jpeg_with_exif(gps=(51.5074, -0.1278))  # London
    ctx = ConnectorContext(http=_UncalledHttp(), blob_reader=_reader_for(blob_uri, data))

    result = await ImageForensicsConnector().collect(ctx, blob_uri)

    self_finding = next(f for f in result.entities if f.value == blob_uri)
    assert self_finding.type is EntityType.IMAGE
    assert self_finding.attributes["camera_make"] == "Victoria Test Camera Co."
    assert self_finding.attributes["sha256"] == hashlib.sha256(data).hexdigest()

    location_finding = next(f for f in result.entities if f.type is EntityType.LOCATION)
    assert location_finding.attributes["latitude"] == pytest.approx(51.5074, abs=1e-3)
    assert location_finding.attributes["longitude"] == pytest.approx(-0.1278, abs=1e-3)

    rel = result.relationships[0]
    assert rel.type is RelationshipType.RELATED_TO
    assert rel.source == (EntityType.IMAGE, blob_uri)
    assert rel.target == (EntityType.LOCATION, location_finding.value)
    assert result.stats["has_gps"] is True


async def test_image_forensics_no_gps_emits_no_location() -> None:
    blob_uri = "file:///blobs/ab/cd/nogps"
    data = _jpeg_with_exif()
    ctx = ConnectorContext(http=_UncalledHttp(), blob_reader=_reader_for(blob_uri, data))

    result = await ImageForensicsConnector().collect(ctx, blob_uri)
    assert len(result.entities) == 1
    assert result.relationships == []
    assert result.stats["has_gps"] is False


async def test_image_forensics_non_image_file_reports_file_type() -> None:
    blob_uri = "file:///blobs/ab/cd/notanimage"
    data = b"%PDF-1.4 not really a pdf either, just bytes"
    ctx = ConnectorContext(http=_UncalledHttp(), blob_reader=_reader_for(blob_uri, data))

    result = await ImageForensicsConnector().collect(ctx, blob_uri)
    self_finding = next(f for f in result.entities if f.value == blob_uri)
    assert self_finding.type is EntityType.FILE


async def test_image_forensics_registered_in_registry() -> None:
    from app.connectors.builtin import registry as builtin_registry

    assert "image_forensics" in {c.descriptor.id for c in builtin_registry.all()}
