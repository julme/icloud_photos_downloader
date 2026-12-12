"""Download notifications describe the actual file, without exposing Apple responses."""

import hashlib
import logging
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from icloudpd.autodelete_manifest import AutoDeleteManifest
from icloudpd.base import download_builder, lp_filename_concatinator
from icloudpd.counter import Counter
from icloudpd.sync_events import observe
from pyicloud_ipd.file_match import FileMatchPolicy
from pyicloud_ipd.raw_policy import RawTreatmentPolicy
from pyicloud_ipd.version_size import AssetVersionSize, LivePhotoVersionSize
from tests.test_autodelete_integration import photo


def _events(
    directory: Path,
    item: mock.MagicMock,
    *,
    dry_run: bool = False,
    xmp: bool = False,
    fail: bool = False,
    **kwargs: Any,
) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    item._asset_record["recordName"] = "record"
    for version in item.versions_with_raw_policy.return_value.values():
        version.checksum = "YWJj"

    def write(*args: Any) -> bool:
        if not (dry_run or fail):
            Path(args[4]).write_bytes(b"photo")
        return not fail

    with (
        mock.patch("icloudpd.base.download.download_media", side_effect=write),
        observe(lambda kind, fields: events.append((kind, fields))),
    ):
        download_builder(
            logging.getLogger(__name__),
            "none",
            str(directory),
            [AssetVersionSize.ORIGINAL],
            False,
            False,
            False,
            False,
            LivePhotoVersionSize.ORIGINAL,
            dry_run,
            FileMatchPolicy.NAME_SIZE_DEDUP_WITH_SUFFIX,
            xmp,
            lp_filename_concatinator,
            lambda _: "photo.JPG",
            RawTreatmentPolicy.AS_IS,
            mock.MagicMock(),
            Counter(),
            item,
            **kwargs,
        )
    return events


@pytest.mark.parametrize("dry_run, fail", [(False, False), (True, False), (False, True)])
def test_media_variants(tmp_path: Path, dry_run: bool, fail: bool) -> None:
    item = photo("master")
    (tmp_path / "photo.JPG").write_bytes(b"existing")
    result = _events(tmp_path, item, dry_run=dry_run, fail=fail)
    for index, (name, media_type) in enumerate(
        [("photo-5.JPG", "photo"), ("photo.MOV", "live_video")]
    ):
        fields = dict(
            asset_id="master",
            record_id="record",
            media_type=media_type,
            variant="original",
            path=str(tmp_path / name),
            checksum="YWJj",
            size=5,
            planned=dry_run,
        )
        assert result[2 * index : 2 * index + 2] == [
            ("media_seen", fields),
            ("download_failed" if fail else "downloaded", fields),
        ]
        assert (tmp_path / name).exists() == (not dry_run and not fail)
    assert len(result) == 4
    if not dry_run and not fail:
        assert _events(tmp_path, item) == result[::2]


def test_legacy_path_and_inspection(tmp_path: Path) -> None:
    item = photo("master", movie=True)
    target = tmp_path / "photo-original.MOV"
    target.write_bytes(b"photo")
    [(name, fields)] = _events(tmp_path, item)
    assert name == "media_seen"
    assert fields["media_type"] == "video"
    assert fields["path"] == str(target)
    assert _events(tmp_path, item, inspect_only=True) == []


def test_xmp_observations(tmp_path: Path) -> None:
    item = photo("master", screenshot=True)
    sidecar = tmp_path / "photo.JPG.xmp"
    manifest = AutoDeleteManifest(tmp_path, "test")

    def sync(preview: bool = False) -> list[tuple[str, dict[str, Any]]]:
        result = _events(tmp_path, item, dry_run=preview, xmp=True, auto_delete_manifest=manifest)
        return [(kind, fields) for kind, fields in result if kind.startswith("xmp_")]

    [(kind, preview)] = sync(True)
    assert not sidecar.exists() and kind == "xmp_created" and preview["planned"]
    [(kind, created)] = sync()
    before = sidecar.read_bytes()
    assert kind == "xmp_created" and created == preview | {"planned": False}
    assert created["size"] == len(before)
    assert created["sha256"] == hashlib.sha256(before).hexdigest()
    assert created["media_type"] == "xmp" and created["path"] == str(sidecar)
    assert created["asset_id"] == "master" and created["record_id"] == "record"
    assert sync() == [] and sync(True) == []

    item._asset_record["fields"]["isFavorite"] = {"value": 1}
    [(kind, preview)] = sync(True)
    assert kind == "xmp_modified" and preview["planned"] and sidecar.read_bytes() == before
    [(kind, updated)] = sync()
    after = sidecar.read_bytes()
    assert kind == "xmp_modified" and updated == preview | {"planned": False}
    assert updated["before_size"] == len(before)
    assert updated["before_sha256"] == created["sha256"]
    assert updated["size"] == len(after)
    assert updated["sha256"] == hashlib.sha256(after).hexdigest() != created["sha256"]

    sidecar.write_bytes(after + b"\n")
    for mode in (True, False):
        [(kind, kept)] = sync(mode)
        assert kind == "xmp_preserved" and kept["reason"] == "manifest_mismatch"
        assert sidecar.read_bytes() == after + b"\n"


def test_xmp_preservation_and_failure(tmp_path: Path) -> None:
    item = photo("master", screenshot=True)
    sidecar = tmp_path / "photo.JPG.xmp"
    sidecar.write_bytes(b'<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="other"/>')
    kind, kept = _events(tmp_path, item, xmp=True)[-1]
    assert kind == "xmp_preserved" and kept["reason"] == "external_writer"
    sidecar.unlink()
    with mock.patch.object(Path, "write_bytes", side_effect=PermissionError("forbidden-detail")):
        kind, failure = _events(tmp_path, item, xmp=True)[-1]
    assert kind == "xmp_failed" and failure["reason"] == "write_error"
    assert "forbidden-detail" not in repr(failure)


@pytest.mark.parametrize("dry_run", [True, False])
def test_filtered_run_does_not_claim_an_update(tmp_path: Path, dry_run: bool) -> None:
    item = photo("master", screenshot=True)
    _events(tmp_path, item, xmp=True)
    item._asset_record["fields"]["isFavorite"] = {"value": 1}
    sidecar = tmp_path / "photo.JPG.xmp"
    before = sidecar.read_bytes()
    kind, held = _events(tmp_path, item, xmp=True, auto_delete_requested=True, dry_run=dry_run)[-1]
    assert kind == "xmp_preserved" and held["reason"] == "unverified"
    assert sidecar.read_bytes() == before


def test_unreadable_or_malformed_xmp(tmp_path: Path) -> None:
    item = photo("master", screenshot=True)
    sidecar = tmp_path / "photo.JPG.xmp"
    sidecar.write_bytes(b"<broken")
    kind, fields = _events(tmp_path, item, xmp=True)[-1]
    assert kind == "xmp_preserved" and fields["reason"] == "invalid_xml"
    assert fields["before_sha256"] == hashlib.sha256(b"<broken").hexdigest()
    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError):
        kind, fields = _events(tmp_path, item, xmp=True)[-1]
    assert kind == "xmp_preserved" and fields["reason"] == "read_error"
    assert "before_sha256" not in fields
    assert sidecar.read_bytes() == b"<broken"


def test_rejected_xmp_write_never_claims_success(tmp_path: Path) -> None:
    item = photo("master", screenshot=True)
    manifest = AutoDeleteManifest(tmp_path, "test")
    with mock.patch.object(manifest, "rewrite_sidecar", side_effect=ValueError("unsafe")):
        result = _events(tmp_path, item, xmp=True, auto_delete_manifest=manifest)
    assert [kind for kind, _ in result] == ["media_seen", "downloaded", "xmp_failed"]
    assert result[-1][1]["reason"] == "verification_error"
    assert not (tmp_path / "photo.JPG.xmp").exists()
