"""Audit the local effects of complete Recently Deleted listings."""

import logging
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from icloudpd.autodelete import autodelete_photos
from icloudpd.autodelete_manifest import AutoDeleteManifest
from icloudpd.prune import file_record
from icloudpd.quarantine import QuarantineError
from icloudpd.sync_events import observe
from pyicloud_ipd.services.photos import PhotoAsset, PhotoLibrary


def _manifest(root: Path) -> AutoDeleteManifest:
    media = root / "photo.jpg"
    media.write_bytes(b"fixture")
    manifest = AutoDeleteManifest(root, "scope", previous_active_ids={"kept"}, generation=2)
    manifest.record_active("master", [str(media)])
    manifest.active_ids = {"kept"}
    manifest.absent_since["master"] = 2
    return manifest


def _process(
    manifest: AutoDeleteManifest,
    *,
    trash: Path | None = None,
    dry_run: bool = False,
    records: tuple[str, ...] = ("record",),
) -> None:
    library = mock.MagicMock(spec=PhotoLibrary)
    library.recently_deleted = [
        PhotoAsset({"recordName": "master"}, {"recordName": record}) for record in records
    ]
    autodelete_photos(logging.getLogger(__name__), dry_run, library, manifest, quarantine=trash)


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("target", ["purge", "fresh", "reuse", "collision"])
def test_one_action_per_file_and_one_member_per_record(
    tmp_path: Path, dry_run: bool, target: str
) -> None:
    manifest = _manifest(tmp_path)
    source = tmp_path / "photo.jpg"
    expected = file_record(source)
    trash = tmp_path / "trash"
    original = trash / source.name
    if target in {"reuse", "collision"}:
        trash.mkdir()
        original.write_bytes(source.read_bytes() if target == "reuse" else b"older")
    events: list[tuple[str, dict[str, Any]]] = []

    def record(kind: str, fields: dict[str, Any]) -> None:
        if kind in {"purged", "quarantined"}:
            assert source.exists() == dry_run
        events.append((kind, fields))

    with observe(record):
        _process(
            manifest,
            trash=None if target == "purge" else trash,
            dry_run=dry_run,
            records=("one", "two"),
        )
    assert events[:2] == [
        ("trash_member", {"asset_id": "master", "record_id": key}) for key in ("one", "two")
    ]
    assert len(events) == 3
    kind, action = events[2]
    assert kind == ("purged" if target == "purge" else "quarantined")
    assert source.exists() == dry_run
    if target != "purge":
        destination = Path(action.pop("destination"))
        assert destination.parent == trash
        assert (destination != original) == (target == "collision")
        if target == "collision":
            assert original.read_bytes() == b"older"
        if dry_run and target != "reuse":
            assert not destination.exists()
        else:
            assert file_record(destination) == expected
    assert action == dict(
        asset_id="master",
        path=str(source),
        planned=dry_run,
        reused=target == "reuse",
        collision=target == "collision",
        **expected,
    )


def test_rejected_listing_has_no_events(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    listener = mock.Mock()
    with observe(listener), pytest.raises(ValueError, match="incomplete or changing"):
        _process(manifest, records=("duplicate", "duplicate"))
    listener.assert_not_called()


@pytest.mark.parametrize(
    "reason", ["active", "first_absence", "protected", "untracked", "shared", "changed_or_missing"]
)
def test_skip_reason_is_a_code(tmp_path: Path, reason: str) -> None:
    manifest = _manifest(tmp_path)
    source = tmp_path / "photo.jpg"
    if reason == "active":
        manifest.active_ids.add("master")
    elif reason == "first_absence":
        manifest.previous_active_ids = {"master", "kept"}
    elif reason == "protected":
        manifest.protected_ids.add("master")
    elif reason == "untracked":
        manifest.forget("master")
    elif reason == "shared":
        manifest.record_active("kept", [str(source)])
    else:
        source.write_bytes(b"external edit")
    listener = mock.Mock()
    with observe(listener):
        _process(manifest, trash=tmp_path / "trash")
    assert listener.call_args_list == [
        mock.call("trash_member", {"asset_id": "master", "record_id": "record"}),
        mock.call("quarantine_skipped", {"asset_id": "master", "reason": reason}),
    ]
    assert source.exists()


@pytest.mark.parametrize(
    "checks,reason",
    [([PermissionError], "verification_failed"), ([True, False], "eligibility_changed")],
)
def test_verification_failure_never_reports_a_move(
    tmp_path: Path, checks: list[object], reason: str
) -> None:
    manifest = _manifest(tmp_path)
    listener = mock.Mock()
    with observe(listener), mock.patch.object(manifest, "matches_file", side_effect=checks):
        _process(manifest, trash=tmp_path / "trash")
    assert listener.call_args_list == [
        mock.call("trash_member", {"asset_id": "master", "record_id": "record"}),
        mock.call("quarantine_skipped", {"asset_id": "master", "reason": reason}),
    ]
    assert (tmp_path / "photo.jpg").is_file()


def test_failed_unlink_never_reports_a_move(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    source = tmp_path / "photo.jpg"
    trash = tmp_path / "trash"
    trash.mkdir()
    (trash / source.name).write_bytes(source.read_bytes())
    # Preflight already completed. Only the removal of the source will fail.
    manifest.mark_deletions_pending(["master"])
    events: list[str] = []
    with (
        observe(lambda kind, fields: events.append(kind)),
        mock.patch.object(Path, "unlink", side_effect=PermissionError),
        pytest.raises(QuarantineError),
    ):
        _process(manifest, trash=trash)
    assert source.exists()
    assert "quarantined" not in events and "purged" not in events


@pytest.mark.parametrize("pending", [False, True])
def test_missing_paths_are_observations_not_purges(tmp_path: Path, pending: bool) -> None:
    manifest = _manifest(tmp_path)
    source = tmp_path / "photo.jpg"
    expected = file_record(source)
    source.unlink()
    if pending:
        manifest.pending_deletions.add("master")
    listener = mock.Mock()
    with observe(listener):
        manifest.reconcile_missing()
    listener.assert_called_once_with(
        "missing",
        dict(
            asset_id="master",
            path=str(source),
            pending=pending,
            **expected,
        ),
    )


def test_tracking_expires_only_on_successful_save(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    manifest.generation = 30
    listener = mock.Mock()
    with observe(listener):
        manifest.commit_generation()
        with (
            mock.patch("icloudpd.autodelete_manifest.os.replace", side_effect=OSError),
            pytest.raises(OSError),
        ):
            manifest.save()
        listener.assert_not_called()
        manifest.save()
        manifest.save()
    listener.assert_called_once_with("tracking_expired", {"asset_id": "master", "generation": 31})
    assert (tmp_path / "photo.jpg").is_file()
