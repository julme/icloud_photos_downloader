"""Delete only unchanged files proven to belong exclusively to a deleted iCloud ID."""

import logging
import os
from pathlib import Path
from typing import Callable

from icloudpd.autodelete_manifest import AutoDeleteManifest
from icloudpd.quarantine import QuarantineError, prepare_hardlinks, quarantine_file
from icloudpd.sync_events import emit, observing
from pyicloud_ipd.services.photos import PhotoLibrary


def delete_file(logger: logging.Logger, path: str) -> bool:
    os.remove(path)
    logger.info("Deleted %s", path)
    return True


def delete_file_dry_run(logger: logging.Logger, path: str) -> bool:
    logger.info("[DRY RUN] Would delete %s", path)
    return True


def _skip_reason(manifest: AutoDeleteManifest, asset_id: str) -> str:
    """Explain a rejected candidate without repeating filesystem checks."""
    if asset_id in manifest.active_ids:
        return "active"
    if not manifest.files.get(asset_id):
        return "untracked"
    if manifest.previous_active_ids and asset_id in manifest.previous_active_ids:
        return "first_absence"
    if asset_id in manifest.protected_ids:
        return "protected"
    return "shared"


def autodelete_photos(
    logger: logging.Logger,
    dry_run: bool,
    library_object: PhotoLibrary,
    manifest: AutoDeleteManifest,
    *,
    cancelled: Callable[[], bool] | None = None,
    quarantine: Path | None = None,
) -> None:
    """Process unchanged, uniquely owned files after two complete absence observations."""
    manifest.validate_generation()
    if not manifest.has_previous_generation:
        logger.info("Skipping auto-delete: no previous complete active-library generation")
        return

    logger.info("Processing manifest-owned files found in 'Recently Deleted'...")
    # Finish reading Recently Deleted before acting: an interrupted listing must
    # not delete a prefix of the returned assets.
    album = library_object.recently_deleted
    expected_count = len(album)
    recently_deleted = list(iter(album))
    if (
        len(recently_deleted) != expected_count
        or len({media._asset_record["recordName"] for media in recently_deleted}) != expected_count
        or len(album) != expected_count
    ):
        raise ValueError("incomplete or changing Recently Deleted listing")
    if cancelled is not None and cancelled():
        raise ValueError("auto-delete was cancelled")
    if observing():
        for media in recently_deleted:
            emit("trash_member", asset_id=media.id, record_id=media._asset_record["recordName"])
    manifest.invalidate_ownership()
    manifest.reconcile_missing()
    plan: dict[str, list[str]] = {}
    for asset_id in dict.fromkeys(media.id for media in recently_deleted):
        paths = manifest.paths_for_deleted(asset_id)
        if not paths:
            if observing():
                emit(
                    "quarantine_skipped", asset_id=asset_id, reason=_skip_reason(manifest, asset_id)
                )
            logger.info("Skipping Recently Deleted asset %s: not safely eligible", asset_id)
            continue
        try:
            ordered_paths = sorted(paths)
            failed_path = next(
                (path for path in ordered_paths if not manifest.matches_file(asset_id, path)), None
            )
            if failed_path is not None:
                emit("quarantine_skipped", asset_id=asset_id, reason="changed_or_missing")
                logger.warning(
                    "Keeping asset %s: changed or missing file %s", asset_id, failed_path
                )
                continue
        except (OSError, ValueError):
            emit("quarantine_skipped", asset_id=asset_id, reason="verification_failed")
            logger.exception("Could not verify manifest files for %s", asset_id)
            continue
        plan[asset_id] = ordered_paths

    if cancelled is not None and cancelled():
        raise ValueError("auto-delete was cancelled")
    if not dry_run:
        manifest.mark_deletions_pending(plan)
    for asset_id, ordered_paths in plan.items():
        logger.info(
            "Auto-delete asset %s from manifest generation %s: %s eligible path(s)",
            asset_id,
            manifest.generation,
            len(ordered_paths),
        )
        prepared = {}
        if quarantine is not None and len(ordered_paths) > 1:
            if cancelled is not None and cancelled():
                raise ValueError("auto-delete was cancelled")
            try:
                prepared = prepare_hardlinks(
                    quarantine,
                    asset_id,
                    [(Path(p), *manifest.quarantine_entry(asset_id, p)) for p in ordered_paths],
                    dry_run,
                )
                # Remove the anchor last so an interrupted transfer can always
                # find it again, including after a destination name collision.
                ordered_paths.sort(
                    key=lambda p: Path(p) in prepared and prepared[Path(p)].anchor is None
                )
            except (OSError, ValueError, NotImplementedError) as error:
                raise QuarantineError(f"{asset_id}: {error}") from error
        for path in ordered_paths:
            if cancelled is not None and cancelled():
                raise ValueError("auto-delete was cancelled")
            try:
                if path not in manifest.paths_for_deleted(asset_id) or not manifest.matches_file(
                    asset_id, path
                ):
                    emit("quarantine_skipped", asset_id=asset_id, reason="eligibility_changed")
                    raise ValueError("manifest path is no longer safely eligible")
                if quarantine is not None:
                    try:
                        relative, expected = manifest.quarantine_entry(asset_id, path)
                        quarantine_file(
                            logger,
                            Path(path),
                            quarantine,
                            relative,
                            asset_id,
                            expected,
                            dry_run,
                            prepared=prepared.get(Path(path)),
                        )
                    except (OSError, ValueError) as error:
                        raise QuarantineError(f"{path}: {error}") from error
                else:
                    record = manifest.quarantine_entry(asset_id, path)[1] if observing() else None
                    if not (delete_file_dry_run if dry_run else delete_file)(logger, path):
                        break
                    if record is not None:
                        emit(
                            "purged",
                            asset_id=asset_id,
                            path=path,
                            planned=dry_run,
                            reused=False,
                            collision=False,
                            **record,
                        )
                if not dry_run:
                    manifest.record_deleted_path(asset_id, path)
            except (OSError, ValueError):
                logger.exception("Could not process manifest path for %s: %s", asset_id, path)
                break
