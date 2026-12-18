"""Resolve shared media paths once all CPLAsset records have been seen."""

import hashlib
import logging
import os
import stat
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from requests import RequestException

from icloudpd.autodelete_manifest import AutoDeleteManifest
from icloudpd.sync_events import emit, observing
from icloudpd.xmp_sidecar import XMPMetadata, build_metadata, generate_xmp_file
from pyicloud_ipd.asset_version import AssetVersion
from pyicloud_ipd.base import PyiCloudService
from pyicloud_ipd.item_type import AssetItemType
from pyicloud_ipd.services.photos import PhotoAsset
from pyicloud_ipd.version_size import AssetVersionSize, LivePhotoVersionSize, VersionSize


def _key(path: Path) -> str:
    # Fail closed even on case- or normalization-insensitive destinations.
    return unicodedata.normalize("NFC", str(path)).casefold()


def _alias(path: Path, record: str, variant: VersionSize) -> Path:
    suffix = "-asset-" + hashlib.sha256(record.encode()).hexdigest()[:16]
    stem = path.stem
    if isinstance(variant, LivePhotoVersionSize) and stem.endswith("_HEVC"):
        stem = stem[:-5] + suffix + "_HEVC"
    else:
        stem += suffix
    return path.with_name(stem + path.suffix)


def _regular(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_ino <= 0:
        raise ValueError(f"unsafe file: {path}")
    return info


@dataclass(slots=True)
class _Media:
    path: Path
    master: str
    variant: VersionSize
    checksum: str
    size: int
    file_type: str
    media_type: str
    created: bool
    # Keep only decoded XMP fields, never entire iCloud records or signed URLs.
    records: dict[str, XMPMetadata | None]
    verified: os.stat_result | None = None

    def report(self, kind: str, record: str, path: Path, planned: bool) -> None:
        if observing():
            emit(
                kind,
                asset_id=self.master,
                record_id=record,
                path=str(path),
                media_type=self.media_type,
                variant=self.variant.value,
                size=self.size,
                checksum=self.checksum or None,
                planned=planned,
            )

    def report_xmp(
        self, kind: str, record: str, path: Path, planned: bool, **fields: str | int
    ) -> None:
        emit(
            kind,
            asset_id=self.master,
            record_id=record,
            path=str(path),
            media_type="xmp",
            planned=planned,
            **fields,
        )


class AssetHardlinks:
    """One complete scan. Never remap PhotoAsset.id or give a link a new deletion owner."""

    def __init__(
        self, logger: logging.Logger, dry_run: bool, manifest: AutoDeleteManifest | None
    ) -> None:
        self.logger = logger
        self.dry_run = dry_run
        self.manifest = manifest
        self.media: dict[str, _Media] = {}
        self.ambiguous: dict[str, set[str]] = {}
        self.failed = False

    def planned(self, filename: str) -> bool:
        """A dry run cannot use isfile() to see a download it already reported."""
        return _key(Path(os.path.abspath(filename))) in self.media

    def add(
        self,
        filename: str,
        root: str,
        photo: PhotoAsset,
        version: AssetVersion,
        variant: VersionSize,
        created: bool,
        icloud: PyiCloudService,
    ) -> None:
        """Collect the final path, after legacy and size-suffix resolution."""
        try:
            path = Path(os.path.abspath(filename))
            base = Path(os.path.abspath(root))
            if not path.is_relative_to(base):
                raise ValueError("media path outside download directory")
            if path.parent.resolve() != base.resolve() / path.parent.relative_to(base):
                raise ValueError("symbolic link in media directory")
            record = photo._asset_record.get("recordName")
            if not isinstance(record, str) or not record or not photo.id:
                raise ValueError("missing asset identity")
            key = _key(path)
            media = self.media.get(key)
            # Windows Path equality ignores case. A shared key must match the exact spelling.
            if media is not None and str(path) != str(media.path):
                raise ValueError("filenames differ only in case or normalization")
            if media is None or media.master != photo.id or key in self.ambiguous:
                media_type = "video" if photo.item_type == AssetItemType.MOVIE else "photo"
                current = _Media(
                    path,
                    photo.id,
                    variant,
                    version.checksum,
                    version.size,
                    version.type,
                    "live_video" if isinstance(variant, LivePhotoVersionSize) else media_type,
                    created,
                    {},
                )
                if media is not None:
                    # Preserve every owner of a legacy cross-master collision.
                    if key not in self.ambiguous:
                        self.logger.warning("Keeping %s unchanged: multiple iCloud masters", path)
                    self.ambiguous.setdefault(key, {media.master}).add(photo.id)
                    current.report("media_seen", record, path, self.dry_run)
                    return
                media = self.media[key] = current
            elif (
                media.variant != variant
                or not version.checksum
                or version.checksum != media.checksum
                or version.size != media.size
                or version.type != media.file_type
            ):
                raise ValueError("different resources resolve to the same path")
            if record in media.records:
                raise ValueError("duplicate asset record")
            if media.records and media.verified is None:
                self._verify_source(media, photo, version, icloud)
            media.records[record] = (
                build_metadata(photo._asset_record)
                if isinstance(variant, AssetVersionSize)
                else None
            )
        except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
            self.logger.error("Cannot prepare hard links for %s: %s", filename, error)
            self.failed = True

    def _verify_source(
        self, media: _Media, photo: PhotoAsset, version: AssetVersion, icloud: PyiCloudService
    ) -> None:
        info = _regular(media.path)
        if self.dry_run and info is None:
            return
        if info is None or info.st_size != media.size or media.size <= 0:
            raise ValueError("missing or wrong-sized original")
        manifest = self.manifest
        if manifest is not None and manifest.expected_digest(media.master, str(media.path)):
            if not manifest.matches_file(media.master, str(media.path)):
                raise ValueError("original differs from its manifest fingerprint")
        elif not media.created and not self.dry_run:
            # One entry uses the ordinary name. Existing aliases need no transfer,
            # but an earlier link is not evidence for adding a third entry.
            if info.st_nlink > 1:
                linked = sum(
                    (alias := _regular(_alias(media.path, name, media.variant))) is not None
                    and os.path.samestat(info, alias)
                    for name in (*media.records, photo._asset_record["recordName"])
                )
                if linked >= len(media.records):
                    return
            # Apple fileChecksum identifies the resource, not a local SHA-256.
            # Compare an untracked existing file before adding links, without saving a copy.
            self.logger.info("Verifying existing original against iCloud: %s", media.path)
            try:
                with (
                    photo.download(icloud.photos.session, version.url) as response,
                    media.path.open("rb") as source,
                ):
                    if response.status_code not in (200, 206):
                        raise ValueError("cannot verify original with iCloud")
                    for chunk in response.iter_content(chunk_size=65536):
                        if chunk != source.read(len(chunk)):
                            raise ValueError("existing file differs from iCloud")
                    if source.read(1):
                        raise ValueError("incomplete verification download")
            except RequestException:
                raise ValueError("cannot verify original with iCloud") from None
        media.verified = info

    def _targets(self, media: _Media) -> dict[str, Path]:
        path = media.path
        source = _regular(path)
        if source is None and not self.dry_run:
            raise ValueError(f"missing original: {path}")
        if source and source.st_size != media.size:
            raise ValueError(f"wrong-sized original: {path}")
        verified = media.verified
        if verified and (
            not source
            or not os.path.samestat(verified, source)
            or source.st_mtime_ns != verified.st_mtime_ns
            or source.st_ctime_ns != verified.st_ctime_ns
        ):
            raise ValueError(f"original changed during scan: {path}")
        if len(media.records) == 1 and (source is None or source.st_nlink == 1):
            return {next(iter(media.records)): path}
        targets: dict[str, Path] = {}
        # Preserve already allocated aliases even if the original record disappeared.
        # For a fresh group, the lowest record name gets the ordinary path.
        primary = None
        for record in sorted(media.records):
            alias = _alias(path, record, media.variant)
            existing = _regular(alias)
            if existing is not None:
                if not source or not os.path.samestat(existing, source):
                    raise ValueError(f"unrelated file at hard-link destination: {alias}")
            elif primary is None:
                primary = record
                continue
            elif os.path.lexists(str(alias) + ".xmp"):
                raise ValueError(f"unowned sidecar at hard-link destination: {alias}")
            if _key(alias) in self.media or alias in targets.values():
                raise ValueError(f"conflicting hard-link destination: {alias}")
            targets[record] = alias
        if primary is not None:
            targets[primary] = path
        return targets

    def _write_xmp(self, media: _Media, record: str, target: Path) -> None:
        metadata = media.records[record]
        if metadata is None or not isinstance(media.variant, AssetVersionSize):
            return
        sidecar = Path(str(target) + ".xmp")
        reported = False

        def report(kind: str, **fields: str | int) -> None:
            nonlocal reported
            reported = True
            media.report_xmp(kind, record, sidecar, self.dry_run, **fields)

        write = partial(
            generate_xmp_file,
            self.logger,
            str(target),
            metadata,
            self.dry_run,
            media.variant,
            report=report if observing() else None,
        )

        def write_changed(content: bytes) -> None:
            if not sidecar.exists():
                with sidecar.open("xb") as output:
                    output.write(content)
            elif sidecar.read_bytes() != content:
                sidecar.write_bytes(content)

        try:
            if self.manifest is None:
                write(write_changed)
            elif self.dry_run:
                expected = (
                    self.manifest.expected_digest(media.master, str(sidecar))
                    if sidecar.exists()
                    else None
                )
                write(expected_sha256=expected)
            else:
                remember = partial(self.manifest.remember_sidecar, media.master, str(sidecar))
                if not self.manifest.rewrite_sidecar(
                    media.master, str(sidecar), partial(write, on_unchanged=remember)
                ):
                    self.logger.info("Keeping locally modified XMP sidecar %s", sidecar)
                    report("xmp_preserved", reason="manifest_mismatch")
            if not self.dry_run and not sidecar.is_file():
                raise ValueError(f"XMP sidecar was not created: {sidecar}")
        except (OSError, ValueError):
            if not reported:
                report("xmp_failed", reason="verification_error")
            raise

    def _apply(self, media: _Media) -> None:
        targets = self._targets(media)
        for record, target in targets.items():
            if isinstance(media.variant, AssetVersionSize):
                xmp_path = Path(str(target) + ".xmp")
                try:
                    if _key(xmp_path) in self.media:
                        raise ValueError(f"sidecar collides with media: {xmp_path}")
                    sidecar = _regular(xmp_path)
                    if sidecar is not None and sidecar.st_nlink != 1:
                        raise ValueError(f"shared XMP sidecar: {target}.xmp")
                except (OSError, ValueError):
                    media.report_xmp(
                        "xmp_failed", record, xmp_path, self.dry_run, reason="unsafe_sidecar"
                    )
                    raise
        # Do not replace the ordinary sidecar if link creation is unsupported.
        for record, target in targets.items():
            if target == media.path:
                continue
            existing = _regular(target)
            if existing is None and self.dry_run:
                self.logger.info("[DRY RUN] Would hard-link %s to %s", media.path, target)
                media.report("hardlink_created", record, target, True)
                continue
            created = existing is None
            if existing is None:
                if media.verified is None:
                    raise ValueError(f"unverified source for new link: {target}")
                try:
                    os.link(media.path, target)
                except (OSError, NotImplementedError):
                    media.report("hardlink_failed", record, target, self.dry_run)
                    raise
                existing = _regular(target)
                self.logger.info("Hard-linked %s to %s", media.path, target)
            source = _regular(media.path)
            if not source or not existing or not os.path.samestat(source, existing):
                media.report("hardlink_failed", record, target, self.dry_run)
                raise ValueError(f"hard link verification failed: {target}")
            if created:
                media.report("hardlink_created", record, target, self.dry_run)
        for record, target in targets.items():
            media.report("media_seen", record, target, self.dry_run)
            self._write_xmp(media, record, target)
        if self.manifest is not None and not self.dry_run:
            self.manifest.record_active(media.master, (str(p) for p in targets.values()))

    def finish(self, cancelled: Callable[[], bool]) -> bool:
        if self.failed:
            return False
        # A later ordinary filename can occupy an earlier group's alias. Validate
        # every group before either entry can change the other entry's sidecar.
        for key, media in self.media.items():
            if key not in self.ambiguous and len(media.records) > 1:
                if cancelled():
                    return False
                try:
                    self._targets(media)
                except (OSError, ValueError) as error:
                    self.logger.error("Cannot plan hard links for %s: %s", media.path, error)
                    return False
        for key, media in self.media.items():
            if cancelled():
                self.logger.warning("Hard-link processing cancelled")
                return False
            try:
                if key in self.ambiguous:
                    for record in media.records:
                        media.report("media_seen", record, media.path, self.dry_run)
                    if observing() and isinstance(media.variant, AssetVersionSize):
                        emit(
                            "xmp_preserved",
                            path=str(media.path) + ".xmp",
                            media_type="xmp",
                            reason="multiple_masters",
                            planned=self.dry_run,
                        )
                    if self.manifest is not None and not self.dry_run:
                        for master in self.ambiguous[key]:
                            self.manifest.record_active(master, [str(media.path)])
                    continue
                self._apply(media)
            except (OSError, ValueError, NotImplementedError) as error:
                self.logger.error("Cannot complete hard links for %s: %s", media.path, error)
                self.failed = True
        return not self.failed
