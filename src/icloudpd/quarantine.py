"""Keep a verified copy of an eligible local file before removing its source."""

import errno
import hashlib
import logging
import os
import shutil
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import NamedTuple

from icloudpd.prune import FileRecord, file_record
from icloudpd.sync_events import emit, observing


class QuarantineError(RuntimeError):
    """The transfer failed and the current manifest generation must not advance."""


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _copy_exclusive(source: Path, target: Path, expected: FileRecord) -> None:
    # Stage on the destination filesystem, including when the two NFS exports differ.
    with NamedTemporaryFile(
        dir=target.parent, prefix=".icloudpd-", suffix=".part", delete=False
    ) as output:
        staged = Path(output.name)
    try:
        shutil.copy2(source, staged)
        if file_record(staged) != expected:
            raise ValueError(f"Quarantine copy failed verification: {source}")
        try:
            os.link(staged, target)
        except OSError as error:
            if error.errno not in (errno.ENOTSUP, errno.EPERM, errno.ENOSYS):
                raise
            # Filesystems without hard links still get exclusive creation. A crash
            # during this copy leaves the source intact for the next run.
            with target.open("xb") as destination:
                try:
                    with staged.open("rb") as verified:
                        shutil.copyfileobj(verified, destination)
                    destination.flush()
                except OSError:
                    destination.close()
                    target.unlink()
                    raise
            shutil.copystat(staged, target)
    finally:
        staged.unlink(missing_ok=True)


class PreparedCopy(NamedTuple):
    target: Path
    reused: bool
    collision: bool
    anchor: Path | None


def _verify_transfer(source: Path, target: Path, expected: FileRecord) -> None:
    if (
        target.resolve() != target
        or file_record(target) != expected
        or source.resolve() != source
        or file_record(source) != expected
    ):
        raise ValueError(f"File changed while quarantining {source}")


def _prepare(
    source: Path,
    root: Path,
    relative: Path,
    asset_id: str,
    expected: FileRecord,
    dry_run: bool,
    anchor: Path | None = None,
) -> PreparedCopy:
    target = Path(os.path.abspath(root)) / relative
    attempt = -1
    while True:
        attempt += 1
        if attempt:
            suffix = hashlib.sha256(asset_id.encode()).hexdigest()[:12]
            number = f"-{attempt - 1}" if attempt > 1 else ""
            candidate = target.with_name(f"{target.stem}-icloudpd-{suffix}{number}{target.suffix}")
        else:
            candidate = target
        if candidate == anchor:
            continue
        if candidate.resolve() != candidate:
            raise ValueError(f"Unsafe quarantine path: {candidate}")
        if candidate == source or (
            candidate.name == source.name
            and candidate.parent.exists()
            and candidate.parent.samefile(source.parent)
        ):
            raise ValueError(f"Quarantine destination aliases the source: {candidate}")
        try:
            mode = candidate.lstat().st_mode
        except FileNotFoundError:
            reused = False
            if not dry_run:
                # Persist new parent entries before dropping the only source name.
                missing = []
                for directory in candidate.parents:
                    if directory.exists():
                        break
                    missing.append(directory)
                for directory in reversed(missing):
                    directory.mkdir(exist_ok=True)
                    _sync_directory(directory.parent)
                try:
                    if anchor is None:
                        _copy_exclusive(source, candidate, expected)
                    else:
                        # Both paths are on the destination export. Never fall back
                        # to a second copy if that export cannot preserve the group.
                        os.link(anchor, candidate)
                except FileExistsError:
                    # A concurrent writer may already have published our version.
                    if candidate.resolve() != candidate or not candidate.is_file():
                        raise ValueError(f"Unsafe quarantine destination: {candidate}") from None
                    if file_record(candidate) != expected:
                        continue
                    reused = True
        else:
            reused = True
            if not stat.S_ISREG(mode):
                raise ValueError(f"Quarantine destination is not a regular file: {candidate}")
            if file_record(candidate) != expected:
                continue
        if (
            anchor is not None
            and reused
            and (not anchor.exists() or not candidate.samefile(anchor))
        ):
            # A matching file from an older transfer is not necessarily our link.
            continue
        if not dry_run:
            # Flush even when reusing an existing copy written by another process.
            # Windows requires write access on the handle used to flush file buffers.
            with candidate.open("r+b" if os.name == "nt" else "rb") as handle:
                os.fsync(handle.fileno())
            _sync_directory(candidate.parent)
            _verify_transfer(source, candidate, expected)
        return PreparedCopy(candidate, reused, attempt > 0, anchor)


def prepare_hardlinks(
    root: Path,
    asset_id: str,
    entries: list[tuple[Path, Path, FileRecord]],
    dry_run: bool,
) -> dict[Path, PreparedCopy]:
    """Stage each same-owner inode group in full before unlinking any of its names."""
    groups: dict[tuple[int, int], list[tuple[Path, Path, FileRecord]]] = {}
    for source, relative, expected in entries:
        if source.suffix.lower() == ".xmp":
            continue
        info = source.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1 and info.st_ino > 0:
            groups.setdefault((info.st_dev, info.st_ino), []).append((source, relative, expected))
    prepared = {}
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda member: (len(member[0].name), member[0]))
        first, _, fingerprint = members[0]
        anchor = None
        for source, relative, expected in members:
            if expected != fingerprint or not source.samefile(first):
                raise ValueError(f"Hard-link group changed: {source}")
            staged = _prepare(source, root, relative, asset_id, expected, dry_run, anchor)
            if anchor is None:
                anchor = staged.target
            elif not dry_run and not staged.target.samefile(anchor):
                raise ValueError(f"Quarantine link verification failed: {source}")
            prepared[source] = staged
    return prepared


def quarantine_file(
    logger: logging.Logger,
    source: Path,
    root: Path,
    relative: Path,
    asset_id: str,
    expected: FileRecord,
    dry_run: bool,
    *,
    prepared: PreparedCopy | None = None,
) -> None:
    copy = prepared or _prepare(source, root, relative, asset_id, expected, dry_run)
    candidate = copy.target
    if dry_run:
        logger.info("[DRY RUN] Would quarantine %s at %s", source, candidate)
    else:
        if prepared:
            _verify_transfer(source, candidate, expected)
            if copy.anchor is not None and not candidate.samefile(copy.anchor):
                raise ValueError(f"Prepared quarantine link changed: {source}")
        source.unlink()
        logger.info("Quarantined %s at %s", source, candidate)
    if observing():
        emit(
            "quarantined",
            asset_id=asset_id,
            path=os.path.abspath(source),
            destination=str(candidate),
            planned=dry_run,
            reused=copy.reused,
            collision=copy.collision,
            **({"hardlink": True} if copy.anchor is not None else {}),
            **expected,
        )
