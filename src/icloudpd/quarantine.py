"""Keep a verified copy of an eligible local file before removing its source."""

import errno
import hashlib
import logging
import os
import shutil
import stat
from itertools import count
from pathlib import Path
from tempfile import NamedTemporaryFile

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


def quarantine_file(
    logger: logging.Logger,
    source: Path,
    root: Path,
    relative: Path,
    asset_id: str,
    expected: FileRecord,
    dry_run: bool,
) -> None:
    target = Path(os.path.abspath(root)) / relative
    for attempt in count():
        if attempt:
            suffix = hashlib.sha256(asset_id.encode()).hexdigest()[:12]
            number = f"-{attempt - 1}" if attempt > 1 else ""
            candidate = target.with_name(f"{target.stem}-icloudpd-{suffix}{number}{target.suffix}")
        else:
            candidate = target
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
                    _copy_exclusive(source, candidate, expected)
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
        if dry_run:
            logger.info("[DRY RUN] Would quarantine %s at %s", source, candidate)
        else:
            # Flush even when reusing an existing copy written by another process.
            # Windows requires write access on the handle used to flush file buffers.
            with candidate.open("r+b" if os.name == "nt" else "rb") as handle:
                os.fsync(handle.fileno())
            _sync_directory(candidate.parent)
            if (
                candidate.resolve() != candidate
                or file_record(candidate) != expected
                or source.resolve() != source
                or file_record(source) != expected
            ):
                raise ValueError(f"File changed while quarantining {source}")
            source.unlink()
            logger.info("Quarantined %s at %s", source, candidate)
        if observing():
            emit(
                "quarantined",
                asset_id=asset_id,
                path=os.path.abspath(source),
                destination=str(candidate),
                planned=dry_run,
                reused=reused,
                collision=attempt > 0,
                **expected,
            )
        return
