"""Quarantine a local fixture without accessing iCloud."""

import errno
import hashlib
import logging
import os
from pathlib import Path
from unittest import mock

import pytest

from icloudpd.prune import file_record
from icloudpd.quarantine import quarantine_file


@pytest.mark.parametrize("failure", ["corrupt-copy", "source-changed", "copy-error", "sync-error"])
def test_failed_copy_keeps_source(tmp_path: Path, failure: str) -> None:
    source = tmp_path / "source.jpg"
    source.write_bytes(b"fixture")
    expected = file_record(source)
    trash = tmp_path / "trash"
    trash.mkdir()
    target = trash / source.name
    if failure == "corrupt-copy":
        fault = mock.patch(
            "icloudpd.quarantine.shutil.copy2",
            side_effect=lambda src, dest: dest.write_bytes(b"short"),
        )
    elif failure == "source-changed":
        fault = mock.patch(
            "icloudpd.quarantine._sync_directory",
            side_effect=lambda path: source.write_bytes(b"updated"),
        )
    elif failure == "copy-error":
        fault = mock.patch(
            "icloudpd.quarantine.os.link", side_effect=OSError(errno.EIO, "I/O error")
        )
    else:
        fault = mock.patch("icloudpd.quarantine.os.fsync", side_effect=OSError("I/O error"))
    with fault, pytest.raises((OSError, ValueError)):
        quarantine_file(
            logging.getLogger(), source, trash, Path(source.name), "id", expected, False
        )
    assert source.exists()
    assert not list(trash.glob("*.part"))
    if target.exists():
        assert file_record(target) == expected


@pytest.mark.parametrize("unsafe", ["root-link", "file-link", "directory", "self"])
def test_unsafe_quarantine_destination_keeps_source(tmp_path: Path, unsafe: str) -> None:
    source = tmp_path / "image.jpg"
    source.write_bytes(b"fixture")
    trash = tmp_path / "trash"
    outside = tmp_path / "outside"
    outside.mkdir()
    if unsafe == "root-link":
        trash.symlink_to(outside, target_is_directory=True)
    elif unsafe == "self":
        trash = tmp_path
    else:
        trash.mkdir()
        target = trash / source.name
        if unsafe == "file-link":
            target.symlink_to(outside / "missing")
        else:
            target.mkdir()
    with pytest.raises(ValueError):
        quarantine_file(
            logging.getLogger(), source, trash, Path(source.name), "id", file_record(source), False
        )
    assert source.read_bytes() == b"fixture" and not list(outside.iterdir())


@pytest.mark.parametrize("copy_fails", [False, True])
def test_filesystem_without_hard_links(tmp_path: Path, copy_fails: bool) -> None:
    source = tmp_path / "asset"
    source.write_bytes(b"complete contents")
    trash = tmp_path / "trash"
    with mock.patch("icloudpd.quarantine.os.link", side_effect=OSError(errno.ENOTSUP, "no links")):
        if copy_fails:
            # Leave the staging copy intact and fail while writing the final file.
            with (
                mock.patch(
                    "icloudpd.quarantine.shutil.copyfileobj", side_effect=OSError("disk full")
                ),
                pytest.raises(OSError),
            ):
                quarantine_file(
                    logging.getLogger(),
                    source,
                    trash,
                    Path(source.name),
                    "id",
                    file_record(source),
                    False,
                )
            assert source.is_file() and not list(trash.iterdir())
        else:
            quarantine_file(
                logging.getLogger(),
                source,
                trash,
                Path(source.name),
                "id",
                file_record(source),
                False,
            )
            assert (
                not source.exists() and (trash / source.name).read_bytes() == b"complete contents"
            )


@pytest.mark.parametrize("concurrent_contents", [b"another writer", b"ours"])
def test_competing_writer_and_numbered_collision(
    tmp_path: Path, concurrent_contents: bytes
) -> None:
    source = tmp_path / "a.jpg"
    source.write_bytes(b"ours")
    trash = tmp_path / "trash"
    trash.mkdir()
    suffix = hashlib.sha256(b"id").hexdigest()[:12]
    (trash / f"a-icloudpd-{suffix}.jpg").write_bytes(b"older")
    link = os.link

    def compete(staged: Path, target: Path) -> None:
        if target.name == "a.jpg":
            target.write_bytes(concurrent_contents)
        link(staged, target)

    with mock.patch("icloudpd.quarantine.os.link", side_effect=compete):
        quarantine_file(
            logging.getLogger(), source, trash, Path(source.name), "id", file_record(source), False
        )
    assert (trash / "a.jpg").read_bytes() == concurrent_contents
    assert (trash / f"a-icloudpd-{suffix}.jpg").read_bytes() == b"older"
    numbered = trash / f"a-icloudpd-{suffix}-1.jpg"
    if concurrent_contents == b"ours":
        assert not numbered.exists()
    else:
        assert numbered.read_bytes() == b"ours"
    assert not source.exists()


def test_competing_non_file_keeps_source(tmp_path: Path) -> None:
    source = tmp_path / "asset"
    source.write_bytes(b"fixture")
    trash = tmp_path / "trash"

    def claim_name(staged: Path, target: Path) -> None:
        target.mkdir()
        raise FileExistsError(target)

    with (
        mock.patch("icloudpd.quarantine.os.link", side_effect=claim_name),
        pytest.raises(ValueError),
    ):
        quarantine_file(
            logging.getLogger(), source, trash, Path(source.name), "id", file_record(source), False
        )
    assert source.read_bytes() == b"fixture" and (trash / source.name).is_dir()
