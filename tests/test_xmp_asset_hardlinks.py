"""Exercise the real listing, downloader, XMP writer and deletion manifest offline (#1569)."""

import base64
import errno
import hashlib
import io
import json
import logging
import os
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory
from typing import Any
from unittest import TestCase, mock
from xml.etree import ElementTree

from requests import Response
from requests.exceptions import ConnectionError

from icloudpd.autodelete_manifest import AutoDeleteManifest
from icloudpd.base import _process_all_users_once
from icloudpd.cli import cli, parse
from icloudpd.prune import file_record
from icloudpd.quarantine import prepare_hardlinks, quarantine_file
from icloudpd.status import StatusExchange
from icloudpd.sync_events import observe
from icloudpd.xmp_hardlinks import AssetHardlinks
from pyicloud_ipd.base import PyiCloudService
from pyicloud_ipd.services.photos import PhotoAsset, PhotoLibrary
from pyicloud_ipd.version_size import AssetVersionSize
from tests.test_shared_master_assets import FakeAlbum, make_library

LOGGER = logging.getLogger(__name__)
OPTION = "--xmp-asset-hardlinks"
CONTENT = b"original"


def assets(order: tuple[int, ...] = (0, 1), page_size: int = 1) -> list[PhotoAsset]:
    records = make_library(max(order) + 1, {i: 0 for i in order})
    for i, record in enumerate(records):
        record["fields"].update(
            assetDate={"value": 1683720000000},
            isFavorite={"value": int(i == 0)},
        )
    result = list(FakeAlbum([records[i] for i in order], page_size, masters_once=True).photos)
    for item in result:
        item._master_record["fields"] = {
            "itemType": {"value": "public.jpeg"},
            "filenameEnc": {
                "type": "ENCRYPTED_BYTES",
                "value": base64.b64encode(b"photo.JPG").decode(),
            },
            "resOriginalRes": {
                "value": {
                    "size": len(CONTENT),
                    "downloadURL": "https://example.invalid/photo",
                    "fileChecksum": base64.b64encode(b"checksum").decode(),
                }
            },
            "resOriginalFileType": {"value": "public.jpeg"},
        }
    return result


def response(*args: Any, **kwargs: Any) -> Response:
    result = Response()
    result.status_code = 200
    result.raw = io.BytesIO(CONTENT)
    return result


def rating(path: Path) -> str | None:
    return ElementTree.parse(str(path) + ".xmp").findtext(".//{http://ns.adobe.com/xap/1.0/}Rating")


class HardLinkTest(TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.download = self.enterContext(
            mock.patch.object(PhotoAsset, "download", side_effect=response)
        )
        self.enterContext(
            mock.patch("requests.Session.request", side_effect=AssertionError("network"))
        )

    def sync(
        self,
        items: list[PhotoAsset],
        *extra: str,
        deleted: tuple[PhotoAsset, ...] = (),
        enabled: bool = True,
    ) -> int:
        library = mock.MagicMock(spec=PhotoLibrary)
        library.all = items
        library.hidden = []
        library.recently_deleted = list(deleted)
        # A user-created album can shadow the system album in the names dictionary.
        library.albums = {"Recently Deleted": []}
        library.zone_id = {"zoneName": "PrimarySync"}
        library.library_type = "private"
        args = [
            "--username",
            "test@example.invalid",
            "--password",
            "unused",
            "--directory",
            str(self.root),
            "--folder-structure",
            "none",
            "--no-progress-bar",
            "--xmp-sidecar",
            *extra,
        ]
        if enabled:
            args.append(OPTION)
        global_config, configs = parse(args)
        service = mock.MagicMock()
        service.photos.private_libraries = {configs[0].library: library}
        with mock.patch("icloudpd.base.authenticator", return_value=service):
            return _process_all_users_once(global_config, configs, LOGGER, StatusExchange())

    def test_order_and_policy(self) -> None:
        for policy in ("name-id7", "name-size-dedup-with-suffix"):
            initial = self.root
            names = []
            for order in ((0, 1), (1, 0)):
                with self.subTest(policy=policy, order=order):
                    self.root = initial / policy / str(order[0])
                    self.download.reset_mock()
                    flags = ("--file-match-policy", policy)
                    self.assertEqual(self.sync(assets(order), *flags), 0)
                    self.assertEqual(self.download.call_count, 1)
                    files = sorted(self.root.glob("*.JPG"), key=lambda p: len(p.name))
                    self.assertEqual(len(files), 2)
                    original, alias = files
                    self.assertTrue(original.samefile(alias))
                    self.assertEqual(original.stat().st_nlink, 2)
                    self.assertEqual(original.read_bytes(), CONTENT)
                    self.assertIn("-asset-", alias.name)
                    self.assertEqual(rating(original), "5")
                    self.assertIsNone(rating(alias))
                    self.assertFalse(Path(str(original) + ".xmp").samefile(str(alias) + ".xmp"))
                    before = {p: p.stat().st_mtime_ns for p in self.root.iterdir()}
                    self.assertEqual(self.sync(assets(order[::-1], 2), *flags), 0)
                    self.assertEqual({p: p.stat().st_mtime_ns for p in self.root.iterdir()}, before)
                    self.assertEqual(self.download.call_count, 1)
                    names.append([p.name for p in files])
            self.assertEqual(len(set(map(tuple, names))), 1)
            self.root = initial

    def test_opt_in_and_dry_run(self) -> None:
        _, configs = parse(["--username", "test", "--directory", str(self.root), OPTION])
        self.assertTrue(configs[0].xmp_sidecar)
        with self.assertLogs(LOGGER, "INFO") as logs:
            self.assertEqual(self.sync(assets(), "--dry-run"), 0)
        self.assertIn("Would hard-link", " ".join(logs.output))
        self.assertEqual(self.download.call_count, 1)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.sync(assets(), enabled=False), 0)
        self.assertEqual(len(list(self.root.iterdir())), 2)
        self.assertIsNone(rating(self.root / "photo.JPG"))
        self.assertEqual(self.sync(assets((1, 0)), enabled=False), 0)
        self.assertEqual(rating(self.root / "photo.JPG"), "5")

    def test_guards_before_authentication(self) -> None:
        for flags in [
            ["--xmp-sidecar-only"],
            ["--delete-after-download"],
            ["--keep-icloud-recent-days", "1"],
            ["--album", "A"],
            ["--album", "Recently Deleted", "--album", "A"],
            ["--album", "Recently Deleted", "--auto-delete"],
            ["--until-found", "1"],
            ["--recent", "2"],
            ["--only-print-filenames"],
            ["--delete-list", "missing"],
            ["--prune-orphans"],
            ["--set-exif-datetime"],
            ["--ignore-indexing-state"],
            ["--skip-videos"],
            ["--skip-photos"],
            ["--skip-screenshots"],
            ["--exclude-filename", "*.JPG"],
            ["--skip-created-after", "2024-01-01"],
            ["--skip-created-before", "2024-01-01"],
        ]:
            with (
                self.subTest(flags=flags),
                mock.patch(
                    "sys.argv",
                    [
                        "icloudpd",
                        "--username",
                        "test",
                        "--directory",
                        str(self.root),
                        OPTION,
                        *flags,
                    ],
                ),
                mock.patch("icloudpd.cli.run_with_configs") as run,
                mock.patch("sys.stdout", new_callable=io.StringIO) as out,
            ):
                self.assertEqual(cli(), 2)
                self.assertIn(OPTION, out.getvalue())
                run.assert_not_called()
        self.assertEqual(self.sync(assets(), "--delete-after-download"), 2)
        self.assertEqual(self.sync(assets(), "--recent", "1"), 2)
        self.download.assert_not_called()

    def test_incomplete_listing_or_transfer_skips_all_sidecars(self) -> None:
        items = assets()
        with mock.patch("icloudpd.base.download.download_media", return_value=False):
            self.assertEqual(self.sync(items), 1)

        class Incomplete(list[PhotoAsset]):
            def __len__(self) -> int:
                return 3

        with mock.patch("icloudpd.base._listing_ended_early", return_value=True):
            self.assertEqual(self.sync(Incomplete(items)), 1)
        self.assertFalse(any(self.root.glob("*.xmp")))
        self.assertFalse(any(self.root.glob("*-asset-*")))

    def test_windows_path_equality_does_not_hide_case_collisions(self) -> None:
        # Exercise Windows comparison rules on every test platform.
        class WindowsPath(PureWindowsPath):
            def resolve(self) -> PureWindowsPath:
                return self

        variant = AssetVersionSize.ORIGINAL
        client = mock.MagicMock(spec=PyiCloudService)
        plan = AssetHardlinks(LOGGER, True, None)
        with (
            mock.patch("icloudpd.xmp_hardlinks.Path", WindowsPath),
            mock.patch.object(plan, "_verify_source") as verify,
        ):
            for name, photo in zip(("file.JPG", "FILE.JPG"), assets(), strict=True):
                plan.add(
                    str(self.root / name),
                    str(self.root),
                    photo,
                    photo.versions[variant],
                    variant,
                    True,
                    client,
                )
        self.assertTrue(plan.failed)
        verify.assert_not_called()

    def test_mismatched_paths_and_name_collisions(self) -> None:
        a, b = assets()
        variant = AssetVersionSize.ORIGINAL
        media = self.root / "file.JPG"
        media.write_bytes(CONTENT)
        client = mock.MagicMock(spec=PyiCloudService)
        for issue in ("case", "alias", "size"):
            with self.subTest(issue=issue):
                plan = AssetHardlinks(LOGGER, False, None)
                plan.add(str(media), str(self.root), a, a.versions[variant], variant, True, client)
                if issue == "size":
                    media.write_bytes(b"short")
                second = self.root / "FILE.JPG" if issue == "case" else media
                plan.add(str(second), str(self.root), b, b.versions[variant], variant, True, client)
                if issue == "alias":
                    with mock.patch("icloudpd.xmp_hardlinks._alias", return_value=media):
                        self.assertFalse(plan.finish(lambda: False))
                else:
                    self.assertFalse(plan.finish(lambda: False))
        self.assertFalse(any(self.root.glob("*.xmp")))

    def test_failed_installation_cannot_commit_a_manifest(self) -> None:
        flags = ("--auto-delete",)
        with mock.patch("os.link"):
            self.assertEqual(self.sync(assets(), *flags), 1)
        with mock.patch("icloudpd.xmp_hardlinks.generate_xmp_file", return_value=None):
            self.assertEqual(self.sync(assets(), *flags), 1)
        with mock.patch("icloudpd.xmp_sidecar.generate_xml", side_effect=OSError("bad XMP")):
            self.assertEqual(self.sync(assets(), *flags), 1)
        self.assertFalse((self.root / AutoDeleteManifest.filename).exists())
        self.assertEqual(self.sync(assets(), *flags), 0)
        # An established auto-delete mirror must not be updated without its lock and receipts.
        self.assertEqual(self.sync(assets()), 1)

    def test_only_the_edited_record_changes(self) -> None:
        first, second = assets()
        self.assertEqual(self.sync([first, second]), 0)
        plain = self.root / "photo.JPG.xmp"
        previous = plain.read_bytes(), plain.stat().st_mtime_ns
        second._asset_record["fields"]["isFavorite"]["value"] = 1
        self.assertEqual(self.sync([second, first]), 0)
        self.assertEqual(previous, (plain.read_bytes(), plain.stat().st_mtime_ns))
        self.assertEqual(rating(next(self.root.glob("*-asset-*.JPG"))), "5")

    def test_existing_untracked_original_and_three_assets(self) -> None:
        media = self.root / "photo.JPG"
        media.write_bytes(CONTENT)
        items = assets((2, 0, 1), 2)
        self.assertEqual(self.sync(items), 0)
        self.assertEqual(self.download.call_count, 1)
        self.assertEqual(media.stat().st_nlink, 3)
        self.assertEqual(len(list(self.root.glob("*.xmp"))), 3)
        self.assertEqual(rating(media), "5")
        self.assertEqual(self.sync(items[::-1]), 0)
        self.assertEqual(self.download.call_count, 1)

    def test_new_alias_requires_verification_even_when_an_old_link_exists(self) -> None:
        self.assertEqual(self.sync(assets()), 0)
        source = self.root / "photo.JPG"
        source.write_bytes(b"modified")
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        self.download.reset_mock()
        self.assertEqual(self.sync(assets((0, 1, 2), 2)), 1)
        self.download.assert_called_once()
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_removed_link_during_scan_and_cancel_at_write(self) -> None:
        self.assertEqual(self.sync(assets()), 0)
        media = self.root / "photo.JPG"
        alias = next(self.root.glob("*-asset-*.JPG"))
        for cancel in (True, False):
            plan = AssetHardlinks(LOGGER, False, None)
            for item in assets():
                variant = AssetVersionSize.ORIGINAL
                plan.add(
                    str(media),
                    str(self.root),
                    item,
                    item.versions[variant],
                    variant,
                    False,
                    mock.MagicMock(spec=PyiCloudService),
                )
            if not cancel:
                alias.unlink()
                Path(str(alias) + ".xmp").unlink()
            self.assertFalse(plan.finish(mock.Mock(side_effect=[False, cancel])))
            self.assertEqual(alias.exists(), cancel)

    def test_same_master_different_days_keep_their_own_paths(self) -> None:
        items = assets()
        items[1]._asset_record["fields"]["assetDate"]["value"] += 86_400_000
        self.assertEqual(self.sync(items, "--folder-structure", "{:%Y/%m/%d}"), 0)
        files = sorted(self.root.rglob("*.JPG"))
        self.assertEqual(len(files), 2)
        self.assertFalse(files[0].samefile(files[1]))
        self.assertEqual([rating(file) for file in files], ["5", None])

    def test_ordinary_filename_cannot_take_over_an_existing_alias(self) -> None:
        self.assertEqual(self.sync(assets()), 0)
        alias = next(self.root.glob("*-asset-*.JPG"))
        other = assets((0,))[0]
        other._master_record["recordName"] = "different-master"
        other._asset_record["recordName"] = "other-record"
        other._asset_record["fields"]["masterRef"]["value"]["recordName"] = other.id
        other._master_record["fields"]["filenameEnc"]["value"] = base64.b64encode(
            alias.name.encode()
        ).decode()
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        for items in ([other, *assets()], [*assets(), other]):
            self.assertEqual(self.sync(items), 1)
            self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_unrelated_or_changed_resource_never_linked(self) -> None:
        path = self.root / "photo.JPG"
        other = self.root / "photo.JPG.xmp"
        path.write_bytes(b"modified")
        other.write_bytes(b"leave this alone")
        for conflict in ("local", "checksum", "repeated", "missing-id"):
            items = assets()
            if conflict == "checksum":
                items[1]._asset_record["fields"]["resOriginalRes"] = {
                    "value": {
                        "downloadURL": "https://example.invalid/other",
                        "size": len(CONTENT),
                        "fileChecksum": "ZGlmZmVyZW50",
                    }
                }
                items[1]._asset_record["fields"]["resOriginalFileType"] = {"value": "public.jpeg"}
            elif conflict == "repeated":
                items[1] = items[0]
            elif conflict == "missing-id":
                items[1]._asset_record.pop("recordName")
            with self.subTest(conflict=conflict):
                self.assertEqual(self.sync(items), 1)
                self.assertEqual(path.stat().st_nlink, 1)
                self.assertEqual(other.read_bytes(), b"leave this alone")

    def test_existing_cross_master_collision_leaves_other_groups_eligible(self) -> None:
        items = assets()
        other = assets()
        for i, item in enumerate(other):
            item._asset_record["recordName"] = f"X{i}"
            item._master_record = dict(item._master_record, recordName=f"M{i + 1}")
            item._master_record["fields"]["filenameEnc"]["value"] = base64.b64encode(
                b"other.JPG"
            ).decode()
        (self.root / "other.JPG").write_bytes(CONTENT)
        sidecar = self.root / "other.JPG.xmp"
        sidecar.write_bytes(b"untouched")
        events: list[tuple[str, dict[str, Any]]] = []
        with (
            self.assertLogs(LOGGER, "WARNING") as logs,
            observe(lambda kind, data: events.append((kind, data))),
        ):
            self.assertEqual(self.sync(items + other, "--auto-delete"), 0)
        self.assertEqual(
            [data["reason"] for kind, data in events if kind == "xmp_preserved"],
            ["multiple_masters"],
        )
        self.assertEqual(
            {data["record_id"] for kind, data in events if kind == "media_seen"},
            {"A0", "A1", "X0", "X1"},
        )
        self.assertIn("multiple iCloud masters", " ".join(logs.output))
        self.assertEqual(sidecar.read_bytes(), b"untouched")
        self.assertEqual((self.root / "other.JPG").stat().st_nlink, 1)
        self.assertEqual((self.root / "photo.JPG").stat().st_nlink, 2)
        state = json.loads((self.root / AutoDeleteManifest.filename).read_text())
        self.assertIn("other.JPG", state["files"]["M1"])
        self.assertIn("other.JPG", state["files"]["M2"])

    def test_live_photo_and_raw_companions_keep_independent_inodes(self) -> None:
        items = assets()
        for item in items:
            f = item._master_record["fields"]
            f["filenameEnc"]["value"] = base64.b64encode(b"photo.HEIC").decode()
            f["itemType"] = f["resOriginalFileType"] = {"value": "public.heic"}
            f["resOriginalAltRes"] = f["resOriginalVidComplRes"] = f["resOriginalRes"]
            f["resOriginalAltFileType"] = {"value": "com.adobe.raw-image"}
            f["resOriginalVidComplFileType"] = {"value": "com.apple.quicktime-movie"}
        self.assertEqual(
            self.sync(
                items, "--size", "original", "--size", "alternative", "--align-raw", "alternative"
            ),
            0,
        )
        self.assertEqual(self.download.call_count, 3)
        self.assertEqual(len(list(self.root.glob("*.xmp"))), 4)
        link = next(self.root.glob("*-asset-*.HEIC"))
        for name in ("photo", link.stem):
            for suffix in (".HEIC", ".DNG", "_HEVC.MOV"):
                self.assertTrue(
                    (self.root / (name + suffix)).samefile(self.root / ("photo" + suffix))
                )
        self.assertEqual(
            len({p.stat().st_ino for p in self.root.iterdir() if p.suffix != ".xmp"}), 3
        )

    def test_size_suffix_and_existing_dry_run(self) -> None:
        old = self.root / "photo.JPG"
        old.write_bytes(b"different size")
        self.assertEqual(self.sync(assets()), 0)
        self.assertEqual(old.read_bytes(), b"different size")
        original = self.root / "photo-8.JPG"
        self.assertTrue(original.samefile(next(self.root.glob("*-asset-*.JPG"))))
        before = {p: p.stat() for p in self.root.iterdir()}
        self.assertEqual(self.sync(assets((1, 0)), "--dry-run"), 0)
        self.assertEqual(before, {p: p.stat() for p in self.root.iterdir()})

    def test_unsafe_targets_are_not_replaced(self) -> None:
        self.assertEqual(self.sync(assets()), 0)
        source = self.root / "photo.JPG"
        link = next(self.root.glob("*-asset-*.JPG"))
        sidecar = Path(str(link) + ".xmp")
        sidecar.unlink()
        os.link(str(source) + ".xmp", sidecar)
        events: list[tuple[str, dict[str, Any]]] = []
        with observe(lambda kind, data: events.append((kind, data))):
            self.assertEqual(self.sync(assets()), 1)
        self.assertEqual([e["reason"] for k, e in events if k == "xmp_failed"], ["unsafe_sidecar"])
        sidecar.unlink()
        sidecar.symlink_to(source)
        self.assertEqual(self.sync(assets()), 1)
        self.assertEqual(source.read_bytes(), CONTENT)
        sidecar.unlink()
        link.unlink()
        sidecar.write_bytes(b"user")
        self.assertEqual(self.sync(assets()), 1)
        self.assertEqual(sidecar.read_bytes(), b"user")
        link.write_bytes(b"unrelated")
        self.assertEqual(self.sync(assets()), 1)
        self.assertEqual(link.read_bytes(), b"unrelated")

    def test_failed_comparison_does_not_write(self) -> None:
        path = self.root / "photo.JPG"
        path.write_bytes(CONTENT)
        short = response()
        short.raw = io.BytesIO(CONTENT[:-2])
        failed = response()
        failed.status_code = 403
        self.download.side_effect = [short, failed, ConnectionError("offline")]
        for _ in range(3):
            self.assertEqual(self.sync(assets()), 1)
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_verify_again_at_finalization(self) -> None:
        a, b = assets()
        variant = AssetVersionSize.ORIGINAL
        media = self.root / "original.JPG"
        client = mock.MagicMock(spec=PyiCloudService)
        for issue in ("missing", "changed", "resized", "cancel", "outside", "symlink", "collision"):
            with self.subTest(issue=issue):
                media.write_bytes(CONTENT)
                plan = AssetHardlinks(LOGGER, False, None)
                root = self.root / "other" if issue == "outside" else self.root
                if issue == "symlink":
                    real = self.root / "real"
                    real.mkdir()
                    (self.root / "folder").symlink_to(real, target_is_directory=True)
                for item in (a, b):
                    target = self.root / "folder" / "original.JPG" if issue == "symlink" else media
                    plan.add(
                        str(target), str(root), item, item.versions[variant], variant, True, client
                    )
                if issue == "missing":
                    media.unlink()
                elif issue == "resized":
                    media.write_bytes(b"bad")
                elif issue == "changed":
                    previous = self.root / "old"
                    media.rename(previous)
                    media.write_bytes(CONTENT)
                elif issue == "collision":
                    plan.add(
                        str(media) + ".xmp",
                        str(root),
                        a,
                        a.versions[variant],
                        variant,
                        True,
                        client,
                    )
                self.assertFalse(plan.finish(mock.Mock(return_value=issue == "cancel")))
                self.assertEqual(list(self.root.glob("*-asset-*")), [])

    def test_link_failure_preserves_existing_xmp_and_resumes(self) -> None:
        self.assertEqual(self.sync(assets((1,))), 0)
        target = self.root / "photo.JPG"
        with mock.patch("os.link", side_effect=OSError("unsupported filesystem")):
            self.assertEqual(self.sync(assets()), 1)
        self.assertEqual(len(list(self.root.iterdir())), 2)
        self.assertIsNone(rating(target))
        self.assertEqual(self.sync(assets()), 0)
        self.assertEqual(rating(target), "5")

    def test_manifest_tracks_whole_group_until_last_record_is_gone(self) -> None:
        old = assets()
        flags = ("--auto-delete",)
        self.assertEqual(self.sync(old, *flags, enabled=False), 0)
        self.download.reset_mock()
        self.assertEqual(self.sync(old[::-1], *flags), 0)
        self.download.assert_not_called()
        path = self.root / AutoDeleteManifest.filename
        state = json.loads(path.read_text())
        self.assertEqual(state["generation"], 2)
        self.assertEqual(len(state["files"]["M0"]), 4)
        alias = next(self.root.glob("*-asset-*.JPG"))
        before = {p: p.read_bytes() for p in self.root.glob("*.xmp")}
        for _ in range(2):
            self.assertEqual(self.sync([old[1]], *flags, deleted=(old[0],)), 0)
            self.assertTrue(alias.samefile(self.root / "photo.JPG"))
            self.assertEqual({p: p.read_bytes() for p in self.root.glob("*.xmp")}, before)
        kept = assets((2,))[0]
        kept._master_record["recordName"] = "M2"
        kept._master_record["fields"]["filenameEnc"]["value"] = base64.b64encode(
            b"keep.JPG"
        ).decode()
        self.assertEqual(self.sync([kept], *flags, deleted=tuple(old)), 0)
        self.assertTrue(alias.exists())
        self.assertEqual(self.sync([kept], *flags, deleted=tuple(old)), 0)
        self.assertFalse(any(self.root.glob("photo*")))
        self.assertTrue((self.root / "keep.JPG").is_file())

    def test_manifest_protects_local_edits_and_rejects_bad_state(self) -> None:
        flags = ("--auto-delete",)
        self.assertEqual(self.sync(assets(), *flags), 0)
        sidecar = next(self.root.glob("*-asset-*.JPG.xmp"))
        sidecar.write_bytes(b"user edit")
        self.assertEqual(self.sync(assets(), *flags), 0)
        self.assertEqual(sidecar.read_bytes(), b"user edit")
        path = self.root / AutoDeleteManifest.filename
        before = path.read_bytes()
        (self.root / "photo.JPG").write_bytes(b"modified")
        self.assertEqual(self.sync(assets(), *flags), 1)
        self.assertEqual(path.read_bytes(), before)
        path.write_bytes(b"broken manifest")
        self.assertEqual(self.sync(assets(), *flags), 1)
        self.assertEqual(path.read_bytes(), b"broken manifest")

    def test_preview_and_migration_report_final_paths_and_xmp_hashes(self) -> None:
        items = assets()
        flags = ("--auto-delete",)
        self.assertEqual(self.sync(items, *flags, enabled=False), 0)
        self.download.reset_mock()
        primary = self.root / "photo.JPG.xmp"
        previous = primary.read_bytes()
        events: list[tuple[str, dict[str, Any]]] = []
        self.enterContext(observe(lambda kind, data: events.append((kind, data))))
        for dry in (True, False):
            events.clear()
            self.assertEqual(self.sync(items[::-1], *flags, *(["--dry-run"] if dry else [])), 0)
            (link,) = [data for kind, data in events if kind == "hardlink_created"]
            (created,) = [data for kind, data in events if kind == "xmp_created"]
            (modified,) = [data for kind, data in events if kind == "xmp_modified"]
            self.assertEqual(link["record_id"], "A1")
            self.assertEqual(created["path"], link["path"] + ".xmp")
            self.assertEqual(modified["path"], str(primary))
            self.assertEqual(modified["before_sha256"], hashlib.sha256(previous).hexdigest())
            self.assertEqual(modified["before_size"], len(previous))
            self.assertEqual(modified["record_id"], "A0")
            for operation in (link, created, modified):
                self.assertEqual(operation["planned"], dry)
                self.assertEqual(operation["asset_id"], "M0")
                if dry:
                    self.assertFalse(Path(link["path"]).exists())
                    self.assertEqual(primary.read_bytes(), previous)
                elif operation is not link:
                    saved = Path(operation["path"]).read_bytes()
                    self.assertEqual(operation["sha256"], hashlib.sha256(saved).hexdigest())
                    self.assertEqual(operation["size"], len(saved))
            seen = [ev for kind, ev in events if kind == "media_seen"]
            self.assertEqual(len(seen), 2)
            self.assertEqual(
                {e["path"] for e in seen}, {link["path"], str(primary.with_suffix(""))}
            )
        events.clear()
        self.assertEqual(self.sync(items, *flags), 0)
        self.assertFalse(any(k.startswith(("xmp_", "hardlink_")) for k, _ in events))
        self.download.assert_not_called()

    def test_preserved_and_failed_sidecars_report_once(self) -> None:
        flags = ("--auto-delete",)
        self.assertEqual(self.sync(assets(), *flags), 0)
        sidecar = next(self.root.glob("*-asset-*.xmp"))
        sidecar.write_bytes(b"local edit")
        events: list[tuple[str, dict[str, Any]]] = []
        self.enterContext(observe(lambda kind, data: events.append((kind, data))))
        for extra in (("--dry-run",), ()):
            events.clear()
            self.assertEqual(self.sync(assets(), *flags, *extra), 0)
            self.assertEqual(
                [(k, e["record_id"], e["reason"]) for k, e in events if k.startswith("xmp_")],
                [("xmp_preserved", "A1", "manifest_mismatch")],
            )
            self.assertEqual(sidecar.read_bytes(), b"local edit")
        for target, reason in (
            ("icloudpd.xmp_sidecar.generate_xml", "metadata_error"),
            (
                "icloudpd.autodelete_manifest.AutoDeleteManifest.rewrite_sidecar",
                "verification_error",
            ),
        ):
            events.clear()
            with mock.patch(target, side_effect=OSError("read-only")):
                self.assertEqual(self.sync(assets(), *flags), 1)
            self.assertEqual([e["reason"] for k, e in events if k == "xmp_failed"], [reason])
            self.assertNotIn("inventory_completed", [k for k, _ in events])

    def test_interrupted_first_scan_recovers_only_exact_sidecars(self) -> None:
        self.assertEqual(self.sync(assets()), 0)
        alias = next(self.root.glob("*-asset-*.xmp"))
        original_time = alias.stat().st_mtime_ns
        external = self.root / "photo.JPG.xmp"
        external.write_bytes(b"<external/>")
        self.assertEqual(self.sync(assets(), "--auto-delete"), 0)
        state = json.loads((self.root / AutoDeleteManifest.filename).read_text())
        self.assertIn(alias.name, state["files"]["M0"])
        self.assertEqual(alias.stat().st_mtime_ns, original_time)
        self.assertNotIn(external.name, state["files"]["M0"])
        self.assertEqual(external.read_bytes(), b"<external/>")

    def pending_group(
        self,
    ) -> tuple[Path, tuple[str, ...], list[PhotoAsset], tuple[PhotoAsset, ...]]:
        trash = self.root / "icloudpd-trash"
        self.root = self.root / "active"
        flags = ("--auto-delete", "--auto-delete-directory", str(trash))
        old = tuple(assets())
        kept = assets((2,))
        kept[0]._master_record["recordName"] = "M2"
        kept[0]._master_record["fields"]["filenameEnc"]["value"] = base64.b64encode(
            b"keep.JPG"
        ).decode()
        self.assertEqual(self.sync([*old, *kept], *flags), 0)
        self.assertEqual(self.sync(kept, *flags, deleted=old), 0)
        self.assertFalse(trash.exists())
        return trash, flags, kept, old

    def test_quarantine_stages_one_copy_and_keeps_sidecars_independent(self) -> None:
        trash, flags, kept, old = self.pending_group()
        before = {p.name: p.read_bytes() for p in self.root.glob("photo*")}
        events: list[dict[str, Any]] = []

        def capture(kind: str, data: dict[str, Any]) -> None:
            if kind == "quarantined":
                events.append(data)

        self.enterContext(observe(capture))
        for dry in (True, False):
            events.clear()
            self.assertEqual(
                self.sync(kept, *flags, *(["--dry-run"] if dry else []), deleted=old), 0
            )
            self.assertEqual(len(events), 4)
            self.assertEqual(sum(bool(e.get("hardlink")) for e in events), 1)
            self.assertTrue(all(e["planned"] == dry for e in events))
            if dry:
                self.assertFalse(trash.exists())
                self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.glob("photo*")})
        self.assertFalse(list(self.root.glob("photo*")))
        self.assertEqual(before, {p.name: p.read_bytes() for p in trash.iterdir()})
        first, second = trash.glob("*.JPG")
        self.assertTrue(first.samefile(second))
        self.assertEqual(first.stat().st_nlink, 2)
        x, y = trash.glob("*.xmp")
        self.assertFalse(x.samefile(y))

    def test_quarantine_link_failure_and_retry_keep_the_mirror(self) -> None:
        trash, flags, kept, old = self.pending_group()
        original = self.root / "photo.JPG"
        alias = next(self.root.glob("*-asset-*.JPG"))
        with mock.patch("os.link", side_effect=OSError(errno.ENOTSUP, "no hard links")):
            self.assertEqual(self.sync(kept, *flags, deleted=old), 1)
        self.assertTrue(original.samefile(alias))
        self.assertEqual(len(list(self.root.glob("photo*"))), 4)
        previous = json.loads((self.root / AutoDeleteManifest.filename).read_text())
        self.assertEqual(previous["generation"], 2)
        staged = trash / original.name
        self.assertFalse(original.samefile(staged))
        stamp = staged.stat().st_ino
        self.assertEqual(self.sync(kept, *flags, deleted=old), 0)
        self.assertEqual(staged.stat().st_ino, stamp)
        self.assertTrue(staged.samefile(trash / alias.name))
        self.assertFalse(list(self.root.glob("photo*")))

    def test_second_trash_pass_preserves_hardlinks_and_ratings_in_either_order(self) -> None:
        trash, flags, kept, old = self.pending_group()
        self.assertEqual(self.sync(kept, *flags, deleted=old), 0)
        self.root = trash
        self.download.reset_mock()
        before = {
            p: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes()) for p in trash.iterdir()
        }
        events: list[tuple[str, dict[str, Any]]] = []
        self.enterContext(observe(lambda kind, data: events.append((kind, data))))
        for records in (old, old[::-1]):
            events.clear()
            self.assertEqual(self.sync([], "--album", "Recently Deleted", deleted=records), 0)
            self.assertEqual(len([k for k, _ in events if k == "media_seen"]), 2)
            self.assertFalse(any(k.startswith(("xmp_", "hardlink_")) for k, _ in events))
            self.assertEqual(
                before,
                {
                    p: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                    for p in trash.iterdir()
                },
            )
        self.download.assert_not_called()

    def test_trash_export_before_quarantine_reuses_its_own_links(self) -> None:
        trash, flags, kept, old = self.pending_group()
        active = self.root
        self.root = trash
        self.download.reset_mock()
        self.assertEqual(self.sync([], "--album", "Recently Deleted", deleted=old), 0)
        self.assertEqual(self.download.call_count, 1)
        existing = {p: p.stat().st_ino for p in trash.iterdir()}
        self.assertEqual(len(existing), 4)
        self.assertEqual(len(set(existing.values())), 3)
        self.root = active
        self.assertEqual(self.sync(kept, *flags, deleted=old), 0)
        self.assertEqual(existing, {p: p.stat().st_ino for p in trash.iterdir()})
        self.assertFalse(list(active.glob("photo*")))

    def test_quarantine_collision_and_interrupted_unlink(self) -> None:
        trash, flags, kept, old = self.pending_group()
        trash.mkdir()
        original = self.root / "photo.JPG"
        alias = next(self.root.glob("*-asset-*.JPG"))
        (trash / alias.name).write_bytes(CONTENT)
        (trash / original.name).write_bytes(b"former version")
        unlink = Path.unlink

        def stop(path: Path, missing_ok: bool = False) -> None:
            if path == original:
                raise OSError("interrupted")
            unlink(path, missing_ok=missing_ok)

        with mock.patch.object(Path, "unlink", stop):
            self.assertEqual(self.sync(kept, *flags, deleted=old), 1)
        self.assertFalse(alias.exists())
        self.assertTrue(original.is_file())
        self.assertEqual(self.sync(kept, *flags, deleted=old), 0)
        self.assertFalse(original.exists())
        self.assertEqual((trash / original.name).read_bytes(), b"former version")
        self.assertEqual((trash / alias.name).stat().st_nlink, 1)
        a, b = trash.glob("*-icloudpd-*.JPG")
        self.assertTrue(a.samefile(b))
        self.assertEqual(a.stat().st_nlink, 2)


class QuarantineGroupTest(TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        self.trash = root / "trash"
        self.first = root / "photo.JPG"
        self.second = root / "photo-asset-2.JPG"
        self.first.write_bytes(CONTENT)
        os.link(self.first, self.second)
        self.expected = file_record(self.first)
        self.entries = [(p, Path(p.name), self.expected) for p in (self.first, self.second)]

    def test_equal_bytes_and_unrelated_links_do_not_create_groups(self) -> None:
        other = self.first.with_name("another.JPG")
        other.write_bytes(CONTENT)
        entries = [self.entries[0], (other, Path(other.name), self.expected)]
        self.assertFalse(prepare_hardlinks(self.trash, "id", entries, False))
        self.assertFalse(self.trash.exists())

    def test_conflicting_fingerprints_and_false_link_success_keep_sources(self) -> None:
        invalid = self.entries.copy()
        invalid[1] = (self.second, Path(self.second.name), {"size": 0, "sha256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "group changed"):
            prepare_hardlinks(self.trash, "id", invalid, True)

        link = os.link

        def fake_link(source: Path, target: Path) -> None:
            if source.suffix == ".part":
                link(source, target)
            else:
                target.write_bytes(source.read_bytes())

        with (
            mock.patch("os.link", fake_link),
            self.assertRaisesRegex(ValueError, "verification failed"),
        ):
            prepare_hardlinks(self.trash, "id", self.entries, False)
        self.assertTrue(self.first.samefile(self.second))

    def test_replaced_link_between_staging_and_unlink_keeps_source(self) -> None:
        staged = prepare_hardlinks(self.trash, "id", self.entries, False)
        member = staged[self.second]
        member.target.unlink()
        member.target.write_bytes(CONTENT)
        with self.assertRaisesRegex(ValueError, "link changed"):
            quarantine_file(
                LOGGER,
                self.second,
                self.trash,
                Path(self.second.name),
                "id",
                self.expected,
                False,
                prepared=member,
            )
        self.assertTrue(self.first.samefile(self.second))

    def test_two_roots_with_one_relative_name_keep_two_destination_names(self) -> None:
        entries = [
            (p, Path("2023/05/10/photo.JPG"), self.expected) for p in (self.first, self.second)
        ]
        plan = prepare_hardlinks(self.trash, "id", entries, True)
        self.assertFalse(self.trash.exists())
        staged = prepare_hardlinks(self.trash, "id", entries, False)
        self.assertEqual(plan, staged)
        a, b = (member.target for member in staged.values())
        self.assertNotEqual(a, b)
        self.assertTrue(a.samefile(b))
        self.assertFalse(a.samefile(self.first))
