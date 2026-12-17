import datetime
import pathlib
from dataclasses import dataclass
from typing import Sequence

from icloudpd.log_level import LogLevel
from icloudpd.mfa_provider import MFAProvider
from icloudpd.password_provider import PasswordProvider
from pyicloud_ipd.file_match import FileMatchPolicy
from pyicloud_ipd.live_photo_mov_filename_policy import LivePhotoMovFilenamePolicy
from pyicloud_ipd.raw_policy import RawTreatmentPolicy
from pyicloud_ipd.version_size import AssetVersionSize, LivePhotoVersionSize


@dataclass(kw_only=True)
class _DefaultConfig:
    directory: str
    auth_only: bool
    adp_web_access: bool
    cookie_directory: str
    sizes: Sequence[AssetVersionSize]
    live_photo_size: LivePhotoVersionSize
    recent: int | None
    until_found: int | None
    albums: Sequence[str]
    list_albums: bool
    library: str
    list_libraries: bool
    skip_videos: bool
    skip_live_photos: bool
    xmp_sidecar: bool
    force_size: bool
    auto_delete: bool
    auto_delete_directory: pathlib.Path | None = None
    prune_orphans: bool = False
    live_photo_directory: str | None = None
    screenshot_directory: str | None = None
    video_directory: str | None = None
    prune_orphans_adopt_existing: bool = False
    folder_structure: str
    set_exif_datetime: bool
    smtp_username: str | None
    smtp_password: str | None
    smtp_host: str
    smtp_port: int
    smtp_no_tls: bool
    notification_email: str | None
    notification_email_from: str | None
    notification_script: pathlib.Path | None
    delete_after_download: bool
    keep_icloud_recent_days: int | None
    dry_run: bool
    keep_unicode_in_filenames: bool
    live_photo_mov_filename_policy: LivePhotoMovFilenamePolicy
    align_raw: RawTreatmentPolicy
    file_match_policy: FileMatchPolicy
    skip_created_before: datetime.datetime | datetime.timedelta | None
    skip_created_after: datetime.datetime | datetime.timedelta | None
    skip_photos: bool
    delete_list: pathlib.Path | None = None
    delete_list_max: int = 50
    delete_list_allow_undated: bool = False
    skip_screenshots: bool = False
    exclude_filenames: Sequence[str] = ()
    temp_suffix: str = ".part"
    xmp_sidecar_only: bool = False
    xmp_asset_hardlinks: bool = False
    ignore_indexing_state: bool = False


@dataclass(kw_only=True)
class UserConfig(_DefaultConfig):
    username: str
    password: str | None


@dataclass(kw_only=True)
class GlobalConfig:
    help: bool
    version: bool
    use_os_locale: bool
    only_print_filenames: bool
    log_level: LogLevel
    no_progress_bar: bool
    threads_num: int
    domain: str
    watch_with_interval: int | None
    password_providers: Sequence[PasswordProvider]
    mfa_provider: MFAProvider
    mfa_auto_push: bool = True
    webui_host: str = "0.0.0.0"
    webui_api: bool = False


def hardlink_error(global_config: GlobalConfig, configs: Sequence[UserConfig]) -> str | None:
    for user in configs:
        if not user.xmp_asset_hardlinks:
            continue
        # A partial listing can assign the ordinary filename to the wrong record.
        # A complete, separate Recently Deleted export has its own set of names.
        trash_export = tuple(user.albums) == ("Recently Deleted",) and not user.auto_delete
        for flag, incompatible in (
            ("--xmp-sidecar-only", user.xmp_sidecar_only),
            ("--only-print-filenames", global_config.only_print_filenames),
            ("--set-exif-datetime", user.set_exif_datetime),
            ("--delete-list", user.delete_list is not None),
            ("--prune-orphans", user.prune_orphans),
            ("--delete-after-download", user.delete_after_download),
            ("--keep-icloud-recent-days", user.keep_icloud_recent_days is not None),
            ("--album", bool(user.albums) and not trash_export),
            ("--recent", user.recent is not None),
            ("--until-found", user.until_found is not None),
            ("--skip-photos", user.skip_photos),
            ("--skip-videos", user.skip_videos),
            ("--skip-screenshots", user.skip_screenshots),
            ("--skip-created-before", user.skip_created_before is not None),
            ("--skip-created-after", user.skip_created_after is not None),
            ("--exclude-filename", bool(user.exclude_filenames)),
            ("--ignore-indexing-state", user.ignore_indexing_state),
        ):
            if incompatible:
                return f"--xmp-asset-hardlinks cannot be combined with {flag}"
    return None
