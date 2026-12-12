"""Optional, synchronous notifications for a caller running a sync in this context."""

import hashlib
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from pyicloud_ipd.services.photos import PhotoAsset

Observer = Callable[[str, dict[str, Any]], None]
_observer: ContextVar[Observer | None] = ContextVar("sync_observer", default=None)


@contextmanager
def observe(callback: Observer) -> Iterator[None]:
    """Route events to a local observer until this scope exits, including on failure."""
    token = _observer.set(callback)
    try:
        yield
    finally:
        _observer.reset(token)


def observing() -> bool:
    return _observer.get() is not None


def emit(kind: str, **fields: Any) -> None:
    callback = _observer.get()
    if callback is not None:
        try:
            callback(kind, fields)
        except Exception as error:
            # Telemetry must not interrupt a file transfer or a manifest commit.
            logging.getLogger("icloudpd").error(
                "Sync observer failed for %s (%s)", kind, type(error).__name__
            )


def report_item(photo: PhotoAsset) -> None:
    """Expose selected scalar metadata only. Never hand off URLs or raw Apple responses."""
    record = photo._asset_record
    fields = record.get("fields", {})
    properties = {}
    for key in (
        "isFavorite",
        "isHidden",
        "isDeleted",
        "isExpunged",
        "dateExpunged",
        "assetDate",
        "addedDate",
        "orientation",
        "adjustmentType",
        "adjustmentRenderType",
        "timeZoneOffset",
        "duration",
    ):
        value = fields.get(key, {}).get("value")
        if isinstance(value, (int, float)):
            properties[key] = value
    tag = record.get("recordChangeTag")
    emit(
        "item_seen",
        record_id=record.get("recordName"),
        asset_id=photo.id,
        revision=hashlib.sha256(tag.encode()).hexdigest() if isinstance(tag, str) else None,
        properties=properties,
    )
