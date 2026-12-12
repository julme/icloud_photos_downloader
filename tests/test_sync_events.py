"""Run a complete mirror with a caller-provided observer and no network."""

import json
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from icloudpd.sync_events import emit, observe, observing
from tests.test_autodelete_integration import library, media_writer, photo, run  # noqa: F401
from tests.test_prune import album


def test_observer_scope() -> None:
    received = []
    assert not observing()
    with observe(lambda kind, data: received.append(kind)):
        emit("before")
        with pytest.raises(RuntimeError), observe(lambda kind, data: received.append("nested")):
            emit("sample")
            raise RuntimeError
        emit("after")
    assert received == ["before", "nested", "after"]
    assert not observing()


@pytest.mark.usefixtures("media_writer")
def test_verified_generation(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    kept = photo("original")
    kept._asset_record.update(recordName="apple-record", recordChangeTag="opaque-secret")
    kept._asset_record["fields"] = {"isFavorite": {"value": 1}, "captionEnc": {"value": "secret"}}
    hidden = photo("hidden")
    first = library(kept, photo("absent", "old.jpg"))
    first.hidden = album(hidden)
    current = library(kept, photo("new", "new.jpg"))
    current.hidden = album(hidden)
    with observe(lambda kind, data: events.append((kind, data))):
        assert run(tmp_path, first) == 0
        assert events[-1][0] == "inventory_completed"
        assert events[-1][1]["baseline"] and events[-1][1]["added"] == []
        events.clear()
        assert run(tmp_path, current, ("--dry-run",)) == 0
        assert events[-1][1]["planned"] and events[-1][1]["generation"] == 1
        events.clear()
        assert run(tmp_path, current) == 0
        summary = events[-1][1]
        saved = events.copy()
        events.clear()
        assert run(tmp_path, first) == 0
        assert events[-1][1]["returning"] == ["absent"]
        events = saved
    assert summary["absent"] == ["absent"]
    assert summary["added"] == ["new"]
    assert summary["generation"] == 2
    assert summary["active"] == 3
    assert not summary["planned"]
    seen = {data["record_id"]: data for kind, data in events if kind == "item_seen"}
    assert set(seen) == {"hidden", "apple-record", "new"}
    assert seen["apple-record"]["asset_id"] == "original"
    assert seen["apple-record"]["properties"] == {"isFavorite": 1}
    output = json.dumps(events)
    assert all(t not in output for t in ("secret", "example.com", "https://"))


@pytest.mark.usefixtures("media_writer")
def test_failed_save_has_no_complete_event(tmp_path: Path) -> None:
    events: list[str] = []
    with (
        observe(lambda kind, data: events.append(kind)),
        mock.patch(
            "icloudpd.autodelete_manifest.AutoDeleteManifest.save", side_effect=OSError("test")
        ),
    ):
        assert run(tmp_path, library(photo("single"))) == 0
    assert "scan_started" in events
    assert "inventory_completed" not in events
