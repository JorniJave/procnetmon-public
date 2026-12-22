"""Unit tests for ETW opcode → action mapping (no live ETW session)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.watch.exe import (
    FILE_IDS,
    PROC_IDS,
    etw_action_name,
    is_file_image_activity,
)


def test_etw_action_name_file_samples():
    assert etw_action_name(12) == FILE_IDS[12] == "create"
    assert etw_action_name(16) == "write"
    assert etw_action_name(5) == PROC_IDS[5] == "image_load"
    assert etw_action_name(9999) == "evt_9999"


def test_is_file_image_activity():
    assert is_file_image_activity("create")
    assert is_file_image_activity("image_load")
    assert is_file_image_activity("reg_setvalue")
    assert not is_file_image_activity("thread_start")
    assert not is_file_image_activity("read")


if __name__ == "__main__":
    test_etw_action_name_file_samples()
    test_is_file_image_activity()
    print("ok")