"""Unit tests for MITM HoldQueue (no network)."""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm.flow import Flow, new_flow_id
from pnm.core.mitm.hold import HoldQueue


def _sample_flow(**kw) -> Flow:
    base = dict(
        id=new_flow_id(),
        direction="C→S",
        host="example.com",
        port=443,
        method="GET",
        path="/api",
        headers=[("Host", "example.com")],
        body=b"",
        status=0,
        raw=b"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n",
        meta={"http_host": "example.com"},
    )
    base.update(kw)
    return Flow(**base)


def test_release_forward_unblocks():
    hq = HoldQueue()
    hq.paused = True
    flow = _sample_flow()
    out: list = []

    def waiter():
        action, edited = hq.enqueue_and_wait(flow, timeout=5.0)
        out.append((action, edited))

    t = threading.Thread(target=waiter, daemon=True)
    t.start()
    time.sleep(0.05)
    assert hq.release(flow.id, "forward") is True
    t.join(timeout=2.0)
    assert out == [("forward", None)]


def test_release_drop():
    hq = HoldQueue()
    hq.paused = True
    flow = _sample_flow()
    results: list = []

    def waiter():
        results.append(hq.enqueue_and_wait(flow, timeout=5.0))

    t = threading.Thread(target=waiter, daemon=True)
    t.start()
    time.sleep(0.05)
    assert hq.release(flow.id, "drop") is True
    t.join(timeout=2.0)
    assert results == [("drop", None)]


def test_forward_with_edited_bytes():
    hq = HoldQueue()
    hq.paused = True
    flow = _sample_flow()
    edited = b"GET /hacked HTTP/1.1\r\nHost: example.com\r\n\r\n"
    out: list = []

    def waiter():
        out.append(hq.enqueue_and_wait(flow, timeout=5.0))

    t = threading.Thread(target=waiter, daemon=True)
    t.start()
    time.sleep(0.05)
    hq.release(flow.id, "forward", edited)
    t.join(timeout=2.0)
    assert out[0][0] == "forward"
    assert out[0][1] == edited


def test_should_hold_respects_scope_and_direction():
    hq = HoldQueue()
    hq.paused = True
    hq.intercept_request = True
    hq.intercept_response = False
    hq.host_filter = "example"
    hq.path_filter = "/api"
    req = _sample_flow(direction="C→S")
    resp = _sample_flow(direction="S→C", method="", status=200)
    assert hq.should_hold(req) is True
    assert hq.should_hold(resp) is False
    hq.path_filter = "/other"
    assert hq.should_hold(req) is False


def test_clear_drops_all_pending():
    hq = HoldQueue()
    hq.paused = True
    flows = [_sample_flow() for _ in range(3)]
    results: list = []

    def wait_one(f):
        results.append(hq.enqueue_and_wait(f, timeout=5.0))

    threads = [threading.Thread(target=wait_one, args=(f,), daemon=True) for f in flows]
    for th in threads:
        th.start()
    time.sleep(0.08)
    n = hq.clear()
    for th in threads:
        th.join(timeout=2.0)
    assert n == 3
    assert all(r[0] == "drop" for r in results)