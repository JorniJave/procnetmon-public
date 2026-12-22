import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.weblab.intruder import (  # noqa: E402
    MARKER,
    expand_battering_ram_combos,
    expand_pitchfork_combos,
    expand_sniper_combos,
    find_positions,
    parse_payloads,
    parse_pitchfork_payloads,
    start_intruder_job,
    get_intruder_job,
    stop_intruder_job,
)


def test_find_positions_and_expand():
    raw = f"GET /id={MARKER}1{MARKER}&x={MARKER}aa{MARKER} HTTP/1.1\r\nHost: lab\r\n\r\n"
    pos = find_positions(raw)
    assert len(pos) == 2
    assert pos[0].original == "1"
    assert pos[1].original == "aa"
    payloads = ["A", "B"]
    combos = expand_sniper_combos(raw, pos, payloads)
    assert len(combos) == 4
    assert combos[0][0] == 0 and combos[0][1] == "A"
    assert "id=A&x=" in combos[0][2] and f"{MARKER}aa{MARKER}" in combos[0][2]
    assert combos[2][0] == 1 and combos[2][1] == "A"
    assert "x=A HTTP" in combos[2][2]


def test_battering_ram_combos():
    raw = f"GET /a={MARKER}x{MARKER}&b={MARKER}y{MARKER} HTTP/1.1\r\nHost: h\r\n\r\n"
    pos = find_positions(raw)
    combos = expand_battering_ram_combos(raw, pos, ["P1", "P2"])
    assert len(combos) == 2
    assert combos[0][1] == "P1"
    assert f"a=P1&b=P1" in combos[0][2]
    assert MARKER not in combos[0][2]
    assert f"a=P2&b=P2" in combos[1][2]


def test_pitchfork_combos():
    raw = f"GET /i={MARKER}1{MARKER}&j={MARKER}2{MARKER} HTTP/1.1\r\nHost: h\r\n\r\n"
    pos = find_positions(raw)
    rows = parse_pitchfork_payloads("a|b\nc|d")
    assert rows == [["a", "b"], ["c", "d"]]
    combos = expand_pitchfork_combos(raw, pos, rows)
    assert len(combos) == 2
    assert combos[0][1] == "a|b"
    assert "i=a&j=b" in combos[0][2]
    assert "i=c&j=d" in combos[1][2]
    assert len(expand_pitchfork_combos(raw, pos, [["only"]])) == 0


def test_parse_payloads_range_and_url():
    got = parse_payloads("1-3\nfoo", encoding="url")
    assert got[:3] == ["1", "2", "3"]
    assert got[3] == "foo"
    step = parse_payloads("10-14:2")
    assert step == ["10", "12", "14"]


def test_sniper_offline_mock():
    sent: list[str] = []

    def mock_sender(*, raw, timeout=30.0, via_mitm=False):
        sent.append(raw)
        n = len(sent)
        return {"status_code": 200 if n % 2 else 404, "length": len(raw), "time_ms": 1.0, "error": ""}

    raw = f"GET /v={MARKER}x{MARKER} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    out = start_intruder_job(
        raw_request=raw,
        payloads_text="1\n2\n3",
        sender=mock_sender,
        delay_ms=0,
    )
    jid = out["job_id"]
    deadline = time.time() + 5
    status = ""
    while time.time() < deadline:
        snap = get_intruder_job(jid)
        assert snap is not None
        status = snap["status"]
        if status in ("done", "stopped", "error"):
            break
        time.sleep(0.05)
    assert status == "done"
    assert len(sent) == 3
    assert snap["results_count"] == 3
    assert all("v=1" in s or "v=2" in s or "v=3" in s for s in sent)


def test_stop_mid_run():
    n = {"v": 0}

    def slow_sender(*, raw, timeout=30.0, via_mitm=False):
        n["v"] += 1
        time.sleep(0.08)
        return {"status_code": 200, "length": 10, "time_ms": 80, "error": ""}

    raw = f"GET /{MARKER}a{MARKER} HTTP/1.1\r\nHost: h\r\n\r\n"
    out = start_intruder_job(raw_request=raw, payloads_text="1-20", sender=slow_sender)
    time.sleep(0.12)
    stop_intruder_job(out["job_id"])
    deadline = time.time() + 3
    while time.time() < deadline:
        snap = get_intruder_job(out["job_id"])
        if snap["status"] in ("stopped", "done"):
            break
        time.sleep(0.05)
    assert snap["status"] == "stopped"
    assert snap["done"] < 20


if __name__ == "__main__":
    test_find_positions_and_expand()
    test_battering_ram_combos()
    test_pitchfork_combos()
    test_parse_payloads_range_and_url()
    test_sniper_offline_mock()
    test_stop_mid_run()
    print("test_intruder OK")