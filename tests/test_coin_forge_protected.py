"""Exercise the local Coin Forge API through its normal session lifecycle."""

from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen


@contextmanager
def local_stand():
    path = Path(__file__).parent / "stands" / "game_lab" / "server_protected.py"
    spec = importlib.util.spec_from_file_location("coin_forge_protected", path)
    stand = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stand)
    with stand.ThreadingHTTPServer((stand.HOST, 0), stand.Handler) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://{stand.HOST}:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def query(base, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    try:
        response = urlopen(Request(base + path, data=data, headers=headers), timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def test_coin_forge_session_lifecycle():
    with local_stand() as base:
        with urlopen(base, timeout=3) as response:
            assert b"Coin Forge Protected" in response.read()

        status, health = query(base, "/api/health")
        assert status == 200 and health["ok"]
        assert query(base, "/api/me")[0] == 401

        status, login = query(base, "/api/login", {"user": "contestant"})
        assert status == 200
        token = login["token"]
        initial_coins = login["state"]["coins"]

        status, click = query(base, "/api/click", {"n": 1}, token)
        assert status == 200
        status, player = query(base, "/api/me", token=token)
        assert status == 200
        assert player["coins"] == initial_coins + click["gain"]

        assert query(base, "/api/logout", {}, token)[0] == 200
        assert query(base, "/api/me", token=token)[0] == 401
