import json
import traceback
import urllib.error
import urllib.request
from pathlib import Path

API = "http://127.0.0.1:8765"


def hit(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        API + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            print(method, path, r.status, r.read()[:200])
    except urllib.error.HTTPError as e:
        print(method, path, "HTTP", e.code, e.read()[:800])
    except Exception as e:
        print(method, path, "ERR", e)


print("files:", list(Path(r"C:\ProgramData\ProcNetMon").glob("rules*")))
hit("GET", "/api/rules")
hit("PUT", "/api/rules", {"rules": []})
hit(
    "PUT",
    "/api/rules",
    {
        "rules": [
            {
                "enable": False,
                "name": "test-del",
                "direction": "request",
                "host": "a.com",
                "path": "/",
                "method": "POST",
                "action": "pass",
                "json_updates": {},
                "status": 200,
                "reason": "OK",
                "delay_ms": 0,
            }
        ]
    },
)
hit(
    "POST",
    "/api/monitor/launch",
    {"exe": r"C:\Users\Admin\Downloads\1_9_01-windows.exe", "auto_capture": False},
)

# local save simulation
from pnm.core.mitm.rules import RuleEngine

eng = RuleEngine(Path(r"C:\ProgramData\ProcNetMon\rules.json"))
print("loaded", len(eng.rules))
try:
    eng.rules = []
    eng.save()
    print("local empty save OK")
except Exception:
    traceback.print_exc()
