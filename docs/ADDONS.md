# ProcNetMon user addons (MVP)

Optional Python scripts extend MITM behavior without rebuilding the app.

## Directory

Addons load from the same data root as sessions and certs:

- `%LOCALAPPDATA%\ProcNetMon\addons\` (typical)
- Or `%PROGRAMDATA%\ProcNetMon\addons\` when LOCALAPPDATA is unavailable
- Override the whole tree with env `PNM_OUT_DIR`

Create the folder if it does not exist. Each `*.py` file (not starting with `_`) is loaded when the proxy **starts** or when you call `POST /api/addons/reload`.

## API

Implement zero or more of:

```python
def request(flow):
    """Called for client→server HTTP messages after rewrite rules, before intercept hold."""

def response(flow):
    """Called for server→client HTTP messages after rewrite rules, before intercept hold."""
```

### `flow` object

| Member | Description |
|--------|-------------|
| `flow.is_request` | `True` on requests |
| `flow.method`, `flow.path`, `flow.status` | HTTP metadata |
| `flow.body` | Raw body bytes (get/set) |
| `flow.get_header(name)` / `flow.set_header(name, value)` / `flow.remove_header(name)` | Headers |
| `flow.drop()` | Abort this message (client gets 403 on requests) |
| `flow.direction` | `C→S` or `S→C` |
| `flow.host`, `flow.port` | TCP target |
| `flow.ctx` | Internal connection context (path, exchange_id, …) |

Addons run **after** the RuleEngine and **before** Intercept hold. WebSocket frame relay is not hooked in this MVP.

## Sandbox / safety

- Addon exceptions are logged; the message continues unless `flow.drop()` was set.
- Each hook call is limited to **2.5s** by default (`PNM_ADDON_TIMEOUT` env). Overruns are logged and the call is abandoned (note-only; message still forwards).
- Addons run in-process with full Python — only use trusted scripts on authorized lab targets.

## Example: flag header

`%LOCALAPPDATA%\ProcNetMon\addons\demo_flag.py`:

```python
def request(flow):
    flow.set_header("X-Pnm-Addon", "1")
```

Restart MITM or `POST /api/addons/reload`, then browse through the proxy.

## HTTP

- `GET /api/addons` — loaded modules, paths, errors
- `POST /api/addons/reload` — rescan `addons/*.py`