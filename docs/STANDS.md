# ProcNetMon test stands (lab)

Local HTTP(S) servers under `tests/stands/` for Intercept, Intruder, Rules, and MITM
smoke tests without hitting the public internet.

## Stands

| Script | URL | Purpose |
|--------|-----|---------|
| `tests/stands/stand_http_echo.py` | `http://127.0.0.1:18080/` | Echo method, path, headers, body as JSON |
| `tests/stands/stand_https_h1.py` | `https://127.0.0.1:18443/` | HTTPS with ad-hoc self-signed cert, HTTP/1.1 ALPN only |
| `tests/stands/stand_api_fuzz.py` | `http://127.0.0.1:18081/` | `/echo`, `/user?id=`, `/search?q=` for param fuzzing |
| `tests/stands/game_lab/server.py` | `http://127.0.0.1:18100/` | **Coin Forge OPEN** — weak economy (hack me) |
| `tests/stands/game_lab/server_protected.py` | `http://127.0.0.1:18101/` | **Coin Forge PROTECTED** — server-trusted; bypass should fail |
| `tests/stands/game_lab/mini_game.py` | talks to `:18100` (or `PNM_GAME_API`) | Desktop tkinter clicker — attach PID in Monitor |

## Game lab — Coin Forge clicker (browser + desktop)

Playable clicker with **lab vulns** (client-trusted coins, underpay shop, promo/admin leaks).

```powershell
# Site: browser clicker at / , cheat sheet at /lab
python tests/stands/game_lab/server.py

# Desktop clicker (same APIs)
python tests/stands/game_lab/mini_game.py

# Or both:
tests\stands\game_lab\run_lab.bat
```

Hack targets (also listed on `/lab`):

- `POST /api/click` — inflate `n` / `gain`
- `POST /api/buy` — set `price: 1`
- `POST /api/sync` — write arbitrary `coins` / `power`
- `GET /api/debug` → promo codes + `lab-admin-key`
- `POST /api/admin/grant` + header `X-Admin-Key` → `flag{admin_grant}`
- `POST /api/transfer` with `force: true` (IDOR)
- `POST /api/prestige` with `level: 99`
- Unique nicks (`409 nick taken`); board = live sessions only (no click spam store)

```powershell
python tests/test_game_lab_smoke.py
```

## Run stands (PowerShell)

From repo root `ProcNetMon`:

```powershell
# Terminal 1 — HTTP echo
python tests/stands/stand_http_echo.py

# Terminal 2 — HTTPS H1 (trust cert manually or via MITM Lab CA only)
python tests/stands/stand_https_h1.py

# Terminal 3 — API fuzz
python tests/stands/stand_api_fuzz.py
```

Optional ports:

```powershell
python tests/stands/stand_http_echo.py --port 28080
```

## Baseline smoke (no MITM)

```powershell
python tests/run_stand_smoke.py
```

## MITM proxy + Lab CA

1. Start ProcNetMon API / Electron UI and enable the local proxy (default **127.0.0.1:8888**).
2. Install **Lab CA** from the app (Proxy / Lab page) into «Trusted Root Certification Authorities»
   for the current user (or machine, for services).
3. Point a client at the proxy:
   - System: Windows proxy `127.0.0.1:8888`, or
   - `curl`: `$env:HTTP_PROXY="http://127.0.0.1:8888"; $env:HTTPS_PROXY="http://127.0.0.1:8888"`
4. Hit a stand through the proxy, e.g.:

```powershell
curl.exe -x http://127.0.0.1:8888 http://127.0.0.1:18080/echo -H "X-Lab: 1" -d "body"
```

HTTPS via MITM (Lab CA signed leaf):

```powershell
curl.exe -x http://127.0.0.1:8888 https://127.0.0.1:18443/ -k
```

(`-k` may still be needed for the stand’s own self-signed cert if you connect **direct**;
through MITM you should use the Lab CA and can omit `-k` once the CA is trusted.)

## HTTP/2 MITM

Enable ALPN `h2` negotiation (default unless disabled):

```powershell
$env:PNM_HTTP2 = "1"
```

Disable to force HTTP/1.1 rewrite only:

```powershell
$env:PNM_HTTP2 = "0"
```

HTTP/2 path requires **both** TLS legs to negotiate `h2`; otherwise the proxy falls back to
HTTP/1.1 or raw relay (see `pnm/core/mitm/http2.py` limits).

## Intercept / Rules / Intruder

- **Intercept**: watch HTTP events for `127.0.0.1` hosts on stands ports.
- **Rules**: e.g. `set-header` on `GET /search` toward `stand_api_fuzz` port 18081.
- **Intruder**: sweep `/user?id=` or `/search?q=` query values; responses echo `id` / `q` in JSON.

## Tests

```powershell
pip install -r requirements.txt
python -m pytest tests/test_http2_unit.py -q
python tests/run_stand_smoke.py
```

## Packets: Follow Stream (W3.1)

Best-effort **tcp.stream** reassembly lives in `pnm/core/net/follow_stream.py` — not a Wireshark/
EPAN replacement. For TLS decrypt, HTTP/2, and gap-free TCP use **Wireshark** from the
Трафик → Пакеты toolbar.

API:

- `GET /api/packets/streams` — list indexed TCP conversations
- `GET /api/packets/streams/{id}` — ASCII / hex views

Display-filter tokens (UI + `match_filter`): `tcp.stream`, `http.host`, `tls.sni`,
`dns.qry.name` (best-effort on dissect fields).

```powershell
python -m pytest tests/test_follow_stream.py -q
```