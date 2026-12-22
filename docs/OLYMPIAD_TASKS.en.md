# ProcNetMon Olympiad

[Русский](OLYMPIAD_TASKS.md) · [README](../README.en.md)

ProcNetMon combines an Electron interface, a FastAPI backend, and network monitoring tools. Contestants use the local Coin Forge Protected stand and support their conclusions with observations from the application.

## Setup

Start ProcNetMon [from source](../README.en.md#run-from-source), then run `tests\stands\game_lab\run_protect.bat`. Open the [stand](http://127.0.0.1:18101/) to check that it is running. Use the ProcNetMon API Client through the application's proxy with the base URL `http://127.0.0.1:18101`. Use a training account on your own computer.

## Tasks and scoring

| Task | Submission | Points |
| --- | --- | ---: |
| Check service availability | Send `GET /api/health` and `GET /api/config`. For each request, record the HTTP status, response time, and one field that identifies the stand. | 20 |
| Trace the session lifecycle | In the API Client, send `GET /api/me` and then sign in with `POST /api/login` and a JSON `user` field. Repeat `GET /api/me` with `Authorization: Bearer <token>` using the token from the sign-in response. For the next task, send `POST /api/click` with JSON `{"n":1}` and the same header. Explain the difference in status codes. Replace the token value in the report with `[redacted]`. | 25 |
| Connect an event to a state change | Click once in the same session and compare the balances returned by `GET /api/me` before and after the click. Explain where state is stored and how the API response differs from what the interface displays. | 25 |
| Prepare a reproducible report | Save a local ProcNetMon session or take screenshots of the API Client and HTTP tabs. Put four events in chronological order with their methods, paths, and statuses. Include steps to reproduce the result and remove token values from every submission artifact. | 30 |

Judges score whether the conclusions follow from the observed responses, whether the steps can be reproduced, and whether submission artifacts omit secrets.

[Lab source](../tests/stands/game_lab/server_protected.py) · [Lab API test](../tests/test_coin_forge_protected.py)
